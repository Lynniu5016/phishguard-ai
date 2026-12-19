"""規則式風險評分與攻擊手法分類。

LLM 會拿到這份「結構化證據 + 初步分數」做進一步推理；
LLM 不可用時，這裡的結果也能直接產出報告（可解釋、可重現）。
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from app.analyzers import lookalike
from app.analyzers.auth_checks import org_domain

BRANDS = [
    "bank", "銀行", "paypal", "apple", "icloud", "microsoft", "office", "outlook", "google", "amazon", "netflix",
    "dhl", "fedex", "ups", "usps", "郵局", "中華郵政", "客服", "support", "bradesco", "itau", "santander", "chase",
    "wells fargo", "hsbc", "citi", "metamask", "binance", "coinbase", "ripple", "docusign", "adobe", "dropbox",
    "linkedin", "whatsapp", "instagram", "facebook", "meta", "steam", "mcafee", "norton", "蝦皮", "shopee", "line",
    "ledger", "trezor", "kraken", "trust wallet", "phantom",
]
GENERIC_NAME_WORDS = {"team", "service", "services", "support", "info", "news", "admin", "noreply", "notice",
                      "customer", "center", "rewards", "account", "mail", "newsletter", "store", "shop", "official"}

SEV_WEIGHT = {"high": 18, "medium": 9, "low": 4}

ATTACK_TYPES: Dict[str, Dict[str, str]] = {
    "bank_login": {"label": "假冒銀行登入頁", "short": "假冒銀行"},
    "credential_phish": {"label": "假冒帳號/雲端服務登入頁", "short": "竊取帳密"},
    "prize_scam": {"label": "偽造中獎通知", "short": "中獎詐騙"},
    "delivery_scam": {"label": "假冒物流包裹通知", "short": "包裹詐騙"},
    "invoice_fraud": {"label": "假發票／付款詐騙", "short": "付款詐騙"},
    "crypto_scam": {"label": "加密貨幣詐騙", "short": "加密貨幣"},
    "investment_scam": {"label": "假投資／飆股群組詐騙", "short": "投資詐騙"},
    "malware_attachment": {"label": "惡意附件投遞", "short": "惡意附件"},
    "account_suspension": {"label": "帳號停用恐嚇", "short": "帳號恐嚇"},
    "generic": {"label": "一般可疑釣魚手法", "short": "可疑訊息"},
    "benign": {"label": "未發現明顯威脅", "short": "低風險"},
}


def _brand_in(brand: str, text: str) -> bool:
    """短英文品牌（如 ups、line、meta）需整字比對，避免 groups / online 誤判。"""
    if brand.isascii() and len(brand) <= 5:
        return re.search(rf"(?<![a-z]){re.escape(brand)}(?![a-z])", text) is not None
    return brand in text


def _ind(source: str, severity: str, title: str, detail: str = "") -> Dict[str, str]:
    return {"source": source, "severity": severity, "title": title, "detail": detail}


def collect_indicators(ev: Dict[str, Any]) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    email = ev.get("email")
    if email:
        is_msg = bool(email.get("is_message"))   # 簡訊／LINE 訊息：沒有郵件標頭，不做寄件者驗證
        auth = ev.get("auth", {})
        for proto, sev in (() if is_msg else (("spf", "medium"), ("dkim", "medium"), ("dmarc", "high"))):
            r = auth.get(proto) or {}
            res = r.get("result")
            if res in ("fail", "softfail", "permerror", "policy"):
                out.append(_ind(proto.upper(), sev, f"{proto.upper()} 驗證{r.get('label', '未通過')}", r.get("detail", "")))
            elif res == "none" and proto == "dmarc":
                out.append(_ind("DMARC", "low", "寄件網域沒有 DMARC 防護", r.get("detail", "")))

        fd, rd, rp = email.get("from_domain"), email.get("reply_to_domain"), email.get("return_path_domain")
        if rd and fd and org_domain(rd) != org_domain(fd):
            out.append(_ind("標頭", "high", "回覆地址與寄件人網域不同", f"From: {fd} → Reply-To: {rd}（回信會寄給攻擊者）"))
        sig_ = email.get("content_signals", {})
        if "payment" in sig_ and rd and fd and org_domain(rd) != org_domain(fd):
            out.append(_ind("內容", "high", "要求匯款／付款，且回信被導向外部信箱",
                            "典型的「假冒主管／廠商」商業郵件詐騙（BEC）：先用急件要求匯款，再把回覆改寄到攻擊者信箱"))
        look = lookalike.check(fd) if fd else None
        if look:
            out.append(_ind("標頭", lookalike.severity(look), f"寄件網域疑似仿冒 {look['brand']}",
                            f"寄件網域 {fd} 不是官方的 {look['official']}：{look['how']}"))
        label0 = fd.split(".")[0] if fd else ""
        # 只看「像單字」的短網域（僅 1 個數字），整串隨機字元的拋棄式網域由另一條規則處理
        if fd and not look and len(label0) <= 20 and sum(c.isdigit() for c in label0) == 1 and re.search(r"[a-z]{2,}[01][a-z]{1,}", label0):
            out.append(_ind("標頭", "medium", "寄件網域疑似用數字冒充字母",
                            f"{fd} 夾雜 0/1，可能是在模仿 o/l/i（例如 examp1e 冒充 example）"))
        if rp and fd and org_domain(rp) != org_domain(fd):
            out.append(_ind("標頭", "medium", "Return-Path 與 From 網域不一致", f"From: {fd}，Return-Path: {rp}"))
        name = (email.get("from_name") or "").lower()
        if fd and name:
            brand_hit = next((b for b in BRANDS if _brand_in(b, name) and b.replace(" ", "") not in fd), None)
            # 「easybank」「xxx bank」這類自稱銀行的名稱，但寄件網域裡沒有 bank
            if not brand_hit and ("bank" in name or "銀行" in name) and "bank" not in fd:
                brand_hit = "銀行"
            if brand_hit:
                out.append(_ind("標頭", "high", "顯示名稱冒用品牌",
                                f"顯示名稱「{email.get('from_name')}」看似 {brand_hit}，實際寄件網域卻是 {fd}"))
            else:
                tokens = [t for t in re.findall(r"[a-z]{4,}", name) if t not in GENERIC_NAME_WORDS]
                if tokens and not any(t in fd for t in tokens):
                    out.append(_ind("標頭", "low", "顯示名稱與寄件網域無關",
                                    f"顯示名稱「{email.get('from_name')}」與寄件網域 {fd} 對不上"))
        if fd and re.search(r"[a-z]{4,}\d{2,}|\d{2,}[a-z]{4,}", org_domain(fd).split(".")[0]):
            out.append(_ind("標頭", "medium", "寄件網域夾雜隨機數字", f"{fd} 像是大量註冊的拋棄式網域"))
        auth_none = [p for p in ("spf", "dkim", "dmarc") if (auth.get(p) or {}).get("result") in ("none", None)]
        if len(auth_none) == 3 and not is_msg:
            out.append(_ind("標頭", "medium", "郵件完全沒有寄件者驗證", "SPF、DKIM、DMARC 都沒有紀錄，無法確認寄件人身分"))
        for mm in email.get("link_mismatches", [])[:3]:
            out.append(_ind("內文", "high", "連結文字與實際網址不符", f"顯示「{mm['display'][:60]}」，實際前往 {mm['href'][:80]}"))
        for att in email.get("attachments", []):
            if att.get("disguised"):
                out.append(_ind("附件", "high", "附件偽裝副檔名", f"{att['filename']}：看起來像文件，真正的檔案類型在最後面，打開就會執行"))
            elif att.get("dangerous"):
                out.append(_ind("附件", "high", "高風險附件類型", f"{att['filename']}（{att['content_type']}）"))
            if att.get("html_tricks"):
                out.append(_ind("附件", "high", "HTML 附件藏有假網頁手法",
                                f"{att['filename']}：" + "、".join(att["html_tricks"]) + "（在你電腦上打開的假登入頁，網址列看不出來）"))
        qr = email.get("qr_urls") or []
        if qr:
            hosts = "、".join(sorted({(re.sub(r"^https?://", "", u).split("/")[0]) for u in qr}))
            sev = "high" if (sig_.keys() & {"credential", "urgency", "payment", "tech_support"}) else "medium"
            out.append(_ind("內文", sev, "信件圖片裡藏有 QR Code 連結",
                            f"掃描後會前往 {hosts}。把網址藏在 QR Code 裡（QR Code 釣魚）可以躲過郵件過濾，手機掃了也不容易看清網址"))
        sig = email.get("content_signals", {})
        labels = {"urgency": "製造急迫感", "credential": "要求登入或提供帳密", "prize": "中獎／獎勵誘餌",
                  "payment": "要求付款或匯款", "delivery": "包裹物流話術", "crypto": "加密貨幣相關",
                  "tech_support": "冒充 IT／信箱管理", "investment": "假投資話術（老師帶單、保證獲利）",
                  "atm": "要你操作 ATM、超商代碼或買點數", "contact_switch": "要你改用 LINE／私訊聯絡"}
        src = "訊息" if is_msg else "內文"
        for k, lab in labels.items():
            if k in sig:
                if k == "atm":
                    sev = "high"      # 「解除分期」「操作 ATM」幾乎一定是詐騙：銀行和電商不會要你去 ATM 操作
                elif k == "investment":
                    sev = "high" if len(sig[k]) >= 2 else "medium"
                else:
                    sev = "medium" if k in ("urgency", "credential", "prize", "payment", "crypto", "contact_switch") else "low"
                out.append(_ind(src, sev, f"社交工程話術：{lab}", "關鍵字：" + "、".join(sig[k][:5])))
        if is_msg:
            for p in email.get("phones", [])[:2]:
                out.append(_ind("訊息", "low", f"訊息要你撥打 {p}", "請不要撥訊息裡的號碼，改撥官方網站或卡片背面的客服電話查證"))
            for lid in email.get("line_ids", [])[:2]:
                out.append(_ind("訊息", "medium", f"訊息要你加 LINE：{lid}", "正規銀行、政府、物流不會要你加私人 LINE 處理帳務"))
            for uf in ev.get("url_features", [])[:5]:
                if uf.get("lookalike"):
                    lk = uf["lookalike"]
                    out.append(_ind("訊息", "high", f"訊息裡的連結冒充 {lk['brand']} 官方網站",
                                    f"{uf.get('registered_domain')} 不是 {lk['official']}；簡訊裡附上仿冒官方網址，幾乎都是詐騙"))
                    break
            if "investment" in sig and "contact_switch" in sig:
                out.append(_ind("訊息", "high", "投資話術＋拉你進 LINE／群組", "這是假投資詐騙的典型開場：先拉進群組、讓你小賺，再騙大筆匯款"))
            if email.get("urls") and len(sig) >= 2:
                out.append(_ind("訊息", "medium", "訊息同時有連結和催促／金錢話術", "這是詐騙簡訊最常見的組合：製造緊張，再給你一個連結"))

    # 寄件網域通過 DMARC 時，連到「自己網域」的品牌字詞（如 accounts.example.com）不算可疑
    email_ = ev.get("email") or {}
    dmarc_ok = ((ev.get("auth") or {}).get("dmarc") or {}).get("result") == "pass"
    own = org_domain(email_.get("from_domain", "")) if email_.get("from_domain") else ""
    for uf in ev.get("url_features", [])[:5]:
        same_org = dmarc_ok and own and uf.get("registered_domain") == own
        for f in uf.get("findings", []):
            if same_org and f.get("key") == "brand_keyword":
                continue
            out.append(_ind("網址", f["severity"], f["message"], uf.get("host", "")))

    dom = ev.get("dom") or {}
    for f in dom.get("findings", []):
        out.append(_ind("網頁 DOM", f["severity"], f["message"], dom.get("final_url", "")))

    intel = ev.get("intel") or {}
    vt = intel.get("virustotal") or {}
    for scope in ("url", "domain"):
        s = vt.get(scope) or {}
        mal = (s.get("malicious") or 0) + (s.get("suspicious") or 0)
        if mal >= 3:
            out.append(_ind("VirusTotal", "high", f"{mal} 個防毒引擎判定{('網址' if scope == 'url' else '網域')}惡意",
                            "；".join(s.get("flagged_by", [])[:4])))
        elif mal >= 1:
            out.append(_ind("VirusTotal", "medium", f"{mal} 個防毒引擎標記為可疑", "；".join(s.get("flagged_by", [])[:4])))
    rdap = intel.get("rdap") or {}
    age = rdap.get("age_days")
    if age is not None:
        if age < 30:
            out.append(_ind("RDAP/WHOIS", "high", f"網域剛註冊 {age} 天", f"註冊日 {rdap.get('created')}，新網域常被用來發動釣魚"))
        elif age < 180:
            out.append(_ind("RDAP/WHOIS", "medium", f"網域註冊未滿半年（{age} 天）", f"註冊日 {rdap.get('created')}"))
    if rdap.get("not_found"):
        out.append(_ind("RDAP/WHOIS", "medium", "查無網域註冊資料", "網域可能未註冊、已被停用或偽造"))
    return out


def classify_attack(ev: Dict[str, Any], indicators: List[Dict[str, str]]) -> str:
    email = ev.get("email") or {}
    sig = email.get("content_signals", {})
    dom = ev.get("dom") or {}
    text = " ".join([email.get("subject", ""), email.get("from_name", ""), dom.get("title", ""),
                     dom.get("text_excerpt", ""), " ".join(u.get("host", "") for u in ev.get("url_features", []))]).lower()

    body = (email.get("text") or "").lower()
    if email.get("is_message"):
        text += " " + body
    if any({"內含表單", "內含密碼欄位"} & set(a.get("html_tricks") or []) for a in email.get("attachments", [])):
        return "credential_phish"     # HTML 附件是假登入頁，目的是騙帳密而不是植入病毒
    if any(a.get("dangerous") or a.get("disguised") for a in email.get("attachments", [])):
        return "malware_attachment"
    # 加密貨幣比「中獎」更具體（空投常同時出現兩種字眼），要先判斷
    if "investment" in sig:
        return "investment_scam"
    if "atm" in sig:
        return "invoice_fraud"
    if "crypto" in sig or any(w in text for w in ("bitcoin", "wallet", "usdt", "加密貨幣")):
        return "crypto_scam"
    # 匯款／退稅等明確的金流要求：BEC 假冒主管、假退稅
    if any(w in text or w in body for w in ("匯款", "wire transfer", "退稅", "tax refund", "通行費", "罰單", "罰鍰", "欠費")):
        return "invoice_fraud"
    if "prize" in sig or any(w in text for w in ("中獎", "winner", "congratulations", "恭喜")):
        return "prize_scam"
    if "delivery" in sig or any(w in text for w in ("包裹", "parcel", "delivery", "dhl", "fedex")):
        return "delivery_scam"
    if any(w in text for w in ("bank", "銀行", "網銀", "信用卡")) or "bank" in sig:
        return "bank_login"
    if "payment" in sig:
        return "invoice_fraud"
    if dom.get("password_fields") or "credential" in sig or any(w in text for w in ("login", "sign in", "登入", "office", "outlook")):
        return "credential_phish"
    if "urgency" in sig or "tech_support" in sig:
        return "account_suspension"
    return "generic"


def score(ev: Dict[str, Any]) -> Dict[str, Any]:
    indicators = collect_indicators(ev)
    total = sum(SEV_WEIGHT.get(i["severity"], 0) for i in indicators)
    # 多重驗證同時失敗是強訊號
    auth = ev.get("auth") or {}
    failed = [p for p in ("spf", "dkim", "dmarc") if (auth.get(p) or {}).get("result") in ("fail", "softfail")]
    if len(failed) == 3:
        total += 10
    # 簡訊／LINE 訊息沒有標頭可查，證據天生比郵件少；出現強烈詐騙模式（高風險跡象）又有其他佐證時加分
    if (ev.get("email") or {}).get("is_message") and any(i["severity"] == "high" for i in indicators) and len(indicators) >= 3:
        total += 15
    total = max(0, min(100, total))
    level = "高" if total >= 60 else "中" if total >= 30 else "低"
    attack = classify_attack(ev, indicators) if total >= 20 else "benign"
    order = {"high": 0, "medium": 1, "low": 2}
    indicators.sort(key=lambda i: order.get(i["severity"], 3))
    return {
        "score": total,
        "risk_level": level,
        "attack_type": attack,
        "attack_label": ATTACK_TYPES[attack]["label"],
        "indicators": indicators,
    }


def primary_target(ev: Dict[str, Any]) -> Optional[str]:
    ufs = ev.get("url_features") or []
    return ufs[0]["url"] if ufs else None

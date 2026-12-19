"""解析 .eml 原始郵件：標頭、內文、連結、附件與社交工程內容特徵。"""
from __future__ import annotations

import re
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from typing import Any, Dict, List, Optional, Tuple

from bs4 import BeautifulSoup

URL_RE = re.compile(r"""https?://[^\s<>"'\)\]]+""", re.IGNORECASE)
IP_RE = re.compile(r"\[?(\d{1,3}(?:\.\d{1,3}){3})\]?")

DANGEROUS_EXT = {
    ".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".jar", ".hta", ".iso",
    ".img", ".lnk", ".docm", ".xlsm", ".pptm", ".html", ".htm", ".zip", ".rar", ".7z",
}

# 「invoice.pdf.exe」：前面假裝是文件，真正的副檔名在最後
DISGUISED_RE = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|csv)[\s_.]*\.(exe|scr|js|vbs|bat|cmd|html?|lnk|iso|img|zip|rar|7z|jar|hta)$", re.I)
# HTML 附件常見手法：本機打開的假登入頁、自動轉址、把網址藏在編碼裡
HTML_TRICKS = [
    (re.compile(r"<form\b", re.I), "內含表單"),
    (re.compile(r"type\s*=\s*[\"']?password", re.I), "內含密碼欄位"),
    (re.compile(r"(window\.)?location(\.href)?\s*=|http-equiv\s*=\s*[\"']?refresh", re.I), "打開後自動轉址"),
    (re.compile(r"\batob\s*\(|unescape\s*\(|fromCharCode", re.I), "用編碼隱藏程式或網址"),
]


def _html_tricks(payload: bytes) -> List[str]:
    try:
        s = payload[:300000].decode("utf-8", "ignore")
    except Exception:  # noqa: BLE001
        return []
    return [label for rx, label in HTML_TRICKS if rx.search(s)]


# 社交工程內容關鍵字（中英）
CONTENT_SIGNALS: Dict[str, List[str]] = {
    "urgency": [
        "urgent", "immediately", "within 24 hours", "within 48 hours", "act now", "final notice",
        "suspended", "will be closed", "expire", "立即", "緊急", "24小時內", "24 小時內", "盡快",
        "逾期", "最後通知", "將被停用", "凍結", "限時", "儘速", "否則將",
        # 德文／法文（Phishing-Pot 有大量歐洲樣本）
        "sofort", "dringend", "innerhalb von", "gesperrt", "letzte erinnerung", "immédiatement", "urgent", "dernier rappel", "suspendu",
    ],
    "credential": [
        "verify your account", "confirm your identity", "update your password", "login", "log in",
        "sign in", "password", "verify your information", "驗證您的帳戶", "驗證帳號", "重新登入",
        "更新密碼", "確認身分", "輸入密碼", "個人資料", "驗證碼", "otp", "身分證", "提款卡", "卡號",
        "überprüfen", "bestätigen", "anmelden", "passwort", "zwei-faktor", "vérifier", "connexion", "mot de passe", "identifiant",
    ],
    "prize": [
        "congratulations", "you have won", "winner", "prize", "reward", "gift card", "lottery",
        "claim your", "free spins", "casino", "jackpot", "bonus", "allocation", "airdrop", "gewinn", "gratis", "geschenk", "glückwunsch", "félicitations", "cadeau", "gagnant", "gratuit", "恭喜", "中獎", "得獎", "獎品", "領取", "抽中", "獎金", "禮券",
    ],
    "payment": [
        "invoice", "payment", "wire transfer", "overdue", "refund", "bank details", "billing",
        "發票", "付款", "匯款", "退款", "退稅", "帳單", "欠款", "繳費", "罰單", "罰鍰", "通行費", "欠費",
    ],
    "delivery": [
        "package", "parcel", "delivery", "shipment", "tracking", "customs", "dhl", "fedex", "ups",
        "包裹", "物流", "配送", "快遞", "海關", "取件", "地址不全", "無法投遞", "重新配送", "補運費",
    ],
    # 不放 "token"：一般網址參數（?token=）太常見，會讓正常的密碼重設信被誤判
    "crypto": ["bitcoin", "btc", "crypto", "wallet", "usdt", "usdc", "ethereum", "xrp", "metamask", "seed phrase",
               "recovery phrase", "binance", "nft", "加密貨幣", "錢包", "比特幣", "助記詞", "虛擬貨幣"],
    "bank": ["bank", "account", "online banking", "銀行", "網銀", "信用卡", "帳戶"],
    # 台灣常見：假投資群組、ATM 解除分期、要你改用 LINE 聯絡（165 反詐騙統計的前幾名手法）
    "investment": ["飆股", "帶單", "老師帶", "投資老師", "股票老師", "保證獲利", "穩賺", "高報酬", "內線", "投資群", "股票群", "財富自由", "零風險",
                   "guaranteed return", "investment opportunity", "trading signal", "double your"],
    "atm": ["解除分期", "重複扣款", "誤設", "分期付款設定", "超商代碼", "操作atm", "atm 操作", "atm操作", "到atm", "網路atm",
            "購買點數", "遊戲點數", "gift card code"],
    "contact_switch": ["加line", "加 line", "加賴", "line id", "line.me", "lin.ee", "加好友", "私訊", "whatsapp", "telegram",
                       "wa.me", "t.me/", "加入群組"],
    "tech_support": ["mailbox", "storage full", "quota", "it department", "helpdesk", "信箱容量", "資訊部"],
}


def _decode_payload(part: EmailMessage) -> str:
    try:
        return part.get_content()
    except Exception:  # noqa: BLE001 - 編碼錯誤的釣魚信很常見
        payload = part.get_payload(decode=True) or b""
        for enc in (part.get_content_charset() or "utf-8", "utf-8", "big5", "latin-1"):
            try:
                return payload.decode(enc, errors="strict")
            except Exception:  # noqa: BLE001
                continue
        return payload.decode("utf-8", errors="replace")


def unwrap_url(url: str) -> str:
    """拆開 Outlook SafeLinks、Google 轉址等包裝，取得真正的目的網址（最多拆 3 層）。"""
    from urllib.parse import parse_qs, urlparse

    for _ in range(3):
        p = urlparse(url)
        host = (p.hostname or "").lower()
        qs = parse_qs(p.query)
        if host.endswith("safelinks.protection.outlook.com") and qs.get("url"):
            url = qs["url"][0]
        elif host in ("www.google.com", "google.com") and p.path == "/url" and (qs.get("q") or qs.get("url")):
            url = (qs.get("q") or qs.get("url"))[0]
        else:
            break
    return url


def _domain_of(addr: str) -> str:
    addr = parseaddr(addr or "")[1]
    return addr.rsplit("@", 1)[-1].lower().strip(">").strip() if "@" in addr else ""


def _extract_links_from_html(html: str) -> Tuple[List[str], List[Dict[str, str]]]:
    soup = BeautifulSoup(html, "html.parser")
    urls: List[str] = []
    mismatches: List[Dict[str, str]] = []
    for a in soup.find_all("a", href=True):
        href = unwrap_url(a["href"].strip())
        if not href.lower().startswith(("http://", "https://")):
            continue
        urls.append(href)
        text = a.get_text(" ", strip=True)
        shown = URL_RE.search(text) or re.search(r"(?:www\.)?[a-z0-9-]+\.[a-z]{2,}(?:/\S*)?", text, re.I)
        if shown:
            from urllib.parse import urlparse

            shown_raw = shown.group(0) if "://" in shown.group(0) else "http://" + shown.group(0)
            shown_host = re.sub(r"^www\.", "", urlparse(shown_raw).hostname or "")
            real_host = re.sub(r"^www\.", "", urlparse(href).hostname or "")
            if shown_host and real_host and not real_host.endswith(shown_host) and not shown_host.endswith(real_host):
                mismatches.append({"display": text[:120], "href": href[:300]})
    for form in soup.find_all("form"):
        action = form.get("action", "")
        if action.lower().startswith("http"):
            urls.append(action)
    return urls, mismatches


def _received_hops(msg: EmailMessage) -> List[Dict[str, Optional[str]]]:
    hops = []
    for raw in msg.get_all("Received", []) or []:
        raw_s = " ".join(str(raw).split())
        from_m = re.search(r"from\s+(\S+)", raw_s)
        by_m = re.search(r"by\s+(\S+)", raw_s)
        ips = [ip for ip in IP_RE.findall(raw_s) if not ip.startswith(("10.", "127.", "192.168.", "172.16."))]
        hops.append({"from": from_m.group(1) if from_m else None, "by": by_m.group(1) if by_m else None,
                     "ip": ips[0] if ips else None, "raw": raw_s[:400]})
    return hops


PHONE_RE = re.compile(r"(?<!\d)(?:\+?886[-\s]?|0)(?:9\d{2}[-\s]?\d{3}[-\s]?\d{3}|[2-8][-\s]?\d{3,4}[-\s]?\d{4})(?!\d)")
LINE_ID_RE = re.compile(r"(?:line\s*(?:id)?|賴)\s*[:：]?\s*@?([A-Za-z0-9._-]{4,20})", re.I)
HEADER_RE = re.compile(r"^(from|received|subject|return-path|message-id|date|to|mime-version|delivered-to|dkim-signature):", re.I | re.M)
_BARE_URL_RE = re.compile(r"(?<![@\w/.])((?:[a-z0-9-]+\.)+(?:com|net|org|top|xyz|cc|tw|me|io|vip|shop|site|online|info|link|click|co)(?:\.tw)?(?:/[^\s，。、]*)?)", re.I)


def looks_like_email(raw: str) -> bool:
    """貼上的文字有郵件標頭（至少兩行 From:/Received:/Subject:…）才當成郵件，否則當成簡訊／LINE 訊息。"""
    head = raw.lstrip()[:4000]
    return len(HEADER_RE.findall(head)) >= 2


def _signals(text: str) -> Dict[str, List[str]]:
    lowered = text.lower()
    sig = {k: sorted({kw for kw in kws if kw.lower() in lowered}) for k, kws in CONTENT_SIGNALS.items()}
    return {k: v for k, v in sig.items() if v}


def parse_message(text: str, sender: str = "") -> Dict[str, Any]:
    """簡訊／LINE／社群訊息：沒有郵件標頭，只分析內容、網址、電話與 LINE ID。欄位和 parse_email 相同，後續流程共用。"""
    text = text.strip()[:20000]
    urls = [unwrap_url(u.rstrip(".,;>，。")) for u in URL_RE.findall(text)]
    # 簡訊常把網址寫成沒有 http 的「abc-tw.top/x」
    bare = []
    for m in _BARE_URL_RE.findall(re.sub(URL_RE, " ", text)):
        bare.append("http://" + m.rstrip(".,;，。"))
    urls += bare
    seen, uniq = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    phones = sorted({re.sub(r"[-\s]", "", p) for p in PHONE_RE.findall(text)})
    line_ids = sorted({m for m in LINE_ID_RE.findall(text) if not m.lower().startswith("http")})
    return {
        "is_message": True, "subject": "", "from": sender, "from_name": sender, "from_address": "", "from_domain": "",
        "reply_to": "", "reply_to_domain": "", "return_path": "", "return_path_domain": "", "to": [], "date": "",
        "message_id": "", "authentication_results": [], "received_spf": [], "dkim_signatures": [], "received_hops": [],
        "text": text, "html_present": False, "urls": uniq[:50], "link_mismatches": [], "attachments": [],
        "content_signals": _signals(text), "phones": phones[:10], "line_ids": line_ids[:5], "bare_urls": bare,
    }


def parse_email(raw: bytes) -> Dict[str, Any]:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)  # type: ignore[assignment]

    text_parts: List[str] = []
    html_parts: List[str] = []
    attachments: List[Dict[str, Any]] = []
    images: List[bytes] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disp = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        ctype = part.get_content_type()
        if ctype.startswith("image/") and len(images) < 8:
            data = part.get_payload(decode=True) or b""
            if 2000 < len(data) < 8_000_000:
                images.append(data)            # 之後用來找 QR Code（不存進結果檔）
        if disp == "attachment" or filename:
            name = filename or "(unnamed)"
            ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""
            payload = part.get_payload(decode=True) or b""
            att = {"filename": name, "content_type": ctype, "size": len(payload), "dangerous": ext in DANGEROUS_EXT,
                   "disguised": bool(DISGUISED_RE.search(name.strip()))}
            if ext in (".html", ".htm", ".shtml", ".svg", ".xhtml") or ctype in ("text/html", "image/svg+xml"):
                att["html_tricks"] = _html_tricks(payload)
            attachments.append(att)
            continue
        if ctype == "text/plain":
            text_parts.append(_decode_payload(part))
        elif ctype == "text/html":
            html_parts.append(_decode_payload(part))

    html = "\n".join(html_parts)
    text = "\n".join(text_parts)
    if not text and html:
        text = BeautifulSoup(html, "html.parser").get_text(" ", strip=True)

    urls: List[str] = URL_RE.findall(text)
    link_mismatches: List[Dict[str, str]] = []
    if html:
        html_urls, link_mismatches = _extract_links_from_html(html)
        urls.extend(html_urls)
    # 去重保序，排除常見圖片追蹤
    seen, uniq = set(), []
    for u in urls:
        u = unwrap_url(u.rstrip(".,;>"))
        if u not in seen and not re.search(r"\.(png|jpe?g|gif|svg|css)(\?|$)", u, re.I):
            seen.add(u)
            uniq.append(u)

    from_hdr = str(msg.get("From", ""))
    reply_to = str(msg.get("Reply-To", ""))
    return_path = str(msg.get("Return-Path", ""))
    from_name, from_addr = parseaddr(from_hdr)

    lowered = (str(msg.get("Subject", "")) + "\n" + text).lower()
    signals = {k: sorted({kw for kw in kws if kw.lower() in lowered}) for k, kws in CONTENT_SIGNALS.items()}
    signals = {k: v for k, v in signals.items() if v}

    dkim_sigs = []
    for sig in msg.get_all("DKIM-Signature", []) or []:
        s = " ".join(str(sig).split())
        d = re.search(r"\bd=([^;\s]+)", s)
        sel = re.search(r"\bs=([^;\s]+)", s)
        dkim_sigs.append({"d": d.group(1).lower() if d else None, "s": sel.group(1) if sel else None})

    return {
        "subject": str(msg.get("Subject", "")),
        "from": from_hdr,
        "from_name": from_name,
        "from_address": from_addr,
        "from_domain": _domain_of(from_hdr),
        "reply_to": reply_to,
        "reply_to_domain": _domain_of(reply_to),
        "return_path": return_path,
        "return_path_domain": _domain_of(return_path),
        "to": [a for _, a in getaddresses([str(msg.get("To", ""))])],
        "date": str(msg.get("Date", "")),
        "message_id": str(msg.get("Message-ID", "")),
        "authentication_results": [str(h) for h in (msg.get_all("Authentication-Results", []) or [])],
        "received_spf": [str(h) for h in (msg.get_all("Received-SPF", []) or [])],
        "dkim_signatures": dkim_sigs,
        "received_hops": _received_hops(msg),
        "text": text[:20000],
        "html_present": bool(html),
        "urls": uniq[:50],
        "link_mismatches": link_mismatches[:20],
        "attachments": attachments,
        "content_signals": signals,
        "_images": images,
    }

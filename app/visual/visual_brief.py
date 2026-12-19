"""第二階段 LLM：專門為「這一封信」寫圖像企劃（visual brief）。

為什麼另外呼叫一次 LLM（V7，見 docs/專案反思與開發紀錄.md）：
- 舊做法讓報告 LLM「順便」寫一句英文畫面，注意力都在資安分析上，常直接抄提示詞裡的範例
  （冰塊鎖頭、公事包加電話…），每封信長得差不多、對不上內容。
- 新做法：先逐條列出信裡的具體細節（冒充誰、拿什麼引誘、施加什麼壓力、想偷什麼），
  再把每個細節對應到一個「畫得出來、沒有文字」的實體道具，分欄位輸出。
- 程式依欄位組合 prompt（固定構圖），每個欄位個別檢查；不合格的欄位用「替換」而不是整段丟掉。
"""
from __future__ import annotations

import json
import logging
import re
import time
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger("phishguard.brief")

BRIEF_SYSTEM = """你是警示插圖的美術企劃。你會收到一封郵件的內容與資安分析結果，
要為「這一封信」設計一張寫實 3D 渲染風格的插圖，讓看過這封信的人一眼就認出：「就是那封信！」

步驟：
1. email_details：先從信件內容抄出 3–4 個「只有這封信才有」的具體細節（中文），例如：
   冒充的單位、承諾的獎品或金額、威脅的後果、期限、要求你做的事、附件名稱。不能寫「可疑連結」這種每封都有的東西。
2. 把細節變成實體道具（英文名詞片語，3–10 字，寫出顏色、材質或狀態，讓畫面具體）：
   - lure：主角。這封信拿來引誘或恐嚇的「那個東西」本身。
       信裡提到具體物品就畫那個物品（手機、包裹、退款、空投的幣）；
       信裡是威脅（停權、凍結、容量滿）就畫被威脅的東西處在那個狀態。
   - disguise：冒充的對象，用一個代表它的物品表示。**一定要寫出該品牌的代表色或招牌產品的外型**（例如某電信品牌是紫色、某硬體錢包是黑色 USB 小裝置、某物流是棕色或黃色貨車），讓人聯想到是誰；但不能有商標或名字。
     只有冒充對象是「認得出的類型」（銀行、物流、政府、電商、學校、主管、交易所）才填；看不出冒充誰就留空字串。
     不要用房子、小屋、亭子、崗亭、醫院、診所、商店這類通用建築湊數。
   - pressure：信裡施壓的手段（期限、倒數、罰款、保密要求…）對應的道具；沒有就留空字串。
   - target：攻擊者真正想拿到的東西（帳密、信用卡、存款、錢包助記詞、匯款…）對應的道具；正常信留空字串。
     只有信裡真的要求刷卡或填卡號才用信用卡；要帳密用鑰匙、要個資用指紋、要撥電話用老式話筒、要匯款用現金，不要每張都畫信用卡。
   - ask_action：這封信要收件人「做什麼」（騙術的關鍵動作），從選項挑一個：
     login 登入／輸入密碼、open_attachment 開附件、transfer_money 匯款、pay_fee 付小額費用、give_card 填卡號、
     give_personal_info 填個資、call_phone 打電話、reply_email 回信提供資料、connect_wallet 連接錢包或給助記詞、
     click_link 只是點連結、none 正常信沒有要求。程式會把這個動作畫成被魚鉤勾走的東西。
   道具對照（參考用，請依信件細節調整顏色和狀態，不要照抄）：
     帳號密碼→a golden key；信用卡→a blue credit card with a gold chip；存款→a piggy bank；匯款→bundles of cash；
     加密錢包→a small open treasure chest；個資→a glowing fingerprint on a glass panel；
     銀行→a miniature white bank building with columns；物流→a small delivery truck；
     政府機關→a miniature government building with a dome；公司主管→an empty black executive leather chair；
     信箱或 IT 管理→an overflowing mailbox；電商→a shopping cart；學校→a small school building with a bell tower；
     停權／凍結→a padlock wrapped in chains；中獎→confetti and gold sparkles。
   pressure 要對應這封信「特有」的施壓方式（例如要求保密、說會罰款、說會影響考績、午夜停用），
   只是一般的「限時」就留空字串，不要每張都畫沙漏或時鐘。
3. composition（構圖）：
   - hooked_lure：主角掛在銀色魚鉤上（誘惑型：中獎、退款、空投、包裹）。
   - hook_grabs_target：銀色魚鉤從主角裡勾走 target（竊取型：帳密、信用卡、匯款）。
   - safe_display：正常的信，不要魚鉤；主角畫信裡真正的東西（到貨的包裹、考卷封套、新功能的物品），程式會加一個小的綠色打勾徽章。
4. story_zh：用一句中文說明這張圖在講什麼故事，要提到 email_details 裡的細節。

限制（違反的道具會被系統替換或刪掉）：
- 釣魚信不要畫鎖頭、盾牌、打勾（一般人會以為是「安全」）；被凍結／停權請畫纏著鐵鍊的東西。
- 不要畫吊牌、標籤、名牌、識別證、便條紙、空白卡片或空白紙（會畫成空白或亂碼）。
- 道具上不能有任何文字、數字、標籤、商標或品牌名稱；不要畫本來就寫滿字的東西（文件、表格、帳單、月曆、招牌、螢幕畫面、網頁）。
  需要表達「文件／帳單」就用 a sealed envelope with a red wax seal；需要表達「網站／電腦」就用 a smartphone with a blank glowing screen。
- 不要畫人、人臉或手。
- 不要寫抽象概念（trust、danger、scam），只寫看得到的實體物件。
只輸出指定的 JSON。"""

# V10：騙術的關鍵動作 → 被魚鉤勾走的道具（由程式決定，確保每張圖都畫出「這封信要你做什麼」）
ACTIONS = ["login", "open_attachment", "transfer_money", "pay_fee", "give_card", "give_personal_info",
           "call_phone", "reply_email", "connect_wallet", "click_link", "none"]
ACTION_PROPS: Dict[str, Tuple[str, str]] = {
    "login": ("a shiny golden key", "金鑰匙（帳號密碼）"),
    "open_attachment": ("a yellow file folder with a green virus bug crawling out", "藏病毒的附件"),
    "transfer_money": ("thick bundles of cash", "成綑現金（匯款）"),
    "pay_fee": ("a small stack of gold coins", "金幣（小額費用）"),
    "give_card": ("a plain blue credit card with only a gold chip and no numbers", "信用卡"),
    "give_personal_info": ("a glowing fingerprint on a small glass panel", "指紋（個資）"),
    "call_phone": ("a retro red telephone handset", "電話聽筒（打電話）"),
    "reply_email": ("a white paper envelope flying out", "信封（回信給資料）"),
    "connect_wallet": ("a small open treasure chest full of gold coins", "寶箱（加密錢包）"),
    "click_link": ("a short glowing blue metal chain", "發光鐵鍊（點連結）"),
}


def action_prop(brief: Dict[str, Any], low: bool) -> Tuple[str, str]:
    if low:
        return "", ""
    return ACTION_PROPS.get(str(brief.get("ask_action") or ""), ("", ""))


BRIEF_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "email_details": {"type": "array", "items": {"type": "string"},
                          "description": "3-4 個只有這封信才有的具體細節（中文）"},
        "lure": {"type": "string", "description": "English 3-10 words: the main object (what this email dangles or threatens), with color/material/state"},
        "disguise": {"type": "string", "description": "English 3-10 words: prop for who the email pretends to be (no logos/names), or empty"},
        "pressure": {"type": "string", "description": "English 3-10 words: prop for the pressure tactic, or empty"},
        "target": {"type": "string", "description": "English 3-10 words: prop for what the attacker wants to steal, or empty"},
        "composition": {"type": "string", "enum": ["hooked_lure", "hook_grabs_target", "safe_display"]},
        "ask_action": {"type": "string", "enum": ACTIONS},
        "story_zh": {"type": "string", "description": "一句中文：這張圖講的故事，提到信件細節"},
    },
    "required": ["email_details", "lure", "disguise", "pressure", "target", "composition", "ask_action", "story_zh"],
    "additionalProperties": False,
}

BRIEF_HINT = ("\n\n請只輸出一個 JSON 物件，欄位：email_details[3-4 個中文細節], lure, disguise, pressure, target"
              "（英文名詞片語，可為空字串）, composition(hooked_lure|hook_grabs_target|safe_display), ask_action, story_zh。")


def build_brief_input(ev: Dict[str, Any], report: Dict[str, Any]) -> str:
    email = ev.get("email") or {}
    dom = ev.get("dom") or {}
    data = {
        "分析結果": {"風險等級": report.get("risk_level"), "攻擊類型": report.get("attack_type"),
                 "判定": report.get("verdict"), "標題": report.get("headline"), "攻擊手法": report.get("attack_technique")},
        "郵件": {"主旨": email.get("subject"), "寄件人": email.get("from"),
               "內文節錄": (email.get("text") or "")[:1200],
               "附件": [a.get("filename") for a in email.get("attachments", [])]} if email else None,
        "網址": {"網址": ev.get("url"), "網頁標題": dom.get("title"), "網頁文字": (dom.get("text_excerpt") or "")[:600]}
        if not email else None,
    }
    data = {k: v for k, v in data.items() if v}
    return "請為這封信設計警示插圖：\n\n" + json.dumps(data, ensure_ascii=False, indent=1, default=str)


async def generate_brief(ev: Dict[str, Any], report: Dict[str, Any],
                         mode: Optional[str] = None) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """回傳 (brief, trace)。失敗時 brief 為 None，圖像改用報告裡的 scene。"""
    from app.config import settings
    from app.reasoning import llm_reporter as L

    provider = L._provider()
    if provider == "rule" or not settings.visual_brief:
        return None, {"note": "未啟用圖像企劃（規則模式或 VISUAL_BRIEF=false）"}
    user = build_brief_input(ev, report)
    v9 = (mode or settings.visual_brief_mode) != "v7"
    system, schema, hint = (BRIEF_SYSTEM_V9, BRIEF_SCHEMA_V9, BRIEF_HINT_V9) if v9 else (BRIEF_SYSTEM, BRIEF_SCHEMA, BRIEF_HINT)
    t0 = time.time()
    from app.reasoning import llm_cache
    try:
        hit = llm_cache.get("brief", system, user)
        if hit:
            raw, name, trace = hit["raw"], hit["name"], {**hit["trace"], "cached": True}
        elif provider == "anthropic":
            import asyncio
            raw, name, trace = await asyncio.get_running_loop().run_in_executor(
                None, lambda: L._call_claude(user, system, schema))
        else:
            raw, name, trace = await L._call_openai_compatible(user, system, schema, "visual_brief",
                                                               hint, temperature=0.6)
        if not hit:
            llm_cache.put("brief", system, user, {"raw": raw, "name": name, "trace": trace})
        trace.update({"provider": name, "system_prompt": system, "latency_s": round(time.time() - t0, 2),
                      "mode": "v9" if v9 else "v7"})
        brief = {k: raw.get(k) for k in schema["properties"]}
        brief["mode"] = "v9" if v9 else "v7"
        if v9:
            brief["brand_text"] = verify_brand(str(brief.get("brand_text") or ""), user)
            if not brief["brand_text"]:
                # 第三輪重測：沒有可驗證的品牌時，V9 的畫面太單薄（示範信具體度 3.36 → 2.45）
                # → 改用 V7 的多物件構圖（冒充對象＋施壓道具＋想偷的東西）
                b7, t7 = await generate_brief(ev, report, mode="v7")
                t7["note"] = f"信裡沒有可驗證的品牌名（AI 提議：{raw.get('brand_text') or '無'}）→ 改用 V7 構圖"
                t7["latency_s"] = round(time.time() - t0, 2)
                return b7, t7
        if not str(brief.get("scene_en" if v9 else "lure") or "").strip():
            raise ValueError("brief 缺少畫面描述")
        return brief, trace
    except Exception as e:  # noqa: BLE001
        log.warning("圖像企劃生成失敗，改用報告的畫面描述：%s", e)
        return None, {"error": f"{type(e).__name__}: {str(e)[:200]}", "user_prompt": user,
                      "latency_s": round(time.time() - t0, 2)}



# ------------------------------------------------------------------ V10 共用清理（反思文件 3-9：自己看圖找到的 7 個問題）
# 1. 釣魚信畫鎖頭／盾牌／打勾 → 一般人會讀成「安全」
SAFE_ICON = re.compile(r"\b(padlocks?|locks?|shields?|check ?marks?|ticks?|lock icons?)\b", re.I)
SAFE_NP = re.compile(r"(?:\b(?:a|an|the)\s+)?(?:(?:large|big|huge|glowing|bright|white|golden|gold|silver|blue|green|small|closed|"
                     r"locked|open|simple|single|shiny|metal|metallic)\s+)*(?:padlock|lock|shield)(?:\s+(?:icon|symbol|shape))?\b", re.I)
# 2. 空白／帶小字的附屬物（吊牌、名牌、便條）→ 畫成空白或亂碼
BLANKY = re.compile(r"\b(tags?|labels?|name ?badges?|id badges?|badges?|lanyards?|sticky notes?|notes?|paper slips?|slips?|"
                    r"blank (?:cards?|paper|sheets?|signs?)|empty (?:cards?|paper|sheets?)|placards?|plaques?|receipts?|tickets?|"
                    r"boarding pass(?:es)?|id cards?|identity cards?|business cards?|gift cards?|documents?|paperwork|forms?|"
                    r"certificates?|newspapers?|brochures?|flyers?)\b", re.I)
CARD_NP = re.compile(r"(?:\b(?:a|an|the)\s+)?(?:[a-z-]+\s+){0,2}(?:credit|bank|debit|payment)\s+cards?\b(?!\s+with only)", re.I)
PLAIN_CARD = "a plain blue credit card with only a gold chip and no numbers"
# 3. 湊數的通用建築 → 和信件無關
FILLER = re.compile(r"\b(houses?|cottages?|kiosks?|booths?|huts?|stalls?|hospitals?|clinics?|pharmac\w*|shops?|stores?|"
                    r"storefronts?|townhouses?|cabins?|sheds?|tents?)\b", re.I)
ACTION_NOUN = {"login": "key", "open_attachment": "folder", "transfer_money": "cash", "pay_fee": "coin",
               "give_card": "card", "give_personal_info": "fingerprint", "call_phone": "handset",
               "reply_email": "envelope", "connect_wallet": "chest", "click_link": "chain"}
CHECK_BADGE = "a small round glossy green check mark badge in the corner"


def scrub_clauses(scene: str, low: bool, icon: str) -> Tuple[str, List[str]]:
    """逐個子句清理：鎖頭換成騙術圖示、信用卡改成沒卡號、刪掉吊牌／空白卡片／通用建築。第一個子句（主角）盡量保留。"""
    notes: List[str] = []
    out: List[str] = []
    # V10 重測發現：FLUX 會把「link icon」畫成像鎖頭的圖示 → 改成實體的發光鐵鍊
    scene2 = re.sub(r"(?:\b(?:a|an|the)\s+)?(?:(?:glowing|digital|blue|small|floating|bright|hyperlink|chain)\s+)*(?:link|hyperlink)\s+(?:icon|symbol)s?\b",
                    "a short glowing blue metal chain", scene, flags=re.I)
    if scene2 != scene:
        notes.append("link icon → 發光鐵鍊")
    scene = re.sub(r"\s-(?:inch|cm|mm)\b", "", scene2)          # 數字刪掉後留下的「-inch」
    for i, c in enumerate(re.split(r",\s*|(?<=\.)\s+", scene)):
        c = c.strip(" .")
        if not c:
            continue
        if not low and SAFE_ICON.search(c) and not re.search(r"chain", c, re.I):
            new = SAFE_NP.sub(icon, c)
            new = re.sub(r"\b(?:with |and )?(?:a |an )?(?:white |green )?check ?marks?\b", "", new, flags=re.I)
            notes.append(f"鎖頭／盾牌 → {icon.split(' ', 1)[-1][:24]}")
            c = " ".join(new.split())
        c2 = CARD_NP.sub(PLAIN_CARD, c)
        if c2 != c:
            c = c2
        if BLANKY.search(c) or FILLER.search(c):
            m = (BLANKY.search(c) or FILLER.search(c)).group(0)
            if i == 0:
                # 主角子句：只刪掉那個片語（with a tag…），不整句丟掉
                c = re.sub(r"\s*\b(?:with|and|beside|next to|holding|attached to|hanging from)?\s*(?:a |an |the )?(?:[a-z-]+\s+){0,3}"
                           + re.escape(m) + r"\b[^,]*", "", c, flags=re.I).strip()
                notes.append(f"主角刪掉片語：{m}")
                if c:
                    out.append(c)
            else:
                notes.append(f"刪掉：{m}")
            continue
        out.append(c)
    return ", ".join(out), notes


def add_action(scene: str, brief: Dict[str, Any], low: bool, hook_phrase: str) -> Tuple[str, str, str]:
    """把「這封信要你做的事」畫成被魚鉤勾走的東西。回傳 (scene, 道具英文, 道具中文)。"""
    prop, zh = action_prop(brief, low)
    if not prop:
        return scene, "", ""
    noun = ACTION_NOUN.get(str(brief.get("ask_action")), prop.split()[-1])
    if re.search(rf"\b{noun}", scene, re.I):
        if not re.search(r"hook", scene, re.I):        # 畫面已有那個東西 → 讓魚鉤去勾它
            return scene + f", {hook_phrase} pulling the {noun} away", prop, zh
        return scene, prop, zh
    if re.search(r"hook", scene, re.I):
        return scene + f", {prop} caught on the fishing hook", prop, zh
    return scene + f", {hook_phrase} pulling {prop} away", prop, zh

# ------------------------------------------------------------------ 欄位檢查與替換
# 畫不好（會畫出亂碼字）或不該畫的東西 → 換成畫得出來、意思相近的道具（整個欄位替換）
REPLACE: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"\b(calendars?|schedules?|dates?|deadlines?|timers?|countdown)\b", re.I), "an hourglass with red sand running out"),
    (re.compile(r"\b(screens?|monitors?|laptops?|computers?|websites?|web ?pages?|browsers?|login pages?|apps?|tablets?)\b", re.I),
     "a smartphone with a blank glowing screen"),
    (re.compile(r"\b(documents?|forms?|invoices?|bills?|receipts?|letters?|notices?|certificates?|contracts?|papers?|"
                r"statements?|checks?(?! ?marks?)|cheques?|tickets?|vouchers?|coupons?)\b", re.I), "a sealed envelope with a red wax seal"),
    (re.compile(r"\b(boss|ceo|manager|employees?|staff|officer|agent|clerk|teacher|person|people|man|woman|"
                r"hacker|scammer|thief|criminal|faces?|human hands?|fingers?)\b(?! ?(?:chair|desk|office))", re.I), ""),   # 人物：刪掉這個欄位
    (re.compile(r"\b(signs?|banners?|posters?|billboards?|labels?|stickers? with|text|words?|letters? spelling|"
                r"logos?|newspapers?|books? titled|menus?)\b", re.I), ""),
]
# 冒充對象欄位裡出現人物時，用空椅子代表（「老闆」的意象）
PERSON = re.compile(r"\b(boss|ceo|manager|director|president)\b(?! ?(?:chair|desk|office))", re.I)
BRAND_WORDS = {"iphone": "smartphone", "ipad": "tablet", "android": "smartphone", "galaxy": "smartphone",
               "bitcoin": "gold crypto coin", "btc": "gold crypto coin", "usdt": "green crypto coin",
               "ethereum": "silver crypto coin", "eth": "silver crypto coin", "airpods": "white wireless earbuds",
               "ID": "identity", "IT": "", "ATM": "cash machine"}
ABSTRACT = re.compile(r"\b(trust|danger|scam|fraud|phishing|risk|threat|urgency|fear|greed|security|safety|identity)\b", re.I)


def clean_prop(text: str, field: str = "") -> Tuple[str, str]:
    """回傳 (清理後的道具, 處理說明)。空字串＝這個欄位不畫。"""
    raw = " ".join(str(text or "").split())
    if not raw:
        return "", ""
    t = re.sub(r"[^\x20-\x7E]", " ", raw)
    t = re.sub(r'"[^"]*"|\'[^\']*\'', " ", t)                                  # 引號裡的文字
    t = re.sub(r"\b\S+\.(?:com|net|org|io|ly|tw|me|xyz|top|info)\S*", " ", t, flags=re.I)
    t = re.sub(r"(?:NT|US)?\$\s?[\d,.]*|\b\d[\d,.%]*\w*", " ", t)               # 金額、數字
    for k, v in BRAND_WORDS.items():
        t = re.sub(rf"\b{k}\b", v, t, flags=0 if k.isupper() else re.I)
    t = re.sub(r"^(A|An|The)\b", lambda m: m.group(0).lower(), t.strip())
    t = re.sub(r"\b\w*[A-Z][\w-]*\b", " ", t)                                 # 大寫開頭＝專有名詞／品牌
    t = re.sub(r"\b(?:with (?:a |an )?(?:tag|label|sign|note|banner|sticker|card) )?(?:labeled|labelled|marked|stamped|titled|reading|"
               r"that says|saying|showing|displaying|printed|engraved|with the words?|with text|with the number)\b.*$", "", t, flags=re.I)
    t = re.sub(r"\b(?:zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|twenty|thirty|forty|fifty|sixty|seventy|"
               r"eighty|ninety|hundred|thousand|million)\b", " ", t, flags=re.I)
    t = " ".join(t.split()).strip(" ,.;:-")
    if field == "disguise" and PERSON.search(raw):
        return "an empty black executive leather chair", f"人物 → 空的主管座椅（原：{raw}）"
    for pat, sub in REPLACE:
        m = pat.search(t)
        if m:
            if not sub:
                return "", f"刪掉（含不畫的元素：{m.group(0)}；原：{raw}）"
            return sub, f"{m.group(0)} → {sub}（原：{raw}）"
    if ABSTRACT.search(t) and len(t.split()) <= 3:
        return "", f"刪掉（抽象概念，畫不出來；原：{raw}）"
    t = re.sub(r"\b(a|an|the)\s+(a|an|the)\b", r"\2", t, flags=re.I)
    if len(t.split()) < 2 or not re.search(r"[a-z]{3}", t):
        return "", f"刪掉（清理後太短；原：{raw}）"
    if t.lower() == raw.lower():
        return t, ""
    return t, f"清掉文字／品牌（原：{raw}）"


HOOK_PHRASE = "a big shiny silver fishing hook on a fishing line"


def compose_from_brief(brief: Dict[str, Any], low: bool, fallback_lure: str) -> Dict[str, Any]:
    """依欄位與構圖組合 FLUX 畫面；回傳 scene、要檢查的元素（給 CLIP）與每個欄位的處理紀錄。"""
    notes: Dict[str, str] = {}
    props: Dict[str, str] = {}
    for f in ("lure", "disguise", "pressure", "target"):
        props[f], notes[f] = clean_prop(brief.get(f, ""), f)
    if not props["lure"]:
        props["lure"] = fallback_lure
        notes["lure"] = (notes.get("lure") or "沒有主角") + " → 用攻擊類型的備援誘餌"
    # V10：吊牌／空白卡片／通用建築刪掉；鎖頭只在纏鐵鍊（凍結）時保留；信用卡改成沒卡號
    for f in ("lure", "disguise", "pressure", "target"):
        v = props[f]
        if not v:
            continue
        if f != "lure" and (BLANKY.search(v) or FILLER.search(v)):
            notes[f] = (notes.get(f) or "") + f"（V10 刪掉：{(BLANKY.search(v) or FILLER.search(v)).group(0)}）"
            props[f] = ""
            continue
        if not low and SAFE_ICON.search(v) and "chain" not in v.lower():
            if f == "lure":
                props[f] = fallback_lure
                notes[f] = (notes.get(f) or "") + "（V10：釣魚信不畫鎖頭／盾牌 → 備援誘餌）"
            else:
                props[f] = ""
                notes[f] = (notes.get(f) or "") + "（V10：釣魚信不畫鎖頭／盾牌）"
            continue
        props[f] = CARD_NP.sub(PLAIN_CARD, v)
    act, act_zh = action_prop(brief, low)
    comp = brief.get("composition")
    if low:
        comp = "safe_display"
    elif act:
        props["target"] = act                     # V10：魚鉤勾走「這封信要你做的事」
        notes["target"] = f"騙術動作 {brief.get('ask_action')} → {act_zh}"
        comp = "hook_grabs_target"
    elif comp not in ("hooked_lure", "hook_grabs_target"):
        comp = "hooked_lure"
    if comp == "hook_grabs_target" and not props["target"]:
        comp = "hooked_lure"
    # 和主角重複的配角刪掉（例如主角、冒充對象都寫成同一棟學校）
    def _nouns(x: str) -> set:
        return {w for w in re.findall(r"[a-z]{4,}", x.lower()) if w not in {"with", "small", "miniature", "shiny", "big", "tiny"}}
    for f in ("disguise", "pressure", "target"):
        if props[f] and len(_nouns(props[f]) & _nouns(props["lure"])) >= 2:
            notes[f] = (notes.get(f) or "") + "（和主角重複，略過）"
            props[f] = ""
    # 物件太多 4B 模型會糊成一團：畫面總共最多 4 個物件（含魚鉤／盾牌）
    if comp == "safe_display":
        order, budget = ["disguise"], 1                     # 正常的信沒有「施壓」和「想偷的東西」
        for f in ("pressure", "target"):
            props[f] = ""
    elif comp == "hook_grabs_target":
        order, budget = ["disguise", "pressure"], 1         # 主角＋魚鉤＋target 已經 3 個
    else:
        order, budget = ["disguise", "target", "pressure"], 1   # V10：少放湊數物件
    kept = [f for f in order if props[f]][:budget]
    for f in order:
        if props[f] and f not in kept:
            notes[f] = (notes.get(f) or "") + "（物件太多，略過）"
            props[f] = ""
    if comp == "hook_grabs_target" and not props["target"]:
        comp = "hooked_lure"                                  # target 被去重或刪掉了，改成掛魚鉤構圖
    L, D, P, T = props["lure"], props["disguise"], props["pressure"], props["target"]
    if comp == "safe_display":
        # 主角本身就是盾牌時不要再疊一面
        # V10：不再每張都放大盾牌（合法信的圖看起來都一樣）→ 主角畫信裡的真東西＋小打勾徽章
        parts = [f"{L} in the center", CHECK_BADGE]
        T = ""
    elif comp == "hook_grabs_target":
        parts = [f"{HOOK_PHRASE} pulling {T} out of {L} in the center"]
    else:
        parts = [f"{L} hanging from {HOOK_PHRASE} in the center"]
        if T:
            parts.append(f"{T} dangling beside it as extra bait")
    if D:
        parts.append(f"{D} in the background")
    if P:
        parts.append(f"{P} in the foreground")
    scene = ", ".join(parts)
    # 給 CLIP 逐項檢查：每個元素都要畫出來（權重：主角 > 魚鉤 > 配角）
    elements = [{"name": "主角", "text": L, "w": 1.0}]
    if comp != "safe_display":
        elements.append({"name": "魚鉤", "text": "a silver fishing hook", "w": 0.8})
    else:
        elements.append({"name": "打勾", "text": "a green check mark badge", "w": 0.4})
    for name, txt in (("騙術動作" if act else "想偷的東西", T if comp == "hook_grabs_target" or T else ""), ("冒充對象", D), ("施壓道具", P)):
        if txt:
            elements.append({"name": name, "text": txt, "w": 0.6})
    return {"scene": scene, "composition": comp, "props": props, "notes": {k: v for k, v in notes.items() if v},
            "elements": elements, "action": brief.get("ask_action")}


# ================================================================== V9：品牌名＋整段畫面
# 拆解實驗（反思文件 3-7）：V7 的模型照畫程度 4.31，但 prompt 本身就認不出是哪封信（2.25）。
# 瓶頸是「不放文字、不畫螢幕」的規則 → V9 允許把冒充的品牌名寫成一個大寫字，並依手法決定畫螢幕或實體物件。
# 實驗中的兩個副作用也一併處理：螢幕小字變亂碼 → 螢幕上只准有品牌名和一個大圖示；每張都畫手機 → 只有假網站／假 App 型才畫螢幕。
BRIEF_SYSTEM_V9 = """你是警示插圖的美術企劃。你會收到一封郵件的內容與資安分析結果，
要為「這一封信」設計一張寫實 3D 渲染風格的插圖，讓看過這封信的人一眼就認出：「就是那封信！」

步驟：
1. email_details：從信件內容抄出 3–4 個「只有這封信才有」的具體細節（中文）：冒充的單位、承諾的東西、威脅的後果、要求你做的事。
2. brand_text：信件冒充的品牌或單位名稱，英文大寫、1 個單字、最多 10 個字母（例：FIDELITY、LEDGER、VIVO、DETRAN）。
   **只有信裡明確寫出這個名字**（寄件人、主旨或內文看得到）才填；不能自己猜品牌（例如信裡只說 iPhone 不代表冒充 Apple）。
   名字超過 9 個字母、是虛構或通用的名稱（STORE、SHOP、CORP、EXAMPLE、CRYPTO…）就留空字串。
   brand_text 留空時，scene_type 一定要用 object，並把信裡的具體細節（期限、獎品、職位、金額的意象）畫成實體物件。
3. scene_type：
   - screen：這封信的手法「就是」把人騙到假網站、假登入頁或假 App（例如帳號停權要你登入、對帳單要你登入看）。
   - object：其他情況（包裹、獎品、退稅、匯款、硬體錢包、罰單、證件、帳單…），畫信裡講的「實體東西」。不要畫手機或電腦。
   - 拿不定時選 object：信裡有代表性的實體物品（證件、包裹、帳單、卡片、硬體）就用 object。
4. ask_action：這封信要收件人做什麼（選項同 schema：login、open_attachment、transfer_money、pay_fee、give_card、
   give_personal_info、call_phone、reply_email、connect_wallet、click_link、none）。
5. scene_en：整段英文畫面描述（30–55 字）：
   - screen：一支手機，螢幕是品牌代表色的純色背景，上方只寫 "BRAND"，中間一個大圖示代表「這封信要你做的事」
     （要登入→金鑰匙、要開附件→迴紋針、要付款→金幣、要中獎→禮物、其他→警告三角形）；螢幕上不可以有其他字、按鈕文字、清單或表格。
     手機以外再放一個信裡講的實體物品（包裹、帳單信封、硬體錢包…），不要只有一支手機。
   - object：主角是信裡的實體物品，寫出顏色、材質、狀態；品牌名用雙引號寫在主角上（例如印在包裹、卡片、招牌或硬體上）："BRAND"。
   - 品牌名只出現一次（要用雙引號），全圖不要有其他文字、數字或網址；不畫真實商標圖形，只用品牌名和代表色。
   - 釣魚信一定要有銀色魚鉤，而且魚鉤要勾走 ask_action 對應的東西（登入→金鑰匙、付款→金幣、匯款→現金、填卡→卡片、開附件→檔案夾）。
   - 釣魚信不要畫鎖頭、盾牌、打勾（會被看成「安全」）。
   - 不要畫吊牌、標籤、名牌、識別證、便條紙、空白卡片或空白紙；信用卡只畫晶片、不要卡號。
   - 不要用房子、小屋、亭子、醫院、商店這類通用建築湊數。
   - 正常的信不要魚鉤：畫信裡真正的東西（到貨的包裹、考試、帳號設定），程式會加一個小的綠色打勾徽章。
   - 最多 4 個主要物件；可以畫一隻手，不要畫人臉。寫出物件的相對位置，畫面要一眼看懂。
   - 只描述畫面本身，不要把這些規則寫進描述裡。
6. story_zh：用一句中文說明這張圖在講什麼故事，提到 email_details 的細節。
只輸出指定的 JSON。"""

BRIEF_SCHEMA_V9: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "email_details": {"type": "array", "items": {"type": "string"}, "description": "3-4 個只有這封信才有的具體細節（中文）"},
        "brand_text": {"type": "string", "description": "冒充的品牌或單位，英文大寫 1 個字，最多 10 個字母"},
        "scene_type": {"type": "string", "enum": ["screen", "object"]},
        "ask_action": {"type": "string", "enum": ACTIONS},
        "scene_en": {"type": "string", "description": "English 30-55 words, the brand word in double quotes exactly once"},
        "story_zh": {"type": "string", "description": "一句中文：這張圖講的故事"},
    },
    "required": ["email_details", "brand_text", "scene_type", "ask_action", "scene_en", "story_zh"],
    "additionalProperties": False,
}
BRIEF_HINT_V9 = "\n\n請只輸出一個 JSON 物件，欄位：email_details, brand_text, scene_type(screen|object), ask_action, scene_en, story_zh。"

V9_HOOK = "a big shiny silver fishing hook on a fishing line"
GENERIC_BRANDS = {"EXAMPLE", "EXAMP"}     # 範例網域名稱（示範信用 example.com）
_BAD_BRAND = re.compile(r"^(SCAM|PHISHING|FRAUD|FAKE|WARNING|ALERT|DANGER|SPAM)$")


def clean_brand(text: str) -> str:
    """品牌字：只留英文字母、取第一個字、最多 10 個字母（太長 FLUX 會拼錯）。"""
    import unicodedata

    text = "".join(c for c in unicodedata.normalize("NFKD", text or "") if not unicodedata.combining(c))
    words = re.findall(r"[A-Za-z]+", text)
    w = (words[0] if words else "").upper()
    # 太長 FLUX 會拼錯（GLOBALTRUS）→ 不截斷、直接不寫；通用詞寫了也認不出是哪封信，只會多一個亂碼風險
    return "" if not 2 <= len(w) <= 9 or _BAD_BRAND.match(w) or w in GENERIC_BRANDS else w


def verify_brand(brand: str, source: str) -> str:
    """品牌名一定要真的出現在信件資料裡（寄件人、主旨、內文、網址），避免 AI 自己猜出信裡沒有的品牌而誤導。"""
    import unicodedata

    b = clean_brand(brand)
    flat = "".join(c for c in unicodedata.normalize("NFKD", source) if not unicodedata.combining(c))
    flat = re.sub(r"[^a-z]", "", flat.lower())
    return b if b and b.lower() in flat else ""


def compose_v9(brief: Dict[str, Any], low: bool) -> Optional[Dict[str, Any]]:
    """把 V9 企劃整理成 prompt。回傳 None 表示不能用（交給 V7／模板）。"""
    scene = str(brief.get("scene_en") or "")
    brand = clean_brand(str(brief.get("brand_text") or ""))
    notes = []
    scene = re.sub(r"https?://\S+|www\.\S+", "", scene)
    scene = re.sub(r"\b(?:a |an )?(?:realistic |clean |modern )*3\s?d (?:render(?:ing)?|illustration)(?: of| showing| featuring)?\b", "", scene, flags=re.I)
    # 引號裡的字：品牌名留一次，其餘刪掉（模型會照抄成亂碼）
    seen = []
    def _q(m):
        word = clean_brand(m.group(1))
        if brand and word == brand and not seen:
            seen.append(word)
            return f'"{brand}"'
        notes.append(f"刪掉文字：{m.group(1)[:20]}")
        return ""
    scene = re.sub(r"[\"“”'‘’]([^\"“”'‘’]{1,40})[\"“”'‘’]", _q, scene)
    scene = re.sub(r"\b3\s?-?d\b\s*", "", scene, flags=re.I)        # 風格由程式統一加
    scene = re.sub(r"\$?\d[\d,.]*%?", "", scene)
    # LLM 偶爾把規則寫進畫面（「Only four objects…」「no other text」）→ 刪掉那一句
    scene = " ".join(x for x in re.split(r"(?<=\.)\s+", scene)
                     if not re.search(r"^\s*(only|no other|there (?:is|are) no)\b|\bobjects? (?:in total|in the scene)", x, re.I))
    scene = re.sub(r"\b(?:the )?(?:words?|text|labels?)\s*(?=,|\.|$)", "", scene, flags=re.I)
    # 刪掉引號後留下的空殼：「the button says and is due」→ 整個子句拿掉
    scene = ", ".join(c for c in re.split(r",\s*", scene)
                      if not re.search(r"\b(?:says|reads|saying|reading|labeled|labelled|showing|displaying|printed)\s*(?:and\b|$)", c.strip(), re.I))
    scene = re.sub(r"\s+([,.])", r"\1", " ".join(scene.split())).strip(" ,.")
    if len(scene.split()) < 8:
        return None
    if brand and not seen:
        scene += f', the word "{brand}" printed once in bold letters on the main object'
        notes.append("補上品牌字")
    act_icon = {"login": "a large glowing golden key icon", "open_attachment": "a large paper clip icon",
                "pay_fee": "a large gold coin icon", "transfer_money": "a large gold coin icon",
                "give_card": "a large gold chip icon", "connect_wallet": "a large gold coin icon"}.get(
        str(brief.get("ask_action")), "a large warning triangle icon")
    # 背景色由程式依攻擊類型決定（V10）；LLM 自己寫的「against a dark blue background」會互相打架 → 刪掉
    scene = re.sub(r"\s*\b(?:against|on|over|in front of|set against|with)\s+(?:a |an |the )?(?:[\w-]+\s+){0,4}(?:background|backdrop)\b",
                   "", scene, flags=re.I)
    scene, n2 = scrub_clauses(scene, low, act_icon)
    notes += n2
    if len(scene.split()) < 8:
        return None
    if low:
        if re.search(r"hook", scene, re.I):
            scene = ", ".join(c for c in re.split(r",\s*|\.\s+", scene) if not re.search(r"hook", c, re.I))
            notes.append("正常信刪掉魚鉤")
        if re.search(r"shield", scene, re.I):        # V10：大盾牌讓合法信的圖都一樣 → 改成小打勾徽章
            scene = ", ".join(c for c in re.split(r",\s*", scene) if not re.search(r"shield", c, re.I))
            notes.append("正常信刪掉大盾牌")
        if not re.search(r"check ?mark", scene, re.I):
            scene += f", {CHECK_BADGE}"
    scene, act, act_zh = add_action(scene, brief, low, V9_HOOK)
    if act:
        notes.append(f"騙術動作 {brief.get('ask_action')} → {act_zh}")
    if not low and not re.search(r"hook", scene, re.I):        # fishhook 也算
        scene += f", hooked by {V9_HOOK}"
        notes.append("補上魚鉤")
    short = ", ".join(scene.split(", ")[:2])[:220]          # CLIP 只看得到前 77 個 token
    elements = [{"name": "畫面", "text": short, "w": 1.0}]
    if brand:
        elements.append({"name": "品牌字", "text": f'the word "{brand}" in bold letters', "w": 0.8})
    elements.append({"name": "打勾", "text": "a green check mark badge", "w": 0.4} if low
                    else {"name": "魚鉤", "text": "a silver fishing hook", "w": 0.6})
    if act:
        elements.append({"name": "騙術動作", "text": act, "w": 0.6})
    return {"scene": scene, "brand": brand, "scene_type": brief.get("scene_type"), "notes": notes, "elements": elements,
            "action": brief.get("ask_action")}

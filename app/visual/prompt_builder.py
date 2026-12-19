"""把 LLM 萃取的視覺要素轉為優化過的 Stable Diffusion Prompt。

設計（經過多輪實驗後定案，見 docs/專案反思與開發紀錄.md）：
- 畫面固定為「誘餌物件掛在魚鉤上」：一眼看懂「這是釣魚陷阱」，SDXL-Turbo 也畫得穩。
- 誘餌物件不讓 LLM 自由描述，而是從 BAITS 詞彙表中挑選（每個都實測過不會畫出亂碼文字），
  並檢查是否符合攻擊類型，避免「銀行信畫成寶箱」這類圖文不符。
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

STYLE = "3d render, cute clay style, soft studio lighting, glossy, centered, plain"
HOOK = "hanging from a big sharp silver fishing hook on a fishing line"

BACKGROUND = {"高": "red background", "中": "orange background", "低": "soft mint green background"}
# V10（FLUX）：插圖不再用紅／橘底 —— 圖卡標題列已經是風險色，插圖再紅一次整張卡片糊成一片，
# 而且 19 張釣魚圖都是紅底，看不出差別。改成依攻擊類型換低飽和背景，風險等級交給標題列表達。
FLUX_BACKGROUND = {
    "bank_login": "soft cool gray background", "credential_phish": "soft slate blue background",
    "prize_scam": "soft lavender background", "delivery_scam": "warm sand beige background",
    "invoice_fraud": "soft stone gray background", "crypto_scam": "deep navy blue background",
    "investment_scam": "soft warm taupe background",
    "malware_attachment": "dark charcoal gray background", "account_suspension": "soft steel blue background",
    "generic": "soft warm gray background", "benign": "soft pale mint background",
}


def flux_background(report: Dict[str, Any]) -> str:
    if report.get("risk_level") == "低":
        return FLUX_BACKGROUND["benign"]
    return FLUX_BACKGROUND.get(report.get("attack_type", "generic"), FLUX_BACKGROUND["generic"])

# key: (英文描述, 是否掛在魚鉤上, 中文名稱)
BAITS: Dict[str, tuple] = {
    "piggy_bank": ("a pink piggy bank", True, "存錢小豬（存款）"),
    "bank_card": ("a blank golden bank card with a chip, no text", True, "金融卡"),
    "user_badge": ("a blue user profile badge icon with a person silhouette", True, "帳號頭像"),
    "cloud_lock": ("a fluffy white cloud icon with a small padlock", True, "雲端帳號"),
    "smartphone": ("a smartphone", True, "手機"),
    "gift_box": ("a red gift box", True, "禮物盒"),
    "parcel": ("a cardboard parcel box", True, "包裹"),
    "money_bag": ("a bulging money bag with gold coins", True, "錢袋"),
    "bitcoin_coin": ("a single big gold bitcoin coin", True, "比特幣"),
    "alarm_clock": ("a red alarm clock", True, "鬧鐘（限時壓力）"),
    "envelope": ("a white email envelope", True, "信封"),
    "virus_folder": ("a yellow file folder with a green virus bug crawling out", False, "藏病毒的檔案"),
    "safe_envelope": ("a white envelope protected by a green shield with a check mark", False, "受保護的信封"),
}

# 每種攻擊類型可接受的誘餌（第一個是預設）
ALLOWED: Dict[str, List[str]] = {
    "bank_login": ["piggy_bank", "bank_card", "money_bag", "smartphone"],
    # 假退稅、假客服等也歸在這類，常以錢為誘餌，所以允許錢袋與金融卡
    "credential_phish": ["cloud_lock", "user_badge", "envelope", "smartphone", "money_bag", "bank_card"],
    "prize_scam": ["gift_box", "smartphone", "money_bag", "bitcoin_coin"],
    "delivery_scam": ["parcel", "smartphone"],
    "invoice_fraud": ["money_bag", "envelope", "bank_card", "piggy_bank"],
    "crypto_scam": ["bitcoin_coin", "money_bag", "gift_box"],
    "investment_scam": ["money_bag", "smartphone", "bitcoin_coin"],
    "malware_attachment": ["virus_folder"],
    "account_suspension": ["alarm_clock", "cloud_lock", "user_badge", "envelope"],
    "generic": ["envelope", "gift_box", "smartphone", "money_bag", "user_badge"],
    "benign": ["safe_envelope"],
}

# 規則引擎報告（沒有 LLM 時）用的預設誘餌
SUBJECTS = {at: BAITS[baits[0]][0] for at, baits in ALLOWED.items()}


def pick_bait(report: Dict[str, Any]) -> Dict[str, str]:
    """回傳選用的誘餌 key 與來源（llm／preset）。"""
    if report.get("risk_level") == "低":
        return {"bait": "safe_envelope", "source": "preset"}
    at = report.get("attack_type", "generic")
    allowed = ALLOWED.get(at, ALLOWED["generic"])
    llm_bait = str((report.get("visual_elements") or {}).get("bait", "")).strip().lower()
    if llm_bait in allowed:
        return {"bait": llm_bait, "source": "llm"}
    return {"bait": allowed[0], "source": "preset" if not llm_bait else f"preset（LLM 選的 {llm_bait} 不符合攻擊類型）"}


# V8：盲測 4 種畫風（黏土／產品攝影／寫實 3D／扁平），寫實 3D 渲染的具體度、清楚度、質感最高、瑕疵最少
FLUX_STYLE_V9 = "clean modern 3d render, realistic materials, soft global illumination, plain background, no other text"
FLUX_STYLE = "blank unlabeled objects, no text, clean modern 3d render, realistic materials, soft global illumination, plain background"
# 不讓圖像模型畫的東西：品牌商標、人物、螢幕介面（畫不好也容易誤導）
FLUX_AVOID = re.compile(r"\b(logos?|brands?|branded|person|people|man|woman|face|hands?|fingers?|screens?|monitor|laptop|"
                        r"website|web page|browser)\b", re.I)
# 會帶文字的附屬物件：除了主標籤以外都刪掉，否則 FLUX 會畫出亂碼（RISURTE、WARINR…）
TEXTY = re.compile(r"\b(stamps?|address|signs?|sticky notes?|forms?|banners?|posters?|headers?|lettering|text|words?|"
                   r"writing|receipts?|documents?|caption|calendars?|schedules?|newsletters?|pages?|menus?|labels?)\b", re.I)
# 一律不畫文字（klein 拼字不可靠，且圖卡上方已有中文警語）：刪掉引號標籤和「labeled …」之類片語
QUOTED = re.compile(r'\s*\b(?:labeled|labelled|marked|stamped with|stamped|titled|reading|that says|saying|with a label|with the words?)?\s*"[^"]*"', re.I)


LABEL_VERB = (r"\b(?:that says|which says|saying|says|which reads|that reads|reads|reading|titled|labeled|labelled|"
              r"marked|stamped with|stamped|with the text|with the words?)\s+")
CLAUSE_END = r"(?=,|;|\.| while | and | beside | next to | on a | sits | lies |$)"


def _label(words: str) -> str:
    """取開頭連續的大寫開頭字（最多 3 個）當標籤；都沒有就取前 2 個字。"""
    ws = re.sub(r"[^A-Za-z ]", " ", words).split()
    caps = []
    for w in ws:
        if not w[0].isupper() or len(caps) == 3:
            break
        caps.append(w)
    out = caps or ws[:2]
    while out and out[-1].lower() in {"you", "your", "a", "an", "the", "of", "to", "and", "for", "is"}:
        out = out[:-1]
    return " ".join(out).upper()


def _clean_scene(text: str) -> str:
    """整理 LLM 的畫面描述：只留英文、最多一個 1–3 字的引號標籤，刪掉網址、金額與其他文字。"""
    text = re.sub(r"[^\x20-\x7E]", " ", text or "").replace("'", '"')
    text = re.sub(r"\b\S+\.(?:com|net|org|io|ly|tw|me|xyz|top|info)\S*\s*", "", text, flags=re.I)  # 網址
    text = re.sub(r"(?:NT|US)?\$\s?[\d,.]*|\b\d[\d,.]*\b", "", text)                                # 金額、數字
    label = ""
    # 1) 第一個引號文字 → 標籤（限 3 字、大寫，FLUX 拼短的大寫字最準），其餘引號文字刪掉
    quotes = re.findall(r'"([^"]*)"', text)
    if quotes:
        label = _label(quotes[0]) or ""
    text = re.sub(r'"[^"]*"', " QLABEL ", text, count=1)
    text = re.sub(r'\s*"[^"]*"', "", text)
    # 2) 沒加引號的「titled …／says …」：還沒有標籤就變成標籤，否則整段刪掉
    def repl(m):
        nonlocal label
        if not label:
            label = _label(m.group(1))
            return m.group(0)[: m.start(1) - m.start(0)] + "QLABEL "
        return ""
    text = re.sub(LABEL_VERB + r"(?!\s*QLABEL)([^,;.]+?)" + CLAUSE_END, repl, text, flags=re.I)
    text = text.replace("QLABEL", f'"{label}"' if label else "", 1).replace("QLABEL", "")
    text = re.sub(r"\s+([,.;])", r"\1", re.sub(r"\s{2,}", " ", text))
    text = re.sub(r"\b(a|an|the)\s+(a|an|the)\b", r"\2", text, flags=re.I)
    text = re.sub(r"([,;]\s*){2,}", ", ", text)
    return " ".join(text.split()[:45]).strip(" ,.;")


def _prune_scene(scene: str) -> tuple:
    """以逗號切段：第一段是主角一定保留；其餘段落含品牌／人物／帶字物件（且不是主標籤）就刪掉。"""
    segs = [x.strip() for x in scene.split(",") if x.strip()]
    keep, dropped = segs[:1], []
    for seg in segs[1:]:
        if '"' not in seg and (FLUX_AVOID.search(seg) or TEXTY.search(seg)):
            dropped.append(seg)
        else:
            keep.append(seg)
    return ", ".join(keep), dropped


def _flux_scene(report: Dict[str, Any], bait: str) -> Dict[str, str]:
    """FLUX 能照長描述畫，所以用 LLM 針對這封信寫的 scene；不合格時退回誘餌模板。"""
    scene = _clean_scene((report.get("visual_elements") or {}).get("scene", ""))
    # 主角段落裡的「with a brand logo」之類片語直接刪掉
    scene = re.sub(r"\s*\b(?:with|and|showing|bearing|featuring)\s+(?:an?\s+|the\s+)?[\w\s-]{0,25}?\b(?:logos?|brands?|branding|screens?|display)(?:\s+(?:logos?|names?))?\b",
                   "", scene, flags=re.I)
    scene = QUOTED.sub("", scene)
    scene, dropped = _prune_scene(scene)
    low = report.get("risk_level") == "低"
    problem = None
    first = scene.split(",")[0]
    if len(scene.split()) < 6:
        problem = "scene 太短（可能是規則模板報告）"
    elif FLUX_AVOID.search(first) or TEXTY.search(first):
        problem = f"主角含不畫的元素：{(FLUX_AVOID.search(first) or TEXTY.search(first)).group(0)}"
    elif low and "hook" in scene.lower():
        problem = "安全的信不畫魚鉤"
    elif not low and "hook" not in scene.lower():
        scene += ", hooked by a silver fishing hook on a fishing line"   # 一定要看得出是陷阱
    if problem:
        desc, hooked, _ = BAITS[bait]
        return {"scene": f"{desc} {HOOK}" if hooked else desc, "source": f"誘餌模板（{problem}）"}
    return {"scene": scene, "source": "llm_scene" + (f"（刪掉：{'; '.join(dropped)}）" if dropped else "")}


def build_image_prompt(report: Dict[str, Any], engine: str = "sdxl",
                       brief: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    picked = pick_bait(report)
    desc, hooked, zh = BAITS[picked["bait"]]
    bg = BACKGROUND.get(report.get("risk_level", "中"), BACKGROUND["中"])
    if engine == "flux":
        bg = flux_background(report)
    if engine == "flux" and brief and brief.get("mode") == "v9":
        # V9：LLM 寫整段畫面＋品牌名（只准出現一次），程式清理後組合
        from app.visual.visual_brief import compose_v9

        c = compose_v9(brief, report.get("risk_level") == "低")
        if c:
            return {
                "prompt": f"{c['scene']}, {FLUX_STYLE_V9}, {bg}",
                "negative_prompt": "",
                "bait": picked["bait"], "bait_zh": zh, "subject_source": "visual_brief", "engine": "flux",
                "clip_targets": [e["text"] for e in c["elements"]], "clip_elements": c["elements"],
                "allow_text": True,
                "brief": {"mode": "v9", "email_details": brief.get("email_details"), "story_zh": brief.get("story_zh"),
                          "brand": c["brand"], "scene_type": c["scene_type"], "scene": c["scene"], "notes": c["notes"],
                          "action": c.get("action"),
                          "raw": {"scene_en": brief.get("scene_en"), "brand_text": brief.get("brand_text")}},
            }
        brief = None   # V9 企劃不能用 → 退回報告裡的畫面描述
    if engine == "flux" and brief:
        # V7：依圖像企劃的欄位組合畫面（每封信的冒充對象、誘餌、施壓手段、想偷的東西）
        from app.visual.visual_brief import compose_from_brief

        c = compose_from_brief(brief, report.get("risk_level") == "低", desc)
        return {
            "prompt": f"{c['scene']}, {FLUX_STYLE}, {bg}",
            "negative_prompt": "",
            "bait": picked["bait"], "bait_zh": zh, "subject_source": "visual_brief", "engine": "flux",
            "clip_targets": [e["text"] for e in c["elements"]], "clip_elements": c["elements"],
            "allow_text": False,
            "brief": {"email_details": brief.get("email_details"), "story_zh": brief.get("story_zh"),
                      "composition": c["composition"], "props": c["props"], "notes": c["notes"], "action": c.get("action"),
                      "raw": {k: brief.get(k) for k in ("lure", "disguise", "pressure", "target")}},
        }
    if engine == "flux":
        fs = _flux_scene(report, picked["bait"])
        return {
            "prompt": f"{fs['scene']}, {FLUX_STYLE}, {bg}",
            "negative_prompt": "",
            "bait": picked["bait"], "bait_zh": zh, "subject_source": fs["source"], "engine": "flux",
            "clip_targets": [fs["scene"]], "allow_text": False,
        }
    subject = f"{desc} {HOOK}" if hooked else desc
    return {
        "prompt": f"{subject}, {STYLE} {bg}",
        "negative_prompt": "text, letters, words, watermark, logo, human face, blurry, deformed, cluttered",
        "bait": picked["bait"], "bait_zh": zh, "subject_source": picked["source"], "engine": "sdxl",
        # 給 CLIP 自動挑圖用：畫面裡應該要有的東西
        "clip_targets": [f"{desc} hanging from a fishing hook" if hooked else desc]
        + (["a silver fishing hook"] if hooked else []),
        "allow_text": False,
    }

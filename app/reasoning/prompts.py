"""LLM 提示詞與輸出結構定義（Claude、本地 LoRA 模型、微調資料集共用）。"""
from __future__ import annotations

import json
from typing import Any, Dict

from app.reasoning.risk_scorer import ATTACK_TYPES
from app.visual.prompt_builder import BAITS

SYSTEM_PROMPT = """你是 PhishGuard AI 的資安分析師，服務對象是「沒有資安背景的一般使用者」。
你會收到系統自動蒐集的結構化證據（郵件標頭 SPF/DKIM/DMARC 結果、網址特徵、Playwright 擷取的網頁 DOM 特徵、
VirusTotal 威脅情報、RDAP/WHOIS 網域註冊資訊）以及規則引擎的初步評分。

你的任務：
1. 綜合推理所有證據，判斷這是否為釣魚／社交工程攻擊，並評估風險等級。規則分數僅供參考，你可以依證據調整，但要說明理由。
2. 用繁體中文（台灣用語）、白話、具體的方式說明：攻擊者想騙什麼、用了什麼手法、哪些跡象露出馬腳。
   避免艱澀術語；必須用到術語（如 SPF）時，用一句話解釋它代表什麼。
3. 給出使用者「現在就能做」的具體建議。
4. 萃取教育警示圖卡的視覺要素（圖卡由 FLUX 圖像模型依 scene 畫成寫實 3D 渲染風格插圖）：
   scene：用英文寫 20–40 字的畫面，**用物件和視覺比喻畫出這封信特有的內容**，讓人一看就知道是哪一封信：
   - 釣魚信：畫出這封信拿來引誘或恐嚇人的具體東西，並加上銀色魚鉤（silver fishing hook）表示陷阱。
     主角是誘餌本身，不要每張都用信封當主角。用比喻代替文字，例如：
     帳號凍結→a red padlock frozen inside a block of ice；包裹配送失敗→a cardboard parcel with a big red X sticker；
     空投→golden crypto coins falling from a small parachute into an open wallet；
     主管急件匯款→an open briefcase full of cash next to a ringing red desk phone；
     信箱容量已滿→an overflowing mailbox stuffed with envelopes and a red alarm clock；
     假退稅→a paper refund check with a gold government seal and a stack of cash。
   - 安全的信：畫出信件真正的主題（例如課本與鉛筆、訂單包裹），旁邊加上綠色盾牌與打勾，不要畫魚鉤。
   - **畫面裡完全不要有文字**：不要寫標籤、句子、金額、網址，也不要畫本來就會寫滿字的東西
     （月曆、文件、表格、招牌、螢幕），圖像模型會把字畫成亂碼；警示文字由系統另外用中文疊上。
   - 不要畫真實品牌名稱或商標、不要畫人物、人臉或手。
   bait：從清單挑最符合這封信誘餌的物件（只能填英文 key，輕量模型的備援用）：
   {BAIT_LIST}
   lure：用英文 2–5 個字寫這封信實際的誘餌。
   headline 與 warning_text_zh（圖卡上的大字）**一定要寫出這封信冒充的對象或具體誘餌**，讓人一看就知道是哪一封，例如「假冒富達投資對帳單」「假 UPS 補運費」「假財政部退稅」；不要只寫「假對帳單詐騙」「小心釣魚」這種每封都通用的話。正常的信則寫出真正的寄件單位，例如「教務處期末考公告」。
5. 證據不足時要誠實說明不確定性，不要捏造證據中沒有的事實。

只輸出符合指定 JSON 結構的內容。"""
SYSTEM_PROMPT = SYSTEM_PROMPT.replace(
    "{BAIT_LIST}", "、".join(f"{k}＝{v[2]}" for k, v in BAITS.items()))

REPORT_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["釣魚攻擊", "可疑", "安全"]},
        "risk_level": {"type": "string", "enum": ["高", "中", "低"]},
        "risk_score": {"type": "integer"},
        "attack_type": {"type": "string", "enum": list(ATTACK_TYPES.keys())},
        "headline": {"type": "string", "description": "一句話警示標題，20 字以內，要寫出冒充的對象或具體誘餌"},
        "summary": {"type": "string", "description": "2-4 句白話摘要"},
        "attack_technique": {"type": "string", "description": "攻擊手法說明：攻擊者如何誘騙、想取得什麼"},
        "key_findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "explanation": {"type": "string", "description": "這個跡象代表什麼（白話）"},
                    "severity": {"type": "string", "enum": ["high", "medium", "low"]},
                },
                "required": ["title", "explanation", "severity"],
                "additionalProperties": False,
            },
        },
        "recommendations": {"type": "array", "items": {"type": "string"}},
        "education_tip": {"type": "string", "description": "一則可以帶走的防詐小知識"},
        "visual_elements": {
            "type": "object",
            "properties": {
                "bait": {"type": "string", "enum": list(BAITS), "description": "圖卡上掛在魚鉤的誘餌物件，對應這封信實際的誘餌"},
                "scene": {"type": "string", "description": "English, 20-40 words: a visual metaphor specific to THIS email (its lure + silver fishing hook; safe mail: real topic + green shield). NO text or labels, no calendars/documents/screens, no brands or people."},
                "lure": {"type": "string", "description": "English, 2-5 words: the real-world bait in this email"},
                "warning_text_zh": {"type": "string", "description": "圖卡警示大字，12 字以內，要寫出冒充的對象（例：假冒富達投資對帳單）"},
                "advice_text_zh": {"type": "string", "description": "圖卡建議小字，20 字以內"},
            },
            "required": ["bait", "scene", "lure", "warning_text_zh", "advice_text_zh"],
            "additionalProperties": False,
        },
    },
    "required": ["verdict", "risk_level", "risk_score", "attack_type", "headline", "summary",
                 "attack_technique", "key_findings", "recommendations", "education_tip", "visual_elements"],
    "additionalProperties": False,
}


def compact_evidence(ev: Dict[str, Any], prelim: Dict[str, Any]) -> Dict[str, Any]:
    """去除冗長欄位，只保留推理所需證據（控制 token 用量，也作為微調資料的 input）。"""
    email = ev.get("email")
    out: Dict[str, Any] = {"input_type": ev.get("input_type")}
    if email:
        out["email"] = {
            "subject": email.get("subject"),
            "from": email.get("from"),
            "reply_to": email.get("reply_to"),
            "return_path": email.get("return_path"),
            "body_excerpt": (email.get("text") or "")[:1500],
            "urls": email.get("urls", [])[:10],
            "link_mismatches": email.get("link_mismatches", [])[:5],
            "attachments": email.get("attachments", []),
            "content_signals": email.get("content_signals", {}),
        }
        if email.get("is_message"):
            out["email"].update({"note": "這是使用者貼上的簡訊／LINE／社群訊息，不是電子郵件：沒有寄件者驗證可看，請不要提到 SPF/DKIM/DMARC；報告中稱為「這則訊息」",
                                 "phones": email.get("phones", []), "line_ids": email.get("line_ids", [])})
        if not email.get("is_message"):
            out["auth"] = {k: {"result": v.get("result"), "detail": v.get("detail")} for k, v in (ev.get("auth") or {}).items()}
    out["url_features"] = [{"url": u["url"], "registered_domain": u["registered_domain"],
                            "findings": [f["message"] for f in u["findings"]]} for u in ev.get("url_features", [])[:5]]
    dom = ev.get("dom") or {}
    if dom:
        out["dom"] = {k: dom.get(k) for k in ("engine", "reachable", "status", "final_url", "title", "text_excerpt",
                                              "password_fields", "forms", "external_link_ratio", "redirect_chain", "note")
                      if dom.get(k) not in (None, [], "")}
        out["dom"]["findings"] = [f["message"] for f in dom.get("findings", [])]
    intel = ev.get("intel") or {}
    out["threat_intel"] = {
        "virustotal": intel.get("virustotal"),
        "rdap": {k: v for k, v in (intel.get("rdap") or {}).items() if k in ("created", "age_days", "registrar", "note", "error")},
    }
    out["rule_engine"] = {
        "score": prelim["score"],
        "risk_level": prelim["risk_level"],
        "attack_type_guess": prelim["attack_type"],
        "indicators": [f"[{i['severity']}] {i['source']}: {i['title']} {i['detail']}".strip() for i in prelim["indicators"][:25]],
    }
    return out


def build_user_prompt(evidence: Dict[str, Any]) -> str:
    return ("以下是本次分析蒐集到的證據（JSON）。請產出風險分析報告。\n\n"
            + json.dumps(evidence, ensure_ascii=False, indent=1, default=str))


def schema_hint() -> str:
    """給不支援結構化輸出的本地模型用的格式提示。"""
    return ("\n\n請只輸出一個 JSON 物件，欄位：verdict(釣魚攻擊|可疑|安全), risk_level(高|中|低), risk_score(0-100整數), "
            f"attack_type({'|'.join(ATTACK_TYPES)}), headline, summary, attack_technique, "
            "key_findings[{title,explanation,severity(high|medium|low)}], recommendations[], education_tip, "
            f"visual_elements{{bait({'|'.join(BAITS)}),scene,lure,warning_text_zh,advice_text_zh}}。")

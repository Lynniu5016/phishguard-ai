"""風險報告生成：Claude API / OpenAI 相容端點（Llama-Factory LoRA、vLLM、Ollama）/ 規則式備援。"""
from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import httpx

from app.reasoning import llm_cache
from app.config import settings
from app.visual.prompt_builder import ALLOWED, SUBJECTS
from app.reasoning.prompts import REPORT_SCHEMA, SYSTEM_PROMPT, build_user_prompt, compact_evidence, schema_hint
from app.reasoning.risk_scorer import ATTACK_TYPES

log = logging.getLogger("phishguard.llm")

# ---------------------------------------------------------------- 規則式報告
ATTACK_EXPLAIN = {
    "bank_login": ("攻擊者假冒銀行寄信或架設仿冒網銀頁面，誘導你輸入網銀帳號、密碼或信用卡資料，拿到後就能盜轉你的存款。",
                   "a person at a laptop looking at a fake online banking login page that imitates a generic bank, a hooded hacker shadow reaching out of the screen",
                   "a fake bank login form asking for password and card number"),
    "credential_phish": ("攻擊者仿造常用服務（信箱、雲端硬碟、公司系統）的登入畫面，騙你輸入帳號密碼，接著盜用你的帳號。",
                         "an office worker at a computer with a fake cloud service sign-in page, a fishing hook pulling a password card out of the screen",
                         "a fake sign-in window with a password field"),
    "prize_scam": ("以「恭喜中獎」「免費領取」等好康為誘餌，讓你點連結並填寫個資或支付「手續費／運費」。",
                   "a smartphone showing a flashy 'you won a prize' notification with confetti, a hidden hacker behind a gift box",
                   "a glowing gift box and a prize claim button"),
    "delivery_scam": ("假冒物流或郵局通知「包裹無法投遞」，要你點連結補繳運費或更新地址，藉此騙取信用卡資料。",
                      "a person holding a phone with a fake parcel delivery failure SMS, a cardboard box with a fishing hook",
                      "a fake parcel tracking page asking for a small shipping fee"),
    "invoice_fraud": ("偽造發票、帳單或付款通知，誘導你匯款到攻擊者帳戶，或開啟藏有惡意程式的檔案。",
                      "an accountant at a desk receiving a fake urgent invoice email, money flowing to a shadowy figure",
                      "an urgent unpaid invoice document"),
    "crypto_scam": ("以加密貨幣投資、錢包驗證或空投為名，騙取錢包助記詞或誘導轉帳。",
                    "a person looking at a fake crypto wallet verification page, coins being siphoned by a masked hacker",
                    "a fake wallet recovery phrase form"),
    "investment_scam": ("以「老師帶單」「保證獲利」「內線飆股」為誘餌，把你拉進 LINE／Telegram 投資群組，先讓你小賺，再騙你加碼匯款到假平台，最後無法出金。",
                        "a smartphone showing a fake stock chart shooting upward, a fishing hook pulling a stack of cash toward a chat bubble",
                        "a fake stock chart with a rising arrow"),
    "malware_attachment": ("郵件夾帶可執行檔或含巨集的文件，一旦開啟就可能讓電腦中毒、被勒索或遭遠端控制。",
                           "a computer screen with an email attachment icon turning into a malicious virus bug, warning symbols",
                           "a suspicious email attachment file"),
    "account_suspension": ("以「帳號即將停用」「信箱容量已滿」等恐嚇話術製造緊張，逼你在慌亂中點連結登入。",
                           "a worried person reading a fake account suspension warning on a laptop, a countdown timer and a hacker shadow",
                           "a red account suspended warning with a countdown"),
    "generic": ("這則訊息具有多項釣魚郵件常見特徵，攻擊者可能想誘導你點擊連結、提供個資或下載檔案。",
                "a person cautiously looking at a suspicious email on a laptop, a fishing hook hanging from an envelope",
                "a suspicious envelope with a fishing hook"),
    "benign": ("目前沒有發現明顯的釣魚跡象，但仍建議透過官方管道確認重要訊息。",
               "a person safely reading an email with a green shield protecting the laptop",
               "a verified envelope with a green check mark"),
}

AUTH_EXPLAIN = {
    "SPF": "SPF 就像「寄件伺服器白名單」，未通過代表這封信不是從該網域授權的伺服器寄出。",
    "DKIM": "DKIM 是郵件的「數位封條」，未通過代表信件可能遭竄改或並非原寄件者簽發。",
    "DMARC": "DMARC 用來確認寄件人網域沒有被冒用，未通過代表寄件人身分很可能是偽造的。",
}


def rule_report(prelim: Dict[str, Any], ev: Dict[str, Any]) -> Dict[str, Any]:
    at = prelim["attack_type"]
    lvl = prelim["risk_level"]
    explain, _, lure = ATTACK_EXPLAIN[at]
    scene = SUBJECTS.get(at, SUBJECTS["generic"])  # 單一象徵物件，圖像模型畫得最穩
    verdict = "釣魚攻擊" if lvl == "高" else "可疑" if lvl == "中" else "安全"
    findings: List[Dict[str, str]] = []
    for i in prelim["indicators"][:8]:
        expl = AUTH_EXPLAIN.get(i["source"], i["detail"] or "此特徵常見於釣魚攻擊。")
        findings.append({"title": i["title"], "explanation": expl, "severity": i["severity"]})
    subject = (ev.get("email") or {}).get("subject") or (ev.get("url_features") or [{}])[0].get("host", "")
    if lvl == "低":
        summary = f"「{subject}」目前未發現明顯的釣魚特徵（風險分數 {prelim['score']}/100）。仍請留意不要在不熟悉的頁面輸入密碼。"
    else:
        summary = (f"「{subject}」被判定為{lvl}風險（{prelim['score']}/100），疑似「{ATTACK_TYPES[at]['label']}」。"
                   f"系統共發現 {len(prelim['indicators'])} 項可疑跡象，"
                   + (f"其中最關鍵的是：{prelim['indicators'][0]['title']}。" if prelim["indicators"] else ""))
    recs = ["不要點擊信中的連結或掃描 QR Code，改用自己記得的官方網址或 App 登入確認",
            "不要在該頁面輸入帳號、密碼、信用卡或一次性驗證碼",
            "撥打官方客服電話（查官網，不要用信中提供的號碼）確認訊息真偽",
            "將這封信回報給公司資安／IT 單位，或撥打 165 反詐騙專線諮詢"]
    if any(i["source"] == "附件" for i in prelim["indicators"]):
        recs.insert(1, "不要開啟附件；若已開啟，請立即中斷網路並通知 IT 人員")
    if lvl == "低":
        recs = ["仍建議透過官方管道確認重要訊息", "不要在不熟悉的網站輸入密碼", "啟用多因素驗證（MFA）保護帳號"]
    warn = {"高": "這是釣魚詐騙！", "中": "小心！疑似詐騙", "低": "目前看起來安全"}[lvl]
    return {
        "verdict": verdict,
        "risk_level": lvl,
        "risk_score": prelim["score"],
        "attack_type": at,
        "headline": f"{ATTACK_TYPES[at]['label']}｜{lvl}風險",
        "summary": summary,
        "attack_technique": explain,
        "key_findings": findings,
        "recommendations": recs,
        "education_tip": "正規銀行與企業不會透過郵件或簡訊要求你點連結輸入密碼；收到「限時」「中獎」「停用」等字眼時，先停下來查證。",
        "visual_elements": {"bait": ALLOWED.get(at, ALLOWED["generic"])[0], "scene": scene, "lure": lure, "warning_text_zh": warn,
                            "advice_text_zh": "請勿點擊連結或輸入個資" if lvl != "低" else "仍請透過官方管道確認"},
    }


# ---------------------------------------------------------------- 工具
def _extract_json(text: str) -> Dict[str, Any]:
    text = text.strip()
    m = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.S)
    if m:
        text = m.group(1)
    else:
        s, e = text.find("{"), text.rfind("}")
        if s >= 0 and e > s:
            text = text[s:e + 1]
    return json.loads(text)


_EXHAUSTED: Dict[str, float] = {}   # 模型 → 額度恢復的時間（time.time()）


def _normalize(report: Dict[str, Any], fallback: Dict[str, Any]) -> Dict[str, Any]:
    """補齊缺漏欄位並校正型別（本地小模型輸出不一定完整）。"""
    out = dict(fallback)
    for k, v in report.items():
        if k in out and v not in (None, "", []):
            out[k] = v
    if out.get("attack_type") not in ATTACK_TYPES:
        out["attack_type"] = fallback["attack_type"]
    if out.get("risk_level") not in ("高", "中", "低"):
        out["risk_level"] = fallback["risk_level"]
    try:
        out["risk_score"] = max(0, min(100, int(out["risk_score"])))
    except (TypeError, ValueError):
        out["risk_score"] = fallback["risk_score"]
    ve = dict(fallback["visual_elements"])
    ve.update({k: v for k, v in (out.get("visual_elements") or {}).items() if v})
    out["visual_elements"] = ve
    return out


# ---------------------------------------------------------------- Providers
def _call_claude(user_prompt: str, system: str = SYSTEM_PROMPT, schema: Optional[Dict[str, Any]] = None) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    import anthropic

    client = anthropic.Anthropic(api_key=settings.anthropic_api_key or None)
    response = client.beta.messages.create(
        model=settings.anthropic_model,
        max_tokens=16000,
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",  # 安全分類器誤擋資安分析時，自動改由備援模型完成
        system=system,
        messages=[{"role": "user", "content": user_prompt}],
        output_config={"effort": "medium", "format": {"type": "json_schema", "schema": schema or REPORT_SCHEMA}},
    )
    if response.stop_reason == "refusal":
        raise RuntimeError("Claude 拒絕回應（refusal）")
    if response.stop_reason == "max_tokens":
        raise RuntimeError("輸出被截斷（max_tokens）")
    text = next(b.text for b in response.content if b.type == "text")
    trace = {"endpoint": "api.anthropic.com /v1/messages", "model": response.model, "response_id": response.id,
             "usage": {"input_tokens": response.usage.input_tokens, "output_tokens": response.usage.output_tokens},
             "params": {"max_tokens": 16000, "effort": "medium", "output_format": "json_schema"},
             "user_prompt": user_prompt, "raw_output": text}
    return json.loads(text), f"Claude ({response.model})", trace


def _endpoint_name() -> str:
    url = settings.llm_base_url.lower()
    if "groq.com" in url:
        return "Groq"
    if "generativelanguage.googleapis.com" in url:
        return "Google Gemini"
    if any(h in url for h in ("localhost", "127.0.0.1", "0.0.0.0", "[::1]")):
        return "本地模型"
    return "OpenAI 相容 API"


async def _call_openai_compatible(user_prompt: str, system: str = SYSTEM_PROMPT, schema: Optional[Dict[str, Any]] = None,
                                  schema_name: str = "phishing_report", hint: Optional[str] = None,
                                  temperature: float = 0.2) -> Tuple[Dict[str, Any], str, Dict[str, Any]]:
    hint = schema_hint() if hint is None else hint
    body: Dict[str, Any] = {
        "model": settings.llm_model, "temperature": temperature, "max_tokens": settings.llm_max_tokens,
        "messages": [{"role": "system", "content": system},
                     {"role": "user", "content": user_prompt + hint}],
    }
    if "generativelanguage" in settings.llm_base_url:
        # Gemini：用 JSON Schema 模式強制輸出符合欄位定義（json_object 只保證「像 JSON」，曾漏掉逗號）
        body["response_format"] = {"type": "json_schema",
                                   "json_schema": {"name": schema_name, "schema": schema or REPORT_SCHEMA}}
    elif settings.llm_json_mode:  # Groq / OpenAI / Ollama 支援；Llama-Factory 不一定支援
        body["response_format"] = {"type": "json_object"}
    key = settings.llm_api_key or "none"
    if "groq.com" in settings.llm_base_url and key == "none":
        raise RuntimeError("尚未設定 Groq 金鑰：請在 .env 的 LLM_API_KEY= 後面貼上 gsk_ 開頭的金鑰")
    if "generativelanguage" in settings.llm_base_url and key == "none":
        raise RuntimeError("尚未設定 Gemini 金鑰：請在 .env 的 GEMINI_API_KEY= 後面貼上 Google AI Studio 的金鑰")
    # 主要模型太忙（503）、一直被限速（429）或逾時，就改用備援模型（Gemini 尖峰時段常見）
    models = [settings.llm_model] + [m for m in settings.llm_fallback_models if m != settings.llm_model]
    # 今天額度已用完的模型先跳過（至少留一個），不要每次都白等 40 秒才換備援
    now = time.time()
    models = [m for m in models if _EXHAUSTED.get(m, 0) < now] or models[-1:]
    timeout = 40 if "generativelanguage" in settings.llm_base_url else 180
    r, last_err = None, None
    async with httpx.AsyncClient(timeout=timeout) as client:
        for mi, model in enumerate(models):
            body["model"] = model
            try:
                tries = 2 if mi + 1 < len(models) else 3      # 還有備援就少等一點，盡快切換
                for attempt in range(tries):
                    try:
                        r = await client.post(f"{settings.llm_base_url}/chat/completions",
                                              headers={"Authorization": f"Bearer {key}"}, json=body)
                    except httpx.TransportError as e:
                        # 網路暫時斷線、DNS 查不到（ConnectError）等：等一下重試，不要直接放棄
                        if isinstance(e, httpx.TimeoutException) or attempt == tries - 1:
                            raise
                        log.warning("LLM 連線失敗（%s），%d 秒後重試", type(e).__name__, 3 * (attempt + 1))
                        await asyncio.sleep(3 * (attempt + 1))
                        continue
                    # 429＝超過速率上限；503＝模型暫時太忙。兩者都等一下再試
                    if r.status_code not in (429, 503) or attempt == tries - 1:
                        break
                    # 每日免費額度用完（Gemini：PerDay）：重試也沒用 → 記下來、直接換備援模型
                    if r.status_code == 429 and "PerDay" in r.text:
                        m = re.search(r'retryDelay"?\s*:\s*"([\d.]+)s', r.text)
                        _EXHAUSTED[model] = time.time() + (float(m.group(1)) if m else 3600.0)
                        log.warning("LLM %s 今日免費額度已用完，改用備援模型", model)
                        break
                    # Groq：「try again in 12.3s」；Gemini：「"retryDelay": "12s"」
                    m = re.search(r"try again in ([\d.]+)s", r.text) or re.search(r'retryDelay"?\s*:\s*"([\d.]+)s', r.text)
                    wait = min(float(m.group(1)) + 1, 40.0) if m else (3.0 * (attempt + 1) if r.status_code == 503 else 15.0)
                    log.warning("LLM %s 回應 %s，%.0f 秒後重試（第 %d 次）", model, r.status_code, wait, attempt + 1)
                    await asyncio.sleep(wait)
            except httpx.TransportError as e:   # 逾時或連線失敗 → 換下一個備援模型
                last_err, r = e, None
            if r is not None and r.status_code not in (429, 503):
                break
            if mi + 1 < len(models):
                log.warning("LLM %s 暫時無法使用，改用備援模型 %s", model, models[mi + 1])
        if r is None:
            raise RuntimeError(f"LLM 連線失敗或逾時：{type(last_err).__name__}")
        if r.status_code >= 400:
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:250]}")
        data = r.json()
        content = data["choices"][0]["message"]["content"]
    # 推理型模型（如 qwen3）可能先輸出 <think>…</think>
    content = re.sub(r"<think>.*?</think>", "", content, flags=re.S)
    trace = {"endpoint": f"{settings.llm_base_url}/chat/completions", "model": data.get("model", body["model"]),
             "response_id": data.get("id"), "usage": data.get("usage"),
             "params": {k: body[k] for k in ("temperature", "max_tokens") if k in body}
             | ({"response_format": body["response_format"]["type"]} if "response_format" in body else {}),
             "user_prompt": user_prompt + hint, "raw_output": content}
    used = body["model"]
    if used != settings.llm_model:
        trace["fallback_from"] = settings.llm_model
    return _extract_json(content), f"{_endpoint_name()} ({used})", trace


def _provider() -> str:
    p = settings.llm_provider
    if p != "auto":
        return p
    if settings.anthropic_api_key:
        return "anthropic"
    if settings.llm_base_url:
        return "openai_compatible"
    return "rule"


async def generate_report(ev: Dict[str, Any], prelim: Dict[str, Any]) -> Dict[str, Any]:
    fallback = rule_report(prelim, ev)
    provider = _provider()
    evidence = compact_evidence(ev, prelim)
    user_prompt = build_user_prompt(evidence)
    if provider == "rule":
        return {**fallback, "llm_provider": "規則引擎（未設定 LLM）", "llm_error": None,
                "llm_trace": {"provider": "rule", "note": "未設定 LLM，報告由規則引擎模板產生"}}
    hit = llm_cache.get("report", SYSTEM_PROMPT, user_prompt)
    if hit:
        trace = {**hit["trace"], "cached": True, "latency_s": 0.0,
                 "note": "同一份證據之前分析過，直接使用快取的 LLM 回應（不再消耗額度）"}
        return {**_normalize(hit["raw"], fallback), "llm_provider": hit["name"] + "（快取）", "llm_error": None, "llm_trace": trace}
    t0 = time.time()
    try:
        if provider == "anthropic":
            raw, name, trace = await asyncio.get_running_loop().run_in_executor(None, _call_claude, user_prompt)
        else:
            try:
                raw, name, trace = await _call_openai_compatible(user_prompt)
            except json.JSONDecodeError as e:   # 偶爾輸出格式壞掉：重試一次
                log.warning("LLM 輸出不是合法 JSON（%s），重試一次", e)
                raw, name, trace = await _call_openai_compatible(user_prompt)
                trace["retried_after"] = f"JSONDecodeError: {e}"
        trace.update({"provider": name, "system_prompt": SYSTEM_PROMPT, "latency_s": round(time.time() - t0, 2),
                      "generated_at": datetime.now(timezone.utc).isoformat()})
        llm_cache.put("report", SYSTEM_PROMPT, user_prompt, {"raw": raw, "name": name, "trace": trace})
        return {**_normalize(raw, fallback), "llm_provider": name, "llm_error": None, "llm_trace": trace}
    except Exception as e:  # noqa: BLE001
        log.exception("LLM 生成失敗，改用規則式報告")
        err = f"{type(e).__name__}: {str(e)[:300]}"
        return {**fallback, "llm_provider": "規則引擎（LLM 失敗備援）", "llm_error": err,
                "llm_trace": {"provider": provider, "error": err, "user_prompt": user_prompt}}

"""LLM 回應快取：同一份證據（同 prompt、同模型）再分析一次時直接用上次的結果。

為什麼需要：Gemini 免費方案有每日額度，Demo 或重複開同一封信時不必再花一次額度，也從約 8 秒變成即時。
key 是「模型＋system prompt＋user prompt」的 SHA-256：規則或 prompt 一改，key 就不同，不會拿到過時的結果。
只存成功的回應；`LLM_CACHE=false` 可關閉。
"""
from __future__ import annotations

import hashlib
import json
import logging
from typing import Any, Dict, Optional

from app.config import settings

log = logging.getLogger("phishguard.llm_cache")
_DIR = settings.data_dir / "cache"


def _key(kind: str, system: str, user: str) -> str:
    h = hashlib.sha256("\x1f".join([kind, settings.llm_model, system, user]).encode("utf-8")).hexdigest()
    return f"{kind}_{h[:32]}"


def get(kind: str, system: str, user: str) -> Optional[Dict[str, Any]]:
    if not settings.llm_cache:
        return None
    p = _DIR / f"{_key(kind, system, user)}.json"
    try:
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None
    except (OSError, ValueError):
        return None


def put(kind: str, system: str, user: str, value: Dict[str, Any]) -> None:
    if not settings.llm_cache:
        return
    try:
        _DIR.mkdir(parents=True, exist_ok=True)
        (_DIR / f"{_key(kind, system, user)}.json").write_text(json.dumps(value, ensure_ascii=False, default=str), encoding="utf-8")
    except OSError as e:
        log.warning("寫入 LLM 快取失敗：%s", e)

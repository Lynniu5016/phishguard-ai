"""PhishGuard AI 主流程：輸入 → 特徵解析 → LLM 報告 → 圖卡生成。"""
from __future__ import annotations

import asyncio
import logging
import json
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from app.analyzers.auth_checks import check_email_auth
from app.analyzers.dom_crawler import crawl
from app.analyzers.email_parser import parse_email, parse_message
from app.analyzers.threat_intel import rdap_lookup, virustotal_lookup
from app.analyzers.url_features import analyze_url
from app.config import settings
from app.reasoning.llm_reporter import generate_report
from app.reasoning.risk_scorer import score
from app.visual.annotate import render_annotation
from app.visual.image_generator import generate_card
from app.visual.image_generator import image_engine
from app.visual.prompt_builder import build_image_prompt
from app.visual.visual_brief import generate_brief


log = logging.getLogger("phishguard.pipeline")


async def _enrich_url(ev: Dict[str, Any], crawl_enabled: bool) -> None:
    ufs = ev.get("url_features") or []
    if not ufs:
        return
    # 以第一個（或特徵最可疑的）網址做深度分析
    target = max(ufs, key=lambda u: sum({"high": 3, "medium": 2, "low": 1}[f["severity"]] for f in u["findings"]))
    ev["target_url"] = target["url"]
    tasks = [virustotal_lookup(target["url"], target["registered_domain"])]
    tasks.append(rdap_lookup(target["registered_domain"]) if not target["is_ip"] else asyncio.sleep(0, result={}))
    if crawl_enabled:
        tasks.append(crawl(target["url"]))
    results = await asyncio.gather(*tasks, return_exceptions=True)
    clean = [r if not isinstance(r, Exception) else {"error": str(r)[:200]} for r in results]
    ev["intel"] = {"virustotal": clean[0], "rdap": clean[1]}
    if crawl_enabled:
        ev["dom"] = clean[2]


def _qr_urls(images: list) -> list:
    """讀出郵件圖片裡的 QR Code，只留網址。"""
    import io

    from PIL import Image

    from app.visual.ocr import read_qr
    out = []
    for data in images:
        try:
            for v in read_qr(Image.open(io.BytesIO(data))):
                if re.match(r"https?://", v, re.I) and v not in out:
                    out.append(v)
        except Exception:  # noqa: BLE001
            continue
    return out[:5]


async def analyze(*, raw_email: Optional[bytes] = None, url: Optional[str] = None,
                  message: Optional[str] = None, sender: str = "",
                  crawl_enabled: bool = True, generate_image: bool = True, source: str = "web",
                  save: bool = True, defer_image: bool = False) -> Dict[str, Any]:
    t0 = time.time()
    timings: Dict[str, float] = {}
    ev: Dict[str, Any] = {
        "id": uuid.uuid4().hex[:12],
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source": source,
    }

    # 1. 輸入端 + 2. 特徵解析
    if raw_email:
        ev["input_type"] = "email"
        loop = asyncio.get_running_loop()
        ev["email"] = parse_email(raw_email)
        images = ev["email"].pop("_images", [])
        ev["auth"] = await loop.run_in_executor(None, check_email_auth, ev["email"], raw_email)
        # QR Code 釣魚：網址藏在圖片裡，文字和連結檢查都看不到 → 讀出來當成信裡的連結一起分析
        qr = await loop.run_in_executor(None, _qr_urls, images) if images else []
        ev["email"]["qr_urls"] = qr
        urls = ev["email"]["urls"][:10]
        ev["url_features"] = [analyze_url(u) for u in qr[:3] + [u for u in urls if u not in qr]][:10]
    elif message:
        ev["input_type"] = "message"
        ev["email"] = parse_message(message, sender)
        ev["auth"] = {}
        ev["url_features"] = [analyze_url(u) for u in ev["email"]["urls"][:10]]
        for uf in ev["url_features"]:
            # 簡訊裡沒寫 http 的網址是我們補上的，不能說它「沒用 HTTPS」
            if uf["url"] in ev["email"]["bare_urls"]:
                uf["findings"] = [f for f in uf["findings"] if f["key"] != "no_https"]
    elif url:
        ev["input_type"] = "url"
        ev["url_features"] = [analyze_url(url.strip())]
    else:
        raise ValueError("請提供郵件或網址")
    timings["parse"] = round(time.time() - t0, 2)

    t1 = time.time()
    await _enrich_url(ev, crawl_enabled and settings.enable_live_crawl)
    timings["intel_and_crawl"] = round(time.time() - t1, 2)

    # 2b. 規則評分 + LLM 推理報告
    t2 = time.time()
    prelim = score(ev)
    ev["rule_engine"] = prelim
    ev["report"] = await generate_report(ev, prelim)
    ev["llm_trace"] = ev["report"].pop("llm_trace", None)
    timings["llm"] = round(time.time() - t2, 2)

    # 2c. 信件縮圖＋可疑處圈選（程式直接畫，0.1 秒；和報告一起先回傳）
    ev["annotation"] = render_annotation(ev)

    # 3. 圖像生成
    if defer_image and generate_image:
        # 先回傳報告（約 6 秒），圖卡在背景畫好後寫回結果檔；前端輪詢 /api/result/{id} 補上圖卡
        ev["visual"] = {"pending": True, "generator": "圖卡生成中…"}
        timings["total_text"] = round(time.time() - t0, 2)
        ev["timings"] = timings
        if save:
            _save_history(ev)
        task = asyncio.create_task(_image_phase(ev, prelim, True, t0, save))
        _BACKGROUND.add(task)
        task.add_done_callback(_BACKGROUND.discard)
        return ev
    ev["timings"] = timings      # 先放進去，圖像階段再補上 brief／image／total
    await _image_phase(ev, prelim, generate_image, t0, False)
    if save:
        _save_history(ev)
    return ev


_BACKGROUND: set = set()   # 保留背景任務的參照，避免被回收


async def _image_phase(ev: Dict[str, Any], prelim: Dict[str, Any], generate_image: bool, t0: float, resave: bool) -> None:
    timings = ev["timings"] = ev.get("timings") or {}
    t3 = time.time()
    try:
        engine = image_engine()
        brief = None
        if generate_image and engine == "flux":
            # 第二次 LLM 呼叫：專門為這封信寫圖像企劃（SDXL 畫不出複雜畫面，所以只在 FLUX 時使用）
            brief, ev["brief_trace"] = await generate_brief(ev, ev["report"])
            timings["brief"] = ev["brief_trace"].get("latency_s")
        prompt = build_image_prompt(ev["report"], engine, brief)
        if generate_image:
            ev["visual"] = await asyncio.get_running_loop().run_in_executor(
                None, generate_card, ev["report"], prompt, prelim["indicators"])
        else:
            ev["visual"] = {**prompt, "generator": "已略過"}
    except Exception as e:  # noqa: BLE001
        log.exception("圖卡生成失敗")
        ev["visual"] = {"generator": "圖卡生成失敗", "image_error": f"{type(e).__name__}: {str(e)[:200]}"}
    timings["image"] = round(time.time() - t3, 2)
    timings["total"] = round(time.time() - t0, 2)
    if resave:
        _save_result(ev)


def _save_result(ev: Dict[str, Any]) -> None:
    try:
        (settings.data_dir / "results").mkdir(exist_ok=True)
        (settings.data_dir / "results" / f"{ev['id']}.json").write_text(
            json.dumps(ev, ensure_ascii=False, default=str), encoding="utf-8")
    except OSError:
        pass


def _title(ev: Dict[str, Any]) -> str:
    email = ev.get("email") or {}
    if email.get("is_message"):
        return "訊息：" + " ".join((email.get("text") or "").split())[:40]
    return email.get("subject") or ev.get("target_url") or ""


def _referenced_files() -> set:
    """分析紀錄、評估資料還在用的圖檔名稱。"""
    ref: set = set()
    files = list((settings.data_dir / "results").glob("*.json")) + list((settings.data_dir / "eval").rglob("*.json"))
    if settings.history_file.exists():
        files.append(settings.history_file)
    for f in files:
        try:
            ref |= set(re.findall(r"generated/([\w.\-]+)", f.read_text(encoding="utf-8")))
        except OSError:
            continue
    return ref


def cleanup_generated(max_age_hours: float = 24) -> int:
    """刪掉超過一天、沒有任何紀錄用到的圖（測試、中途失敗留下的），避免資料夾越長越大。回傳刪除數量。"""
    ref, now, n = _referenced_files(), time.time(), 0
    for p in settings.generated_dir.iterdir():
        try:
            if p.is_file() and p.name not in ref and now - p.stat().st_mtime > max_age_hours * 3600:
                p.unlink()
                n += 1
        except OSError:
            continue
    return n


def clear_history() -> Dict[str, int]:
    """清除分析紀錄：紀錄檔、結果檔、它們的圖、LLM 快取（快取裡有貼上的訊息內容）。評估資料用到的圖保留。"""
    keep: set = set()
    for f in (settings.data_dir / "eval").rglob("*.json"):
        try:
            keep |= set(re.findall(r"generated/([\w.\-]+)", f.read_text(encoding="utf-8")))
        except OSError:
            continue
    out = {"results": 0, "images": 0, "cache": 0}
    imgs: set = set()
    for f in (settings.data_dir / "results").glob("*.json"):
        try:
            imgs |= set(re.findall(r"generated/([\w.\-]+)", f.read_text(encoding="utf-8")))
            f.unlink()
            out["results"] += 1
        except OSError:
            continue
    for name in imgs - keep:
        p = settings.generated_dir / name
        if p.is_file():
            p.unlink()
            out["images"] += 1
    for f in (settings.data_dir / "cache").glob("*.json"):
        f.unlink()
        out["cache"] += 1
    if settings.history_file.exists():
        settings.history_file.unlink()
    return out


def _save_history(ev: Dict[str, Any]) -> None:
    rec = {
        "id": ev["id"], "created_at": ev["created_at"], "input_type": ev["input_type"],
        "title": _title(ev),
        "risk_level": ev["report"]["risk_level"], "risk_score": ev["report"]["risk_score"],
        "attack_label": ev["rule_engine"]["attack_label"],
    }
    try:
        (settings.data_dir / "results").mkdir(exist_ok=True)
        (settings.data_dir / "results" / f"{ev['id']}.json").write_text(
            json.dumps(ev, ensure_ascii=False, default=str), encoding="utf-8")
        with settings.history_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        pass

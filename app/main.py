"""FastAPI 入口：uvicorn app.main:app --reload"""
from __future__ import annotations

import json
import logging
from typing import Optional

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app.config import settings
from app.analyzers.email_parser import looks_like_email
from app.pipeline import analyze, cleanup_generated, clear_history
from app.reasoning.llm_reporter import _endpoint_name, _provider
from app.visual.image_generator import diffusers_available, image_engine, warmup

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("phishguard")

app = FastAPI(title="PhishGuard AI", version="1.0.0",
              description="具備動態圖文雙向解析的資安警示與教育系統")
app.mount("/static", StaticFiles(directory=str(settings.static_dir)), name="static")


@app.middleware("http")
async def _no_cache_html(request, call_next):
    """HTML 頁面不讓瀏覽器快取，改版後重新整理就能看到新版（JS/CSS 另有 ?v= 版本號）。"""
    resp = await call_next(request)
    if resp.headers.get("content-type", "").startswith("text/html"):
        resp.headers["Cache-Control"] = "no-cache"
    return resp

MAX_EMAIL_BYTES = 10 * 1024 * 1024
_warm = {"state": "未開始"}


@app.on_event("startup")
async def _warmup() -> None:
    """背景預熱圖像模型（不阻塞伺服器啟動）；WARMUP=false 可關閉。"""
    try:
        n = cleanup_generated()
        if n:
            log.info("清掉 %d 張沒有紀錄用到的舊圖", n)
    except Exception as e:  # noqa: BLE001
        log.warning("清理舊圖失敗：%s", e)
    import asyncio
    import os

    if os.getenv("WARMUP", "true").lower() in ("0", "false", "no"):
        _warm["state"] = "已關閉"
        return
    _warm["state"] = "載入中"

    async def run():
        res = await asyncio.get_running_loop().run_in_executor(None, warmup)
        _warm.update(res, state="完成" if "error" not in res else "失敗")
    _warm["task"] = asyncio.create_task(run())


class UrlRequest(BaseModel):
    url: str
    crawl: bool = True
    generate_image: bool = True
    defer_image: bool = False


@app.get("/", response_class=HTMLResponse)
async def index() -> FileResponse:
    return FileResponse(settings.static_dir / "index.html")


@app.get("/api/status")
async def status() -> dict:
    return {
        "llm_provider": _provider(),
        "llm_model": settings.anthropic_model if _provider() == "anthropic" else settings.llm_model,
        "llm_endpoint": _endpoint_name() if _provider() == "openai_compatible" else None,
        "virustotal": bool(settings.virustotal_api_key),
        "rdap": settings.enable_rdap,
        "live_crawl": settings.enable_live_crawl,
        "dns_auth_check": settings.enable_dns_auth_check,
        "image_backend": settings.image_backend,
        "diffusers_installed": diffusers_available(),
        "sd_model": settings.sd_model,
        "image_engine": image_engine(),
        "flux_variant": settings.flux_variant,
        "warmup": {k: v for k, v in _warm.items() if k != "task"},
    }


@app.post("/api/analyze/email")
async def analyze_email(file: Optional[UploadFile] = File(None), raw: Optional[str] = Form(None),
                        crawl: bool = Form(True), generate_image: bool = Form(True),
                        defer_image: bool = Form(False)) -> JSONResponse:
    if file is not None:
        data = await file.read(MAX_EMAIL_BYTES + 1)
    elif raw:
        if not looks_like_email(raw):
            # 沒有郵件標頭 → 當成簡訊／LINE 訊息分析（避免把「沒有標頭」誤判成「沒有寄件者驗證」）
            result = await analyze(message=raw[:20000], crawl_enabled=crawl, generate_image=generate_image, defer_image=defer_image)
            return JSONResponse(json.loads(json.dumps(result, default=str)))
        data = raw.encode("utf-8")
    else:
        raise HTTPException(400, "請上傳 .eml 檔或貼上郵件原始碼")
    if len(data) > MAX_EMAIL_BYTES:
        raise HTTPException(413, "郵件超過 10MB")
    result = await analyze(raw_email=data, crawl_enabled=crawl, generate_image=generate_image, defer_image=defer_image)
    return JSONResponse(json.loads(json.dumps(result, default=str)))


@app.post("/api/analyze/message")
async def analyze_message(text: str = Form(...), sender: str = Form(""), crawl: bool = Form(True),
                          generate_image: bool = Form(True), defer_image: bool = Form(False)) -> JSONResponse:
    """簡訊、LINE、社群私訊：貼上文字即可。"""
    if not text.strip():
        raise HTTPException(400, "請貼上訊息內容")
    result = await analyze(message=text[:20000], sender=sender[:80], crawl_enabled=crawl,
                           generate_image=generate_image, defer_image=defer_image)
    return JSONResponse(json.loads(json.dumps(result, default=str)))


@app.post("/api/analyze/url")
async def analyze_url_ep(req: UrlRequest) -> JSONResponse:
    if not req.url.strip():
        raise HTTPException(400, "請輸入網址")
    result = await analyze(url=req.url, crawl_enabled=req.crawl, generate_image=req.generate_image, defer_image=req.defer_image)
    return JSONResponse(json.loads(json.dumps(result, default=str)))


@app.get("/api/samples")
async def list_samples() -> dict:
    """列出內建示範樣本與 Phishing-Pot 蒐集到的樣本。"""
    items = []
    for folder, label in ((settings.samples_dir, "示範"), (settings.phishing_pot_dir, "Phishing-Pot")):
        if folder.exists():
            for p in sorted(folder.glob("*.eml"))[:200]:
                items.append({"name": p.name, "group": label, "path": str(p.relative_to(settings.data_dir.parent))})
    return {"samples": items}


@app.post("/api/analyze/sample")
async def analyze_sample(name: str = Form(...), group: str = Form("示範"),
                         crawl: bool = Form(True), generate_image: bool = Form(True),
                         defer_image: bool = Form(False)) -> JSONResponse:
    folder = settings.samples_dir if group == "示範" else settings.phishing_pot_dir
    path = (folder / name).resolve()
    if folder.resolve() not in path.parents or not path.exists():
        raise HTTPException(404, "找不到樣本")
    result = await analyze(raw_email=path.read_bytes(), crawl_enabled=crawl,
                           generate_image=generate_image, source=f"sample:{name}", defer_image=defer_image)
    return JSONResponse(json.loads(json.dumps(result, default=str)))


@app.get("/api/history")
async def history(limit: int = 30) -> dict:
    if not settings.history_file.exists():
        return {"items": []}
    lines = settings.history_file.read_text(encoding="utf-8").strip().splitlines()[-limit:]
    return {"items": [json.loads(l) for l in reversed(lines) if l.strip()]}


@app.delete("/api/history")
async def delete_history() -> dict:
    """清除所有分析紀錄（網頁上的「清除紀錄」按鈕）。"""
    from app import pipeline
    if any(not t.done() for t in pipeline._BACKGROUND):
        raise HTTPException(409, "還有圖卡正在生成，請稍後再清除")
    return {"cleared": clear_history()}


@app.get("/api/result/{rid}")
async def get_result(rid: str) -> JSONResponse:
    if not rid.isalnum():
        raise HTTPException(400, "bad id")
    p = settings.data_dir / "results" / f"{rid}.json"
    if not p.exists():
        raise HTTPException(404, "not found")
    return JSONResponse(json.loads(p.read_text(encoding="utf-8")))


@app.get("/evaluation", response_class=HTMLResponse)
async def evaluation_page() -> FileResponse:
    return FileResponse(settings.static_dir / "evaluation.html")


@app.get("/api/evaluation")
async def evaluation_data():
    f = settings.data_dir / "eval" / "report.json"
    if not f.exists():
        return JSONResponse({"error": "尚未執行評估：python scripts/evaluate.py"}, status_code=404)
    data = json.loads(f.read_text(encoding="utf-8"))
    ai = settings.data_dir / "eval" / "ai_tests.json"     # 圖文生成品質測試（V7 盲測、畫風比較、真實信）
    if ai.exists():
        data["ai_tests"] = json.loads(ai.read_text(encoding="utf-8"))
    return JSONResponse(data)


@app.get("/demo/fake-login", response_class=HTMLResponse)
async def demo_fake_login() -> FileResponse:
    """本機訓練用的仿冒登入頁（虛構銀行、表單不會送出任何資料），用來展示 Playwright DOM 特徵擷取。"""
    return FileResponse(settings.static_dir / "demo_fake_login.html")

"""產生 GitHub Pages 展示版（純靜態網站）。

GitHub Pages 不能跑 Python 伺服器，所以先在本機把「樣本庫的示範信」和「簡訊範例按鈕」
全部分析一次（含 LLM 報告、可疑處標註、圖卡），存成 JSON 和圖片；網頁載入 demo-shim.js，
把 /api/* 請求改成讀這些檔案。介面和本機版完全相同，只是不能分析新內容。

用法：
    python scripts/build_static_demo.py            # 分析 + 產生網站到 build/site
    python scripts/build_static_demo.py --no-image # 不畫圖（快，圖卡用 SVG）
    python scripts/build_static_demo.py --reuse    # 已分析過的樣本直接沿用 build/cache 的結果
產生後把 build/site 的內容推到 gh-pages 分支即可（見 README）。
"""
import argparse
import asyncio
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.config import settings  # noqa: E402
from app.pipeline import analyze  # noqa: E402

STATIC = ROOT / "app" / "static"
OUT = ROOT / "build" / "site"
CACHE = ROOT / "build" / "cache"
COLAB = "https://colab.research.google.com/github/Lynniu5016/phishguard-ai/blob/main/notebooks/PhishGuard_AI_Colab.ipynb"
REPO = "https://github.com/Lynniu5016/phishguard-ai"


def norm(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip()


def message_examples() -> dict:
    """直接從 app.js 讀 MSG_EX，確保按鈕文字和預先分析的內容一模一樣。"""
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    block = re.search(r"const MSG_EX = \{(.*?)\n\};", js, re.S).group(1)
    return {k: json.loads(v) for k, v in re.findall(r'^\s*(\w+):\s*("(?:[^"\\]|\\.)*"),?\s*$', block, re.M)}


def fix_urls(obj):
    """把 /static/... 的絕對路徑改成相對路徑（GitHub Pages 網址在 /phishguard-ai/ 底下）。"""
    s = json.dumps(obj, ensure_ascii=False, default=str)
    s = s.replace('"/static/', '"').replace("(/static/", "(")
    return json.loads(s)


def referenced_assets(obj) -> set:
    s = json.dumps(obj, ensure_ascii=False, default=str)
    return set(re.findall(r'"/static/((?:generated|figures)/[^"?#]+)"', s))


async def run_one(key: str, kwargs: dict, image: bool, reuse: bool) -> dict:
    CACHE.mkdir(parents=True, exist_ok=True)
    tag = hashlib.sha1(json.dumps([key, image], ensure_ascii=False).encode()).hexdigest()[:10]
    cf = CACHE / f"{tag}.json"
    if reuse and cf.exists():
        r = json.loads(cf.read_text(encoding="utf-8"))
        if all((STATIC / a).exists() for a in referenced_assets(r)):
            print(f"  沿用 {key}")
            return r
    print(f"  分析 {key} …", flush=True)
    r = await analyze(crawl_enabled=False, generate_image=image, defer_image=False, save=False, **kwargs)
    r = json.loads(json.dumps(r, ensure_ascii=False, default=str))
    cf.write_text(json.dumps(r, ensure_ascii=False), encoding="utf-8")
    return r


def history_item(r: dict, title: str) -> dict:
    return {"id": r["id"], "created_at": r.get("created_at"), "input_type": r.get("input_type"), "title": title,
            "risk_level": r["report"]["risk_level"], "risk_score": r["report"]["risk_score"],
            "attack_label": r["rule_engine"]["attack_label"]}


def page(name: str) -> str:
    html = (STATIC / name).read_text(encoding="utf-8")
    html = html.replace('href="/static/', 'href="').replace('src="/static/', 'src="')
    html = html.replace('href="/evaluation"', 'href="evaluation.html"').replace('href="/"', 'href="index.html"')
    banner = ('<div class="demo-banner">展示版：只能查看預先分析好的範例（樣本庫示範信、簡訊範例按鈕）。'
              f'要分析自己的訊息，請用 <a href="{COLAB}" target="_blank" rel="noopener">Colab 版</a>'
              f'或照 <a href="{REPO}" target="_blank" rel="noopener">GitHub</a> 的說明在自己電腦執行。</div>')
    html = re.sub(r"(</nav>)", r"\1" + banner, html, count=1)
    style = ('<style>.demo-banner{background:#f5f1e8;color:#5b5040;font-size:13px;line-height:1.6;text-align:center;'
             'padding:10px 16px;border-bottom:1px solid #e7dfcf}.demo-banner a{color:#7a5c2e;text-decoration:underline}</style>')
    html = html.replace("</head>", style + "</head>", 1)
    first_script = re.search(r"<script", html)
    if first_script:
        html = html[:first_script.start()] + '<script src="demo-shim.js"></script>\n' + html[first_script.start():]
    return html


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-image", action="store_true")
    ap.add_argument("--reuse", action="store_true")
    a = ap.parse_args()
    image = not a.no_image

    samples, by_sample, by_message, history, results = [], {}, {}, [], []
    print("示範信：")
    for p in sorted(settings.samples_dir.glob("*.eml")):
        r = await run_one(f"sample:{p.name}", {"raw_email": p.read_bytes(), "source": f"sample:{p.name}"}, image, a.reuse)
        samples.append({"name": p.name, "group": "示範", "path": f"samples/{p.name}"})
        by_sample[p.name] = r["id"]
        results.append(r)
        history.append(history_item(r, f"示範信：{p.stem}"))
    print("簡訊範例：")
    for k, text in message_examples().items():
        r = await run_one(f"msg:{k}", {"message": text}, image, a.reuse)
        by_message[norm(text)] = r["id"]
        results.append(r)
        history.append(history_item(r, "訊息：" + text[:24] + ("…" if len(text) > 24 else "")))

    if OUT.exists():
        shutil.rmtree(OUT)
    (OUT / "demo" / "results").mkdir(parents=True)
    for f in ("style.css", "app.js", "demo-shim.js"):
        shutil.copy2(STATIC / f, OUT / f)
    (OUT / "index.html").write_text(page("index.html"), encoding="utf-8")
    (OUT / "evaluation.html").write_text(page("evaluation.html"), encoding="utf-8")
    (OUT / ".nojekyll").write_text("", encoding="utf-8")

    assets = set()
    for r in results:
        assets |= referenced_assets(r)
        r.pop("llm_cache", None)
        (OUT / "demo" / "results" / f"{r['id']}.json").write_text(json.dumps(fix_urls(r), ensure_ascii=False), encoding="utf-8")

    ev = json.loads((settings.data_dir / "eval" / "report.json").read_text(encoding="utf-8"))
    ai = settings.data_dir / "eval" / "ai_tests.json"
    if ai.exists():
        ev["ai_tests"] = json.loads(ai.read_text(encoding="utf-8"))
    assets |= referenced_assets(ev)
    (OUT / "demo" / "evaluation.json").write_text(json.dumps(fix_urls(ev), ensure_ascii=False), encoding="utf-8")

    for rel in sorted(assets):
        src = STATIC / rel
        if src.exists():
            (OUT / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, OUT / rel)
        else:
            print("  ⚠ 找不到圖片", rel)

    status = {"llm_provider": "openai_compatible", "llm_model": settings.llm_model,
              "llm_endpoint": "Google Gemini", "virustotal": False, "rdap": settings.enable_rdap, "live_crawl": False,
              "dns_auth_check": settings.enable_dns_auth_check, "image_engine": "flux" if image else "svg",
              "flux_variant": settings.flux_variant, "sd_model": settings.sd_model}
    index = {"status": status, "samples": samples, "bySample": by_sample, "byMessage": by_message,
             "history": list(reversed(history))}
    (OUT / "demo" / "index.json").write_text(json.dumps(index, ensure_ascii=False), encoding="utf-8")

    size = sum(f.stat().st_size for f in OUT.rglob("*") if f.is_file()) / 1e6
    print(f"完成：{OUT}（{len(results)} 筆結果、{len(assets)} 張圖，共 {size:.1f} MB）")


if __name__ == "__main__":
    asyncio.run(main())

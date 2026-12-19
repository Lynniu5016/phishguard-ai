"""批次評估：用示範樣本 + Phishing-Pot 真實釣魚信測試偵測率、誤報率與各模組表現。

用法：
  python scripts/evaluate.py                 # 規則引擎評估（不呼叫 LLM、不生圖，約 1 分鐘）
  python scripts/evaluate.py --llm 10        # 另外抽 10 封呼叫 LLM，統計 JSON 成功率、耗時、與規則引擎一致率
  python scripts/evaluate.py --rdap          # 啟用 RDAP 網域年齡查詢（較慢，需要網路）

輸出：data/eval/report.json（網頁 /evaluation 讀取）與 data/eval/report.md（可直接貼進簡報）
標籤規則：samples/ 檔名含 legit 視為正常信，其餘與 Phishing-Pot 全部視為釣魚信。
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pot-limit", type=int, default=100, help="最多使用幾封 Phishing-Pot 樣本")
    ap.add_argument("--llm", type=int, default=0, help="抽幾封樣本實際呼叫 LLM")
    ap.add_argument("--rdap", action="store_true", help="啟用 RDAP/WHOIS 查詢")
    return ap.parse_args()


ARGS = parse_args()
os.environ["ENABLE_LIVE_CRAWL"] = "false"
os.environ["ENABLE_RDAP"] = "true" if ARGS.rdap else "false"
os.environ["VIRUSTOTAL_API_KEY"] = ""

from app.config import settings  # noqa: E402
from app.pipeline import analyze  # noqa: E402
from app.reasoning import llm_reporter  # noqa: E402


def collect():
    items = []
    for p in sorted(settings.samples_dir.glob("*.eml")):
        items.append({"file": p.name, "path": p, "group": "示範樣本", "label": "legit" if "legit" in p.name else "phishing"})
    pot = sorted(settings.phishing_pot_dir.glob("*.eml"), key=lambda p: p.name, reverse=True)[:ARGS.pot_limit]
    for p in pot:
        items.append({"file": p.name, "path": p, "group": "Phishing-Pot", "label": "phishing"})
    return items


async def run_rule(items):
    """先強制使用規則引擎，量測確定性的偵測結果。"""
    orig = llm_reporter._provider
    llm_reporter._provider = lambda: "rule"
    rows = []
    try:
        for it in items:
            t = time.time()
            try:
                r = await analyze(raw_email=it["path"].read_bytes(), crawl_enabled=False, generate_image=False,
                                  source="evaluate", save=False)
            except Exception as e:  # noqa: BLE001
                rows.append({**_base(it), "error": f"{type(e).__name__}: {e}"})
                continue
            re_ = r["rule_engine"]
            rows.append({**_base(it), "level": re_["risk_level"], "score": re_["score"], "attack": re_["attack_label"],
                         "flagged": re_["risk_level"] in ("中", "高"), "seconds": round(time.time() - t, 2),
                         "subject": (r.get("email") or {}).get("subject", "")[:80],
                         "indicators": [i["title"] for i in re_["indicators"]]})
    finally:
        llm_reporter._provider = orig
    return rows


async def run_llm(items, n):
    """抽樣呼叫 LLM：每類各取一些，避免全是同一種信。"""
    if n <= 0 or llm_reporter._provider() == "rule":
        return None
    legit = [i for i in items if i["label"] == "legit"]
    phish = [i for i in items if i["label"] == "phishing"]
    pick = legit[: max(1, n // 4)] + phish[: n - max(1, n // 4)]
    rows = []
    for it in pick:
        r = await analyze(raw_email=it["path"].read_bytes(), crawl_enabled=False, generate_image=False,
                          source="evaluate", save=False)
        rep, tr = r["report"], r.get("llm_trace") or {}
        rows.append({**_base(it), "ok": not rep.get("llm_error"), "error": rep.get("llm_error"),
                     "llm_level": rep["risk_level"], "rule_level": r["rule_engine"]["risk_level"],
                     "agree": (rep["risk_level"] in ("中", "高")) == (r["rule_engine"]["risk_level"] in ("中", "高")),
                     "latency": tr.get("latency_s"), "tokens": (tr.get("usage") or {}).get("total_tokens"),
                     "headline": rep.get("headline")})
        await asyncio.sleep(20 if "groq" in settings.llm_base_url else 3)  # Groq 免費方案每分鐘 8000 tokens；Gemini 較寬鬆
    ok = [r for r in rows if r["ok"]]
    return {
        "provider": llm_reporter._endpoint_name() if llm_reporter._provider() == "openai_compatible" else "Claude",
        "model": settings.llm_model if llm_reporter._provider() == "openai_compatible" else settings.anthropic_model,
        "n": len(rows), "json_ok": len(ok), "agree": sum(r["agree"] for r in ok),
        "avg_latency": round(statistics.mean(r["latency"] for r in ok if r["latency"]), 2) if ok else None,
        "avg_tokens": round(statistics.mean(r["tokens"] for r in ok if r["tokens"])) if any(r["tokens"] for r in ok) else None,
        "rows": rows,
    }


def _base(it):
    return {"file": it["file"], "group": it["group"], "label": it["label"]}


def metrics(rows):
    ok = [r for r in rows if "error" not in r]
    tp = sum(r["flagged"] and r["label"] == "phishing" for r in ok)
    fn = sum(not r["flagged"] and r["label"] == "phishing" for r in ok)
    fp = sum(r["flagged"] and r["label"] == "legit" for r in ok)
    tn = sum(not r["flagged"] and r["label"] == "legit" for r in ok)
    pct = lambda a, b: round(100 * a / b, 1) if b else None  # noqa: E731
    phish = [r for r in ok if r["label"] == "phishing"]
    legit = [r for r in ok if r["label"] == "legit"]
    return {
        "total": len(rows), "errors": len(rows) - len(ok),
        "phishing": len(phish), "legit": len(legit),
        "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "detection_rate": pct(tp, tp + fn), "false_positive_rate": pct(fp, fp + tn),
        "precision": pct(tp, tp + fp), "accuracy": pct(tp + tn, len(ok)),
        "avg_score_phishing": round(statistics.mean(r["score"] for r in phish), 1) if phish else None,
        "avg_score_legit": round(statistics.mean(r["score"] for r in legit), 1) if legit else None,
        "avg_seconds": round(statistics.mean(r["seconds"] for r in ok), 3) if ok else None,
        "levels": {g: dict(Counter(r["level"] for r in ok if r["label"] == g)) for g in ("phishing", "legit")},
        "attacks": dict(Counter(r["attack"] for r in phish).most_common()),
        # 同一封信重複出現的跡象只算一次
        "top_indicators": Counter(t for r in phish for t in set(r["indicators"])).most_common(12),
    }


def write_md(report, path):
    m = report["metrics"]
    lines = [
        "# PhishGuard AI 批次評估報告", "",
        f"- 評估時間：{report['created_at']}",
        f"- 樣本：Phishing-Pot 真實釣魚信 {m['phishing'] - report['demo_phishing']} 封、示範釣魚信 {report['demo_phishing']} 封、"
        f"示範正常信 {m['legit']} 封（共 {m['total']} 封）",
        f"- 設定：規則引擎（不含 LLM）、RDAP {'開' if report['settings']['rdap'] else '關'}、不爬網頁", "",
        "| 指標 | 數值 |", "|---|---|",
        f"| 釣魚信偵測率（判為中／高風險） | **{m['detection_rate']}%**（{m['tp']}/{m['tp'] + m['fn']}） |",
        f"| 正常信誤報率 | **{m['false_positive_rate']}%**（{m['fp']}/{m['fp'] + m['tn']}） |",
        f"| 準確率 | {m['accuracy']}% |",
        f"| 平均風險分數（釣魚／正常） | {m['avg_score_phishing']}／{m['avg_score_legit']} |",
        f"| 每封平均分析時間 | {m['avg_seconds']} 秒 |", "",
        "## 攻擊手法分布（釣魚信）", "", "| 手法 | 封數 |", "|---|---|",
        *[f"| {k} | {v} |" for k, v in m["attacks"].items()], "",
        "## 最常見的可疑跡象", "", "| 跡象 | 出現次數 |", "|---|---|",
        *[f"| {k} | {v} |" for k, v in m["top_indicators"]], "",
    ]
    llm = report.get("llm")
    if llm:
        lines += ["## LLM 抽樣", "",
                  f"- 模型：{llm['provider']} / {llm['model']}，抽樣 {llm['n']} 封",
                  f"- JSON 結構正確：{llm['json_ok']}/{llm['n']}，與規則引擎判定一致：{llm['agree']}/{llm['json_ok']}",
                  f"- 平均耗時 {llm['avg_latency']} 秒，平均 {llm['avg_tokens']} tokens", ""]
    missed = [r for r in report["rows"] if r.get("label") == "phishing" and not r.get("flagged")]
    fps = [r for r in report["rows"] if r.get("label") == "legit" and r.get("flagged")]
    lines += ["## 漏判與誤報", ""]
    lines += [f"- 漏判 {r['file']}：{r['level']} {r['score']} 分｜{r['subject']}" for r in missed] or ["- 無漏判"]
    lines += [f"- 誤報 {r['file']}：{r['level']} {r['score']} 分｜{r['subject']}" for r in fps] or ["- 無誤報"]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


async def main():
    items = collect()
    print(f"評估 {len(items)} 封樣本（RDAP {'開' if ARGS.rdap else '關'}）…")
    rows = await run_rule(items)
    m = metrics(rows)
    print(f"偵測率 {m['detection_rate']}%｜誤報率 {m['false_positive_rate']}%｜準確率 {m['accuracy']}%｜平均 {m['avg_seconds']}s/封")
    llm = await run_llm(items, ARGS.llm)
    if llm:
        print(f"LLM 抽樣 {llm['n']} 封：JSON 成功 {llm['json_ok']}，與規則一致 {llm['agree']}，平均 {llm['avg_latency']}s")
    out_dir = settings.data_dir / "eval"
    out_dir.mkdir(parents=True, exist_ok=True)
    report = {"created_at": datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M"),
              "settings": {"rdap": ARGS.rdap, "pot_limit": ARGS.pot_limit},
              "demo_phishing": sum(1 for r in rows if r["group"] == "示範樣本" and r["label"] == "phishing"),
              "metrics": m, "llm": llm, "rows": rows}
    (out_dir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    write_md(report, out_dir / "report.md")
    print("→", out_dir / "report.json")
    print("→", out_dir / "report.md")


if __name__ == "__main__":
    asyncio.run(main())

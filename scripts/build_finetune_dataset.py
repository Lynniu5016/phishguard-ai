"""把樣本郵件轉成 Llama-Factory 的 SFT 資料集（Alpaca 格式），用於 LoRA 微調小模型。

流程：每封郵件 → 特徵解析（同線上系統）→ 證據 JSON 作為 input →
      「教師模型」(Claude, 或規則引擎) 產生的報告 JSON 作為 output。
這樣微調後的小模型就能在本地/離線環境重現同樣格式的白話風險報告。

用法：
  python scripts/build_finetune_dataset.py --src data/phishing_pot --limit 200 --teacher claude
  python scripts/build_finetune_dataset.py --src samples --teacher rule
輸出：finetune/data/phishguard_sft.json 與 finetune/data/dataset_info.json
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.analyzers.auth_checks import check_email_auth  # noqa: E402
from app.analyzers.email_parser import parse_email  # noqa: E402
from app.analyzers.url_features import analyze_url  # noqa: E402
from app.reasoning import llm_reporter  # noqa: E402
from app.reasoning.prompts import SYSTEM_PROMPT, build_user_prompt, compact_evidence  # noqa: E402
from app.reasoning.risk_scorer import score  # noqa: E402

OUT_DIR = ROOT / "finetune" / "data"


async def build_one(path: Path, teacher: str) -> dict:
    raw = path.read_bytes()
    ev = {"input_type": "email", "email": parse_email(raw)}
    ev["auth"] = check_email_auth(ev["email"], raw)
    ev["url_features"] = [analyze_url(u) for u in ev["email"]["urls"][:10]]
    prelim = score(ev)
    evidence = compact_evidence(ev, prelim)
    if teacher == "claude":
        loop = asyncio.get_running_loop()
        report, _ = await loop.run_in_executor(None, llm_reporter._call_claude, build_user_prompt(evidence))
        report = llm_reporter._normalize(report, llm_reporter.rule_report(prelim, ev))
    else:
        report = llm_reporter.rule_report(prelim, ev)
    return {
        "instruction": SYSTEM_PROMPT,
        "input": build_user_prompt(evidence),
        "output": json.dumps(report, ensure_ascii=False),
    }


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="data/phishing_pot")
    ap.add_argument("--limit", type=int, default=200)
    ap.add_argument("--teacher", choices=["claude", "rule"], default="rule")
    args = ap.parse_args()

    files = sorted((ROOT / args.src).glob("*.eml"))[: args.limit]
    if not files:
        sys.exit(f"{args.src} 沒有 .eml，請先執行 scripts/fetch_phishing_pot.py")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    records = []
    for i, p in enumerate(files, 1):
        try:
            records.append(await build_one(p, args.teacher))
            print(f"[{i}/{len(files)}] {p.name}")
        except Exception as e:  # noqa: BLE001
            print(f"[{i}/{len(files)}] 略過 {p.name}: {e}")
    (OUT_DIR / "phishguard_sft.json").write_text(json.dumps(records, ensure_ascii=False, indent=1), encoding="utf-8")
    (OUT_DIR / "dataset_info.json").write_text(json.dumps({
        "phishguard_sft": {"file_name": "phishguard_sft.json",
                           "columns": {"prompt": "instruction", "query": "input", "response": "output"}}
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"完成：{len(records)} 筆 → {OUT_DIR / 'phishguard_sft.json'}")


if __name__ == "__main__":
    asyncio.run(main())

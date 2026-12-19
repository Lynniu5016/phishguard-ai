"""從 Phishing-Pot (https://github.com/rf-peixoto/phishing_pot) 自動蒐集真實釣魚郵件樣本。

用法：
  python scripts/fetch_phishing_pot.py --limit 50            # 下載最新 50 封 .eml
  python scripts/fetch_phishing_pot.py --limit 50 --analyze  # 下載後批次分析（不爬網頁、不生圖）
  python scripts/fetch_phishing_pot.py --watch 3600          # 每小時增量同步一次（持續蒐集）

設定 GITHUB_TOKEN 環境變數可提高 GitHub API 速率限制。
⚠ 樣本是真實惡意郵件，內含惡意連結/附件，請勿在一般郵件軟體開啟。
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.config import settings  # noqa: E402

REPO = "rf-peixoto/phishing_pot"
API = f"https://api.github.com/repos/{REPO}"


def _headers() -> dict:
    h = {"Accept": "application/vnd.github+json", "User-Agent": "phishguard-sample-collector"}
    if os.getenv("GITHUB_TOKEN"):
        h["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    return h


def list_emails(client: httpx.Client) -> list:
    """用 git tree API 列出 email/ 目錄下所有 .eml（contents API 上限 1000 筆）。"""
    repo = client.get(API).json()
    branch = repo.get("default_branch", "main")
    tree = client.get(f"{API}/git/trees/{branch}", params={"recursive": "1"}).json()
    if "tree" not in tree:
        raise RuntimeError(f"GitHub API 錯誤：{tree.get('message')}")
    files = [t["path"] for t in tree["tree"] if t["type"] == "blob" and t["path"].startswith("email/") and t["path"].endswith(".eml")]
    def num(path: str) -> int:
        m = re.search(r"(\d+)", Path(path).stem)
        return int(m.group(1)) if m else -1

    return sorted(files, key=num, reverse=True), branch  # 編號越大越新


def sync(limit: int) -> list:
    out_dir = settings.phishing_pot_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    new_files = []
    with httpx.Client(headers=_headers(), timeout=30, follow_redirects=True) as client:
        files, branch = list_emails(client)
        print(f"Phishing-Pot 共有 {len(files)} 封樣本，同步最新 {limit} 封 → {out_dir}")
        for path in files[:limit]:
            dest = out_dir / Path(path).name
            if dest.exists():
                continue
            r = client.get(f"https://raw.githubusercontent.com/{REPO}/{branch}/{path}")
            if r.status_code == 200:
                dest.write_bytes(r.content)
                new_files.append(dest)
                print("  +", dest.name)
            else:
                print("  ! 下載失敗", path, r.status_code)
    print(f"新增 {len(new_files)} 封")
    return new_files


async def analyze_files(files: list) -> None:
    from app.pipeline import analyze

    out = settings.data_dir / "phishing_pot_results.jsonl"
    with out.open("a", encoding="utf-8") as f:
        for p in files:
            try:
                r = await analyze(raw_email=p.read_bytes(), crawl_enabled=False, generate_image=False,
                                  source=f"phishing_pot:{p.name}")
                f.write(json.dumps({"file": p.name, "risk_level": r["report"]["risk_level"],
                                    "score": r["report"]["risk_score"], "attack": r["rule_engine"]["attack_label"],
                                    "id": r["id"]}, ensure_ascii=False) + "\n")
                print(f"  {p.name}: {r['report']['risk_level']} {r['report']['risk_score']} {r['rule_engine']['attack_label']}")
            except Exception as e:  # noqa: BLE001
                print(f"  ! {p.name}: {e}")
    print("批次分析結果 →", out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=30)
    ap.add_argument("--analyze", action="store_true", help="下載後批次分析新樣本")
    ap.add_argument("--watch", type=int, default=0, help="每 N 秒增量同步一次")
    args = ap.parse_args()
    while True:
        new = sync(args.limit)
        if args.analyze and new:
            asyncio.run(analyze_files(new))
        if not args.watch:
            break
        print(f"等待 {args.watch} 秒後再次同步…")
        time.sleep(args.watch)


if __name__ == "__main__":
    main()

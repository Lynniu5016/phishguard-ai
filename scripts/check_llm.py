"""確認 LLM 設定是否生效：用示範郵件跑一次完整分析（不爬網頁、不生圖），印出使用的模型與報告摘要。

用法：
  python scripts/check_llm.py                     # 預設 samples/01_bank_login_phish.eml
  python scripts/check_llm.py samples/02_prize_scam.eml
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.config import settings  # noqa: E402
from app.pipeline import analyze  # noqa: E402
from app.reasoning.llm_reporter import _provider  # noqa: E402


def main() -> None:
    sample = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "samples" / "01_bank_login_phish.eml"
    def mask(k: str) -> str:
        return f"已設定（{k[:6]}…{k[-4:]}）" if k and k != "none" else "未設定"

    prov = _provider()
    print(f"LLM_PROVIDER = {settings.llm_provider} → 實際使用：{prov}")
    if prov == "anthropic":
        print(f"ANTHROPIC_API_KEY：{mask(settings.anthropic_api_key)}　模型：{settings.anthropic_model}")
    elif prov == "openai_compatible":
        print(f"端點：{settings.llm_base_url}　模型：{settings.llm_model}　JSON 模式：{settings.llm_json_mode}")
        print(f"LLM_API_KEY：{mask(settings.llm_api_key)}")
    print(f"分析樣本：{sample.name}，呼叫中…")

    r = asyncio.run(analyze(raw_email=sample.read_bytes(), crawl_enabled=False, generate_image=False,
                        source="check_llm", save=False))
    rep = r["report"]
    print()
    print("報告來源：", rep.get("llm_provider"))
    if rep.get("llm_error"):
        print("❌ 錯誤：", rep["llm_error"])
        sys.exit(1)
    print(f"判定：{rep['risk_level']}（{rep['risk_score']} 分）")
    print("標題：", rep.get("headline"))
    print("摘要：", rep.get("summary"))
    print("視覺要素：", rep.get("visual_elements"))
    ok = "規則引擎" not in str(rep.get("llm_provider"))
    print("\n✅ LLM 報告生成成功" if ok else "\n⚠ 目前仍使用規則引擎（尚未設定 LLM）")


if __name__ == "__main__":
    main()

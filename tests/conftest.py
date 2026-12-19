import os

# 必須在匯入 app.config 之前設定，測試才不會吃到 .env 的金鑰 / Groq / SD 設定
os.environ.update({"LLM_PROVIDER": "rule", "ENABLE_LIVE_CRAWL": "false", "ENABLE_RDAP": "false",
                   "VIRUSTOTAL_API_KEY": "", "IMAGE_BACKEND": "svg", "WARMUP": "false"})

import pytest  # noqa: E402

from app.config import settings  # noqa: E402


@pytest.fixture(autouse=True)
def _isolated_history(tmp_path, monkeypatch):
    """測試結果寫到暫存資料夾，不汙染網頁上的歷史紀錄。"""
    monkeypatch.setattr(settings, "data_dir", tmp_path)
    monkeypatch.setattr(settings, "history_file", tmp_path / "history.jsonl")

"""集中管理設定，讀取 .env / 環境變數。"""
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")
# Stable Diffusion 等模型下載到專案內的 models/，不寫入家目錄的 ~/.cache
os.environ.setdefault("HF_HOME", str(BASE_DIR / "models"))


def _bool(name: str, default: bool) -> bool:
    v = os.getenv(name)
    if v is None or v == "":
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


class Settings:
    # LLM
    llm_provider = os.getenv("LLM_PROVIDER", "auto").strip().lower()
    anthropic_api_key = os.getenv("ANTHROPIC_API_KEY", "").strip()
    anthropic_model = os.getenv("ANTHROPIC_MODEL", "claude-opus-5-5").strip()
    llm_base_url = os.getenv("LLM_BASE_URL", "").strip().rstrip("/")
    llm_api_key = os.getenv("LLM_API_KEY", "none").strip()
    llm_model = os.getenv("LLM_MODEL", "phishguard-lora").strip()
    llm_json_mode = _bool("LLM_JSON_MODE", False)
    llm_max_tokens = int(os.getenv("LLM_MAX_TOKENS", "6000"))
    # LLM_BACKEND=gemini：改用 Google Gemini 的 OpenAI 相容端點（金鑰放 GEMINI_API_KEY，Groq 設定保留不動）
    llm_backend = os.getenv("LLM_BACKEND", "").strip().lower()
    if llm_backend == "gemini":
        llm_base_url = "https://generativelanguage.googleapis.com/v1beta/openai"
        llm_api_key = os.getenv("GEMINI_API_KEY", "").strip() or "none"
        llm_model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip()
    # 主要模型太忙時依序改用的備援模型（逗號分隔）
    llm_fallback_models = [m.strip() for m in os.getenv(
        "LLM_FALLBACK_MODELS", "gemini-3.1-flash-lite" if llm_backend == "gemini" else "").split(",") if m.strip()]

    # Threat intel
    virustotal_api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    enable_rdap = _bool("ENABLE_RDAP", True)

    # Crawler
    enable_live_crawl = _bool("ENABLE_LIVE_CRAWL", True)
    crawl_timeout_ms = int(os.getenv("CRAWL_TIMEOUT_MS", "15000"))

    # Email auth
    enable_dns_auth_check = _bool("ENABLE_DNS_AUTH_CHECK", True)

    # Image
    image_backend = os.getenv("IMAGE_BACKEND", "auto").strip().lower()
    sd_model = os.getenv("SD_MODEL", "stabilityai/sdxl-turbo").strip()
    sd_steps = int(os.getenv("SD_STEPS", "4"))
    sd_device = os.getenv("SD_DEVICE", "auto").strip().lower()
    sd_xl_vae = os.getenv("SD_XL_VAE", "madebyollin/sdxl-vae-fp16-fix").strip()
    sd_candidates = int(os.getenv("SD_CANDIDATES", "4"))      # 一次畫幾張候選，用 CLIP 挑最好的
    clip_model = os.getenv("CLIP_MODEL", "openai/clip-vit-base-patch32").strip()
    # FLUX（4-bit，mflux／MLX）：在獨立的 Python 3.12 環境 .venv-flux 執行
    # klein＝FLUX.2 klein 4B（預設，約 6.5 秒／張）；schnell＝FLUX.1-schnell 12B（16GB 記憶體會 swap，17–48 秒）
    # 換模型比較（反思文件 3-10）：Z-Image Turbo 被評審選為最佳 11/24、畫質最高、亂碼最少 → 預設
    # 其他：klein（最快 6.6 秒）、flux3（FLUX 3 Image Klein）、krea2（16GB 跑不動）、schnell
    flux_variant = os.getenv("FLUX_VARIANT", "zimage").strip().lower()
    flux_python = os.getenv("FLUX_PYTHON", str(BASE_DIR / ".venv-flux" / "bin" / "python")).strip()
    flux_model_path = os.getenv("FLUX_MODEL_PATH", "").strip() or next(
        (str(p) for p in (BASE_DIR / "models" / "hub" / {
            "klein": "models--mflux-community--flux2-klein-4b-mflux-q4",
            "flux3": "models--mflux-community--flux-3-image-klein-mflux-q4",
            "zimage": "models--mflux-community--z-image-turbo-mflux-q4",
            "krea2": "models--mflux-community--krea-2-turbo-mflux-q4",
        }.get(flux_variant, "models--dhairyashil--FLUX.1-schnell-mflux-4bit") / "snapshots").glob("*")), "")
    flux_size = int(os.getenv("FLUX_SIZE", "640"))
    # 各模型建議步數：klein 4、FLUX 3 klein 16、Z-Image Turbo 9、Krea 2 Turbo 8
    flux_steps = int(os.getenv("FLUX_STEPS", str({"flux3": 16, "zimage": 9, "krea2": 8}.get(flux_variant, 4))))
    # klein 每張 6.6 秒 → 畫 2 張用 CLIP 挑；Z-Image 每張約 19 秒 → 畫 1 張（等待時間和以前差不多），品牌字拼錯時 OCR 會再畫一張
    flux_candidates = int(os.getenv("FLUX_CANDIDATES", "2" if flux_variant == "klein" else "1"))
    # V7：另外呼叫一次 LLM，專門為這封信寫圖像企劃（細節→道具→構圖）；false＝沿用報告裡的 scene
    visual_brief = _bool("VISUAL_BRIEF", True)
    # v9＝品牌名＋整段畫面（預設，見反思文件 3-7、3-8）；v7＝不放文字、程式組合道具
    visual_brief_mode = os.getenv("VISUAL_BRIEF_MODE", "v9").strip().lower()
    # V10：用 macOS 內建 Vision 文字辨識檢查插圖裡的字（品牌拼錯、小字亂碼），挑圖時扣分
    ocr_check = _bool("OCR_CHECK", True)

    llm_cache = _bool("LLM_CACHE", True)          # 同一份證據不重複呼叫 LLM（省 Gemini 每日額度）
    # 爬蟲不連內網／本機位址（避免被可疑訊息裡的網址引去打開路由器、內部系統）；本機示範頁例外
    crawl_block_private = _bool("CRAWL_BLOCK_PRIVATE", True)

    # Paths
    static_dir = BASE_DIR / "app" / "static"
    generated_dir = static_dir / "generated"
    data_dir = BASE_DIR / "data"
    samples_dir = BASE_DIR / "samples"
    phishing_pot_dir = data_dir / "phishing_pot"
    history_file = data_dir / "history.jsonl"


settings = Settings()
settings.generated_dir.mkdir(parents=True, exist_ok=True)
settings.data_dir.mkdir(parents=True, exist_ok=True)

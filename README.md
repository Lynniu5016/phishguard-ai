# PhishGuard AI：具備動態圖文雙向解析的資安警示與教育系統

檢查可疑的**電子郵件、簡訊／LINE 訊息、網址**，把生硬的資安數據（SPF/DKIM/DMARC、IP、網域、威脅情報）轉成**一般人看得懂的白話風險報告**，
並依攻擊情境自動生成**視覺警示／教育圖卡**。

開發期間：2026/12/8–12/20（最後更新 2026/12/20）。開發過程與每一版的日期見 [`docs/專案反思與開發紀錄.md`](docs/專案反思與開發紀錄.md)。

| 想做什麼 | 打開這裡 |
|---|---|
| 隨時看成果（不用安裝） | **[GitHub Pages 展示版](https://lynniu5016.github.io/phishguard-ai/)**：預先分析好的 13 封示範信＋5 則簡訊範例，介面與完整版相同，但不能分析新內容 |
| 實際貼訊息分析（不用安裝） | [![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/Lynniu5016/phishguard-ai/blob/main/notebooks/PhishGuard_AI_Colab.ipynb)　按「全部執行」，約 5 分鐘後最後一格會給網頁網址 |
| 在自己電腦跑完整版 | 見下方「快速開始」 |

```
 1. 輸入端            2. 特徵解析與文字生成                      3. 圖像生成與視覺化          4. 輸出呈現
 ┌──────────┐   ┌──────────────────────────────────┐   ┌────────────────────────┐   ┌──────────────┐
 │ .eml 上傳 │   │ SPF / DKIM / DMARC (標頭 + DNS)    │   │ LLM 萃取視覺要素          │   │ FastAPI +     │
 │ 簡訊/LINE │──▶│ Playwright 動態爬取 DOM 特徵        │──▶│ → 優化 Prompt            │──▶│ 網頁介面       │
 │ 可疑網址   │   │ VirusTotal API・RDAP/WHOIS         │   │ → Z-Image／SDXL-Turbo    │   │ 文字報告       │
 │ Phishing- │   │ 規則引擎評分 → LLM 推理白話報告      │   │ → Pillow 合成中文圖卡     │   │ + 視覺圖卡     │
 │ Pot 樣本   │   │ (Gemini／Llama-Factory LoRA)       │   │ (無 GPU 時 SVG 圖卡)      │   │ + 歷史紀錄     │
 └──────────┘   └──────────────────────────────────┘   └────────────────────────┘   └──────────────┘
```

## 快速開始

```bash
git clone https://github.com/Lynniu5016/phishguard-ai.git
cd phishguard-ai
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m playwright install chromium
cp .env.example .env          # 填入 API 金鑰（皆為選填）
uvicorn app.main:app --reload
```

開啟 http://127.0.0.1:8000 ，到「🧪 樣本庫」選一封示範郵件 → 開始分析；或到「簡訊／LINE 訊息」點一個範例（eTag 欠費、解除分期、投資群組…）。
想看 Playwright 的 DOM 解析，在「🔗 檢查網址」輸入 `http://127.0.0.1:8000/demo/fake-login`（本機虛構銀行的訓練頁）。

**不設定任何金鑰也能跑**：LLM 退回規則引擎報告、圖卡退回 SVG，其餘功能完整。

### 給老師／第一次執行的人

需要 Python 3.9 以上。下載專案後照「快速開始」執行即可，**不用任何金鑰**就能看到大部分功能：

| 設定 | 能用的功能 |
|---|---|
| 什麼都不設定 | 規則引擎評分與報告、可疑處標註、仿冒網域、簡訊／LINE 檢查、附件偽裝、SVG 圖卡、批次評估頁 |
| 加上 Gemini 金鑰（免費，到 [Google AI Studio](https://aistudio.google.com/apikey) 申請，填進 `.env` 的 `GEMINI_API_KEY`） | 白話 LLM 報告、為每封信寫的圖像企劃 |
| Apple Silicon Mac，另外安裝下方的「本機圖像模型」 | Z-Image Turbo 畫的插圖圖卡（約 6GB） |
| macOS | 讀取信件圖片裡的 QR Code（用系統內建 Vision，自動安裝） |

注意：
- 為了不重新散布真實釣魚信，**GitHub 上不含 Phishing-Pot 樣本**。「樣本庫」預設只有 13 封示範信；要測真實信請執行 `python scripts/fetch_phishing_pot.py --limit 100`（會從 Phishing-Pot 下載），批次評估也需要先下載。
- 分析紀錄、圖卡、LLM 快取都只存在自己電腦的 `data/`、`app/static/generated/`，不會上傳。
- `pytest -q` 可以跑全部 27 項測試（不需要金鑰）。

## 成果摘要

| 項目 | 結果 |
|---|---|
| 批次評估（100 封 Phishing-Pot 真實釣魚信＋13 封示範信） | 偵測率 **95.4%**、正常信誤報 **0%**（僅 4 封，見限制） |
| LLM 抽樣（Google Gemini `gemini-3.5-flash-lite`，12 封：3 正常＋9 釣魚） | JSON 正確 12/12、與規則引擎一致 12/12、平均 4.4 秒 |
| 圖文品質（Gemini 看圖評分，詳見評估頁） | V10：相符 3.79→4.12、具體 3.29→3.79、亂碼圖 4→0（兩兩盲測 12/24 平手）；V9 對舊版 17/24 勝；圖像企劃改版勝出 9/11；真實釣魚信 13 封風險等級 13/13 合理、報告正確度 4.85/5 |
| 等待時間（Apple M5） | 報告約 8 秒先顯示，圖卡約 30 秒後自動補上；伺服器啟動時先在背景載入圖像模型（約 7 秒） |
| 圖像生成（Z-Image Turbo 4-bit，Apple M5，640px） | 每張約 18.5 秒；四模型比較中被評審選為最佳 11/24（FLUX 3 6、Krea 2 5、FLUX.2 klein 1）；可切回 klein（6.6 秒）；備援 SDXL-Turbo |
| 自動化測試 | `pytest -q`：27 項 |

- **簡訊／LINE 訊息檢查**：直接貼上訊息文字（沒有郵件標頭也可以，貼在「郵件原始碼」也會自動辨識）。抓出網址（包含沒寫 http 的）、電話、LINE ID，
  並偵測台灣常見手法：假投資群組（老師帶單、保證獲利）、ATM／超商代碼「解除分期」、eTag 欠費、郵局包裹地址不全、要你改加 LINE。不會誤報「沒有寄件者驗證」。
- **仿冒網域偵測**：和 70 個常被冒充的官方網域比對（含台灣銀行、政府、電商、物流），抓出拼錯一兩個字（esunbnak）、相似字元（rnicrosoft、paypa1）、
  加字（paypal-secure-login、fetc-net）、換成便宜結尾（ctbcbank.xyz）；寄件網域和信裡連結都會檢查（`app/analyzers/lookalike.py`）。
- **QR Code 釣魚偵測**：讀出信件圖片裡的 QR Code（macOS Vision，本機執行），把藏在圖片裡的網址拿出來一起檢查。
- **附件偽裝偵測**：「合約.pdf.html」這種雙副檔名，以及 HTML 附件裡的假登入表單、密碼欄位、自動轉址、編碼隱藏網址。
- **報告分享與求助**：一鍵複製白話提醒傳給家人、列印／存成 PDF；中高風險時顯示「已經受騙怎麼辦」（165 反詐騙專線、停卡、改密碼、保留證據）。
- **LLM 回應快取**：同一份證據再分析時直接用上次的結果（8 秒→0.7 秒），不浪費 Gemini 每日額度（`LLM_CACHE=false` 可關閉）。
- **安全與隱私**：爬蟲不會被訊息裡的網址引去打開內網或本機位址（`CRAWL_BLOCK_PRIVATE`）；「清除紀錄」一鍵刪除分析紀錄、圖卡與快取；啟動時自動清掉沒被紀錄用到的舊圖。
- **🧾 AI 生成紀錄面板**：每次分析都記錄 LLM 的模型、端點、Token、System／User Prompt、原始輸出，以及 SD 的模型、Seed、步數、Prompt、誘餌物件、4 張候選圖與 CLIP 分數、原圖＋圖卡小圖。
- **每封信專屬的圖卡**：第二次 LLM 呼叫專門寫「圖像企劃」。信裡真的寫出冒充的品牌時（V9），把品牌名用一個大寫字畫在物件或手機螢幕上（不畫商標圖形）；沒有可驗證的品牌時，改用 V7 的多物件構圖（冒充對象、施壓道具、想偷的東西）。FLUX.2 klein 4B 以寫實 3D 渲染畫 2 張、CLIP 逐項檢查後挑一張（`VISUAL_BRIEF_MODE=v7` 可切回舊做法，`VISUAL_BRIEF=false` 可關閉）；沒有 FLUX 時改用 SDXL-Turbo＋固定的「誘餌掛魚鉤」模板。
- **可疑處標註（V10）**：程式直接把信件排成郵件畫面，把驗證失敗的寄件網域、急迫／索取帳密等話術、可疑連結、危險附件標色並編號，下方逐條說明；內容 100% 來自信件、約 0.1 秒，和報告一起先顯示（`app/visual/annotate.py`）。
- **插圖品質把關（V10）**：魚鉤勾走「這封信要你做的事」（登入→金鑰匙、匯款→現金…）；釣魚信不畫鎖頭／盾牌、不畫吊牌與湊數建築、背景依攻擊類型換色；用 macOS 內建 Vision 做 OCR，品牌字拼錯或出現亂碼的候選圖扣分（`OCR_CHECK=false` 可關閉）。
- **📊 批次評估頁**：http://127.0.0.1:8000/evaluation（先執行 `python scripts/evaluate.py`，加 `--llm 12` 可抽樣測 LLM；也會顯示圖文品質盲測、畫風比較與真實信測試結果）。
- **Colab 版**：`notebooks/PhishGuard_AI_Colab.ipynb`（T4 GPU，含網頁介面）。
- **簡報素材**：`docs/專案反思與開發紀錄.md`、`docs/AI協作說明.md`、`docs/簡報大綱與Demo腳本.md`、`docs/figures/`。

## 各元件與設定（`.env`）

| 功能 | 技術 | 設定 |
|---|---|---|
| 樣本採集 | Phishing-Pot | `python scripts/fetch_phishing_pot.py --limit 50 --analyze`（`--watch 3600` 持續增量蒐集） |
| 簡訊／LINE 訊息 | `POST /api/analyze/message`（`text`、`sender`）；貼上的原始碼沒有郵件標頭時自動改用 | — |
| 郵件驗證 | Authentication-Results 標頭解析；缺漏時 pyspf / dkimpy / dnspython 即時驗證 | `ENABLE_DNS_AUTH_CHECK` |
| 網頁特徵 | Playwright（截圖、表單、密碼欄位、外送表單、重新導向、隱藏 iframe…），失敗退回 httpx 靜態解析 | `ENABLE_LIVE_CRAWL`, `CRAWL_TIMEOUT_MS` |
| 威脅情報 | VirusTotal API v3（網址 + 網域）、RDAP（WHOIS port 43 備援）→ 網域年齡 | `VIRUSTOTAL_API_KEY`, `ENABLE_RDAP` |
| 文字生成 | Google Gemini（預設，`LLM_BACKEND=gemini`）、Claude API，或任何 OpenAI 相容端點（Groq / Llama-Factory / vLLM / Ollama） | `LLM_PROVIDER`, `ANTHROPIC_API_KEY`, `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL`, `LLM_JSON_MODE` |
| 圖像生成 | Diffusers + Stable Diffusion（預設 `stabilityai/sdxl-turbo`，4 步出圖；記憶體不足可改 `stabilityai/sd-turbo`）+ Pillow 合成中文字 | `IMAGE_BACKEND`, `SD_MODEL`, `SD_STEPS`, `SD_DEVICE`, `SD_XL_VAE`, `SD_CANDIDATES`, `CLIP_MODEL` |

使用 Google Gemini（目前預設）：在 `.env` 設定 `LLM_BACKEND=gemini`、`GEMINI_API_KEY=...`（https://aistudio.google.com/apikey 申請），模型預設 `gemini-3.5-flash-lite`，太忙時自動改用 `LLM_FALLBACK_MODELS`。

使用 Groq（免費額度、速度快）：`LLM_BACKEND` 留空，在 `.env` 設定
`LLM_BASE_URL=https://api.groq.com/openai/v1`、`LLM_API_KEY=gsk_...`、`LLM_MODEL=openai/gpt-oss-120b`（或 `qwen/qwen3.8-27b`）、`LLM_JSON_MODE=true`，
再執行 `python scripts/check_llm.py` 確認。

啟用 Stable Diffusion（會下載數 GB 的 PyTorch 與模型；Apple Silicon 自動使用 MPS）：

```bash
pip install -r requirements-image.txt
```

## LoRA 微調小模型（Llama-Factory）

讓系統可在本地／離線產出同格式的報告：

```bash
# 1. 蒐集樣本
python scripts/fetch_phishing_pot.py --limit 500
# 2. 產生 SFT 資料集（教師模型：claude 品質較好；rule 不需金鑰）
python scripts/build_finetune_dataset.py --src data/phishing_pot --limit 500 --teacher claude
# 3. 訓練（需另外安裝 LLaMA-Factory 與 GPU）
llamafactory-cli train finetune/qwen2.5_lora_sft.yaml
# 4. 以 OpenAI 相容 API 提供服務
API_PORT=8001 llamafactory-cli api finetune/qwen2.5_lora_api.yaml
# 5. .env：LLM_PROVIDER=openai_compatible  LLM_BASE_URL=http://127.0.0.1:8001/v1
```

## API

| Method | Path | 說明 |
|---|---|---|
| POST | `/api/analyze/email` | multipart：`file`（.eml）或 `raw`（原始碼），`crawl`、`generate_image` |
| POST | `/api/analyze/url` | JSON：`{"url": "...", "crawl": true, "generate_image": true}` |
| POST | `/api/analyze/sample` | form：`name`、`group`（示範 / Phishing-Pot） |
| GET | `/api/samples`, `/api/history`, `/api/result/{id}`, `/api/status` | 樣本、歷史、單筆結果、系統狀態 |

互動式文件：http://127.0.0.1:8000/docs

## 專案結構

```
app/
  analyzers/   email_parser.py  auth_checks.py  url_features.py  dom_crawler.py  threat_intel.py
  reasoning/   risk_scorer.py（規則評分 + 攻擊手法分類） prompts.py（提示詞 + JSON schema） llm_reporter.py
  visual/      prompt_builder.py（誘餌詞彙表＋SD prompt） image_generator.py（SD + 圖卡合成 / SVG 備援）
  pipeline.py  main.py  static/（前端）
scripts/       fetch_phishing_pot.py  build_finetune_dataset.py  make_demo_samples.py  evaluate.py  check_llm.py
notebooks/     PhishGuard_AI_Colab.ipynb
docs/          反思、AI 協作說明、簡報大綱、對照圖（make_figures.py）
finetune/      Llama-Factory LoRA 訓練與推論設定
samples/       虛構品牌的示範郵件（7 種攻擊＋4 種正常信）
tests/         pytest
```

## 安全注意事項

- **動態爬蟲會實際連線到可疑網址**：只截圖與讀取 DOM、禁止下載、不送出表單，但仍建議在隔離 VM／容器中執行，
  或設 `ENABLE_LIVE_CRAWL=false`。
- Phishing-Pot 樣本是**真實惡意郵件**，請勿用一般郵件軟體開啟其中的附件與連結。
- 送往 Claude / VirusTotal 的資料包含郵件內容與網址，處理機敏郵件前請評估資料外送政策；
  需要完全離線時請改用本地 LoRA 模型並關閉 VirusTotal。

## 測試

```bash
pytest -q
```

### 本機圖像模型 Z-Image Turbo（Apple Silicon，選用）

```bash
.venv/bin/pip install uv
UV_PYTHON_INSTALL_DIR=$PWD/.python .venv/bin/uv python install 3.12
UV_PYTHON_INSTALL_DIR=$PWD/.python .venv/bin/uv venv --python 3.12 .venv-flux
VIRTUAL_ENV=$PWD/.venv-flux .venv/bin/uv pip install mflux
HF_HOME=$PWD/models .venv-flux/bin/python -c "from huggingface_hub import snapshot_download; snapshot_download('mflux-community/z-image-turbo-mflux-q4')"
```
裝好後 `IMAGE_BACKEND=auto` 會自動改用它（約 5.9GB）；可用 `FLUX_SIZE`、`FLUX_CANDIDATES` 調整。
想要更快可改下載 `mflux-community/flux2-klein-4b-mflux-q4`（約 4.6GB）並設 `FLUX_VARIANT=klein`；`FLUX_VARIANT=flux3` 則對應 `mflux-community/flux-3-image-klein-mflux-q4`。`FLUX_VARIANT=schnell` 可改用 FLUX.1-schnell，但要另外下載 `dhairyashil/FLUX.1-schnell-mflux-4bit`（約 9GB）。

## 更新 GitHub Pages 展示版

```bash
python scripts/build_static_demo.py          # 重新分析示範信與簡訊範例，產生 build/site
```

再把 `build/site` 的內容推到 `gh-pages` 分支（GitHub 設定 → Pages → 來源選 `gh-pages`）。展示版用 `app/static/demo-shim.js` 把 API 請求改成讀取預先算好的 JSON，不需要伺服器。

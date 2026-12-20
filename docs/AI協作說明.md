# AI 協作說明（對應作業「註二」）

> 作業規定：有請生成式 AI 幫忙的地方要特別說明，**加上理解後的說明**，並附上 **Prompt 與生成結果的截圖**，否則視為抄襲。
> 這個專案的程式碼是在 **Claude Code**（Anthropic 的 AI 程式開發工具）裡，由我下指令、AI 撰寫與修改完成的。
> 開發期間：2026/12/8–12/20（實際有開發的日子：12/8、12/15、12/16、12/17、12/19、12/20）。
> 下表列出每一次的指令、AI 做了什麼，以及我需要能說明的重點。
> **「我的理解」欄請用自己的話填寫**，這部分不能交給 AI 代寫。

---

## 一、本專案用到的兩種 AI

| 類型 | 工具 | 用途 | 在簡報中的位置 |
|---|---|---|---|
| **開發輔助**（寫程式） | Claude Code（Claude Opus／Sonnet） | 依我的規格撰寫、除錯、測試整個系統 | 本文件＋對話截圖 |
| **系統內的生成模型**（產品功能） | Google Gemini `gemini-3.5-flash-lite`（先前用 Groq `openai/gpt-oss-120b`）、FLUX.2 klein 4B（備援：Stable Diffusion `sdxl-turbo`） | 產生白話報告、警示圖卡 | 「使用的模型」與「成果」頁＋網頁「🧾 AI 生成紀錄」面板截圖 |

---

## 二、與 Claude Code 的協作紀錄

截圖方式：在 Claude 桌面 App 的這個對話往上捲，**每一列截一張「我的指令＋AI 的回覆／結果」**。

| # | 日期 | 我的指令（Prompt） | AI 做了什麼 | 相關檔案 | 我的理解（自己寫） |
|---|---|---|---|---|---|
| 1 | 12/8 | 貼上專案企劃（四階段流程、技術清單、資訊圖）＋「請你依照內容進行實作」 | 建立整個專案：郵件解析、SPF/DKIM/DMARC、Playwright、VirusTotal、RDAP、規則引擎、LLM 報告、SD 圖卡、FastAPI 網頁、Phishing-Pot 蒐集、LoRA 設定、測試 | 全部 | |
| 2 | 12/8 | 「講中文」 | 之後改用中文回覆 | — | |
| 3 | 12/8 | 「可以安裝在那個資料夾就好嗎」 | 把 PyTorch、Diffusers 裝在專案的 `.venv`，模型下載到專案的 `models/`，不寫到家目錄 | `app/config.py`（`HF_HOME`） | |
| 4 | 12/8 | 「幫我設定 Claude API 金鑰」「.env在哪」「這個金鑰是要幹嘛」 | 說明金鑰用途與費用，新增 LLM 檢查腳本 | `scripts/check_llm.py`、`.env` | |
| 5 | 12/8 | 「可以用groq api 嗎」 | 改接 Groq 的 OpenAI 相容 API、JSON 模式、錯誤訊息 | `app/reasoning/llm_reporter.py` | |
| 6 | 12/8 | 「已填好，幫我驗證」 | 發現原定模型下架（404），查詢可用模型並比較 qwen 與 gpt-oss，選 gpt-oss-120b；修正 SD prompt 超過 77 token | `.env`、`app/visual/prompt_builder.py` | |
| 7 | 12/8 | 「圖畫品質感覺很糟糕」 | 分析原因（模型太小、畫螢幕和文字），改成單一物件 3D 圖示風格、換 SDXL-Turbo、重做圖卡排版 | `prompt_builder.py`、`image_generator.py` | |
| 8 | 12/8 | 「刪掉 sd-turbo」 | 刪除不再使用的模型（4.8GB） | `models/` | |
| 9 | 12/15 | 貼上作業規定＋「根據規定優化專案」 | 新增 AI 生成紀錄面板、7 個測試情境、批次評估與評估頁、修正 SafeLinks 等規則、Colab 筆記本、本文件與反思文件 | `scripts/evaluate.py`、`app/static/evaluation.html`、`notebooks/`、`docs/` | |
| 10 | 12/15 | 「先看專案有哪裡可以優化的並進行優化，尤其是圖片的部分，之前的品質很糟糕，圖和內容也對不上」 | 把最近 12 張圖排成網格檢查，發現 LLM 自由描述會讓不同攻擊都畫成寶箱；做 4 輪 SD 實驗比較構圖與物件；改成「誘餌掛在魚鉤上」＋誘餌詞彙表＋攻擊類型白名單；加入 4 張候選＋CLIP 自動挑圖；面板顯示候選圖與分數 | `prompt_builder.py`、`image_generator.py`、`prompts.py`、`app.js` | |
| 11 | 12/15 | 「繼續看有什麼地方可以優化／圖還是很爛，有什麼更好的模型嗎？還是要換不同的 AI 畫」＋回答「我的爛是圖對不太上郵件內容、畫面太單調、物件畫得變形」 | 先用 SDXL-Turbo 試畫針對每封信的場景，確認是模型極限；在專案內另建 Python 3.12 環境安裝 mflux 與 FLUX.1-schnell 4-bit；LLM 改寫每封信的場景；加入場景文字清理、MLX 記憶體限制、FLUX 常駐子程序 | `flux_worker.py`、`image_generator.py`、`prompt_builder.py`、`prompts.py`、`config.py` | |
| 11（續） | 12/15 | （同一個請求的後續調整） | 實測 FLUX.1-schnell 在 16GB Mac 上每張 40–50 秒；下載 FLUX.2 klein 4B 比較（6.5 秒）；klein 拼字差 → 改為畫面不放文字、用視覺比喻；加入 VAE 分塊解碼、2 張候選＋CLIP | `flux_worker.py`、`prompts.py`、`prompt_builder.py`、`config.py` | |
| 12 | 12/16 | 「可以換成接 gemini 的 api 嗎」（之後自己把金鑰填進 .env） | 新增 `LLM_BACKEND=gemini` 切換（保留 Groq 設定）；查可用模型並比較 4 個 Gemini 模型，選 gemini-3.5-flash-lite；改用 JSON Schema 模式、壞 JSON 自動重試、503 自動切換備援模型；更新 Colab 筆記本 | `config.py`、`llm_reporter.py`、`.env`、`notebooks/` | |
| 13 | 12/16 | 「視覺比喻太籠統了，也不夠精準…沒有為每一張圖做精準客製化」「程式清理描述這裡有什麼地方能優化」「現在的畫圖依據有很大的缺點，請進行優化，感覺圖都對不上信」 | 分析原因（LLM 抄範例、清理時整段丟掉）；新增第二次 LLM 呼叫的圖像企劃（細節→道具→構圖）、逐欄位替換規則、CLIP 逐項檢查、網頁顯示企劃內容；跑 11 封信比較改版前後 | `app/visual/visual_brief.py`、`prompt_builder.py`、`image_generator.py`、`pipeline.py`、`app.js` | |
| 14 | 12/16 | 「你有用到我之前給你的 github 當釣魚郵件的範例嗎」「跑真實信測試」 | 說明 Phishing-Pot 只用在規則引擎評估；挑 13 封多語言真實信跑完整流程並讓 Gemini 評分；修正構圖空洞的 bug、減少重複畫信用卡；整理成表格與圖 | `visual_brief.py`、`tests/`、`docs/figures/fig_real_phishing_pot.png` | |
| 15 | 12/16 | 「圖不要指定在黏土風的話能做得更好嗎」 | 同描述同 seed 比較 4 種畫風並盲測（寫實 3D 渲染與產品攝影較佳）；使用者說「由你決定」後改成寫實 3D 渲染並重跑 11 封確認 | `docs/figures/fig_v8_style_compare.png` | |
| 16 | 12/16 | 「檢查還有哪裡可以優化」「做 1–6 項」 | AI 檢查後列出 9 項並排序；我選做前 6 項：報告先顯示、圖卡背景生成；啟動時預載模型；標題寫出冒充對象；評估頁加入圖文品質測試；隱私提醒；用 Gemini 重跑 LLM 抽樣並修正連線錯誤重試 | `fig` 無（見評估頁截圖） | |
| 17 | 12/16 | 「開發紀錄你有寫到我有換模型嗎」「補上並修正」 | 對照對話紀錄整理換模型時間軸（文字、圖像各一張表，標出誰決定），修正 schnell「已刪除」與舊耗時 | `docs/專案反思與開發紀錄.md` 第 2 節 | |
| 18 | 12/17 | 「還是對畫圖不滿意的話，最決定性的原因會是畫圖前 AI 寫的 prompt 嗎」「好，你也可以解開規則限制」「改良後套用」「你再測一次圖跟郵件有沒有符合」 | 設計拆解實驗（prompt／模型照畫／盲測三段評分），發現瓶頸是規則；做 V9（品牌名＋只在假網站型畫螢幕），24 封重測三輪，第 2 輪退步後改成有品牌才用 V9、否則用 V7 | `fig_v9_relax_rules.png`、`fig_v9_three_way.png`、`fig_v9_full_retest.png` | |
| 19 | 12/17 | 「如果是你會認為這些圖有什麼問題」「全部都改」 | AI 把 24 張圖排在一起看，列出 8 個問題（鎖頭像「安全」、全紅底、沒畫出騙術、湊數建築、空白吊牌、亂碼、合法信都一樣、評審是同一個 AI）；全部修改：新規則與程式清理、騙術動作欄位、OCR 挑圖、信件縮圖＋可疑處圈選（做了真人盲測頁，後來依我的決定拿掉）；途中發現 Gemini 每日額度用完會白等 40 秒並修正 | `docs/figures/fig_v10_retest.png`、網頁「可疑處標註」截圖 | |
| 20 | 12/17 | 「那有比現在更好的畫圖模型嗎」「下載」「你認為哪個模型畫的比較好就換哪個」 | AI 查到 3 個候選模型，經我同意下載；用同 prompt、同 seed 畫 24 封，再請 Gemini 隨機順序評分並用 OCR 數亂碼。Z-Image Turbo 最佳 11/24，換成預設、改為每次畫 1 張；Krea 2 有 8 張全黑、不適用 | `docs/figures/fig_model_compare.png` | |
| 21 | 12/17 | 「先看專案還有哪裡可以優化…圖畫讓這個功能只能變附有的，所以要增加主要功能和其他功能的實用度和完整性」 | AI 盤點缺口後新增：簡訊／LINE 訊息檢查（台灣常見手法：假投資、解除分期、eTag、包裹）、仿冒網域偵測、QR Code 釣魚、附件偽裝、一鍵分享給家人／列印、165 求助步驟；新增 2 封示範信與 5 項測試，舊評估結果沒有變差 | 網頁「簡訊／LINE 訊息」分頁截圖、`12_qr_code_mfa` 分析結果截圖 | |
| 22 | 12/17 | 「再看一下有哪裡需要優化」 | AI 檢查後修正：LLM 回應快取（同一則訊息 8.4→0.7 秒、省額度）、爬蟲不打開內網位址、啟動時清理舊圖、新增「清除紀錄」、手機版分頁改成可滑動、首頁文案改成涵蓋簡訊；新增 3 項測試 | 手機版畫面截圖、分析紀錄的「清除紀錄」按鈕 | |
| 23 | 12/19 | 「為什麼可疑處標註這麼大，大到看不到」 | 查出原始 JSON 的超長一行把版面撐到 20,000px；鎖住欄寬，標註圖移到報告上方 | `style.css`、`index.html` | |
| 24 | 12/19 | 「你認為現在這個版本是能交付的嗎」「那先推上GitHub」 | 交付前檢查（補上漏列的 Pillow）；掃描金鑰與個資、改寫 `.gitignore`、移除本機路徑；建立 repo 並推上 GitHub | `requirements.txt`、`.gitignore`、`README.md` | |
| 25 | 12/19 | 「我想像以前一樣可以直接用 github … 讓網頁可以隨時開」「那如果用 colab 可以嗎」「兩個都做」 | 說明 GitHub Pages 不能跑 Python 伺服器；做預先分析的靜態展示版（GitHub Pages）；更新 Colab notebook，修正金鑰讀取 bug | `build_static_demo.py`、`demo-shim.js`、`notebooks/` | |
| 26 | 12/19 | 「你有寫因為畫圖模組調教了很久結果還是不盡人意…」 | 在反思文件補上轉向的原因、取捨，以及「畫圖留待日後研究」 | `docs/專案反思與開發紀錄.md` | |
| 27 | 12/19 | 「幫我跑一次」 | 在 Colab（T4 GPU）從頭跑完 notebook，並用網頁分析一則新簡訊確認可用 | `notebooks/PhishGuard_AI_Colab.ipynb` | |
| 28 | 12/20 | 「幫我做 PDF 初稿」「所有有寫到日期的文件…都記得要更新日期」 | 依對話紀錄整理真實時間軸，製作 PDF 初稿；截圖時發現並修正耗時顯示 bug；所有文件補上日期 | `docs/report/`、`pipeline.py`、`app.js` | |

---

## 三、我做的決策（不是 AI 決定的）

> 請確認並補充。這些是可以在簡報中強調「自己的想法」的地方。

- 專案題目、四階段流程、技術選型（企劃書是我寫的）。
- 要求所有東西裝在專案資料夾內。
- 選擇免費的 Groq，之後再改成 Gemini，而不是付費的 Claude API。
- 判斷第一版圖片品質不夠好，要求改善。
- ＿＿＿＿＿＿＿＿（例如：Demo 要用哪幾封信、簡報的敘事方式…）

---

## 四、理解後的說明：各模組白話導讀

> 以下是幫助你理解程式的導讀，**請讀懂後用自己的話寫進簡報**，口試或 Demo 時可能會被問到。

1. **郵件解析**（`app/analyzers/email_parser.py`）：把 .eml 拆成寄件人、回覆地址、內文、連結、附件；找出「連結文字寫 A、實際連到 B」；拆開 Outlook SafeLinks 取得真正網址；比對中英德法文的詐騙關鍵字。
2. **寄件驗證**（`auth_checks.py`）：SPF＝寄件伺服器是否被授權、DKIM＝信件數位簽章、DMARC＝寄件人網域是否被冒用。優先讀收件伺服器的驗證結果，沒有才自己查 DNS。
3. **規則引擎**（`app/reasoning/risk_scorer.py`）：每條可疑跡象依嚴重度加分（高 18、中 9、低 4），60 分以上高風險、30 分以上中風險；再依關鍵字判斷攻擊類型。
4. **LLM 報告**（`llm_reporter.py`、`prompts.py`）：把整理好的證據＋System Prompt 送給 Gemini（太忙時自動改用備援模型），要求依 JSON 格式輸出白話報告與畫面描述；失敗時退回規則模板。
5. **圖像生成**（`app/visual/`）：Gemini 先為這則訊息寫「圖像企劃」（`visual_brief.py`）；信裡寫出冒充的品牌時，把品牌名畫在物件上（V9）→ 程式清理 prompt（釣魚信補上魚鉤）→ **Z-Image Turbo**（4-bit）在 Apple GPU 上畫 1 張 640px 圖（每張約 18.5 秒）→ Pillow 疊上中文警語合成圖卡。沒有 Apple 晶片時（例如 Colab）改用 SDXL-Turbo（畫 4 張用 CLIP 挑）。2026/12/17 起這是附屬功能。
5-1. **可疑處標註**（`annotate.py`）：程式直接把訊息排成畫面，把驗證失敗的網域、話術、可疑連結、危險附件標色編號，內容 100% 來自原文，不經 AI 繪圖。
5-2. **簡訊／LINE 與其他檢查**（`pipeline.py`、`lookalike.py`、`ocr.py`）：自動辨識貼上的是郵件還是簡訊；比對 70 個常被冒充的官方網域找仿冒；讀取圖片裡的 QR Code；偵測偽裝副檔名的附件。
6. **評估**（`scripts/evaluate.py`）：100 封 Phishing-Pot 真實釣魚信＋13 封示範信，計算偵測率、誤報率，列出漏判。

---

## 五、要附的截圖清單

- [ ] Claude Code 對話：上表每一列各一張（指令＋結果）
- [ ] 網頁「🧾 AI 生成紀錄」：文字生成（模型、Token、System Prompt、原始輸出）
- [ ] 網頁「🧾 AI 生成紀錄」：圖像生成（模型、Seed、Prompt、SD 原圖小圖＋最終圖卡）← 作業「特別注意」要求的「操作介面中的小圖畫面」
- [ ] 生成的原圖：`app/static/generated/sd_*.png`（點面板裡的小圖可開原圖）
- [ ] Colab 執行畫面（文字報告與圖卡輸出）

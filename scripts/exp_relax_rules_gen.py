"""實驗：A＝現行規則（visual brief＋清理＋程式組 prompt），B＝解開限制（品牌名可當短字、可畫螢幕／手、LLM 直接寫整段畫面）。
同一封信、同 2 個 seed，各畫 2 張，不經 CLIP 挑選，只比較 prompt 的差異。"""
import asyncio, json, os, re, sys
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent.parent))
os.environ["ENABLE_LIVE_CRAWL"] = "false"
from app.pipeline import analyze
from app.visual.visual_brief import generate_brief, build_brief_input
from app.visual.prompt_builder import build_image_prompt, FLUX_STYLE
from app.visual.image_generator import _flux_generate
from app.reasoning import llm_reporter as L

OUT = str(__import__("pathlib").Path(__file__).resolve().parent.parent / "data" / "relax")   # 實驗輸出（不上傳）
ROOT = str(__import__("pathlib").Path(__file__).resolve().parent.parent)
FILES = ["data/phishing_pot/sample-12767.eml", "data/phishing_pot/sample-12793.eml", "data/phishing_pot/sample-12839.eml",
         "data/phishing_pot/sample-12766.eml", "data/phishing_pot/sample-12823.eml", "data/phishing_pot/sample-12838.eml",
         "samples/01_bank_login_phish.eml", "samples/07_ceo_wire_transfer.eml"]
SEEDS = [1234, 98765]

RELAXED_SYSTEM = """你是警示插圖的美術企劃。你會收到一封郵件的內容與資安分析結果，
要為「這一封信」設計一張寫實 3D 渲染風格的插圖，讓看過這封信的人一眼就認出：「就是那封信！」

步驟：
1. email_details：從信件內容抄出 3–4 個「只有這封信才有」的具體細節（中文）：冒充的單位、承諾的東西、威脅的後果、要求你做的事。
2. brand_text：信件冒充的品牌或單位的名稱，用英文大寫、1 個字、最多 10 個字母（例：FIDELITY、LEDGER、VIVO、BANK）。
   沒有明確品牌就寫最能代表的單字（例：TAX、DELIVERY）；正常信寫真正的寄件單位。
3. scene_en：直接寫出整段英文畫面描述（35–60 字），規則：
   - 主角是這封信的誘餌或威脅本身；可以畫手機或電腦螢幕上的簡化 App 畫面（用品牌代表色、一個大按鈕或警告圖示），
     可以畫一隻手、或沒有臉的連帽人影（代表詐騙者）。
   - 品牌名稱只能出現一次：把 brand_text 用雙引號寫在一個平面上（例如招牌、卡片、包裹貼紙或螢幕標題）："FIDELITY"。
     除此之外不要有其他文字、數字或網址。不要畫真實商標圖形，只用品牌代表色和名稱。
   - 釣魚信要有銀色魚鉤，表現「誘騙」或「偷走」：魚鉤掛著誘餌、或魚鉤從畫面中勾走帳密／錢／卡片等攻擊者想要的東西。
     正常的信不要魚鉤，改放綠色盾牌和打勾。
   - 最多 5 個主要物件，畫面要能一眼看懂；寫出顏色、材質、狀態與相對位置。
4. story_zh：用一句中文說明這張圖在講什麼故事。
只輸出指定的 JSON。"""

RELAXED_SCHEMA = {
    "type": "object",
    "properties": {
        "email_details": {"type": "array", "items": {"type": "string"}},
        "brand_text": {"type": "string"},
        "scene_en": {"type": "string"},
        "story_zh": {"type": "string"},
    },
    "required": ["email_details", "brand_text", "scene_en", "story_zh"],
    "additionalProperties": False,
}
RELAXED_STYLE = "clean modern 3d render, realistic materials, soft global illumination, plain background"


def light_clean(s):
    s = re.sub(r"https?://\S+|www\.\S+", "", s)
    s = re.sub(r"\$?\d[\d,.]*", "", s)
    return " ".join(s.split())


async def main():
    rows = []
    for f in FILES:
        raw = open(f"{ROOT}/{f}", "rb").read()
        ev = await analyze(raw_email=raw, crawl_enabled=False, generate_image=False, save=False)
        rep = ev["report"]
        brief, _ = await generate_brief(ev, rep)
        pa = build_image_prompt(rep, "flux", brief)
        bg = pa["prompt"].split(FLUX_STYLE + ", ", 1)[1]
        data, _, _ = await L._call_openai_compatible(build_brief_input(ev, rep), RELAXED_SYSTEM, RELAXED_SCHEMA, "visual_brief_relaxed",
                                                    "\n\n只輸出 JSON：email_details, brand_text, scene_en, story_zh。", temperature=0.6)
        pb = f"{light_clean(data['scene_en'])}, {RELAXED_STYLE}, {bg}"
        tag = os.path.basename(f).replace(".eml", "")
        ra = _flux_generate(pa["prompt"], SEEDS, f"{OUT}/{tag}_A")
        rb = _flux_generate(pb, SEEDS, f"{OUT}/{tag}_B")
        row = {"file": tag, "path": f, "headline": rep["headline"], "summary": rep["summary"],
               "A": {"prompt": pa["prompt"], "story": (pa.get("brief") or {}).get("story_zh"),
                     "raw": (pa.get("brief") or {}).get("raw"), "images": ra.get("files")},
               "B": {"prompt": pb, "story": data["story_zh"], "brand": data["brand_text"], "images": rb.get("files")}}
        rows.append(row)
        print(json.dumps({k: row[k] for k in ("file", "headline")}, ensure_ascii=False), "\n A:", pa["prompt"][:200], "\n B:", pb[:200], flush=True)
        json.dump(rows, open(f"{OUT}/gen.json", "w"), ensure_ascii=False, indent=1)

asyncio.run(main())

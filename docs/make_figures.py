"""產生簡報用的對照圖（docs/figures/）。用法：python docs/make_figures.py"""
import json
import glob
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
GEN = ROOT / "app" / "static" / "generated"
OUT = ROOT / "docs" / "figures"
OUT.mkdir(parents=True, exist_ok=True)
import sys
sys.path.insert(0, str(ROOT))
from app.visual.image_generator import _font as f  # noqa: E402  與圖卡相同的中文字型搜尋邏輯

PROMPTS = {}
for p in glob.glob(str(ROOT / "data" / "results" / "*.json")):
    v = json.load(open(p)).get("visual") or {}
    if v.get("image_url"):
        PROMPTS[Path(v["image_url"]).stem.replace("sd_", "")] = v.get("prompt", "")


def wrap(d, text, font, width, max_lines=3):
    """依像素寬度換行，超過行數就在最後一行加「…」。"""
    text = text.split(", 3d render")[0].split(", dramatic")[0]  # 只顯示主體描述，風格詞每張都一樣
    lines, cur = [], ""
    for w in text.split(" "):
        t = (cur + " " + w).strip()
        if d.textlength(t, font=font) > width and cur:
            lines.append(cur); cur = w
        else:
            cur = t
    lines.append(cur)
    if len(lines) > max_lines:
        last = lines[max_lines - 1]
        while d.textlength(last + "…", font=font) > width:
            last = last[:-1]
        lines = lines[:max_lines - 1] + [last + "…"]
    return lines


def evolution():
    rows = [
        ("V1｜sd-turbo＋LLM 寫的「場景描述」", "畫面雜亂、螢幕上滿是看不懂的假文字",
         ["502f5fbeea1e", "be89da79c9a9", "fcb5955cfa8f", "b6e08c3afde1"]),
        ("V2｜SDXL-Turbo＋單一物件 3D 圖示", "畫質大幅提升，但 LLM 照抄範例：銀行信也畫成禮物盒",
         ["c7b8e73109a2", "f6f9be14ff87"]),
        ("V3｜SDXL-Turbo＋攻擊類型→物件對應表", "銀行→金庫、中獎→獎盃、物流→包裹、正常信→盾牌信封",
         ["365f0e5f5642", "caf9b0ef23c5", "068ad4745aec", "4a76d061b578"]),
    ]
    S, cap_h, head_h, pad = 300, 70, 70, 20
    W = pad + 4 * (S + pad)
    H = sum(head_h + S + cap_h + pad for _ in rows) + pad
    im = Image.new("RGB", (W, H), "white"); d = ImageDraw.Draw(im)
    y = pad
    for title, note, ids in rows:
        d.text((pad, y), title, font=f(26), fill=(15, 23, 42))
        d.text((pad, y + 36), note, font=f(18), fill=(100, 116, 139))
        y += head_h
        for i, uid in enumerate(ids):
            x = pad + i * (S + pad)
            im.paste(Image.open(GEN / f"sd_{uid}.png").convert("RGB").resize((S, S)), (x, y))
            for k, line in enumerate(wrap(d, PROMPTS.get(uid, ""), f(13), S)):
                d.text((x, y + S + 6 + k * 18), line, font=f(13), fill=(71, 85, 105))
        y += S + cap_h + pad
    im.save(OUT / "fig_prompt_evolution.png")


def layout():
    a = Image.open(GEN / "card_a05bbe21ec28.png").convert("RGB")
    b = Image.open(GEN / "card_606bbdceddff.png").convert("RGB")
    h = 900
    a = a.resize((int(a.width * h / a.height), h)); b = b.resize((int(b.width * h / b.height), h))
    im = Image.new("RGB", (a.width + b.width + 60, h + 70), "white"); d = ImageDraw.Draw(im)
    d.text((20, 18), "修正前：標題被切掉、圖片左右黑邊", font=f(24), fill=(220, 38, 38))
    d.text((a.width + 40, 18), "修正後：標題自動縮字／換行、圖片填滿", font=f(24), fill=(22, 163, 74))
    im.paste(a, (20, 60)); im.paste(b, (a.width + 40, 60))
    im.save(OUT / "fig_card_layout.png")


evolution(); layout()
print("→", OUT)

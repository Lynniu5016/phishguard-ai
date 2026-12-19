"""警示圖卡生成。

- diffusers：Stable Diffusion（預設 sdxl-turbo，4 步即可出圖），再用 Pillow 疊上中文警示文字合成圖卡 PNG。
- svg：無 GPU / 未安裝 diffusers 時的向量圖卡備援（瀏覽器直接渲染，含中文字）。
"""
from __future__ import annotations

import re

import html
import logging
import threading
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.config import settings

log = logging.getLogger("phishguard.image")

_pipe = None
_pipe_lock = threading.Lock()
_pipe_error: Optional[str] = None

SCENE_EMOJI = {
    "bank_login": ("🏦", "💳"), "credential_phish": ("💻", "🔑"), "prize_scam": ("🎁", "🎉"),
    "delivery_scam": ("📦", "🚚"), "invoice_fraud": ("🧾", "💸"), "crypto_scam": ("🪙", "👛"), "investment_scam": ("📈", "💸"),
    "malware_attachment": ("📎", "🦠"), "account_suspension": ("⏰", "🔒"), "generic": ("✉️", "🎣"),
    "benign": ("✉️", "🛡️"),
}

FONT_CANDIDATES = [
    "/System/Library/Fonts/PingFang.ttc",
    "/System/Library/Fonts/STHeiti Medium.ttc",
    "/System/Library/Fonts/Hiragino Sans GB.ttc",
    "/Library/Fonts/Arial Unicode.ttf",
    "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc",
    "/usr/share/fonts/noto-cjk/NotoSansCJK-Bold.ttc",
    "C:/Windows/Fonts/msjhbd.ttc",
]


def _device() -> str:
    import torch

    if settings.sd_device != "auto":
        return settings.sd_device
    if torch.cuda.is_available():
        return "cuda"
    if getattr(torch.backends, "mps", None) and torch.backends.mps.is_available():
        return "mps"
    return "cpu"


def _load_pipe():
    global _pipe, _pipe_error
    if _pipe is not None or _pipe_error:
        return _pipe
    with _pipe_lock:
        if _pipe is not None or _pipe_error:
            return _pipe
        try:
            import torch
            from diffusers import AutoPipelineForText2Image

            dev = _device()
            is_xl = "xl" in settings.sd_model.lower()
            kwargs: Dict[str, Any] = {}
            if is_xl and dev in ("cuda", "mps"):
                # SDXL 用半精度省一半記憶體；原生 VAE 在 fp16 會輸出全黑，改用修正版 VAE
                from diffusers import AutoencoderKL

                dtype = torch.float16
                kwargs["variant"] = "fp16"
                try:
                    kwargs["vae"] = AutoencoderKL.from_pretrained(settings.sd_xl_vae, torch_dtype=dtype)
                except Exception as e:  # noqa: BLE001
                    log.warning("無法載入 %s，改用原生 VAE：%s", settings.sd_xl_vae, e)
            else:
                dtype = torch.float16 if dev == "cuda" else torch.float32
            log.info("載入 Stable Diffusion 模型 %s 於 %s ...", settings.sd_model, dev)
            pipe = AutoPipelineForText2Image.from_pretrained(settings.sd_model, torch_dtype=dtype, **kwargs)
            pipe = pipe.to(dev)
            pipe.set_progress_bar_config(disable=True)
            _pipe = pipe
        except Exception as e:  # noqa: BLE001
            _pipe_error = f"{type(e).__name__}: {str(e)[:200]}"
            log.warning("Stable Diffusion 無法使用，改用 SVG 圖卡：%s", _pipe_error)
    return _pipe


_clip = None
_clip_error: Optional[str] = None
TEXT_PENALTY = "an image containing text, letters, words and writing"


_clip_lock = threading.Lock()


def _get_clip():
    global _clip, _clip_error
    with _clip_lock:
        if _clip is None and not _clip_error:
            try:
                from transformers import CLIPModel, CLIPProcessor

                _clip = (CLIPModel.from_pretrained(settings.clip_model).eval(), CLIPProcessor.from_pretrained(settings.clip_model))
            except Exception as e:  # noqa: BLE001
                _clip_error = f"{type(e).__name__}: {str(e)[:120]}"
    return _clip


CLIP_BASELINE = "a 3d render of a random object on a plain background"


def _clip_scores(images, targets: List[str], penalize_text: bool = True, weights: Optional[List[float]] = None):
    """逐項檢查每張圖有沒有畫出該有的元素。

    每個元素的分數＝CLIP(圖, 元素) − CLIP(圖, 中性基準句)，>0 表示畫面裡看得到它；
    總分＝各元素加權相加 − 畫出文字的程度。比起把整段長描述丟給 CLIP（超過 77 token 會被截掉），
    逐項檢查能挑出「元素最齊全」的那張。回傳 (總分, 每張圖每個元素的分數, 錯誤)。
    """
    global _clip, _clip_error
    if len(images) < 2:
        return [], [], "只有一張圖"
    try:
        import torch

        if _get_clip() is None:
            return [], [], _clip_error
        model, proc = _clip
        texts = list(targets) + [CLIP_BASELINE, TEXT_PENALTY]
        with torch.no_grad():
            inp = proc(text=texts, images=images, return_tensors="pt", padding=True, truncation=True)
            out = model(**inp)
            img = out.image_embeds / out.image_embeds.norm(dim=-1, keepdim=True)
            txt = out.text_embeds / out.text_embeds.norm(dim=-1, keepdim=True)
            sim = (img @ txt.T).tolist()
        w = weights or ([1.0] + [0.5] * (len(targets) - 1))
        pen = 0.7 if penalize_text else 0.0
        per, total = [], []
        for row in sim:
            base, txt_sim = row[-2], row[-1]
            margins = [row[j] - base for j in range(len(targets))]
            per.append([round(m, 4) for m in margins])
            total.append(sum(wj * m for wj, m in zip(w, margins)) - pen * (txt_sim - base))
        return total, per, None
    except Exception as e:  # noqa: BLE001
        _clip_error = f"{type(e).__name__}: {str(e)[:120]}"
        log.warning("CLIP 自動挑圖無法使用：%s", _clip_error)
        return [], [], _clip_error


def diffusers_available() -> bool:
    try:
        import diffusers  # noqa: F401
        import torch  # noqa: F401

        return True
    except Exception:  # noqa: BLE001
        return False


def _font(size: int):
    from PIL import ImageFont

    for p in FONT_CANDIDATES:
        if Path(p).exists():
            try:
                return ImageFont.truetype(p, size)
            except Exception:  # noqa: BLE001
                continue
    return None


NO_LINE_START = set("，。、！？；：」』）》〉,.!?;:)")


def _wrap(draw, text: str, font, width: int) -> List[str]:
    """中文逐字換行；英文單字與數字（如 DMARC、Reply-To）不拆開；標點不放行首。"""
    lines, cur = [], ""
    for tok in re.findall(r"[A-Za-z0-9][A-Za-z0-9._/-]*|.", text):
        # 允許標點稍微超出寬度（避頭點）
        if cur and draw.textlength(cur + tok, font=font) > width and tok not in NO_LINE_START:
            lines.append(cur.rstrip())
            cur = tok.lstrip()
        else:
            cur += tok
    if cur:
        lines.append(cur)
    return lines


def _clamp(draw, text: str, font, width: int, n: int) -> List[str]:
    """換行後最多 n 行；超出時最後一行結尾改成「…」，不要直接把字切掉。"""
    lines = _wrap(draw, text, font, width)
    if len(lines) <= n:
        return lines
    last = lines[n - 1].rstrip("，、,；; ")
    while last and draw.textlength(last + "…", font=font) > width:
        last = last[:-1]
    return lines[: n - 1] + [last.rstrip("，、,；; ") + "…"]


def _fit_font(draw, text: str, width: int, sizes=(44, 40, 36, 32)):
    """挑能放進一行的最大字級；都放不下就用最小字級（之後換行）。"""
    for size in sizes:
        f = _font(size)
        if draw.textlength(text, font=f) <= width:
            return f
    return _font(sizes[-1])


def _cover(img, w: int, h: int):
    """等比放大後置中裁切，填滿 w×h（像 CSS object-fit: cover）。"""
    from PIL import Image

    img = img.convert("RGB")
    scale = max(w / img.width, h / img.height)
    img = img.resize((round(img.width * scale), round(img.height * scale)), Image.LANCZOS)
    left, top = (img.width - w) // 2, (img.height - h) // 2
    return img.crop((left, top, left + w, top + h))


def _compose_card(img, card: Dict[str, Any], out_path: Path) -> bool:
    """在 SD 圖片上下疊加中文警示標題與建議，輸出完整圖卡。"""
    from PIL import Image, ImageDraw

    body_f, small_f = _font(26), _font(22)
    if body_f is None:
        return False
    W, M = 768, 40                      # 寬度、左右邊界
    color = {"高": (220, 38, 38), "中": (217, 119, 6), "低": (22, 163, 74)}[card["risk_level"]]
    canvas = Image.new("RGB", (W, 1400), (248, 250, 252))
    d = ImageDraw.Draw(canvas)

    # ── 標題列（字級自動縮小，仍太長就換兩行）
    icon = card["risk_level"] != "低"
    title_x = M + (64 if icon else 0)
    title_w = W - title_x - M
    title_f = _fit_font(d, card["warning"], title_w)
    lines = _clamp(d, card["warning"], title_f, title_w, 2)
    line_h = title_f.size + 12
    header_h = 28 + line_h * len(lines) + 56
    d.rectangle([0, 0, W, header_h], fill=color)
    if icon:  # 字型多半沒有 ⚠ 字符，改用向量三角形
        cy = 28 + line_h * len(lines) / 2 - 4
        d.polygon([(M + 24, cy - 24), (M, cy + 22), (M + 48, cy + 22)], fill="white")
        d.text((M + 20, cy - 16), "!", font=_font(32), fill=color)
    for i, line in enumerate(lines):
        d.text((title_x, 24 + i * line_h), line, font=title_f, fill="white")
    d.text((M, header_h - 46), f"{card['attack_label']}｜風險等級：{card['risk_level']}", font=small_f, fill=(255, 240, 240))

    # ── 圖片（填滿圓角框）
    y = header_h + 24
    box_w, box_h = W - 2 * M, 520
    pic = _cover(img, box_w, box_h)
    mask = Image.new("L", (box_w, box_h), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, box_w - 1, box_h - 1], radius=20, fill=255)
    canvas.paste(pic, (M, y), mask)
    y += box_h + 24

    # ── 建議（可換行）
    adv = _clamp(d, card["advice"], body_f, W - 2 * M - 48, 2)
    adv_h = 30 + 36 * len(adv)
    d.rounded_rectangle([M, y, W - M, y + adv_h], radius=14, fill=(255, 255, 255), outline=color, width=3)
    for i, line in enumerate(adv):
        d.text((M + 24, y + 16 + i * 36), line, font=body_f, fill=color)
    y += adv_h + 26

    # ── 可疑跡象
    d.text((M, y), "可疑跡象" if card["risk_level"] != "低" else "檢查結果", font=body_f, fill=(30, 41, 59))
    y += 42
    for t in card["tips"][:4]:
        for i, line in enumerate(_clamp(d, t, small_f, W - 2 * M - 40, 2)):
            d.text((M + 20, y), ("• " if i == 0 else "  ") + line, font=small_f, fill=(51, 65, 85))
            y += 32
    y += 24
    d.line([M, y, W - M, y], fill=(226, 232, 240), width=2)
    d.text((M, y + 14), "PhishGuard AI 智慧資安防護平台", font=small_f, fill=(100, 116, 139))
    canvas.crop((0, 0, W, y + 56)).save(out_path)
    return True


def _svg_card(card: Dict[str, Any], attack_type: str) -> str:
    color = {"高": "#dc2626", "中": "#d97706", "低": "#16a34a"}[card["risk_level"]]
    e1, e2 = SCENE_EMOJI.get(attack_type, SCENE_EMOJI["generic"])
    villain = "🥷" if card["risk_level"] != "低" else "🙂"
    esc = html.escape
    tips = "".join(
        f'<text x="60" y="{770 + i * 40}" font-size="22" fill="#334155">• {esc(t[:30])}</text>'
        for i, t in enumerate(card["tips"][:4]))
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 768 1000" width="768" height="1000"
 font-family="'PingFang TC','Noto Sans TC','Microsoft JhengHei',sans-serif">
 <defs>
  <linearGradient id="bg" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#0f172a"/><stop offset="1" stop-color="#1e3a8a"/></linearGradient>
  <radialGradient id="glow"><stop offset="0" stop-color="{color}" stop-opacity=".55"/><stop offset="1" stop-color="{color}" stop-opacity="0"/></radialGradient>
 </defs>
 <rect width="768" height="1000" fill="#f8fafc"/>
 <rect width="768" height="150" fill="{color}"/>
 <text x="40" y="78" font-size="44" font-weight="800" fill="#fff">{'⚠ ' if card['risk_level'] != '低' else '✔ '}{esc(card['warning'])}</text>
 <text x="40" y="122" font-size="22" fill="#fff" opacity=".9">{esc(card['attack_label'])}｜風險等級：{esc(card['risk_level'])}</text>
 <rect x="40" y="170" width="688" height="430" rx="22" fill="url(#bg)"/>
 <circle cx="384" cy="385" r="210" fill="url(#glow)"/>
 <rect x="214" y="270" width="340" height="220" rx="14" fill="#e2e8f0"/>
 <rect x="230" y="286" width="308" height="170" rx="6" fill="#fff"/>
 <rect x="174" y="490" width="420" height="22" rx="8" fill="#94a3b8"/>
 <text x="384" y="395" font-size="96" text-anchor="middle">{e1}</text>
 <text x="300" y="445" font-size="40" text-anchor="middle">{e2}</text>
 <text x="600" y="300" font-size="110" text-anchor="middle">{villain}</text>
 <text x="140" y="300" font-size="70" text-anchor="middle">🎣</text>
 <rect x="250" y="440" width="268" height="36" rx="8" fill="{color}"/>
 <text x="384" y="465" font-size="18" fill="#fff" text-anchor="middle" font-weight="700">{esc(card['button'])}</text>
 <rect x="40" y="620" width="688" height="72" rx="14" fill="#fff" stroke="{color}" stroke-width="3"/>
 <text x="64" y="666" font-size="26" font-weight="700" fill="{color}">{esc(card['advice'])}</text>
 <text x="40" y="735" font-size="26" font-weight="700" fill="#1e293b">可疑跡象</text>
 {tips}
 <text x="40" y="975" font-size="20" fill="#64748b">PhishGuard AI 智慧資安防護平台</text>
</svg>"""


def _card_info(report: Dict[str, Any], indicators: List[Dict[str, str]]) -> Dict[str, Any]:
    from app.reasoning.risk_scorer import ATTACK_TYPES

    ve = report.get("visual_elements") or {}
    tips = [f["title"] for f in report.get("key_findings", [])][:4] or [i["title"] for i in indicators[:4]]
    # 字型缺少的特殊連字號（U+2010–2015）換成一般符號，避免圖卡上出現方框
    tips = [re.sub("[\u2010-\u2015]", "-", t) for t in tips]
    if not tips:
        tips = ["未發現明顯可疑跡象"]
    button = {"bank_login": "立即登入驗證", "prize_scam": "點此領取獎品", "delivery_scam": "補繳運費",
              "crypto_scam": "驗證錢包", "invoice_fraud": "查看發票", "investment_scam": "加入投資群組", "malware_attachment": "開啟附件"}.get(
        report.get("attack_type", ""), "點擊此處")
    return {
        "risk_level": report.get("risk_level", "中"),
        # 低風險時不沿用 LLM 可能寫出的恐嚇式標題，避免與判定矛盾
        "warning": "目前未發現明顯釣魚跡象" if report.get("risk_level") == "低"
        else (ve.get("warning_text_zh") or "小心詐騙！"),
        "advice": ve.get("advice_text_zh") or "請勿點擊連結或輸入個資",
        # 低風險：副標寫出真正的寄件單位（例如「教務處期末考公告」），讓人知道是哪一封
        "attack_label": (f"{ve['warning_text_zh'][:16]}｜未發現明顯威脅" if ve.get("warning_text_zh") else "未發現明顯威脅")
        if report.get("risk_level") == "低"
        else ATTACK_TYPES.get(report.get("attack_type", "generic"), ATTACK_TYPES["generic"])["label"],
        "tips": tips,
        "button": button,
    }


# ---------- FLUX.1-schnell（mflux / MLX，獨立的 Python 3.12 子程序） ----------
_flux_proc = None
_flux_lock = threading.Lock()
_flux_error: Optional[str] = None


def flux_available() -> bool:
    return bool(settings.flux_python and Path(settings.flux_python).exists()
                and settings.flux_model_path and Path(settings.flux_model_path).exists())


def image_engine() -> str:
    """目前會用哪個圖像引擎：flux／sdxl／svg。"""
    b = settings.image_backend
    if b == "flux" or (b == "auto" and flux_available()):
        return "flux"
    if b in ("diffusers", "auto") and diffusers_available():
        return "sdxl"
    return "svg"


def _ensure_flux() -> None:
    """啟動常駐的 FLUX 子程序並等它載入模型（呼叫端要先拿 _flux_lock）。"""
    import os
    import subprocess

    global _flux_proc, _flux_error
    if _flux_proc is None or _flux_proc.poll() is not None:
        log.info("啟動 FLUX 子程序 %s ...", settings.flux_model_path)
        _flux_proc = subprocess.Popen(
            [settings.flux_python, str(Path(__file__).with_name("flux_worker.py"))],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            env={**os.environ, "FLUX_MODEL_PATH": settings.flux_model_path, "FLUX_VARIANT": settings.flux_variant})
        ready = _flux_proc.stdout.readline()
        if '"ready"' not in ready:
            _flux_proc = None
            _flux_error = "FLUX 子程序啟動失敗"
            raise RuntimeError(_flux_error)


def warmup() -> Dict[str, Any]:
    """伺服器啟動時先在背景載入 FLUX 與 CLIP，第一封信不用等模型載入（Demo 錄影時很重要）。"""
    import time

    t0, out = time.time(), {}
    engine = image_engine()
    try:
        if engine == "flux":
            with _flux_lock:
                _ensure_flux()
            out["flux"] = "ok"
        elif engine == "sdxl":
            out["sdxl"] = "ok" if _load_pipe() is not None else _pipe_error
        if engine != "svg":
            out["clip"] = "ok" if _get_clip() is not None else _clip_error
    except Exception as e:  # noqa: BLE001
        out["error"] = f"{type(e).__name__}: {e}"
    out["seconds"] = round(time.time() - t0, 1)
    log.info("模型預熱完成：%s", out)
    return out


def _flux_generate(prompt: str, seeds: List[int], prefix: str) -> Dict[str, Any]:
    """送請求給常駐的 FLUX 子程序（模型只載入一次）。"""
    import json
    import os
    import subprocess

    with _flux_lock:
        _ensure_flux()
        _flux_proc.stdin.write(json.dumps({"prompt": prompt, "seeds": seeds, "width": settings.flux_size,
                                           "height": settings.flux_size, "steps": settings.flux_steps,
                                           "out_prefix": prefix}) + "\n")
        _flux_proc.stdin.flush()
        res = json.loads(_flux_proc.stdout.readline() or '{"ok": false, "error": "FLUX 子程序沒有回應"}')
    if not res.get("ok"):
        raise RuntimeError(res.get("error"))
    return res


# FLUX_VARIANT → (模型, mflux 類別, 顯示名稱, guidance)
FLUX_MODELS = {
    "klein": ("black-forest-labs/FLUX.2-klein-4B", "Flux2Klein", "FLUX.2 klein 4B", "1.0（蒸餾模型）"),
    "flux3": ("black-forest-labs/flux-3-image-klein", "Flux3Klein", "FLUX 3 Image Klein", "無（蒸餾模型）"),
    "zimage": ("Tongyi-MAI/Z-Image-Turbo", "ZImage", "Z-Image Turbo", "無（蒸餾模型）"),
    "krea2": ("krea/Krea-2-Turbo", "Krea2", "Krea 2 Turbo", "1.0"),
    "schnell": ("black-forest-labs/FLUX.1-schnell", "Flux1", "FLUX.1-schnell", "無（蒸餾模型）"),
}


def ocr_check(img, brand: str):
    from app.visual.ocr import text_check

    return text_check(img, brand) if settings.ocr_check else None


def ocr_penalty(o, brand: str) -> float:
    """CLIP 分數差距通常只有 0.01–0.08；拼錯品牌字扣 0.1、完全沒畫出來再扣 0.1、每段亂碼扣 0.03（最多 3 段）。"""
    if not o:
        return 0.0
    p = 0.03 * min(len(o["extra_text"]), 3)
    if brand:
        bs = o["brand_score"] or 0.0
        p += 0.0 if bs == 1.0 else 0.1 + (0.1 if bs < 0.6 else 0.0)
    return p


def generate_card(report: Dict[str, Any], prompt: Dict[str, Any], indicators: List[Dict[str, str]]) -> Dict[str, Any]:
    """同步函式（圖像推論耗時），請在 threadpool 中呼叫。"""
    import random
    import time

    card = _card_info(report, indicators)
    uid = uuid.uuid4().hex[:12]
    engine = image_engine()
    result: Dict[str, Any] = {"card": card, **prompt}
    images, seeds, trace = [], [], {}

    try:
        t0 = time.time()
        if engine == "flux":
            from PIL import Image

            n = max(1, settings.flux_candidates)
            seeds = [random.randint(0, 2**31 - 1) for _ in range(n)]
            res = _flux_generate(prompt["prompt"], seeds, str(settings.generated_dir / f"flux_{uid}"))
            images = [Image.open(f).convert("RGB") for f in res["files"]]
            for f in res["files"]:
                Path(f).unlink(missing_ok=True)
            repo, pipe_name, label, guid = FLUX_MODELS.get(settings.flux_variant, FLUX_MODELS["schnell"])
            trace = {"model": repo + "（4-bit 量化）", "pipeline": f"mflux {pipe_name}（MLX）",
                     "device": "Apple GPU (Metal)", "dtype": "4-bit", "num_inference_steps": settings.flux_steps,
                     "guidance_scale": guid, "width": settings.flux_size, "height": settings.flux_size,
                     "vae": "內建", "per_image_s": res["seconds"], "peak_memory_gb": res.get("peak_gb")}
            generator = f"{label}（mflux 4-bit）"
        elif engine == "sdxl":
            import torch

            pipe = _load_pipe()
            if pipe is None:
                raise RuntimeError(_pipe_error or "Stable Diffusion 無法載入")
            turbo = "turbo" in settings.sd_model.lower()
            n = max(1, settings.sd_candidates)
            seeds = [random.randint(0, 2**31 - 1) for _ in range(n)]
            params = {"num_inference_steps": settings.sd_steps if turbo else max(settings.sd_steps, 25),
                      "guidance_scale": 0.0 if turbo else 7.0, "width": 512, "height": 512}
            # 依序生成而非批次：16GB 記憶體的電腦批次生成 4 張會大量使用 swap，反而慢上百倍
            for sd in seeds:
                images.append(pipe(prompt=prompt["prompt"], negative_prompt=None if turbo else prompt["negative_prompt"],
                                   generator=torch.Generator("cpu").manual_seed(sd), **params).images[0])
                if str(pipe.device).startswith("mps"):
                    torch.mps.empty_cache()
            trace = {"model": settings.sd_model, "pipeline": type(pipe).__name__, "device": str(pipe.device),
                     "dtype": str(pipe.unet.dtype).replace("torch.", ""), **params,
                     "vae": settings.sd_xl_vae if "xl" in settings.sd_model.lower() else "內建"}
            generator = f"Stable Diffusion ({settings.sd_model})"
        gen_s = round(time.time() - t0, 2)
    except Exception as e:  # noqa: BLE001
        log.exception("圖像生成失敗")
        result["image_error"] = f"{type(e).__name__}: {str(e)[:200]}"
        images = []

    if images:
        # 自動挑圖：CLIP 比對「畫面該有的東西」；不允許文字時，畫出文字的扣分
        t1 = time.time()
        els = prompt.get("clip_elements") or []
        scores, per, clip_err = _clip_scores(images, prompt.get("clip_targets") or [prompt["prompt"]],
                                             penalize_text=not prompt.get("allow_text"),
                                             weights=[e["w"] for e in els] or None)
        # V10：OCR 檢查字（本機 macOS Vision）。品牌字拼錯／沒畫出來、多出亂碼小字 → 扣分；
        # 兩張都拼錯就再畫一輪（只重試一次，約多 10 秒）
        brand = ((prompt.get("brief") or {}).get("brand") or "") if prompt.get("allow_text") else ""
        ocr = [ocr_check(im, brand) for im in images]
        if engine == "flux" and brand and ocr[0] is not None and not any(o and o["brand_score"] == 1.0 for o in ocr):
            try:
                more = [random.randint(0, 2**31 - 1) for _ in range(max(1, settings.flux_candidates))]
                res2 = _flux_generate(prompt["prompt"], more, str(settings.generated_dir / f"flux_{uid}_r"))
                extra = [Image.open(f).convert("RGB") for f in res2["files"]]
                for f in res2["files"]:
                    Path(f).unlink(missing_ok=True)
                images += extra
                seeds += more
                ocr += [ocr_check(im, brand) for im in extra]
                trace["ocr_retry"] = True
                scores, per, clip_err = _clip_scores(images, prompt.get("clip_targets") or [prompt["prompt"]],
                                                     penalize_text=not prompt.get("allow_text"),
                                                     weights=[e["w"] for e in els] or None)
            except Exception as e:  # noqa: BLE001
                log.warning("OCR 重畫失敗：%s", e)
        pen = [ocr_penalty(o, brand) for o in ocr]
        final = [(scores[i] if scores else 0.0) - pen[i] for i in range(len(images))]
        best = max(range(len(images)), key=lambda i: final[i])
        image = images[best]
        raw_path = settings.generated_dir / f"sd_{uid}.png"
        image.save(raw_path)
        candidates = []
        for i, (im, sd) in enumerate(zip(images, seeds)):
            thumb = settings.generated_dir / f"sd_{uid}_c{i}.jpg"
            im.resize((256, 256)).save(thumb, quality=85)
            candidates.append({"url": f"/static/generated/{thumb.name}", "seed": sd, "chosen": i == best,
                               "score": round(scores[i], 4) if scores else None,
                               "ocr": ocr[i], "ocr_penalty": round(pen[i], 3),
                               # 每個元素有沒有畫出來（>0＝看得到）
                               "elements": [{"name": e["name"], "margin": per[i][j]} for j, e in enumerate(els)]
                               if per and els else None})
        result.update({"generator": generator, "image_url": f"/static/generated/{raw_path.name}",
                       "image_trace": {**trace, "seed": seeds[best], "candidates_n": len(images), "latency_s": gen_s,
                                       "rank_latency_s": round(time.time() - t1, 2),
                                       "ranker": settings.clip_model if scores else f"未使用（{clip_err}）",
                                       "candidates": candidates}})
        card_path = settings.generated_dir / f"card_{uid}.png"
        if _compose_card(image, card, card_path):
            result["card_url"] = f"/static/generated/{card_path.name}"
        return result

    svg_path = settings.generated_dir / f"card_{uid}.svg"
    svg_path.write_text(_svg_card(card, report.get("attack_type", "generic")), encoding="utf-8")
    result.update({"generator": "SVG 向量圖卡（未啟用圖像模型）",
                   "image_url": None, "card_url": f"/static/generated/{svg_path.name}"})
    return result

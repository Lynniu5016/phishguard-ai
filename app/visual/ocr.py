"""用 macOS 內建的 Vision 文字辨識（本機執行、不連網）檢查插圖裡的字。

用途（V10，見 docs/專案反思與開發紀錄.md 3-9）：
- 品牌字拼錯（METAMPASK）：兩張候選圖都讀一次，挑拼對的那張。
- 小字亂碼（吊牌、證件、卡號）：讀到品牌字以外的字就扣分。
非 macOS 或沒有安裝 pyobjc 時回傳 None，挑圖只用 CLIP。
"""
from __future__ import annotations

import difflib
import io
import logging
import re
from typing import Any, Dict, List, Optional

log = logging.getLogger("phishguard.ocr")
_ok: Optional[bool] = None


def available() -> bool:
    global _ok
    if _ok is None:
        try:
            import Quartz  # noqa: F401
            import Vision  # noqa: F401
            _ok = True
        except Exception:  # noqa: BLE001
            _ok = False
    return _ok


def read_text(img) -> Optional[List[Dict[str, Any]]]:
    """回傳 [{text, conf, area}]（area＝字框佔整張圖的比例）；無法使用時回傳 None。"""
    if not available():
        return None
    try:
        import Quartz
        import Vision
        from Foundation import NSData

        buf = io.BytesIO()
        img.convert("RGB").save(buf, format="PNG")
        data = NSData.dataWithBytes_length_(buf.getvalue(), len(buf.getvalue()))
        src = Quartz.CGImageSourceCreateWithData(data, None)
        cg = Quartz.CGImageSourceCreateImageAtIndex(src, 0, None)
        req = Vision.VNRecognizeTextRequest.alloc().init()
        req.setRecognitionLevel_(Vision.VNRequestTextRecognitionLevelAccurate)
        req.setUsesLanguageCorrection_(False)        # 不要自動「修正」拼錯的字，才看得出亂碼
        handler = Vision.VNImageRequestHandler.alloc().initWithCGImage_options_(cg, None)
        ok, err = handler.performRequests_error_([req], None)
        if not ok:
            return None
        out = []
        for obs in req.results() or []:
            cand = obs.topCandidates_(1)
            if not cand:
                continue
            bb = obs.boundingBox()
            out.append({"text": str(cand[0].string()), "conf": float(cand[0].confidence()),
                        "area": round(float(bb.size.width * bb.size.height), 4)})
        return out
    except Exception as e:  # noqa: BLE001
        log.warning("OCR 失敗：%s", e)
        return None


def text_check(img, brand: str = "") -> Optional[Dict[str, Any]]:
    """檢查一張圖：品牌字拼得對不對（0–1）、有沒有多出來的字（亂碼）。"""
    items = read_text(img)
    if items is None:
        return None
    brand = (brand or "").upper()
    best, extra = 0.0, []
    for it in items:
        letters = re.sub(r"[^A-Za-z]", "", it["text"]).upper()
        if not letters and not re.search(r"\w", it["text"]):
            continue
        r = difflib.SequenceMatcher(None, letters, brand).ratio() if brand and letters else 0.0
        if brand and (r >= 0.6 or brand in letters):
            best = max(best, 1.0 if letters == brand else r)
            if letters == brand:
                continue
            if r >= 0.6 and len(letters) <= len(brand) + 2:
                continue                              # 拼錯的品牌字：已反映在 brand_score，不重複扣
        extra.append(it["text"][:30])
    return {"brand_score": round(best, 3) if brand else None, "extra_text": extra[:6],
            "all_text": [it["text"][:30] for it in items][:10]}


def read_qr(img) -> List[str]:
    """讀出圖片裡的 QR Code／條碼內容（macOS Vision，本機執行）。無法使用時回傳空清單。

    用途：QR Code 釣魚（quishing）把網址藏在圖片裡，文字掃描與連結檢查都看不到。
    """
    if not available():
        return []
    try:
        import Quartz
        import Vision
        from Foundation import NSData

        im = img.convert("RGB")
        if max(im.size) > 2000:
            im.thumbnail((2000, 2000))
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        data = NSData.dataWithBytes_length_(buf.getvalue(), len(buf.getvalue()))
        src = Quartz.CGImageSourceCreateWithData(data, None)
        cg = Quartz.CGImageSourceCreateImageAtIndex(src, 0, None)
        req = Vision.VNDetectBarcodesRequest.alloc().init()
        handler = Vision.VNImageRequestHandler.alloc().initWithCGImage_options_(cg, None)
        ok, _ = handler.performRequests_error_([req], None)
        if not ok:
            return []
        out = []
        for obs in req.results() or []:
            v = obs.payloadStringValue()
            if v and str(v) not in out:
                out.append(str(v))
        return out
    except Exception as e:  # noqa: BLE001
        log.warning("QR 讀取失敗：%s", e)
        return []

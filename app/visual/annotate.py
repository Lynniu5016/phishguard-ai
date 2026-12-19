"""信件縮圖＋可疑處圈選（V10，見 docs/專案反思與開發紀錄.md 3-9）。

為什麼做：AI 插圖是「比喻」，再怎麼調也只能表達大方向；使用者最需要知道的是「這封信哪裡有問題」。
這張圖由程式直接畫：把信件的寄件人、主旨、內文節錄、連結、附件排成郵件畫面，
把分析找到的可疑處（驗證失敗的寄件網域、急迫／索取帳密等話術、可疑連結、危險附件）用顏色標出來並編號，
下方逐條說明。內容全部來自信件本身，所以 100% 準確、不會畫錯字，約 0.1 秒完成。
"""
from __future__ import annotations

import logging
import re
import uuid
from typing import Any, Dict, List, Optional, Tuple

from app.config import settings

log = logging.getLogger("phishguard.annotate")

RED, RED_BG = (220, 38, 38), (254, 226, 226)
AMBER, AMBER_BG = (180, 83, 9), (254, 243, 199)
GREEN, GREEN_BG = (21, 128, 61), (220, 252, 231)
INK, MUTED, LINE, PAPER = (30, 41, 59), (100, 116, 139), (226, 232, 240), (255, 255, 255)

# 只標「話術」類關鍵字；bank／delivery 是主題，不代表可疑，標了只會滿版都是黃色
SIGNAL_LABEL = {"urgency": "製造急迫感", "credential": "索取帳號密碼", "prize": "中獎／好康誘惑",
                "payment": "金錢要求", "crypto": "加密貨幣話術", "tech_support": "假冒 IT 通知",
                "investment": "假投資話術", "atm": "要你操作 ATM／超商代碼", "contact_switch": "要你改用 LINE／私訊"}
RISKY_EXT = re.compile(r"\.(exe|scr|js|vbs|bat|cmd|html?|zip|rar|7z|iso|img|docm|xlsm|pptm|lnk|jar)$", re.I)
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+|www\.[^\s<>\"')\]]+", re.I)
TOKEN = re.compile(r"\s+|[A-Za-z0-9_\-./:?=&%#@+~]+|.", re.S)


def _font(size: int):
    from app.visual.image_generator import _font as f

    return f(size)


def _clean(t: str) -> str:
    """字型畫不出來的字（emoji、箭頭符號、零寬字元、私用區）拿掉，避免出現方框。"""
    import unicodedata

    return "".join(c for c in (t or "") if c in "■●•" or unicodedata.category(c) not in ("So", "Sk", "Cf", "Co", "Cs", "Cn"))


def _host(u: str) -> str:
    m = re.match(r"(?:https?://)?([^/\s?#]+)", u, re.I)
    return (m.group(1) if m else u).lower()


def _kw_spans(text: str, kws: List[str]) -> List[Tuple[int, int]]:
    spans = []
    low = text.lower()
    for kw in kws:
        k = kw.lower()
        if re.fullmatch(r"[a-z0-9 ]+", k):
            for m in re.finditer(rf"(?<![a-z0-9]){re.escape(k)}(?![a-z0-9])", low):
                spans.append((m.start(), m.end()))
        else:
            i = low.find(k)
            while i >= 0:
                spans.append((i, i + len(k)))
                i = low.find(k, i + len(k))
    return spans


class _Writer:
    """可換行、可局部標色的文字排版（逐字量寬，中英混排都能用）。"""

    def __init__(self, draw, font, x0: int, width: int, line_h: int):
        self.d, self.f, self.x0, self.w, self.lh = draw, font, x0, width, line_h
        self.first_line_of: Dict[int, int] = {}

    def layout(self, segs: List[Tuple[str, Optional[Tuple[int, tuple, tuple]]]], y: int, max_lines: int) -> int:
        """segs: [(文字, None 或 (編號, 字色, 底色))]。回傳下一行的 y。"""
        lines: List[List[Tuple[str, Any, float]]] = [[]]
        x = 0.0
        for text, style in segs:
            for tok in TOKEN.findall(text):
                if tok.isspace():
                    tok = " "
                    if x == 0:
                        continue
                tw = self.f.getlength(tok)
                if x + tw > self.w and x > 0:
                    lines.append([])
                    x = 0.0
                    if tok == " ":
                        continue
                if tw > self.w:                     # 超長網址：逐字切
                    for ch in tok:
                        cw = self.f.getlength(ch)
                        if x + cw > self.w:
                            lines.append([])
                            x = 0.0
                        lines[-1].append((ch, style, cw))
                        x += cw
                    continue
                lines[-1].append((tok, style, tw))
                x += tw
        truncated = len(lines) > max_lines
        lines = lines[:max_lines]
        for li, line in enumerate(lines):
            xx = float(self.x0)
            yy = y + li * self.lh
            for tok, style, tw in line:
                if style:
                    n, fg, bg = style
                    self.d.rectangle([xx - 1, yy - 2, xx + tw + 1, yy + self.f.size + 5], fill=bg)
                    self.d.line([xx, yy + self.f.size + 5, xx + tw, yy + self.f.size + 5], fill=fg, width=2)
                    self.first_line_of.setdefault(n, yy)
                    self.d.text((xx, yy), tok, font=self.f, fill=fg)
                else:
                    self.d.text((xx, yy), tok, font=self.f, fill=INK)
                xx += tw
        if truncated and lines and lines[-1]:
            self.d.text((self.x0 + self.w - self.f.getlength("…"), y + (len(lines) - 1) * self.lh), "…", font=self.f, fill=MUTED)
        return y + len(lines) * self.lh


def _styled(text: str, marks: List[Tuple[int, int, Tuple[int, tuple, tuple]]]):
    """把 (start, end, style) 標記轉成段落；重疊時先到先贏。"""
    marks = sorted(marks)
    segs, pos = [], 0
    for s, e, st in marks:
        if s < pos:
            continue
        if s > pos:
            segs.append((text[pos:s], None))
        segs.append((text[s:e], st))
        pos = e
    segs.append((text[pos:], None))
    return [x for x in segs if x[0]]


def build_items(ev: Dict[str, Any]) -> Dict[str, Any]:
    """整理要標註的項目（可單獨測試，不需要字型）。"""
    email = ev.get("email") or {}
    low = (ev.get("report") or {}).get("risk_level") == "低"
    inds = (ev.get("rule_engine") or {}).get("indicators") or []
    items: List[Dict[str, Any]] = []

    def add(kind: str, text: str, severity: str = "high", **kw) -> int:
        n = len(items) + 1
        items.append({"n": n, "kind": kind, "text": text, "severity": severity, **kw})
        return n

    # 寄件人：標頭與 SPF/DKIM/DMARC 的問題
    hdr = [i for i in inds if i.get("source") in ("標頭", "SPF", "DKIM", "DMARC") and i.get("severity") in ("high", "medium")]
    if hdr:
        more = f"（另有 {len(hdr) - 1} 項寄件驗證問題）" if len(hdr) > 1 else ""
        add("sender", f"寄件人：{hdr[0]['title']}{more}", "high" if any(i["severity"] == "high" for i in hdr) else "medium")
    elif email and low:
        auth = ev.get("auth") or {}
        if auth and all((auth.get(k) or {}).get("passed") for k in ("spf", "dkim", "dmarc")):
            add("sender", "寄件人：SPF、DKIM、DMARC 驗證都通過", "ok")

    # 話術關鍵字（依分類）
    body = " ".join((email.get("text") or "").split())
    subject = email.get("subject") or ""
    for cat, kws in (email.get("content_signals") or {}).items():
        if cat not in SIGNAL_LABEL or low:
            continue
        found = [k for k in kws if _kw_spans(subject + " " + body, [k])]
        if found:
            add("keyword", f"{SIGNAL_LABEL[cat]}：" + "、".join(f"「{k}」" for k in found[:3]), "medium", keywords=found)

    # 連結
    bad_urls = [u for u in ev.get("url_features") or [] if u.get("findings")]
    qr_hosts = {_host(q) for q in (email.get("qr_urls") or [])}
    rank = {"high": 0, "medium": 1, "low": 2}
    seen_hosts = set()
    for u in bad_urls:
        if u["host"] in seen_hosts or len(seen_hosts) >= 2:
            continue
        seen_hosts.add(u["host"])
        sev = "high" if any(f["severity"] == "high" for f in u["findings"]) else "medium"
        # 最該說的那一條：仿冒官方網域優先，其次是嚴重度高的
        top = sorted(u["findings"], key=lambda f: (f.get("key") != "lookalike", rank.get(f["severity"], 3)))[0]
        msg = re.split(r"[，,（(：]", top["message"])[0]
        where = "圖片裡的 QR Code 連到" if u["host"] in qr_hosts else "連結"
        add("url", f"{where} {u['host']}：{msg}", sev, host=u["host"], url=u["url"])
    for q in (email.get("qr_urls") or [])[:1]:
        h = _host(q)
        if h not in seen_hosts:
            add("url", f"圖片裡的 QR Code 連到 {h}：掃描前看不到網址", "high", host=h, url=q)
    for m in (email.get("link_mismatches") or [])[:1]:
        shown = m.get("text") or m.get("display") or m.get("shown") or ""
        real = m.get("href") or m.get("url") or m.get("actual") or ""
        add("mismatch", f"連結文字顯示「{_host(shown)[:30]}」，實際卻連到「{_host(real)[:30]}」", "high", host=_host(real))

    # 附件
    for a in (email.get("attachments") or [])[:2]:
        name = a.get("filename") or "（無檔名）"
        if a.get("disguised"):
            add("attachment", f"附件 {name}：偽裝成文件，真正的副檔名在最後", "high", filename=name)
        elif a.get("html_tricks"):
            add("attachment", f"附件 {name}：" + "、".join(a["html_tricks"][:2]), "high", filename=name)
        elif RISKY_EXT.search(name):
            add("attachment", f"附件 {name}：這種檔案類型常被用來藏惡意程式", "high", filename=name)
    return {"items": items[:7], "low": low}


def render_annotation(ev: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    try:
        return _render(ev)
    except Exception as e:  # noqa: BLE001
        log.warning("標註圖產生失敗：%s", e)
        return None


def _color(sev: str):
    return {"high": (RED, RED_BG), "medium": (AMBER, AMBER_BG), "ok": (GREEN, GREEN_BG)}.get(sev, (AMBER, AMBER_BG))


def _render(ev: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    from PIL import Image, ImageDraw

    f_body, f_small, f_title = _font(22), _font(19), _font(26)
    if f_body is None:
        return None
    info = build_items(ev)
    items = info["items"]
    by_kind: Dict[str, List[Dict[str, Any]]] = {}
    for it in items:
        by_kind.setdefault(it["kind"], []).append(it)
    st = {it["n"]: (it["n"], *_color(it["severity"])) for it in items}

    W, M = 768, 28
    box_l, box_r = M, W - M
    gutter = 46
    tx = box_l + 24
    label_w = 84
    text_w = box_r - gutter - tx - label_w
    canvas = Image.new("RGB", (W, 2400), (241, 245, 249))
    d = ImageDraw.Draw(canvas)
    is_msg = bool((ev.get("email") or {}).get("is_message"))
    what = "訊息" if is_msg else "信件"
    d.text((M, 22), f"{what}可疑處標註" if not info["low"] else f"{what}檢查重點", font=f_title, fill=INK)
    d.text((M, 60), "顏色＝分析找到的問題，編號對應下方說明（由程式直接標出，不經 AI 繪圖）", font=f_small, fill=MUTED)
    y0 = 100
    d.rectangle([box_l, y0, box_r, 2400], fill=PAPER)        # 信件框白底；高度確定後再把下面塗回灰色
    y = y0 + 22
    wr = _Writer(d, f_body, tx + label_w, text_w, 34)
    canvas_box_top = y0
    email = ev.get("email") or {}

    def label(text: str, yy: int):
        d.text((tx, yy + 2), text, font=f_small, fill=MUTED)

    if email and email.get("is_message"):
        label("來源", y)
        y = wr.layout([(_clean(email.get("from") or "") or "簡訊／LINE 訊息（使用者貼上）", None)], y, 2) + 6
        d.line([tx, y, box_r - gutter, y], fill=LINE, width=2)
        y += 16
    if email:
        if not email.get("is_message"):
            sender = _clean(email.get("from") or email.get("from_address") or "")
            segs = [(sender, None)]
            if by_kind.get("sender"):
                dom = email.get("from_domain") or ""
                i = sender.lower().rfind(dom.lower()) if dom else -1
                s = st[by_kind["sender"][0]["n"]]
                segs = _styled(sender, [(i, i + len(dom), s)] if i >= 0 else [(0, len(sender), s)])
            label("寄件人", y)
            y = wr.layout(segs, y, 2)
            subj = _clean(email.get("subject") or "") or "（無主旨）"
            marks = []
            for it in by_kind.get("keyword", []):
                for s_, e_ in _kw_spans(subj, it["keywords"]):
                    marks.append((s_, e_, st[it["n"]]))
            label("主旨", y)
            y = wr.layout(_styled(subj, marks), y, 2) + 6
            d.line([tx, y, box_r - gutter, y], fill=LINE, width=2)
            y += 16
        # 內文節錄：網址縮成網域；從第一個關鍵字附近開始
        body = " ".join(_clean(email.get("text") or "").split())
        hosts_hl = {it["host"]: it for it in by_kind.get("url", []) + by_kind.get("mismatch", [])}
        body = URL_RE.sub(lambda m: f"[{_host(m.group(0))}]", body)
        kw_all = [k for it in by_kind.get("keyword", []) for k in it["keywords"]]
        first = min([s_ for s_, _ in _kw_spans(body, kw_all)] or [0])
        if first > 260:
            body = "…" + body[first - 120:]
        body = body[:560] or "（沒有文字內容）"
        marks = []
        for it in by_kind.get("keyword", []):
            for s_, e_ in _kw_spans(body, it["keywords"]):
                marks.append((s_, e_, st[it["n"]]))
        for h, it in hosts_hl.items():
            i = body.find(f"[{h}]")
            if i >= 0:
                marks.append((i, i + len(h) + 2, st[it["n"]]))
            elif h and body.find(h) >= 0:      # 簡訊常把網址寫成沒有 http 的 abc-tw.top/x
                i = body.find(h)
                marks.append((i, i + len(h), st[it["n"]]))
        wr_body = _Writer(d, f_body, tx, box_r - gutter - tx, 34)
        wr_body.first_line_of = wr.first_line_of
        y = wr_body.layout(_styled(body, marks), y, 8) + 6
        tail = [it for it in by_kind.get("url", []) + by_kind.get("mismatch", []) if it["n"] not in wr.first_line_of]
        atts = by_kind.get("attachment", [])
        if tail or atts:
            d.line([tx, y, box_r - gutter, y], fill=LINE, width=2)
            y += 14
        for it in tail:
            label("連結", y)
            y = wr.layout([(it.get("url") or it["host"], st[it["n"]])], y, 1)
        for it in atts:
            label("附件", y)
            y = wr.layout([(it["filename"], st[it["n"]])], y, 1)
    else:
        url = ev.get("target_url") or ev.get("url") or ((ev.get("url_features") or [{}])[0]).get("url", "")
        uf = (ev.get("url_features") or [{}])[0]
        dom = uf.get("registered_domain") or ""
        i = url.lower().find(dom.lower()) if dom else -1
        findings = uf.get("findings") or []
        items.clear()
        for f in findings[:6]:
            items.append({"n": len(items) + 1, "kind": "url", "severity": f["severity"] if f["severity"] != "low" else "medium",
                          "text": re.split(r"[，,（(]", f["message"])[0]})
        st = {it["n"]: (it["n"], *_color(it["severity"])) for it in items}
        label("網址", y)
        segs = _styled(url, [(i, i + len(dom), st[1])] if items and i >= 0 else [])
        y = wr.layout(segs, y, 3)
        for it in items[1:]:
            wr.first_line_of.setdefault(it["n"], wr.first_line_of.get(1, y0 + 22))
        title = ((ev.get("dom") or {}).get("title") or "")
        if title:
            label("網頁標題", y)
            y = wr.layout([(title, None)], y, 2)
    y += 14
    d.rectangle([box_l, y + 1, box_r, 2400], fill=(241, 245, 249))
    d.rounded_rectangle([box_l, canvas_box_top, box_r, y], radius=8, outline=(203, 213, 225), width=2)
    # 編號圓圈（右側欄）：同一行多個就往左排
    per_line: Dict[int, int] = {}
    for it in items:
        ly = wr.first_line_of.get(it["n"])
        if ly is None:
            continue
        k = per_line.get(ly, 0)
        per_line[ly] = k + 1
        cx, cy = box_r - 24 - k * 30, ly + 13
        fg = _color(it["severity"])[0]
        d.ellipse([cx - 13, cy - 13, cx + 13, cy + 13], fill=fg)
        d.text((cx - f_small.getlength(str(it["n"])) / 2, cy - 12), str(it["n"]), font=f_small, fill="white")
    # 說明
    y += 22
    if not items:
        d.text((M, y), "沒有找到需要標註的可疑處。", font=f_body, fill=MUTED)
        y += 40
    leg = _Writer(d, f_small, M + 40, W - 2 * M - 40, 30)
    for it in items:
        fg = _color(it["severity"])[0]
        d.ellipse([M, y + 1, M + 26, y + 27], fill=fg)
        d.text((M + 13 - f_small.getlength(str(it["n"])) / 2, y + 2), str(it["n"]), font=f_small, fill="white")
        y = leg.layout([(it["text"], None)], y + 2, 3) + 10
    out = canvas.crop((0, 0, W, y + 16))
    uid = ev.get("id") or uuid.uuid4().hex[:12]
    path = settings.generated_dir / f"annot_{uid}.png"
    out.save(path)
    return {"url": f"/static/generated/{path.name}", "items": [{k: it[k] for k in ("n", "kind", "text", "severity")} for it in items]}


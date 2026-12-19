"""仿冒網域偵測：把網域和常被冒充的官方網域比對（拼錯一兩個字、數字代替字母、加上 secure／login 等字）。"""
from __future__ import annotations

import re
from typing import Dict, Optional

import tldextract

_TLD = tldextract.TLDExtract(suffix_list_urls=())

# 常被冒充的官方網域（含台灣常見的銀行、政府、電商、物流）
OFFICIAL: Dict[str, str] = {
    "paypal.com": "PayPal", "apple.com": "Apple", "icloud.com": "iCloud", "microsoft.com": "Microsoft",
    "office.com": "Microsoft Office", "outlook.com": "Outlook", "live.com": "Microsoft", "google.com": "Google",
    "gmail.com": "Gmail", "amazon.com": "Amazon", "netflix.com": "Netflix", "facebook.com": "Facebook",
    "instagram.com": "Instagram", "dhl.com": "DHL", "fedex.com": "FedEx", "ups.com": "UPS", "usps.com": "USPS",
    "chase.com": "Chase", "wellsfargo.com": "Wells Fargo", "hsbc.com": "HSBC", "citibank.com": "Citibank",
    "metamask.io": "MetaMask", "binance.com": "Binance", "coinbase.com": "Coinbase", "docusign.com": "DocuSign",
    "dropbox.com": "Dropbox", "adobe.com": "Adobe", "linkedin.com": "LinkedIn", "line.me": "LINE",
    "fidelity.com": "Fidelity", "steamcommunity.com": "Steam",
    # 台灣
    "post.gov.tw": "中華郵政", "ctbcbank.com": "中國信託", "cathaybk.com.tw": "國泰世華", "esunbank.com": "玉山銀行",
    "esunbank.com.tw": "玉山銀行", "fubon.com": "富邦", "taishinbank.com.tw": "台新銀行", "megabank.com.tw": "兆豐銀行",
    "firstbank.com.tw": "第一銀行", "bot.com.tw": "臺灣銀行", "landbank.com.tw": "土地銀行", "sinopac.com": "永豐銀行",
    "shopee.tw": "蝦皮", "momoshop.com.tw": "momo", "pchome.com.tw": "PChome", "books.com.tw": "博客來",
    "7-11.com.tw": "7-ELEVEN", "family.com.tw": "全家", "tcat.com.tw": "黑貓宅急便", "fetc.net.tw": "遠通電收 eTag",
    "nhi.gov.tw": "健保署", "mof.gov.tw": "財政部", "etax.nat.gov.tw": "財政部電子申報", "taipower.com.tw": "台電",
}
# 只看第二層名稱時，太短或太常見的字容易誤判，不拿來做拼字比對
_SKIP_FUZZY = {"ups", "bot", "live", "line", "post", "mof", "nhi", "fubon", "adobe", "apple"}
# 攻擊者常加在品牌後面的字
_ADDONS = ("secure", "login", "signin", "verify", "account", "support", "update", "service", "online", "help",
           "auth", "billing", "wallet", "web", "app", "my", "tw", "official", "center", "safe", "pay", "id",
           "net", "gov", "com", "express", "delivery", "tracking", "parcel", "shipping", "notice", "alert", "member",
           "customer", "care", "refund", "bonus", "gift", "reward", "event", "check", "confirm", "portal", "info")
_CHEAP_TLDS = {"top", "xyz", "cc", "vip", "shop", "online", "site", "info", "icu", "buzz", "live", "link", "click", "club",
               "cyou", "rest", "monster", "tk", "ml", "ga", "cf", "gq", "work", "support", "cam", "sbs", "win", "bid", "loan",
               "lol", "fun", "store", "pw", "asia", "today", "life", "world", "help", "best", "cfd", "bond", "qpon"}
_HOMO = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("@", "a"), ("l", "i")]


def _dist(a: str, b: str) -> int:
    """Damerau-Levenshtein（相鄰字母對調算一次）。"""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            c = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + c)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def _norm(label: str) -> str:
    s = label.lower()
    for a, b in _HOMO:
        s = s.replace(a, b)
    return s


def check(domain: str) -> Optional[Dict[str, str]]:
    """回傳 {official, brand, how}；不是仿冒（或就是官方網域）時回傳 None。"""
    if not domain:
        return None
    ext = _TLD(domain.lower().strip("."))
    reg = ext.registered_domain
    if not reg or reg in OFFICIAL:
        return None
    label = ext.domain
    parts = re.split(r"[-.]", label)
    for off, brand in OFFICIAL.items():
        ol = _TLD(off).domain
        if label == ol:
            # google.com.tw、amazon.co.jp、paypal.me 是官方的各國網域；只有換成便宜、常被濫用的結尾才算仿冒
            if ext.suffix not in _CHEAP_TLDS:
                continue
            return {"official": off, "brand": brand, "how": f"名稱和 {off} 一樣，但網域結尾換成了 .{ext.suffix}"}
        if len(ol) >= 3 and len(parts) > 1 and ol in parts and any(p in _ADDONS for p in parts if p != ol):
            extra = "-".join(p for p in parts if p != ol)
            return {"official": off, "brand": brand, "how": f"在 {brand} 的名稱旁加上「{extra}」，讓人以為是官方網站"}
        if len(ol) >= 4 and ol != "line" and (
                (label.startswith(ol) and label[len(ol):] in _ADDONS) or (label.endswith(ol) and label[: -len(ol)] in _ADDONS)):
            return {"official": off, "brand": brand, "how": f"在 {brand} 的名稱上多加字（{label}），讓人以為是官方網站"}
        if ol in _SKIP_FUZZY or len(ol) < 5:
            continue
        if _norm(label) == _norm(ol):
            return {"official": off, "brand": brand, "how": f"{label} 用相似字元（如 0/o、1/l、rn/m）冒充 {ol}"}
        if abs(len(label) - len(ol)) <= 2 and _dist(label, ol) <= (1 if len(ol) < 8 else 2):
            return {"official": off, "brand": brand, "how": f"{label} 和 {ol} 只差一兩個字母，很容易看錯"}
    return None


def severity(hit: Dict[str, str]) -> str:
    """拼錯字／相似字元最難看出來 → high；加字或換結尾 → medium。"""
    return "high" if ("只差" in hit["how"] or "相似字元" in hit["how"]) else "medium"

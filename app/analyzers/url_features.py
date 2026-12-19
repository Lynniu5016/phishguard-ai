"""網址字面特徵（不需連網）。"""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List
from urllib.parse import urlparse

from app.analyzers.auth_checks import _tld
from app.analyzers import lookalike

SUSPICIOUS_TLDS = {
    "top", "xyz", "zip", "mov", "click", "link", "online", "site", "live", "shop", "icu", "buzz",
    "cyou", "rest", "monster", "tk", "ml", "ga", "cf", "gq", "work", "support", "cam", "sbs",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "reurl.cc", "lihi.cc", "s.id",
              "eshort.net", "shorturl.at", "t.ly", "tiny.cc", "rebrand.ly", "bl.ink"}
FREE_HOSTING = {
    "telegra.ph", "te.legra.ph", "notion.site", "sites.google.com", "forms.gle", "glitch.me", "framer.app",
    "run.app", "web.app", "firebaseapp.com", "pages.dev", "workers.dev", "netlify.app", "vercel.app",
    "github.io", "glitch.me", "herokuapp.com", "azurewebsites.net", "r2.dev", "blogspot.com", "weebly.com",
    "wixsite.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "000webhostapp.com", "webflow.io",
    "firebasestorage.googleapis.com", "storage.googleapis.com", "ipfs.io", "dweb.link", "sharepoint.com",
    "godaddysites.com", "square.site", "framer.app", "replit.app", "onrender.com", "translate.goog",
}
BRAND_WORDS = [
    "bank", "paypal", "apple", "icloud", "microsoft", "office365", "outlook", "google", "amazon",
    "netflix", "facebook", "instagram", "dhl", "fedex", "secure", "account",
    "verify", "login", "signin", "update", "wallet", "billing", "support",
]


def analyze_url(url: str) -> Dict[str, Any]:
    if "://" not in url:
        url = "http://" + url
    p = urlparse(url)
    host = (p.hostname or "").lower()
    ext = _tld(host)
    registered = ext.registered_domain or host
    findings: List[Dict[str, str]] = []

    def add(key: str, sev: str, msg: str) -> None:
        findings.append({"key": key, "severity": sev, "message": msg})

    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass

    if is_ip:
        add("ip_host", "high", f"網址直接使用 IP 位址（{host}），正規企業網站極少這樣做")
    if host.startswith("xn--") or ".xn--" in host:
        add("punycode", "high", "網域使用 Punycode 編碼，可能是以外觀相似字元偽裝的網域")
    if "@" in p.netloc:
        add("at_symbol", "high", "網址含有 @ 符號，瀏覽器實際會前往 @ 之後的網域")
    if p.scheme == "http":
        add("no_https", "medium", "網站未使用 HTTPS 加密連線")
    if ext.suffix in SUSPICIOUS_TLDS:
        add("suspicious_tld", "medium", f"使用常被濫用的頂級網域 .{ext.suffix}")
    if registered in SHORTENERS:
        add("shortener", "medium", "使用短網址服務，隱藏真正的目的地")
    if ext.subdomain and ext.subdomain.count(".") >= 2:
        add("many_subdomains", "medium", f"子網域層數過多（{ext.subdomain}），常用於混淆真正網域")
    if any(host == d or host.endswith("." + d) for d in FREE_HOSTING):
        add("free_hosting", "medium", f"網站架設在免費/雲端代管平台（{registered}），攻擊者常用來快速架設仿冒頁且不易被封鎖")
    if host.count("-") >= 3:
        add("many_hyphens", "low", "網域含多個連字號，常見於仿冒網域")
    if len(url) > 120:
        add("long_url", "low", f"網址長度異常（{len(url)} 字元）")
    look = None if is_ip else lookalike.check(registered)
    if look:
        add("lookalike", lookalike.severity(look), f"疑似仿冒 {look['brand']} 的官方網域 {look['official']}：{look['how']}")
    brand_hits = [w for w in BRAND_WORDS if w in host]
    if brand_hits and not is_ip:
        sev = "high" if ext.subdomain and any(w in ext.subdomain for w in brand_hits) else "medium"
        add("brand_keyword", sev, f"網域中出現品牌/敏感字詞 {', '.join(brand_hits)}，但不一定是官方網域")
    if re.search(r"/(r|redirect|redir|go|out|click)\.php$", p.path, re.I) or re.search(r"[?&](redirect|redir|goto|target)=http", url, re.I):
        add("redirect_script", "medium", "連結先經過轉址程式，真正的目的地被隱藏")
    if re.search(r"\.(exe|scr|apk|zip|rar|js|vbs|iso)(\?|$)", p.path, re.I):
        add("file_download", "high", "網址指向可執行檔或壓縮檔下載")

    return {
        "url": url,
        "scheme": p.scheme,
        "host": host,
        "registered_domain": registered,
        "subdomain": ext.subdomain,
        "tld": ext.suffix,
        "is_ip": is_ip,
        "findings": findings,
        "lookalike": look,
    }

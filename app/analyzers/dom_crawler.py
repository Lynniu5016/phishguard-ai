"""以 Playwright 無頭瀏覽器動態載入可疑網頁並萃取 DOM 特徵。

安全注意：此模組會實際連線至可疑網址，請在隔離環境（VM / Docker）中執行。
- 禁止下載、不執行任何表單送出、只截圖與讀取 DOM。
- 若 Playwright 或瀏覽器不可用，退回 httpx + BeautifulSoup 靜態分析。
"""
from __future__ import annotations

import asyncio
import re
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from app.analyzers.auth_checks import org_domain
from app.config import settings

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")

LOGIN_WORDS = ["sign in", "log in", "login", "password", "verify", "account", "登入", "密碼", "驗證", "帳號", "網路銀行", "信用卡"]

# 在頁面中執行的萃取腳本
EXTRACT_JS = r"""
() => {
  const abs = (u) => { try { return new URL(u, location.href).href } catch { return u || '' } };
  const forms = [...document.forms].map(f => ({
    action: abs(f.getAttribute('action') || location.href),
    method: (f.method || 'get').toLowerCase(),
    has_password: !!f.querySelector('input[type=password]'),
    inputs: [...f.querySelectorAll('input')].map(i => (i.type || 'text') + ':' + (i.name || i.id || '')).slice(0, 20),
  }));
  const links = [...document.querySelectorAll('a[href]')].map(a => abs(a.getAttribute('href')));
  const scripts = [...document.scripts].map(s => s.src).filter(Boolean);
  const icon = document.querySelector('link[rel*=icon]');
  return {
    title: document.title || '',
    text: (document.body ? document.body.innerText : '').slice(0, 4000),
    forms,
    password_fields: document.querySelectorAll('input[type=password]').length,
    iframes: document.querySelectorAll('iframe').length,
    hidden_iframes: [...document.querySelectorAll('iframe')].filter(f => f.width === '0' || f.height === '0' || getComputedStyle(f).display === 'none').length,
    links: links.slice(0, 300),
    scripts: scripts.slice(0, 100),
    favicon: icon ? abs(icon.getAttribute('href')) : '',
    meta_refresh: !!document.querySelector('meta[http-equiv="refresh" i]'),
    right_click_disabled: !!(document.oncontextmenu || (document.body && document.body.getAttribute('oncontextmenu'))),
    html_length: document.documentElement.outerHTML.length,
  };
}
"""


def _summarize(raw: Dict[str, Any], start_url: str, final_url: str) -> Dict[str, Any]:
    final_od = org_domain(urlparse(final_url).hostname or "")
    links = raw.get("links", [])
    ext_links = [l for l in links if l.startswith("http") and org_domain(urlparse(l).hostname or "") != final_od]
    forms = raw.get("forms", [])
    ext_forms = [f for f in forms if f.get("action", "").startswith("http")
                 and org_domain(urlparse(f["action"]).hostname or "") != final_od]
    text = (raw.get("title", "") + " " + raw.get("text", "")).lower()
    login_hits = sorted({w for w in LOGIN_WORDS if w in text})
    findings: List[Dict[str, str]] = []

    def add(key: str, sev: str, msg: str) -> None:
        findings.append({"key": key, "severity": sev, "message": msg})

    if raw.get("password_fields"):
        add("password_form", "high", f"頁面含 {raw['password_fields']} 個密碼輸入欄位，正在索取登入憑證")
    if ext_forms:
        add("external_form_action", "high", f"表單資料會送往外部網域：{urlparse(ext_forms[0]['action']).hostname}")
    if any(f.get("action", "").startswith("http:") and f.get("has_password") for f in forms):
        add("insecure_password_form", "high", "密碼以未加密的 HTTP 傳送")
    if raw.get("hidden_iframes"):
        add("hidden_iframe", "medium", f"頁面有 {raw['hidden_iframes']} 個隱藏 iframe")
    if raw.get("meta_refresh"):
        add("meta_refresh", "low", "頁面使用 meta refresh 自動跳轉")
    if links and len(ext_links) / max(len(links), 1) > 0.7 and raw.get("password_fields"):
        add("external_resources", "medium", "大部分連結指向其他網域，常見於複製官方頁面的仿冒站")
    if org_domain(urlparse(start_url).hostname or "") != final_od:
        add("cross_domain_redirect", "medium", f"網址被重新導向到不同網域：{urlparse(final_url).hostname}")
    if raw.get("right_click_disabled"):
        add("right_click_disabled", "low", "頁面禁止右鍵，試圖阻止使用者檢視原始碼")
    if login_hits and (raw.get("password_fields") or forms):
        add("login_lure", "medium", f"頁面文字出現登入/驗證字樣：{', '.join(login_hits[:6])}")

    return {
        "title": raw.get("title", "")[:200],
        "text_excerpt": re.sub(r"\s+", " ", raw.get("text", ""))[:600],
        "forms": forms[:10],
        "password_fields": raw.get("password_fields", 0),
        "iframes": raw.get("iframes", 0),
        "link_count": len(links),
        "external_link_ratio": round(len(ext_links) / max(len(links), 1), 2),
        "script_count": len(raw.get("scripts", [])),
        "favicon": raw.get("favicon", ""),
        "login_keywords": login_hits,
        "findings": findings,
    }


async def _crawl_playwright(url: str) -> Dict[str, Any]:
    from playwright.async_api import async_playwright

    shot_name = f"shot_{uuid.uuid4().hex[:12]}.png"
    redirects: List[str] = []
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"])
        try:
            ctx = await browser.new_context(user_agent=UA, accept_downloads=False, java_script_enabled=True,
                                            viewport={"width": 1280, "height": 800}, ignore_https_errors=True)
            page = await ctx.new_page()
            page.on("response", lambda r: redirects.append(f"{r.status} {r.url}") if 300 <= r.status < 400 else None)
            resp = await page.goto(url, timeout=settings.crawl_timeout_ms, wait_until="domcontentloaded")
            try:
                await page.wait_for_load_state("networkidle", timeout=4000)
            except Exception:  # noqa: BLE001
                pass
            raw = await page.evaluate(EXTRACT_JS)
            await page.screenshot(path=str(settings.generated_dir / shot_name), full_page=False)
            final_url = page.url
            status = resp.status if resp else None
        finally:
            await browser.close()
    data = _summarize(raw, url, final_url)
    data.update({"engine": "playwright", "reachable": True, "status": status, "final_url": final_url,
                 "redirect_chain": redirects[:10], "screenshot": f"/static/generated/{shot_name}"})
    return data


async def _crawl_static(url: str) -> Dict[str, Any]:
    async with httpx.AsyncClient(follow_redirects=True, timeout=settings.crawl_timeout_ms / 1000,
                                 headers={"User-Agent": UA}, verify=False) as client:
        resp = await client.get(url)
    soup = BeautifulSoup(resp.text[:2_000_000], "html.parser")
    final = str(resp.url)
    forms = []
    for f in soup.find_all("form"):
        forms.append({"action": urljoin(final, f.get("action") or final), "method": (f.get("method") or "get").lower(),
                      "has_password": bool(f.find("input", {"type": "password"})),
                      "inputs": [f"{i.get('type', 'text')}:{i.get('name', '')}" for i in f.find_all("input")][:20]})
    icon = soup.find("link", rel=lambda v: v and "icon" in " ".join(v if isinstance(v, list) else [v]))
    raw = {
        "title": soup.title.get_text(strip=True) if soup.title else "",
        "text": soup.get_text(" ", strip=True)[:4000],
        "forms": forms,
        "password_fields": len(soup.find_all("input", {"type": "password"})),
        "iframes": len(soup.find_all("iframe")),
        "hidden_iframes": len([i for i in soup.find_all("iframe") if i.get("width") == "0" or i.get("height") == "0"]),
        "links": [urljoin(final, a["href"]) for a in soup.find_all("a", href=True)][:300],
        "scripts": [s["src"] for s in soup.find_all("script", src=True)][:100],
        "favicon": urljoin(final, icon["href"]) if icon and icon.get("href") else "",
        "meta_refresh": bool(soup.find("meta", attrs={"http-equiv": re.compile("refresh", re.I)})),
        "right_click_disabled": bool(soup.body and soup.body.get("oncontextmenu")),
    }
    data = _summarize(raw, url, final)
    data.update({"engine": "httpx(靜態)", "reachable": True, "status": resp.status_code, "final_url": final,
                 "redirect_chain": [f"{r.status_code} {r.url}" for r in resp.history][:10], "screenshot": None})
    return data


def _blocked_target(url: str) -> Optional[str]:
    """不能讓可疑訊息裡的網址把爬蟲引去本機或內網（路由器、NAS、公司內部系統）。回傳擋下的原因。"""
    import ipaddress
    import socket
    from urllib.parse import urlparse

    p = urlparse(url)
    if p.scheme not in ("http", "https"):
        return f"只爬 http／https 網址（這個是 {p.scheme}:）"
    host = (p.hostname or "").lower()
    if not host:
        return "網址沒有主機名稱"
    if host in ("127.0.0.1", "localhost") and p.path.startswith("/demo/"):
        return None                       # 本機的訓練用仿冒頁
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return None                       # 解析不到：交給後面的連線錯誤處理
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            return f"{host} 指向內網或本機位址（{ip}），為了安全不自動打開"
    return None


async def crawl(url: str) -> Dict[str, Any]:
    if not settings.enable_live_crawl:
        return {"engine": "disabled", "reachable": None, "findings": [], "note": "已停用動態爬蟲（ENABLE_LIVE_CRAWL=false）"}
    if "://" not in url:
        url = "http://" + url
    if settings.crawl_block_private:
        why = await asyncio.get_running_loop().run_in_executor(None, _blocked_target, url)
        if why:
            return {"engine": "skipped", "reachable": None, "findings": [], "note": "未爬取：" + why}
    errors = []
    try:
        return await _crawl_playwright(url)
    except Exception as e:  # noqa: BLE001
        errors.append(f"playwright: {type(e).__name__}: {str(e)[:200]}")
    try:
        data = await _crawl_static(url)
        data["note"] = "Playwright 不可用，改用靜態擷取（" + errors[0][:120] + "）"
        return data
    except Exception as e:  # noqa: BLE001
        errors.append(f"httpx: {type(e).__name__}: {str(e)[:200]}")
    return {"engine": "none", "reachable": False, "findings": [],
            "note": "無法連線至網站（可能已下架、DNS 不存在或被封鎖）", "errors": errors}

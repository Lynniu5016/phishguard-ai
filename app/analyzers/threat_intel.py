"""威脅情報：VirusTotal API v3、RDAP（含 WHOIS port 43 備援）。"""
from __future__ import annotations

import asyncio
import base64
import re
import socket
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import httpx

from app.config import settings

VT_BASE = "https://www.virustotal.com/api/v3"


def _vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().strip("=")


def _vt_stats(attrs: Dict[str, Any]) -> Dict[str, Any]:
    stats = attrs.get("last_analysis_stats") or {}
    results = attrs.get("last_analysis_results") or {}
    flagged = [f"{eng}: {r.get('result')}" for eng, r in results.items()
               if r.get("category") in ("malicious", "suspicious")][:10]
    return {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "total": sum(v for v in stats.values() if isinstance(v, int)),
        "reputation": attrs.get("reputation"),
        "categories": list((attrs.get("categories") or {}).values())[:5],
        "flagged_by": flagged,
    }


async def virustotal_lookup(url: str, domain: str) -> Dict[str, Any]:
    if not settings.virustotal_api_key:
        return {"enabled": False, "note": "未設定 VIRUSTOTAL_API_KEY，略過 VirusTotal 查詢"}
    headers = {"x-apikey": settings.virustotal_api_key}
    out: Dict[str, Any] = {"enabled": True}
    async with httpx.AsyncClient(timeout=15, headers=headers) as client:
        try:
            r = await client.get(f"{VT_BASE}/urls/{_vt_url_id(url)}")
            if r.status_code == 200:
                out["url"] = _vt_stats(r.json()["data"]["attributes"])
                out["permalink"] = f"https://www.virustotal.com/gui/url/{r.json()['data']['id']}"
            elif r.status_code == 404:
                # 未曾被分析：送出掃描（結果稍後可查）
                s = await client.post(f"{VT_BASE}/urls", data={"url": url})
                out["url"] = {"note": "VirusTotal 尚無紀錄，已送出掃描" if s.status_code == 200 else f"送出掃描失敗 {s.status_code}"}
            else:
                out["url"] = {"error": f"HTTP {r.status_code}"}
        except Exception as e:  # noqa: BLE001
            out["url"] = {"error": str(e)[:200]}
        if domain:
            try:
                r = await client.get(f"{VT_BASE}/domains/{domain}")
                if r.status_code == 200:
                    out["domain"] = _vt_stats(r.json()["data"]["attributes"])
                else:
                    out["domain"] = {"error": f"HTTP {r.status_code}"}
            except Exception as e:  # noqa: BLE001
                out["domain"] = {"error": str(e)[:200]}
    return out


def _parse_date(s: str) -> Optional[datetime]:
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d", "%Y-%m-%dT%H:%M:%S.%fZ", "%d-%b-%Y"):
        try:
            d = datetime.strptime(s.strip(), fmt)
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def _whois_port43(domain: str) -> Dict[str, Any]:
    """RDAP 不支援時的 WHOIS 備援（IANA → 註冊局）。"""

    def query(server: str, q: str) -> str:
        with socket.create_connection((server, 43), timeout=6) as s:
            s.sendall((q + "\r\n").encode())
            chunks = []
            while True:
                b = s.recv(4096)
                if not b:
                    break
                chunks.append(b)
        return b"".join(chunks).decode("utf-8", "replace")

    tld = domain.rsplit(".", 1)[-1]
    iana = query("whois.iana.org", tld)
    m = re.search(r"whois:\s*(\S+)", iana)
    if not m:
        return {"source": "whois", "error": "找不到 WHOIS 伺服器"}
    text = query(m.group(1), domain)
    created = re.search(r"(?:Creation Date|created|Registered on|Registration Time):\s*(.+)", text, re.I)
    registrar = re.search(r"Registrar:\s*(.+)", text, re.I)
    return {"source": f"whois ({m.group(1)})",
            "created": created.group(1).strip() if created else None,
            "registrar": registrar.group(1).strip() if registrar else None}


async def rdap_lookup(domain: str) -> Dict[str, Any]:
    if not settings.enable_rdap or not domain:
        return {"enabled": False}
    info: Dict[str, Any] = {"enabled": True, "domain": domain}
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            r = await client.get(f"https://rdap.org/domain/{domain}", headers={"Accept": "application/rdap+json"})
        if r.status_code == 200:
            j = r.json()
            info["source"] = "rdap"
            for ev in j.get("events", []):
                if ev.get("eventAction") == "registration":
                    info["created"] = ev.get("eventDate")
                elif ev.get("eventAction") == "expiration":
                    info["expires"] = ev.get("eventDate")
            for ent in j.get("entities", []):
                if "registrar" in (ent.get("roles") or []):
                    vcard = (ent.get("vcardArray") or [None, []])[1]
                    for item in vcard:
                        if item and item[0] == "fn":
                            info["registrar"] = item[3]
            info["status"] = j.get("status", [])[:5]
        elif r.status_code == 404:
            info["note"] = "RDAP 查無此網域（可能未註冊或已被停用）"
            info["not_found"] = True
        else:
            raise RuntimeError(f"RDAP HTTP {r.status_code}")
    except Exception as e:  # noqa: BLE001
        try:
            info.update(await asyncio.get_running_loop().run_in_executor(None, _whois_port43, domain))
        except Exception as e2:  # noqa: BLE001
            info["error"] = f"RDAP: {str(e)[:100]}; WHOIS: {str(e2)[:100]}"

    if info.get("created"):
        d = _parse_date(str(info["created"]))
        if d:
            info["age_days"] = (datetime.now(timezone.utc) - d).days
    return info

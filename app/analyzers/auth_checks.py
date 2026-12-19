"""SPF / DKIM / DMARC 驗證。

策略：
1. 優先讀取收件伺服器寫入的 Authentication-Results / Received-SPF 標頭（最可信）。
2. 若標頭缺漏且啟用 DNS 檢查，則以 pyspf / dkimpy / dnspython 即時驗證。
"""
from __future__ import annotations

import re
from email.utils import parseaddr
from typing import Any, Dict, Optional

import tldextract

from app.config import settings

_tld = tldextract.TLDExtract(suffix_list_urls=())  # 使用內建 PSL，避免啟動時連網

LABELS = {
    "pass": "通過",
    "fail": "未通過",
    "softfail": "未通過（軟性失敗）",
    "neutral": "中立",
    "none": "無紀錄",
    "temperror": "暫時錯誤",
    "permerror": "設定錯誤",
    "policy": "政策拒絕",
    "unknown": "無法判定",
}


def org_domain(domain: str) -> str:
    if not domain:
        return ""
    ext = _tld(domain)
    return ext.registered_domain or domain.lower()


def _result(protocol: str, result: str, source: str, detail: str = "", **extra: Any) -> Dict[str, Any]:
    result = (result or "unknown").lower()
    return {
        "protocol": protocol,
        "result": result,
        "label": LABELS.get(result, result),
        "passed": result == "pass",
        "source": source,
        "detail": detail,
        **extra,
    }


def _from_auth_results(headers: list) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    # 最上方一筆 = 最終收件伺服器寫入
    for hdr in headers:
        h = " ".join(hdr.split())
        for proto in ("spf", "dkim", "dmarc"):
            if proto in out:
                continue
            m = re.search(rf"\b{proto}=(\w+)([^;]*)", h, re.I)
            if m:
                extra = {}
                d = re.search(r"header\.d=([^\s;]+)", m.group(2))
                if d:
                    extra["domain"] = d.group(1).lower()
                mf = re.search(r"smtp\.mailfrom=([^\s;]+)", m.group(2))
                if mf:
                    extra["domain"] = mf.group(1).split("@")[-1].lower()
                hf = re.search(r"header\.from=([^\s;]+)", m.group(2))
                if hf:
                    extra["domain"] = hf.group(1).lower()
                p = re.search(r"\bp=(\w+)", m.group(2))
                if p:
                    extra["policy"] = p.group(1).lower()
                out[proto] = _result(proto.upper(), m.group(1), "Authentication-Results 標頭",
                                     (proto + "=" + m.group(1) + m.group(2)).strip()[:300], **extra)
    return out


def _dns_txt(name: str) -> list:
    import dns.resolver

    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=4)
        return [b"".join(r.strings).decode("utf-8", "replace") for r in answers]
    except Exception:  # noqa: BLE001
        return []


def _live_spf(ip: Optional[str], sender: str, helo: str) -> Dict[str, Any]:
    if not ip or not sender:
        return _result("SPF", "none", "即時 DNS 驗證", "缺少寄件伺服器 IP 或寄件人位址，無法驗證")
    try:
        import spf

        res, expl = spf.check2(i=ip, s=sender, h=helo or sender.split("@")[-1])
        return _result("SPF", res, "即時 DNS 驗證", f"IP {ip} 對 {sender.split('@')[-1]} 的 SPF 結果：{res}（{expl}）",
                       domain=sender.split("@")[-1].lower())
    except Exception as e:  # noqa: BLE001
        return _result("SPF", "temperror", "即時 DNS 驗證", f"SPF 驗證錯誤：{e}")


def _live_dkim(raw: bytes, has_sig: bool, sig_domain: Optional[str]) -> Dict[str, Any]:
    if not has_sig:
        return _result("DKIM", "none", "即時 DNS 驗證", "郵件沒有 DKIM-Signature 簽章")
    try:
        import dkim

        ok = dkim.verify(raw, timeout=5)
        return _result("DKIM", "pass" if ok else "fail", "即時 DNS 驗證",
                       f"DKIM 簽章 (d={sig_domain}) 驗證{'成功' if ok else '失敗：內容遭竄改或公鑰不符'}",
                       domain=sig_domain)
    except Exception as e:  # noqa: BLE001
        return _result("DKIM", "temperror", "即時 DNS 驗證", f"DKIM 驗證錯誤：{e}", domain=sig_domain)


def _live_dmarc(from_domain: str, spf_r: Dict[str, Any], dkim_r: Dict[str, Any]) -> Dict[str, Any]:
    if not from_domain:
        return _result("DMARC", "none", "即時 DNS 驗證", "無法取得 From 網域")
    records = [r for r in _dns_txt(f"_dmarc.{from_domain}") if r.lower().startswith("v=dmarc1")]
    od = org_domain(from_domain)
    if not records and od != from_domain:
        records = [r for r in _dns_txt(f"_dmarc.{od}") if r.lower().startswith("v=dmarc1")]
    if not records:
        return _result("DMARC", "none", "即時 DNS 驗證", f"{from_domain} 未發布 DMARC 紀錄，無法防止網域偽冒")
    rec = records[0]
    p = re.search(r"\bp=(\w+)", rec)
    policy = p.group(1).lower() if p else "none"
    spf_aligned = spf_r.get("passed") and org_domain(spf_r.get("domain") or "") == od
    dkim_aligned = dkim_r.get("passed") and org_domain(dkim_r.get("domain") or "") == od
    passed = bool(spf_aligned or dkim_aligned)
    detail = (f"DMARC 政策 p={policy}；SPF 對齊={'是' if spf_aligned else '否'}，"
              f"DKIM 對齊={'是' if dkim_aligned else '否'}")
    return _result("DMARC", "pass" if passed else "fail", "即時 DNS 驗證", detail, policy=policy, domain=from_domain)


def check_email_auth(parsed: Dict[str, Any], raw: bytes) -> Dict[str, Dict[str, Any]]:
    results = _from_auth_results(parsed.get("authentication_results", []))

    if "spf" not in results and parsed.get("received_spf"):
        h = " ".join(parsed["received_spf"][0].split())
        m = re.match(r"(\w+)", h)
        if m:
            results["spf"] = _result("SPF", m.group(1), "Received-SPF 標頭", h[:300])

    sender = parseaddr(parsed.get("return_path") or "")[1] or parsed.get("from_address", "")
    hops = parsed.get("received_hops") or []
    first_hop = hops[0] if hops else {}

    if settings.enable_dns_auth_check:
        if "spf" not in results:
            results["spf"] = _live_spf(first_hop.get("ip"), sender, first_hop.get("from") or "")
        if "dkim" not in results:
            sig = (parsed.get("dkim_signatures") or [{}])[0]
            results["dkim"] = _live_dkim(raw, bool(parsed.get("dkim_signatures")), sig.get("d"))
        if "dmarc" not in results:
            results["dmarc"] = _live_dmarc(parsed.get("from_domain", ""), results["spf"], results["dkim"])
    else:
        for proto in ("spf", "dkim", "dmarc"):
            results.setdefault(proto, _result(proto.upper(), "unknown", "未驗證", "標頭缺少驗證結果且未啟用 DNS 即時驗證"))

    return {"spf": results["spf"], "dkim": results["dkim"], "dmarc": results["dmarc"]}

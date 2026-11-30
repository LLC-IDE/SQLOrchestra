"""
asn_shodan.py — ASN lookup + Shodan API для origin hunting.
"""
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
from typing import Dict, List, Optional

try:
    from curl_cffi import requests as cf_requests
    HAS_CFFI = True
except ImportError:
    import requests as std_requests
    HAS_CFFI = False


def _http_get(url: str, timeout: int = 15) -> Optional[str]:
    try:
        fn = cf_requests.get if HAS_CFFI else std_requests.get
        kw = {"timeout": timeout, "verify": False}
        if HAS_CFFI:
            kw["impersonate"] = "chrome120"
        r = fn(url, **kw)
        if r.status_code == 200:
            return r.text
    except Exception:
        pass
    return None


def ip_to_asn(ip: str) -> Optional[Dict[str, str]]:
    """Возвращает {'asn': 'AS12345', 'org': 'Name'} через ipinfo.io (free) или Cymru."""
    # ipinfo.io free (50k/мес без токена)
    txt = _http_get(f"https://ipinfo.io/{ip}/json")
    if txt:
        try:
            data = json.loads(txt)
            org = data.get("org", "")
            asn = ""
            if org.startswith("AS"):
                parts = org.split(" ", 1)
                asn = parts[0]
                org = parts[1] if len(parts) > 1 else ""
            if asn:
                return {"asn": asn, "org": org}
        except Exception:
            pass

    # fallback: Team Cymru whois (без токена)
    try:
        out = subprocess.run(
            ["whois", "-h", "whois.cymru.com", f" -v {ip}"],
            capture_output=True, text=True, timeout=8,
        ).stdout
        for line in out.splitlines():
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 5 and parts[0].startswith("AS"):
                return {"asn": parts[0], "org": parts[2]}
    except Exception:
        pass
    return None


def asn_prefixes(asn: str) -> List[str]:
    """Возвращает IPv4-префиксы ASN через bgp.he.net (HTML-парсинг)."""
    if not asn.startswith("AS"):
        asn = f"AS{asn}"
    url = f"https://bgp.he.net/{asn}"
    txt = _http_get(url, timeout=20)
    if not txt:
        return []
    # таблица: <td>1.2.3.0/24</td>
    prefixes = re.findall(r"<td>(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2})</td>", txt)
    return list(dict.fromkeys(prefixes))


def shodan_search(query: str, api_key: str, limit: int = 100) -> List[Dict]:
    """Поиск в Shodan. query — стандартный синтаксис (http.favicon.hash:..., ssl.cert.subject.cn:...)."""
    if not api_key:
        return []
    url = f"https://api.shodan.io/shodan/host/search?key={api_key}&query={query}&limit={limit}"
    txt = _http_get(url, timeout=30)
    if not txt:
        return []
    try:
        data = json.loads(txt)
        return data.get("matches", [])
    except Exception:
        return []


def shodan_origin_candidates(domain: str, favicon_hash: Optional[str],
                              api_key: str) -> List[str]:
    """Ищет IP origin через Shodan по favicon, title, cert CN."""
    if not api_key:
        print("[SHODAN] no api_key — пропуск", file=sys.stderr)
        return []

    queries = []
    if favicon_hash:
        queries.append(f"http.favicon.hash:{favicon_hash}")
    queries.append(f'ssl.cert.subject.cn:"{domain}"')
    queries.append(f'hostname:"{domain}"')
    # исключаем Cloudflare
    cf_filter = " -org:\"Cloudflare\" -net:104.16.0.0/13 -net:172.64.0.0/13"

    ips: List[str] = []
    for q in queries:
        full = q + cf_filter
        print(f"[SHODAN] query: {full}", file=sys.stderr)
        matches = shodan_search(full, api_key)
        for m in matches:
            ip = m.get("ip_str")
            if ip and ip not in ips:
                ips.append(ip)
        time.sleep(1.1)  # free tier: 1 req/sec
    return ips
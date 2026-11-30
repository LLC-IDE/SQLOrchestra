"""
origin_finder.py — поиск origin IP за Cloudflare.

Методы (все без платных API):
  1. crt.sh — Certificate Transparency: поддомены из сертификатов
  2. DNS records — MX, TXT (SPF), NS
  3. Common subdomain bruteforce (direct., origin., dev., staging., ...)
  4. Резолв всех найденных имён → отсев IP из CF-диапазонов
  5. Верификация: GET http://IP с Host: original_domain,
     сравнение title/favicon с оригиналом
  6. Port scan на найденных IP (80, 443, 8080, 8443, 8000, 3000, 5000, 8888, 9000)

Использование:
    python3 origin_finder.py www.zsu.gov.ua
    python3 origin_finder.py www.zsu.gov.ua --json
"""
from __future__ import annotations
import argparse
import concurrent.futures
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import sys
import urllib3
from dataclasses import dataclass, asdict
from typing import List, Optional
from urllib.parse import urlparse

urllib3.disable_warnings()

# Cloudflare IPv4 ranges (обновляй из https://www.cloudflare.com/ips-v4)
CF_RANGES = [ipaddress.ip_network(c) for c in [
    "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "104.16.0.0/13", "104.24.0.0/14", "108.162.192.0/18",
    "131.0.72.0/22", "141.101.64.0/18", "162.158.0.0/15",
    "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
    "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
]]

# Часто встречающиеся origin-поддомены (проверенные временем)
COMMON_SUBS = [
    "direct", "origin", "origin-www", "www-origin", "backend",
    "api", "api-origin", "admin", "cpanel", "webmail", "mail",
    "smtp", "pop", "imap", "ftp", "dev", "develop", "development",
    "staging", "stage", "test", "testing", "qa", "uat",
    "old", "legacy", "beta", "demo", "sandbox", "internal",
    "private", "secure", "vpn", "portal", "intranet", "extranet",
    "web", "web1", "web2", "app", "apps", "server", "server1",
    "host", "host1", "node", "node1", "lb", "balancer",
    "db", "database", "mysql", "postgres", "redis",
    "git", "gitlab", "jenkins", "ci", "cd", "build",
    "monitor", "nagios", "zabbix", "grafana", "kibana",
    "cdn", "static", "assets", "media", "img", "images",
]

# Порты для HTTP-скана
HTTP_PORTS = [80, 443, 8080, 8443, 8000, 8008, 8888, 3000, 5000, 9000, 9090]
HTTPS_HINT_PORTS = {443, 8443}


@dataclass
class OriginCandidate:
    ip: str
    source: str                # 'crt.sh', 'dns', 'subdomain', 'mx', 'spf', 'ns'
    hostname: str = ""         # откуда получен (sub.domain.com)
    ports: List[dict] = None   # [{"port": 8080, "scheme": "http", "status": 200}]
    verified: bool = False
    title_match: bool = False
    favicon_match: bool = False
    title: str = ""


def is_cf_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return any(a in net for net in CF_RANGES)
    except ValueError:
        return False


def resolve(host: str, timeout: float = 3.0) -> List[str]:
    try:
        socket.setdefaulttimeout(timeout)
        return list({info[4][0] for info in
                     socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)})
    except Exception:
        return []


def fetch_url(url: str, host_header: Optional[str] = None,
              timeout: float = 8.0) -> Optional[dict]:
    """GET url. host_header переопределяет Host (для vhost на origin)."""
    import urllib.request
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url)
    req.add_header("User-Agent",
                   "Mozilla/5.0 (compatible; OriginFinder/1.0)")
    if host_header:
        req.add_header("Host", host_header)
    try:
        with urllib.request.urlopen(req, timeout=timeout,
                                     context=ctx) as r:
            body = r.read(200_000).decode("utf-8", "replace")
            return {"status": r.status, "body": body,
                    "headers": dict(r.headers), "url": url}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "body": "", "headers": {}, "url": url}
    except Exception:
        return None


def extract_title(html: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", html,
                  re.IGNORECASE | re.DOTALL)
    return m.group(1).strip()[:200] if m else ""


def extract_favicon_hash(html: str, base_url: str) -> str:
    """Хеш ссылки на favicon (сам файл не качаем — сравниваем URL)."""
    m = re.search(r'<link[^>]+rel=["\'](?:shortcut )?icon["\'][^>]+'
                  r'href=["\']([^"\']+)', html, re.IGNORECASE)
    if not m:
        return ""
    href = m.group(1)
    return hashlib.md5(href.encode()).hexdigest()


# ---------- subdomain sources ----------

def from_crtsh(domain: str) -> List[str]:
    """crt.sh — Certificate Transparency Logs. Бесплатно, без ключей."""
    import urllib.request
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(url, timeout=20, context=ctx) as r:
            data = json.loads(r.read())
    except Exception:
        return []
    names = set()
    for entry in data:
        for n in (entry.get("name_value") or "").split("\n"):
            n = n.strip().lower()
            if n and "*" not in n:
                names.add(n)
    return sorted(names)


def from_common_subs(domain: str) -> List[str]:
    return [f"{s}.{domain}" for s in COMMON_SUBS]


def from_dns_records(domain: str) -> List[str]:
    """MX, NS, TXT (SPF) — часто не за CF."""
    out = []
    try:
        import dns.resolver  # dnspython
    except ImportError:
        return _from_dns_records_socket(domain)

    for rtype in ("MX", "NS", "TXT"):
        try:
            for r in dns.resolver.resolve(domain, rtype, lifetime=5):
                txt = str(r).lower()
                if rtype == "MX":
                    host = txt.split()[-1].rstrip(".")
                    if host:
                        out.append(host)
                elif rtype == "NS":
                    out.append(txt.rstrip("."))
                elif rtype == "TXT":
                    # SPF: v=spf1 include:_spf.google.com ip4:1.2.3.4 ...
                    for m in re.finditer(r"(?:include:|a:|mx:)([\w.-]+)",
                                          txt):
                        out.append(m.group(1).rstrip("."))
                    for m in re.finditer(r"ip4:([\d.]+)", txt):
                        out.append(m.group(1))
        except Exception:
            continue
    return list(set(out))


def _from_dns_records_socket(domain: str) -> List[str]:
    """Fallback без dnspython: только MX через subprocess dig/nslookup."""
    import subprocess
    out = []
    for rtype in ("MX", "NS"):
        try:
            r = subprocess.run(["dig", "+short", domain, rtype],
                               capture_output=True, text=True, timeout=5)
            for line in r.stdout.splitlines():
                line = line.strip().rstrip(".").lower()
                if line and not line.startswith(";"):
                    out.append(line.split()[-1] if rtype == "MX" else line)
        except Exception:
            continue
    return out


# ---------- verification + port scan ----------

def check_port(ip: str, port: int, host_header: str,
               timeout: float = 4.0) -> Optional[dict]:
    """Открыт ли порт + отвечает ли HTTP с правильным Host."""
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
        sock.close()
    except Exception:
        return None
    scheme = "https" if port in HTTPS_HINT_PORTS else "http"
    url = f"{scheme}://{ip}:{port}/"
    r = fetch_url(url, host_header=host_header, timeout=timeout + 2)
    if not r:
        return None
    return {"port": port, "scheme": scheme, "status": r["status"],
            "title": extract_title(r["body"]),
            "favicon_hash": extract_favicon_hash(r["body"], url),
            "_body": r["body"]}


def verify_candidate(cand: OriginCandidate, ref_title: str,
                     ref_favicon: str, host_header: str) -> None:
    """Пробует HTTP/HTTPS на стандартных портах и сверяет с оригиналом."""
    cand.ports = []
    for port in HTTP_PORTS:
        r = check_port(cand.ip, port, host_header)
        if r is None:
            continue
        cand.ports.append({k: v for k, v in r.items() if k != "_body"})
        if r["title"] and r["title"] == ref_title:
            cand.title_match = True
            cand.title = r["title"]
        if r["favicon_hash"] and r["favicon_hash"] == ref_favicon:
            cand.favicon_match = True
        if cand.title_match or cand.favicon_match:
            cand.verified = True


def find_origin(domain: str, verbose: bool = True) -> List[OriginCandidate]:
    domain = domain.lower().replace("https://", "").replace("http://", "").split("/")[0]
    # отсекаем www. — origin может быть на bare domain
    if domain.startswith("www."):
        bare = domain[4:]
    else:
        bare = domain

    def _log(m):
        if verbose:
            print(m, file=sys.stderr)

    # 1. Эталон — title + favicon с текущего (CF) URL
    _log(f"[*] Эталон с https://{domain}/")
    ref = fetch_url(f"https://{domain}/")
    ref_title = extract_title(ref["body"]) if ref else ""
    ref_favicon = extract_favicon_hash(ref["body"],
                                        f"https://{domain}/") if ref else ""
    _log(f"    title: {ref_title[:80]!r}")
    _log(f"    favicon_hash: {ref_favicon[:16]}")

    # 2. Собираем потенциальные имена
    names = set()
    _log("[*] crt.sh (Certificate Transparency)...")
    crtsh = from_crtsh(bare)
    _log(f"    {len(crtsh)} имён")
    names.update(crtsh)

    _log("[*] common subdomains...")
    for n in from_common_subs(bare):
        names.add(n)
    for n in from_common_subs(domain):
        names.add(n)

    _log("[*] DNS records (MX/NS/SPF)...")
    dns_names = from_dns_records(bare)
    _log(f"    {len(dns_names)} записей")
    names.update(dns_names)
    names.add(bare)
    names.add(domain)

    # 3. Резолвим всё, отсеиваем CF
    _log(f"[*] Резолв {len(names)} имён...")
    candidates: dict[str, OriginCandidate] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        futs = {ex.submit(resolve, n): n for n in names}
        for fut in concurrent.futures.as_completed(futs):
            n = futs[fut]
            try:
                ips = fut.result()
            except Exception:
                continue
            for ip in ips:
                if is_cf_ip(ip):
                    continue
                if ip not in candidates:
                    src = ("crt.sh" if n in crtsh
                           else "dns" if n in dns_names
                           else "subdomain" if n.endswith(f".{bare}") and n != bare
                           else "direct")
                    candidates[ip] = OriginCandidate(
                        ip=ip, source=src, hostname=n)

    _log(f"    не-CF IP: {len(candidates)}")

    # 4. Верификация через title/favicon + сканирование портов
    _log("[*] Верификация (title/favicon + port scan)...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        futs = {ex.submit(verify_candidate, c, ref_title, ref_favicon,
                          domain): c for c in candidates.values()}
        for fut in concurrent.futures.as_completed(futs):
            try:
                fut.result()
            except Exception:
                pass

    # 5. Сортируем: verified → есть порты → есть source
    result = sorted(
        candidates.values(),
        key=lambda c: (not c.verified, not c.ports, c.ip),
    )
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("domain")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    cands = find_origin(args.domain, verbose=not args.json)

    if args.json:
        print(json.dumps([asdict(c) for c in cands], indent=2))
        return

    print()
    print("=" * 70)
    if not cands:
        print("Origin не найден. Все IP либо CF, либо за CDN/WAF.")
        return
    print(f"Найдено {len(cands)} не-CF IP:")
    for c in cands:
        mark = "✓✓" if c.verified else "?"
        title = f" title={c.title[:40]!r}" if c.title else ""
        src = f" from {c.hostname} ({c.source})" if c.hostname else ""
        print(f"  {mark} {c.ip}{src}{title}")
        for p in (c.ports or []):
            print(f"      :{p['port']:<5} {p['scheme']:<5} "
                  f"status={p['status']} title={p['title'][:40]!r}")
        if not c.ports:
            print(f"      (ни один HTTP-порт не ответил)")


if __name__ == "__main__":
    main()
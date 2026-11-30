"""
origin_hunter.py v3.1 — passive recon + full 1-65535 scan + active probes.
"""
import concurrent.futures
import ipaddress
import json
import re
import socket
import ssl
import struct
import subprocess as _sp
import sys
import time
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Tuple

try:
    from curl_cffi import requests as cf_requests
    HAS_CFFI = True
except ImportError:
    import requests as std_requests
    HAS_CFFI = False

try:
    from db_matrix import DB_PORTS
except ImportError:
    DB_PORTS = {
        3306: ("mysql", "handshake"),
        5432: ("postgresql", "SSLRequest"),
        1433: ("mssql", "TDS"),
        6379: ("redis", "PING"),
        27017: ("mongodb", "isMaster"),
        9200: ("elasticsearch", "HTTP"),
        11211: ("memcached", "version"),
    }

CF_RANGES = [ipaddress.ip_network(c) for c in [
    "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "104.16.0.0/13", "104.24.0.0/14", "108.162.192.0/18",
    "131.0.72.0/22", "141.101.64.0/18", "162.158.0.0/15",
    "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
    "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
]]
# --- asn+shodan extension ---
try:
    import asn_shodan
    HAS_ASN_SHODAN = True
except ImportError:
    HAS_ASN_SHODAN = False
# --- /asn+shodan extension ---

WEB_PORTS = {80, 443, 8000, 8008, 8080, 8081, 8443, 8888,
             3000, 5000, 9000, 9090, 15672, 8161}
TLS_PORTS = {443, 8443, 993, 995, 465, 636, 989, 990, 5061,
             2376, 5986, 6443, 18091}

MAX_OPEN_PORTS = 2000
TOP_PORTS_PRIORITY = [80, 443, 8080, 8443, 8000, 3000, 5000, 9000, 22,
                      3306, 5432, 1433, 6379, 27017, 9200, 11211]

SCAN_TIMEOUT = 0.8
PROBE_TIMEOUT = 2.5
SCAN_WORKERS = 400
FINGERPRINT_WORKERS = 50


@dataclass
class PortResult:
    port: int
    state: str = "open"
    service: str = "unknown"
    probe: str = ""
    banner: str = ""
    tls: bool = False
    http_status: int = 0
    http_title: str = ""


@dataclass
class HunterCandidate:
    ip: str
    source: str
    hostname: str = ""
    open_ports: List[PortResult] = field(default_factory=list)


class OriginHunter:
    def __init__(self, domain: str, verbose: bool = False):
        self.domain = domain.lower().replace("https://", "") \
            .replace("http://", "").split("/")[0]
        self.bare_domain = self.domain[4:] if self.domain.startswith("www.") \
            else self.domain
        self.verbose = verbose
        self.candidates: Dict[str, HunterCandidate] = {}

    def log(self, msg: str):
        if self.verbose:
            print(f"[HUNTER] {msg}", file=sys.stderr)

    # ============ Phase 1: passive ============

    def collect_passive(self):
        self.log("Фаза 1: пассивный сбор...")
        sources = [
            ("crt.sh",       self._from_crtsh),
            ("certspotter",  self._from_certspotter),
            ("hackertarget", self._from_hackertarget),
            ("rapiddns",     self._from_rapiddns),
            ("urlscan",      self._from_urlscan),
            ("otx",          self._from_otx),
            ("dns-records",  self._from_spf_mx),
            ("subdomains",   self._from_subdomains),
        ]
        for name, fn in sources:
            before = len(self.candidates)
            try:
                fn()
            except Exception as e:
                self.log(f"  [{name}] EXCEPTION: {type(e).__name__}: {e}")
                continue
            delta = len(self.candidates) - before
            marker = "+" if delta else "-"
            self.log(f"  [{name}] {marker}{delta} кандидатов")
        if not self.candidates:
            self.log("⚠ 0 кандидатов — источники пусты или всё за CF")
        else:
            self.log(f"Итого: {len(self.candidates)} не-CF IP")

    def _from_crtsh(self):
        try:
            url = f"https://crt.sh/?q=%25.{self.bare_domain}&output=json"
            r = (cf_requests if HAS_CFFI else std_requests).get(
                url, timeout=20, verify=False)
            text = r.text.lstrip()
            if text.startswith("{") or text.startswith("["):
                for e in r.json():
                    for n in (e.get("name_value") or "").split("\n"):
                        n = n.strip().lower()
                        if n and "*" not in n:
                            self._add_hostname(n, "crt.sh")
            else:
                self.log(f"    crt.sh вернул не-JSON ({len(text)} байт)")
        except Exception as e:
            self.log(f"    crt.sh: {type(e).__name__}: {e}")

    def _from_certspotter(self):
        try:
            url = (f"https://api.certspotter.com/v1/issuances"
                   f"?domain={self.bare_domain}&include_subdomains=true"
                   f"&expand=dns_names")
            r = (cf_requests if HAS_CFFI else std_requests).get(
                url, timeout=20, verify=False)
            if r.status_code != 200:
                self.log(f"    certspotter HTTP {r.status_code}")
                return
            for entry in r.json():
                for n in entry.get("dns_names") or []:
                    n = n.strip().lower()
                    if n and "*" not in n:
                        self._add_hostname(n, "certspotter")
        except Exception as e:
            self.log(f"    certspotter: {type(e).__name__}: {e}")

    def _from_hackertarget(self):
        try:
            url = (f"https://api.hackertarget.com/hostsearch/?q="
                   f"{self.bare_domain}")
            r = (cf_requests if HAS_CFFI else std_requests).get(
                url, timeout=20, verify=False)
            text = r.text.strip()
            if "error" in text.lower() or "API count exceeded" in text:
                self.log(f"    hackertarget: {text[:80]}")
                return
            for line in text.splitlines():
                if "," in line:
                    hostname, ip = line.split(",", 1)
                    ip = ip.strip()
                    if self._valid_ip(ip):
                        self._add_ip(ip, "hackertarget", hostname.strip())
        except Exception as e:
            self.log(f"    hackertarget: {type(e).__name__}: {e}")

    def _from_rapiddns(self):
        try:
            url = f"https://rapiddns.io/subdomain/{self.bare_domain}?full=1"
            r = (cf_requests if HAS_CFFI else std_requests).get(
                url, timeout=20, verify=False)
            if r.status_code != 200:
                self.log(f"    rapiddns HTTP {r.status_code}")
                return
            pat = (r"<td>([\w.-]+\." + re.escape(self.bare_domain)
                   + r")</td>\s*<td>([\d.]+)</td>")
            for m in re.finditer(pat, r.text):
                hostname, ip = m.group(1), m.group(2)
                if self._valid_ip(ip):
                    self._add_ip(ip, "rapiddns", hostname)
        except Exception as e:
            self.log(f"    rapiddns: {type(e).__name__}: {e}")

    def _from_urlscan(self):
        try:
            url = (f"https://urlscan.io/api/v1/search/"
                   f"?q=domain:{self.bare_domain}&size=100")
            r = (cf_requests if HAS_CFFI else std_requests).get(
                url, timeout=20, verify=False)
            if r.status_code != 200:
                self.log(f"    urlscan HTTP {r.status_code}")
                return
            for res in r.json().get("results", []):
                page = res.get("page", {})
                if page.get("domain") == self.bare_domain and page.get("ip"):
                    self._add_ip(page["ip"], "urlscan", page["domain"])
        except Exception as e:
            self.log(f"    urlscan: {type(e).__name__}: {e}")

    def _from_otx(self):
        try:
            url = (f"https://otx.alienvault.com/api/v1/indicators/"
                   f"domain/{self.bare_domain}/passive_dns")
            r = (cf_requests if HAS_CFFI else std_requests).get(
                url, timeout=15, verify=False)
            if r.status_code == 429:
                self.log(f"    otx: 429 rate limit")
                return
            if r.status_code != 200:
                self.log(f"    otx HTTP {r.status_code}")
                return
            for rec in r.json().get("passive_dns", []):
                if rec.get("address"):
                    self._add_ip(rec["address"], "otx",
                                 rec.get("hostname", ""))
        except Exception as e:
            self.log(f"    otx: {type(e).__name__}: {e}")

    def _from_spf_mx(self):
        try:
            import dns.resolver
            resolver = dns.resolver.Resolver()
            resolver.timeout = 5
            resolver.lifetime = 5
            for rtype in ("MX", "NS"):
                try:
                    for r in resolver.resolve(self.bare_domain, rtype):
                        txt = str(r).lower()
                        if rtype == "MX":
                            host = txt.split()[-1].rstrip(".")
                            if host:
                                self._add_hostname(host, "MX")
                        else:
                            self._add_hostname(txt.rstrip("."), "NS")
                except Exception as e:
                    self.log(f"    dns {rtype}: {type(e).__name__}")
            try:
                for r in resolver.resolve(self.bare_domain, "TXT"):
                    txt = str(r).lower()
                    if "v=spf1" in txt:
                        for m in re.finditer(r"ip4:([\d.]+)", txt):
                            self._add_ip(m.group(1), "SPF")
                        for m in re.finditer(
                                r"(?:include:|a:|mx:)([\w.-]+)", txt):
                            self._add_hostname(m.group(1).rstrip("."),
                                               "SPF")
            except Exception as e:
                self.log(f"    dns TXT: {type(e).__name__}")
            return
        except ImportError:
            self.log("    dnspython нет, fallback на dig")
        for rtype in ("MX", "TXT"):
            try:
                out = _sp.run(["dig", "+short", self.bare_domain, rtype],
                              capture_output=True, text=True,
                              timeout=5).stdout
                for line in out.splitlines():
                    line = line.strip()
                    if rtype == "MX" and line:
                        self._add_hostname(line.split()[-1].rstrip("."),
                                           "MX")
                    elif rtype == "TXT" and "v=spf1" in line:
                        for m in re.finditer(r"ip4:([\d.]+)", line):
                            self._add_ip(m.group(1), "SPF")
            except FileNotFoundError:
                self.log("    dig не установлен — apt install dnsutils")
                break
            except Exception as e:
                self.log(f"    dig {rtype}: {type(e).__name__}")

    def _from_subdomains(self):
        for sub in ["direct", "origin", "backend", "api", "admin", "dev",
                    "staging", "test", "mail", "vpn", "portal", "db",
                    "database", "mysql", "postgres", "redis", "mongo",
                    "git", "gitlab", "jenkins", "ci", "cdn", "static"]:
            self._add_hostname(f"{sub}.{self.bare_domain}", "subdomain")

    def _add_hostname(self, hostname: str, source: str):
        try:
            for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
                self._add_ip(info[4][0], source, hostname)
        except Exception:
            pass

    def _add_ip(self, ip: str, source: str, hostname: str = ""):
        if self._is_cf_ip(ip):
            return
        if ip not in self.candidates:
            self.candidates[ip] = HunterCandidate(
                ip=ip, source=source, hostname=hostname)

    def _is_cf_ip(self, ip: str) -> bool:
        try:
            a = ipaddress.ip_address(ip)
            return any(a in n for n in CF_RANGES)
        except ValueError:
            return False

    def _valid_ip(self, s: str) -> bool:
        try:
            ipaddress.ip_address(s)
            return True
        except ValueError:
            return False

    # ============ Phase 2: full scan ============

    def _tcp_connect(self, ip: str, port: int) -> bool:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(SCAN_TIMEOUT)
            r = s.connect_ex((ip, port))
            s.close()
            return r == 0
        except Exception:
            return False

    def _scan_all_ports(self, ip: str) -> List[int]:
        self.log(f"[{ip}] scan 1-65535 (workers={SCAN_WORKERS})...")
        open_ports = []
        t0 = time.time()
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=SCAN_WORKERS) as ex:
            futs = {ex.submit(self._tcp_connect, ip, p): p
                    for p in range(1, 65536)}
            done = 0
            for fut in concurrent.futures.as_completed(futs):
                done += 1
                if fut.result():
                    open_ports.append(futs[fut])
                if done % 10000 == 0:
                    self.log(f"[{ip}] {done}/65535 "
                             f"(open={len(open_ports)})")
        self.log(f"[{ip}] scan done: {len(open_ports)} "
                 f"open за {time.time() - t0:.1f}s")
        return sorted(open_ports)

    # ============ Phase 3: fingerprint ============

    def _grab_banner(self, ip, port) -> Tuple[str, bool]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.5)
            s.connect((ip, port))
            try:
                data = s.recv(2048)
            except socket.timeout:
                data = b""
            s.close()
            is_tls = data[:2] == b"\x16\x03"
            return data.decode("latin-1", "replace").strip(), is_tls
        except Exception:
            return "", False

    def _http_probe(self, ip, port, method="GET", tls=False,
                    body=b"") -> Optional[dict]:
        try:
            if tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                s = ctx.wrap_socket(
                    socket.create_connection((ip, port),
                                             timeout=PROBE_TIMEOUT),
                    server_hostname=self.domain)
            else:
                s = socket.create_connection((ip, port),
                                             timeout=PROBE_TIMEOUT)
            s.settimeout(PROBE_TIMEOUT)
            host = self.domain or ip
            req = (f"{method} / HTTP/1.1\r\n"
                   f"Host: {host}\r\n"
                   f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; "
                   f"x64) Chrome/124.0.0.0\r\n"
                   f"Accept: */*\r\n")
            if method == "POST" and body:
                req += ("Content-Type: "
                        "application/x-www-form-urlencoded\r\n"
                        f"Content-Length: {len(body)}\r\n")
            req += "Connection: close\r\n\r\n"
            s.sendall(req.encode() + body)
            raw = b""
            while len(raw) < 16384:
                try:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
                except socket.timeout:
                    break
            s.close()
            text = raw.decode("utf-8", "replace")
            if not text.startswith("HTTP/"):
                return None
            m = re.match(r"HTTP/[\d.]+\s+(\d+)", text)
            status = int(m.group(1)) if m else 0
            _, _, body_str = text.partition("\r\n\r\n")
            tm = re.search(r"<title[^>]*>(.*?)</title>", body_str,
                           re.I | re.DOTALL)
            return {"status": status,
                    "title": tm.group(1).strip()[:120] if tm else ""}
        except Exception:
            return None

    def _try_tls(self, ip, port) -> bool:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(
                socket.create_connection((ip, port),
                                         timeout=PROBE_TIMEOUT),
                server_hostname=self.domain)
            v = s.version()
            s.close()
            return v is not None
        except Exception:
            return False

    def _probe_redis(self, ip, port):
        try:
            s = socket.create_connection((ip, port), timeout=PROBE_TIMEOUT)
            s.settimeout(PROBE_TIMEOUT)
            s.sendall(b"PING\r\n")
            d = s.recv(256)
            s.close()
            return b"PONG" in d or b"NOAUTH" in d
        except Exception:
            return False

    def _probe_mysql(self, ip, port):
        try:
            s = socket.create_connection((ip, port), timeout=PROBE_TIMEOUT)
            s.settimeout(PROBE_TIMEOUT)
            d = s.recv(256)
            s.close()
            if len(d) >= 5 and d[4] == 0x0a:
                vs = d[5:].split(b"\x00")[0].decode("latin-1", "replace")
                return (bool(re.match(r"^\d+\.\d+", vs))
                        or "mysql" in vs.lower())
            return False
        except Exception:
            return False

    def _probe_postgres(self, ip, port):
        try:
            s = socket.create_connection((ip, port), timeout=PROBE_TIMEOUT)
            s.settimeout(PROBE_TIMEOUT)
            s.sendall(b"\x00\x00\x00\x08\x04\xd2\x16\x2f")
            d = s.recv(1)
            s.close()
            return d in (b"S", b"N")
        except Exception:
            return False

    def _probe_mssql(self, ip, port):
        try:
            s = socket.create_connection((ip, port), timeout=PROBE_TIMEOUT)
            s.settimeout(PROBE_TIMEOUT)
            pl = (b"\x12\x01\x00\x2f\x00\x00\x01\x00\x00\x00\x1a\x00"
                  b"\x06\x01\x00\x20\x00\x01\x02\x00\x21\x00\x01\x03"
                  b"\x00\x22\x00\x04\x04\x26\x00\x01\xff\x09\x00\x00"
                  b"\x00\x00\x00\x00\x00\x00\x00\x00")
            s.sendall(pl)
            d = s.recv(1024)
            s.close()
            return len(d) > 8 and d[0] == 0x04
        except Exception:
            return False

    def _probe_mongodb(self, ip, port):
        try:
            s = socket.create_connection((ip, port), timeout=PROBE_TIMEOUT)
            s.settimeout(PROBE_TIMEOUT)
            bson = b"\x13\x00\x00\x00\x10isMaster\x00\x01\x00\x00\x00"
            op = b"\x00" * 5 + b"\x00" * 8
            total = len(op) + len(bson) + 16
            s.sendall(struct.pack("<iiii", total, 1, 0, 2004) + op + bson)
            d = s.recv(4096)
            s.close()
            low = d.lower()
            return b"ismaster" in low or b"ok" in low
        except Exception:
            return False

    def _probe_memcached(self, ip, port):
        try:
            s = socket.create_connection((ip, port), timeout=PROBE_TIMEOUT)
            s.settimeout(PROBE_TIMEOUT)
            s.sendall(b"version\r\n")
            d = s.recv(64)
            s.close()
            return b"VERSION" in d
        except Exception:
            return False

    def _fingerprint(self, ip: str, port: int) -> PortResult:
        r = PortResult(port=port)
        banner, tls_hint = self._grab_banner(ip, port)

        if tls_hint or port in TLS_PORTS:
            if self._try_tls(ip, port):
                r.tls = True
                hr = self._http_probe(ip, port, "GET", tls=True)
                if hr:
                    r.service = "https"
                    r.http_status = hr["status"]
                    r.http_title = hr["title"]
                    r.probe = "tls+GET"
                    pr = self._http_probe(ip, port, "POST", tls=True,
                                          body=b"q=test")
                    if pr and pr["status"] < 500:
                        r.probe = "tls+GET+POST"
                    return r

        hr = self._http_probe(ip, port, "GET")
        if hr:
            r.service = "http"
            r.http_status = hr["status"]
            r.http_title = hr["title"]
            r.probe = "GET"
            pr = self._http_probe(ip, port, "POST",
                                  body=b"q=test&search=test")
            if pr and pr["status"] < 500:
                r.probe = "GET+POST"
            return r

        b = (banner or "").lower()
        if b:
            if "ssh-" in b:
                r.service, r.probe = "ssh", "banner"
                return r
            if "mysql" in b or "mariadb" in b:
                r.service, r.probe = "mysql", "banner"
                return r
            if "postgresql" in b:
                r.service, r.probe = "postgresql", "banner"
                return r
            if b.startswith("220") and "smtp" in b:
                r.service, r.probe = "smtp", "banner"
                return r
            if b.startswith("+ok"):
                r.service, r.probe = "pop3", "banner"
                return r
            if b.startswith("* ok"):
                r.service, r.probe = "imap", "banner"
                return r

        if self._probe_redis(ip, port):
            r.service, r.probe = "redis", "PING"
            return r
        if self._probe_mysql(ip, port):
            r.service, r.probe = "mysql", "handshake"
            return r
        if self._probe_postgres(ip, port):
            r.service, r.probe = "postgresql", "SSLRequest"
            return r
        if self._probe_mssql(ip, port):
            r.service, r.probe = "mssql", "TDS"
            return r
        if self._probe_mongodb(ip, port):
            r.service, r.probe = "mongodb", "isMaster"
            return r
        if self._probe_memcached(ip, port):
            r.service, r.probe = "memcached", "version"
            return r

        if port in DB_PORTS:
            r.service = DB_PORTS[port][0]
            r.probe = f"port-hint ({DB_PORTS[port][1]})"
            return r

        r.service = "unknown"
        r.probe = "none"
        return r

    def scan_candidate(self, cand: HunterCandidate):
        ports = self._scan_all_ports(cand.ip)
        if not ports:
            return
        if len(ports) > MAX_OPEN_PORTS:
            self.log(f"[{cand.ip}] ⚠ {len(ports)} open > {MAX_OPEN_PORTS} "
                     f"(sinkhole/SG) — fingerprint только TOP-{len(TOP_PORTS_PRIORITY)}")
            ports = [p for p in ports if p in TOP_PORTS_PRIORITY]
        self.log(f"[{cand.ip}] fingerprint {len(ports)} портов...")
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=FINGERPRINT_WORKERS) as ex:
            futs = {ex.submit(self._fingerprint, cand.ip, p): p
                    for p in ports}
            for fut in concurrent.futures.as_completed(futs):
                try:
                    cand.open_ports.append(fut.result())
                except Exception as exc:
                    self.log(f"fp {futs[fut]}: {exc}")

    def scan_all(self):
        for c in list(self.candidates.values()):
            self.scan_candidate(c)

    # ============ Results ============

    def get_http_endpoints(self) -> List[str]:
        urls = []
        for c in self.candidates.values():
            for p in c.open_ports:
                if p.service in ("http", "https") and \
                   0 < p.http_status < 400:
                    urls.append(f"{p.service}://{c.ip}:{p.port}")
        return list(dict.fromkeys(urls))

    def get_db_endpoints(self) -> Dict[str, List[str]]:
        out: Dict[str, List[str]] = {}
        db_services = {
            "mysql", "mariadb", "postgresql", "mssql", "oracle",
            "mongodb", "redis", "cassandra", "elasticsearch",
            "couchdb", "memcached", "neo4j", "clickhouse",
            "cockroachdb", "tidb", "yugabytedb", "db2", "firebird",
            "sybase", "informix", "hsqldb", "influxdb", "prometheus",
        }
        for c in self.candidates.values():
            for p in c.open_ports:
                if p.service in db_services:
                    out.setdefault(p.service, []).append(
                        f"{c.ip}:{p.port}")
        return out

    def get_rce_endpoints(self) -> Dict[str, List[str]]:
        out: Dict[str, List[str]] = {}
        for c in self.candidates.values():
            for p in c.open_ports:
                if p.service in ("redis", "docker", "k8s-api",
                                 "rabbitmq-mgmt", "activemq-mgmt"):
                    out.setdefault(p.service, []).append(
                        f"{c.ip}:{p.port}")
        return out

    def get_results(self) -> List[dict]:
        return [asdict(c) for c in self.candidates.values()
                if c.open_ports]
    def shodan_origin(self, api_key: str) -> List[str]:
        """Поиск origin через Shodan API."""
        if not HAS_ASN_SHODAN or not api_key:
            self.log("Shodan: no api_key или asn_shodan не установлен")
            return []
        self.log("Shodan: поиск origin...")
        # favicon hash с текущего URL
        favicon_hash = None
        try:
            fn = cf_requests if HAS_CFFI else std_requests
            r = fn.get(f"https://{self.domain}/favicon.ico",
                       timeout=10, verify=False)
            if r.status_code == 200 and r.content:
                # mmh3 hash favicon (как в Shodan)
                import mmh3
                favicon_hash = str(mmh3.hash(r.content))
        except Exception:
            pass
        ips = asn_shodan.shodan_origin_candidates(
            self.bare_domain, favicon_hash, api_key)
        for ip in ips:
            if not self._is_cf_ip(ip) and ip not in self.candidates:
                self.candidates[ip] = HunterCandidate(
                    ip=ip, source="shodan", hostname="")
        self.log(f"Shodan: +{len(ips)} IP")
        return ips
    def scan_asn(self, asn: str) -> None:
        """Сканирует все IPv4-префиксы ASN."""
        if not HAS_ASN_SHODAN:
            self.log("asn_shodan не установлен")
            return
        self.log(f"ASN scan: {asn}")
        prefixes = asn_shodan.asn_prefixes(asn)
        if not prefixes:
            self.log(f"ASN {asn}: префиксы не найдены")
            return
        self.log(f"ASN {asn}: {len(prefixes)} префиксов")
        for pfx in prefixes[:20]:  # ограничим 20 /24
            try:
                net = ipaddress.ip_network(pfx, strict=False)
                if net.num_addresses > 1024:
                    continue
                for host in list(net.hosts())[:256]:
                    ip = str(host)
                    if self._is_cf_ip(ip):
                        continue
                    if ip not in self.candidates:
                        self.candidates[ip] = HunterCandidate(
                            ip=ip, source=f"asn:{asn}", hostname="")
            except Exception:
                continue
        self.log(f"ASN {asn}: добавлено {len(self.candidates)} IP-кандидатов")


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: origin_hunter.py <domain> [--json]")
    domain = sys.argv[1]
    want_json = "--json" in sys.argv
    h = OriginHunter(domain, verbose=not want_json)
    h.collect_passive()
    h.scan_all()
    if want_json:
        print(json.dumps(h.get_results(), indent=2, default=str))
        return
    print("\n" + "=" * 72)
    print(f"HTTP endpoints ({len(h.get_http_endpoints())}):")
    for u in h.get_http_endpoints():
        print(f"  {u}")
    for svc, eps in h.get_db_endpoints().items():
        print(f"\n{svc} ({len(eps)}):")
        for e in eps[:10]:
            print(f"  {e}")
    for svc, eps in h.get_rce_endpoints().items():
        print(f"\n[!] {svc} без auth ({len(eps)}):")
        for e in eps[:5]:
            print(f"  {e}")


if __name__ == "__main__":
    main()

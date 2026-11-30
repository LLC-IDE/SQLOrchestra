"""
origin_hunter.py — Продвинутый поиск origin IP за CDN/WAF.
Фокус на нестандартные порты и идентификацию протоколов по баннерам.
"""
import json
import re
import socket
import ssl
import hashlib
import concurrent.futures
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Optional, Set, Tuple
from urllib.parse import urlparse

try:
    from curl_cffi import requests as cf_requests
    HAS_CFFI = True
except ImportError:
    import requests as std_requests
    HAS_CFFI = False

# --- Конфигурация ---
COMMON_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 445, 993, 995,
                1433, 1521, 2049, 2375, 3306, 3389, 5432, 5900,
                6379, 8080, 8443, 9000, 9200, 11211, 27017]

WEB_PORTS = {80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 3000, 5000, 9000}
HTTPS_HINT_PORTS = {443, 8443}

@dataclass
class HunterCandidate:
    ip: str
    source: str
    hostname: str = ""
    open_ports: Dict[int, str] = field(default_factory=dict)  # port -> banner_summary
    is_web: bool = False
    web_info: dict = field(default_factory=dict)
    verified: bool = False
    notes: str = ""

class OriginHunter:
    def __init__(self, domain: str, verbose: bool = False):
        self.domain = domain.lower().replace("https://", "").replace("http://", "").split("/")[0]
        self.bare_domain = self.domain[4:] if self.domain.startswith("www.") else self.domain
        self.verbose = verbose
        self.candidates: Dict[str, HunterCandidate] = {}
        self.ref_html = ""
        self.ref_favicon_mmh3 = ""
        self.ref_ssl_fingerprint = ""

    def log(self, msg: str):
        if self.verbose:
            print(f"[HUNTER] {msg}")

    # ---------- Фаза 1: Пассивный сбор ----------
    def collect_passive(self):
        self.log("Фаза 1: Пассивный сбор кандидатов...")
        # 1. crt.sh
        self._from_crtsh()
        # 2. Исторический DNS (AlienVault OTX)
        self._from_otx()
        # 3. SPF / MX
        self._from_spf_mx()
        # 4. Общие поддомены
        self._from_subdomains()
        self.log(f"Найдено {len(self.candidates)} уникальных IP-кандидатов.")

    def _from_crtsh(self):
        try:
            url = f"https://crt.sh/?q=%25.{self.bare_domain}&output=json"
            resp = (cf_requests if HAS_CFFI else std_requests).get(url, timeout=20, verify=False)
            data = resp.json()
            for entry in data:
                for name in (entry.get("name_value") or "").split("\n"):
                    name = name.strip().lower()
                    if name and "*" not in name:
                        self._add_hostname(name, "crt.sh")
        except Exception as e:
            self.log(f"crt.sh error: {e}")

    def _from_otx(self):
        try:
            url = f"https://otx.alienvault.com/api/v1/indicators/domain/{self.bare_domain}/passive_dns"
            resp = (cf_requests if HAS_CFFI else std_requests).get(url, timeout=15, verify=False)
            data = resp.json()
            for record in data.get("passive_dns", []):
                ip = record.get("address")
                hostname = record.get("hostname", "")
                if ip:
                    self._add_ip(ip, "otx", hostname)
        except Exception as e:
            self.log(f"OTX error: {e}")

    def _from_spf_mx(self):
        import subprocess
        for rtype in ("MX", "TXT"):
            try:
                out = subprocess.run(["dig", "+short", self.bare_domain, rtype],
                                     capture_output=True, text=True, timeout=5).stdout
                for line in out.splitlines():
                    line = line.strip()
                    if rtype == "MX" and line:
                        host = line.split()[-1].rstrip(".")
                        self._add_hostname(host, f"MX")
                    elif rtype == "TXT" and "v=spf1" in line:
                        for m in re.finditer(r"ip4:([\d.]+)", line):
                            self._add_ip(m.group(1), "SPF")
                        for m in re.finditer(r"include:([\w.-]+)", line):
                            self._add_hostname(m.group(1), "SPF")
            except Exception:
                pass

    def _from_subdomains(self):
        common = ["direct", "origin", "backend", "api", "admin", "dev", "staging", "test",
                  "mail", "webmail", "vpn", "portal", "db", "database", "mysql"]
        for sub in common:
            self._add_hostname(f"{sub}.{self.bare_domain}", "subdomain-brute")

    def _add_hostname(self, hostname: str, source: str):
        try:
            for info in socket.getaddrinfo(hostname, None):
                ip = info[4][0]
                if not self._is_cf_ip(ip):
                    self._add_ip(ip, source, hostname)
        except Exception:
            pass

    def _add_ip(self, ip: str, source: str, hostname: str = ""):
        if self._is_cf_ip(ip):
            return
        if ip not in self.candidates:
            self.candidates[ip] = HunterCandidate(ip=ip, source=source, hostname=hostname)

    def _is_cf_ip(self, ip: str) -> bool:
        # Упрощенная проверка, в реальности используй ipaddress + списки Cloudflare
        cf_prefixes = ("104.16.", "104.17.", "104.18.", "104.19.", "104.2",
                       "172.64.", "172.65.", "172.66.", "172.67.", "162.158.",
                       "188.114.", "198.41.")
        return any(ip.startswith(p) for p in cf_prefixes)

    # ---------- Фаза 2: Активное сканирование портов + баннеры ----------
    def scan_candidates(self):
        self.log("Фаза 2: Сканирование портов и определение сервисов...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            futures = {ex.submit(self._scan_one, c): c for c in self.candidates.values()}
            for fut in concurrent.futures.as_completed(futures):
                try:
                    fut.result()
                except Exception as e:
                    self.log(f"Scan error: {e}")

    def _scan_one(self, cand: HunterCandidate):
        # Сначала проверяем веб-порты для получения эталона
        for port in WEB_PORTS:
            banner = self._grab_banner(cand.ip, port, is_web=True)
            if banner:
                cand.open_ports[port] = banner
                cand.is_web = True
                self._try_get_reference(cand, port)
                break  # Достаточно одного рабочего веб-порта для эталона

        # Затем сканируем остальные порты
        for port in COMMON_PORTS:
            if port in cand.open_ports:
                continue
            banner = self._grab_banner(cand.ip, port)
            if banner:
                cand.open_ports[port] = banner

    def _grab_banner(self, ip: str, port: int, is_web: bool = False) -> Optional[str]:
        try:
            sock = socket.create_connection((ip, port), timeout=2.5)
            sock.settimeout(2.5)
            banner = ""
            if port in HTTPS_HINT_PORTS or is_web and port == 443:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                try:
                    sock = ctx.wrap_socket(sock, server_hostname=self.domain if is_web else None)
                except Exception:
                    sock.close()
                    return None
            # Для веб-портов отправляем HTTP-запрос с Host
            if is_web or port in WEB_PORTS:
                req = f"GET / HTTP/1.1\r\nHost: {self.domain}\r\nConnection: close\r\n\r\n"
                sock.sendall(req.encode())
                data = sock.recv(1024)
                banner = data.decode("utf-8", "replace")[:200]
            else:
                # Для не-HTTP просто читаем приветствие (MySQL, SSH и т.д.)
                sock.settimeout(2.0)
                try:
                    data = sock.recv(1024)
                    banner = data.decode("latin-1", "replace")[:200]
                except socket.timeout:
                    banner = ""
            sock.close()
            return banner.strip().replace("\r", "").replace("\n", " | ")[:150]
        except Exception:
            return None

    def _try_get_reference(self, cand: HunterCandidate, port: int):
        # Пытаемся получить эталонный HTML и favicon с этого кандидата (если он вдруг origin)
        scheme = "https" if port in HTTPS_HINT_PORTS else "http"
        url = f"{scheme}://{cand.ip}:{port}/"
        try:
            req_func = cf_requests if HAS_CFFI else std_requests
            kwargs = {"verify": False, "timeout": 8, "headers": {"Host": self.domain}}
            if HAS_CFFI:
                kwargs["impersonate"] = "chrome120"
            resp = req_func.get(url, **kwargs)
            if resp.status_code == 200 and not self.ref_html:
                self.ref_html = resp.text
                # Favicon hash (упрощенно)
                self.ref_favicon_mmh3 = hashlib.md5(resp.content).hexdigest()
        except Exception:
            pass

    # ---------- Фаза 3: Верификация ----------
    def verify(self):
        self.log("Фаза 3: Верификация кандидатов...")
        for cand in self.candidates.values():
            if not cand.open_ports:
                continue
            # Если есть веб-порт, проверяем через Host-header
            web_ports = [p for p in cand.open_ports if p in WEB_PORTS]
            if web_ports:
                port = web_ports[0]
                if self._verify_web(cand, port):
                    cand.verified = True
            # Если есть MySQL/SSH и т.д., можно добавить эвристики (например, уникальные строки в баннере)
            for p, banner in cand.open_ports.items():
                if "mysql" in banner.lower() or "mariadb" in banner.lower():
                    cand.notes = f"MySQL на порту {p}"
                elif "ssh" in banner.lower():
                    cand.notes = f"SSH на порту {p}"

    def _verify_web(self, cand: HunterCandidate, port: int) -> bool:
        scheme = "https" if port in HTTPS_HINT_PORTS else "http"
        url = f"{scheme}://{cand.ip}:{port}/"
        try:
            req_func = cf_requests if HAS_CFFI else std_requests
            kwargs = {"verify": False, "timeout": 8, "headers": {"Host": self.domain}}
            if HAS_CFFI:
                kwargs["impersonate"] = "chrome120"
            resp = req_func.get(url, **kwargs)
            if resp.status_code != 200:
                return False
            # Сравниваем title
            title_match = re.search(r"<title>(.*?)</title>", self.ref_html, re.I)
            cand_title = re.search(r"<title>(.*?)</title>", resp.text, re.I)
            if title_match and cand_title and title_match.group(1).strip() == cand_title.group(1).strip():
                return True
            # Сравниваем размер/содержимое (упрощенно)
            if abs(len(resp.text) - len(self.ref_html)) < 500:
                return True
        except Exception:
            pass
        return False

    def get_results(self) -> List[dict]:
        return [asdict(c) for c in self.candidates.values() if c.open_ports or c.verified]
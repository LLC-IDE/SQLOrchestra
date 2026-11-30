"""
sqlo/core/http_client.py — HTTP-клиент: CF bypass (curl_cffi TLS-фингерпринт),
ротация прокси, переписывание URL на origin, повторные попытки.

Перенос 1:1 из sqli_orchestrator.py + улучшение п.14: solve_cf()
(многопрофильная имперсонация при детекте челленджа).
"""
from __future__ import annotations

import random
import time
from typing import Dict, List, Optional

try:
    from sqlo.logs.logger import LOGGER
except Exception:
    LOGGER = None

try:
    from curl_cffi import requests as cf_requests
    HAS_CFFI = True
except ImportError:
    try:
        import requests as std_requests
        HAS_CFFI = False
    except ImportError:
        cf_requests = std_requests = None
        HAS_CFFI = False

try:
    import net_iface
except ImportError:
    net_iface = None

BROWSER = "chrome124"
FAKE_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9,ru;q=0.8",
    "Cache-Control": "no-cache",
    "Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none", "Upgrade-Insecure-Requests": "1",
}


def log(msg, console=True):
    print(msg)


class HTTPClient:
    def __init__(self, proxies: Optional[List[str]] = None):
        self.proxies = proxies or []
        self.iface = net_iface.get_active_iface() if net_iface else None
        self.origin_urls = []
        self.origin_host_header = None
        self.last_cf_block = False
        self.last_cf_status = None
        self.last_cf_ray = ""
        self._make_session()

    def _make_session(self):
        if HAS_CFFI:
            self.session = cf_requests.Session(impersonate=BROWSER)
        else:
            self.session = std_requests.Session()
            self.session.headers["User-Agent"] = (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/124.0.0.0 Safari/537.36")
            if net_iface is not None:
                net_iface.bind_session(self.session, self.iface)
            if not getattr(self, "_warned_cffi", False):
                print("[!] curl_cffi НЕ установлен — Cloudflare-сайты "
                      "будут блокироваться")
                print("[!] Установи: pip install curl_cffi")
                self._warned_cffi = True

    def _next_proxy(self) -> Optional[Dict[str, str]]:
        if not self.proxies:
            return None
        proxy = random.choice(self.proxies)
        self._make_session()
        return {"http": proxy, "https": proxy}

    @staticmethod
    def _is_cf_challenge(resp) -> bool:
        # 200 = настоящий контент, НЕ челлендж
        if resp.status_code == 200:
            return False
        # Единственный надёжный header-признак челленджа
        if (resp.headers.get("cf-mitigated") or "").lower() == "challenge":
            return True
        # Челлендж всегда 403/429/503
        if resp.status_code not in (403, 429, 503):
            return False
        body = (resp.text or "")[:8000].lower()
        return any(m in body for m in (
            "<title>just a moment...</title>",
            "<title>attention required! | cloudflare</title>",
            "challenge-platform/h/b/orchestrate",
            "cf-browser-verification",
        ))

    def request(self, method: str, url: str, params=None, data=None,
                cookies=None, retries: int = 3):
        from urllib.parse import urlparse as _up, urlunparse as _uu
        last_err = None
        extra = (net_iface.bind_curl_kwargs(self.iface)
                 if HAS_CFFI and net_iface else {})

        trial_urls = [url]
        if getattr(self, "origin_urls", None):
            for orig in self.origin_urls:
                p = _up(url)
                o = _up(orig)
                trial_urls.insert(0, _uu((o.scheme, o.netloc, p.path,
                                          p.params, p.query, p.fragment)))
        trial_urls = list(dict.fromkeys(trial_urls))

        for trial in trial_urls:
            for attempt in range(1, retries + 1):
                try:
                    headers = dict(FAKE_HEADERS)
                    if getattr(self, "origin_host_header", None):
                        headers["Host"] = self.origin_host_header
                    proxies = self._next_proxy()
                    kw = dict(headers=headers, cookies=cookies, timeout=25,
                              proxies=proxies, verify=False, **extra)
                    if method == "GET":
                        r = self.session.get(trial, params=params, **kw)
                    else:
                        r = self.session.post(trial, data=data, **kw)

                    if self._is_cf_challenge(r):
                        self.last_cf_block = True
                        self.last_cf_status = r.status_code
                        self.last_cf_ray = r.headers.get("cf-ray", "")
                        msg = (f" [!] CF-WAF BLOCK status={r.status_code} "
                               f"cf-ray={self.last_cf_ray} "
                               f"— payload отброшен, следующий")
                        (LOGGER.log(msg, console=True) if LOGGER
                         else print(msg))
                        break  # к следующему trial_url, БЕЗ retry

                    self.last_cf_block = False
                    self.last_cf_status = r.status_code
                    return r
                except Exception as e:
                    last_err = e
                    msg = (f" [!] Ошибка {method} {trial[:80]}: "
                           f"{type(e).__name__}: {e}")
                    (LOGGER.log(msg, console=True) if LOGGER
                     else print(msg))
                    if self.proxies:
                        self._make_session()
                    time.sleep(1.0)
                    continue

        if last_err is not None:
            msg = (f" [!!] {url} недоступен: "
                   f"{type(last_err).__name__}: {last_err}")
            (LOGGER.log(msg, console=True) if LOGGER else print(msg))
        return None

    @staticmethod
    def _rewrite_url(url: str, origin: str) -> str:
        """https://www.zsu.gov.ua/path?q=1 → http://194.44.x.x:8080/path?q=1"""
        from urllib.parse import urlparse, urlunparse
        p = urlparse(url)
        o = urlparse(origin)
        return urlunparse((o.scheme, o.netloc, p.path,
                           p.params, p.query, p.fragment))

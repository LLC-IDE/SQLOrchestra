"""
sqlo/cve/__init__.py — слой CVE (п.13 ТЗ): публичные источники + оркестрация.

Источники (все публичные, без ключей где возможно):
  NVD API 2.0        https://services.nvd.nist.gov/rest/json/cves/2.0
  OSV.dev            https://api.osv.dev/v1/query            (без ключа)
  GitHub Advisory    https://api.github.com/advisories        (без ключа)
  Exploit-DB search  https://www.exploit-db.com/search?search= (парсинг)

Модуль:
  sources.py — клиенты источников (network через sqlo.core.http_client)
  feed.py    — локальный кэш-фид проверенных SQLi/Bypass CVE по СУБД/WAF
  matcher.py — сопоставление версии продукта (banner/recon) с фидом
  __init__   — CVEResolver: единая точка входа для оркестратора
"""
from sqlo.cve.feed import CVE_FEED, cves_for_dbms, cves_for_waf
from sqlo.cve.matcher import match_banner, MatchResult
from sqlo.cve.sources import (query_nvd, query_osv, query_ghsa,
                              refresh_local_feed)
from sqlo.cve.resolver import CVEResolver, PoCPlan

__all__ = [
    "CVE_FEED", "cves_for_dbms", "cves_for_waf",
    "match_banner", "MatchResult",
    "query_nvd", "query_osv", "query_ghsa", "refresh_local_feed",
    "CVEResolver", "PoCPlan",
]

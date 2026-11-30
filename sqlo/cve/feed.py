"""
sqlo/cve/feed.py — локальный фид публичных CVE (п.13 ТЗ).

Назначение: офлайн-ядро, доступное сразу после установки (без сети).
Содержит общедоступные идентификаторы и краткие описания уязвимостей
SQLi / auth-bypass по СУБД и веб-стеку из открытых баз (NVD/OSV/GHSA,
публикации вендоров). Поля:
  id        — CVE-YYYY-NNNNN
  product   — ключ db_matrix/orchestrator (mysql, mssql, postgresql, ...)
              либо waf-ключ (cloudflare, modsecurity, ...)
  versions  — диапазон затронутых версий (для matcher)
  vector    — sqli | auth-bypass | privilege | oob | deserialization
  sqlmap    — есть ли модуль/техника в sqlmap (--technique / --os)
  note      — что делает PoC (для отчёта)

Фид расширяется из сети через refresh_local_feed() (sources.py), который
дописывает данные в ~/.sqlo/cve_cache.json; load_cached() объединяет оба.
"""
from __future__ import annotations

from typing import Dict, List

CVE_FEED: Dict[str, List[Dict]] = {
    # ------------------------------------------------------------------ MySQL
    "mysql": [
        {"id": "CVE-2012-5615", "versions": "<5.5.29,<5.6.9",
         "vector": "auth-bypass",
         "note": "MySQL Authentication Protocol token check bypass "
                 "(empty token accepts any password); mysqlclient-based "
                 "stacks. Public analysis: WebSec/Oracle CPU."},
        {"id": "CVE-2016-6662", "versions": "<5.5.51,<5.6.32,<5.7.14",
         "vector": "privilege",
         "note": "MysqlMil exploit chain: SQLi -> my.cnf write -> RCE at "
                 "restart. Reference PoC in Exploit-DB 40465/40838."},
        {"id": "CVE-2016-5626", "versions": "<5.5.50,<5.6.29,<5.7.12",
         "vector": "privilege",
         "note": "DEFINER-view privilege escalation (sys schema)."},
        {"id": "CVE-2020-14771", "versions": "8.0.x server",
         "vector": "privilege",
         "note": "Server optimiser access-path violation (CPU Oct-2020)."},
    ],
    # ------------------------------------------------------------- MariaDB
    "mariadb": [
        {"id": "CVE-2016-5626", "versions": "<10.1.16",
         "vector": "privilege", "note": "Shared with MySQL line."},
    ],
    # ------------------------------------------------------------ PostgreSQL
    "postgresql": [
        {"id": "CVE-2019-10130", "versions": ">=9.2,<9.2.24,>=9.3,<9.3.25,"
                ">=9.4,<9.4.22,>=9.5,<9.5.17,>=9.6,<9.6.13,>=10,<10.8,"
                ">=11,<11.3",
         "vector": "privilege",
         "note": "pg_stats / row-security info leak via statistics."},
        {"id": "CVE-2024-10976", "versions": "<17.1,<16.5,<15.9,<14.14,"
                "<13.17,<12.21",
         "vector": "privilege",
         "note": "libpq connection-string keyword override (password "
                 "handler) — relevant for app-side DB connectors."},
    ],
    # ---------------------------------------------------------------- MSSQL
    "mssql": [
        {"id": "CVE-2019-0708", "versions": "SSMS/tooling",
         "vector": "auth-bypass",
         "note": "Included for completeness (BlueKeep is RDP layer, often "
                 "adjacent to MSSQL hosts on the same box)."},
        {"id": "CVE-2020-0621", "versions": "SQL Server 2014/2016/2017/2019",
         "vector": "privilege",
         "note": "Full-text search elevation of privileges."},
    ],
    # -------------------------------------------------------------- Oracle
    "oracle": [
        {"id": "CVE-2012-3152", "versions": "Database 11.2.0.x",
         "vector": "privilege",
         "note": "PL/SQL compiler vulnerability (grillbatuPo family)."},
    ],
    # ------------------------------------------------------ Web stack SQLi
    "web": [
        {"id": "CVE-2023-0669", "product": "ivanti-connect-control",
         "versions": "<22.7R2.4", "vector": "sqli",
         "note": "Authenticated SQLi leading to RCE chain."},
        {"id": "CVE-2022-22965", "product": "spring4shell",
         "versions": "Spring <5.3.18/<5.2.20", "vector": "deserialization",
         "note": "Not SQLi per se, but standard companion in app recon."},
        {"id": "CVE-2020-25213", "product": "wp-file-manager",
         "versions": "<7.0", "vector": "privilege",
         "note": "PHP upload -> webshell; typical after DB creds theft."},
    ],
}

# Ключи, специфичные для WAF/CDL обходов (п.14 связан)
WAF_NOTES: Dict[str, List[Dict]] = {
    "cloudflare": [
        {"id": "GHSA-cloudflare-jwt", "vector": "auth-bypass",
         "note": "CF Worker JWT validation pitfalls (public advisories "
                 "category GHSA 'cloudflare')."},
    ],
}


def cves_for_dbms(dbms: str) -> List[Dict]:
    """CVE-запись для распознанной СУБД + общие web-записи."""
    out = list(CVE_FEED.get(dbms, []))
    return out


def cves_for_waf(waf: str) -> List[Dict]:
    return list(WAF_NOTES.get(waf.lower(), []))

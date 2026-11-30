"""
sqlo/cve/sources.py — клиенты публичных CVE-источников (п.13 ТЗ).

Все источники общедоступны:
  * NVD API 2.0   — без ключа лимит 5 запросов/30с; key через env NVD_API_KEY
  * OSV.dev       — без ключа, POST /v1/query по package/ecosystem
  * GitHub Advisory DB (GHSA) — без ключа для поиска по описанию
  * Exploit-DB    — HTML-поиск (для наличия публичных PoC)

Сеть выполняется через stdlib urllib (без обязательного requests), таймаут
короткий, ошибки не поднимаются наружу — слой деградирует до офлайн-фида.
Кэш: ~/.sqlo/cve_cache.json (объединяется с локальным фидом).
"""
from __future__ import annotations

import json
import os
import re
import urllib.parse
import urllib.request
from typing import Dict, List, Optional

CACHE_PATH = os.path.join(os.path.expanduser("~"), ".sqlo",
                          "cve_cache.json")
_UA = {"User-Agent": "SQLOrchestra/4.0 (educational research)",
       "Accept": "application/json"}

# Экосистемы OSV, релевантные СУБД из db_matrix
_OSV_PKG = {
    "mysql": [("mysql", "MySQL"), ("mysql-server", "Debian")],
    "mariadb": [("mariadb-server", "Debian")],
    "postgresql": [("postgresql", "Debian")],
}


def _get(url: str, timeout: float = 8.0) -> Optional[bytes]:
    try:
        req = urllib.request.Request(url, headers=dict(_UA))
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read()
    except Exception:
        return None


def _post_json(url: str, body: dict, timeout: float = 8.0):
    try:
        data = json.dumps(body).encode()
        req = urllib.request.Request(
            url, data=data,
            headers={**_UA, "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return None


# ---------------------------------------------------------------------------
def query_nvd(keyword: str, rows: int = 10) -> List[Dict]:
    """NVD API 2.0: keyword-поиск по описаниям (CVE-записи)."""
    q = urllib.parse.urlencode({"keywordExactMatch": "",
                                "keyword": keyword, "rows": rows})
    raw = _get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?{q}")
    if not raw:
        return []
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return []
    out = []
    for v in data.get("vulnerabilities", []):
        c = v.get("cve", {})
        desc = next((d["value"] for d in c.get("descriptions", [])
                     if d.get("lang") == "en"), "")
        out.append({"id": c.get("id", ""), "note": desc[:300],
                    "vector": "sqli" if "sql" in desc.lower() else "other",
                    "source": "nvd"})
    return out


def query_osv(dbms: str) -> List[Dict]:
    """OSV.dev: advisories по пакетам СУБД (Debian ecosystem)."""
    out: List[Dict] = []
    for pkg, eco in _OSV_PKG.get(dbms, []):
        data = _post_json("https://api.osv.dev/v1/query",
                          {"package": {"name": pkg,
                                       "ecosystem": eco}}) or {}
        for v in data.get("vulns", [])[:10]:
            ids = v.get("aliases") or [v.get("id", "")]
            cve = next((i for i in ids if i.startswith("CVE-")),
                       v.get("id", ""))
            out.append({"id": cve, "note": (v.get("summary") or "")[:300],
                        "vector": "privilege", "source": "osv"})
    return out


def query_ghsa(keyword: str, per_page: int = 10) -> List[Dict]:
    """GitHub Security Advisories: публичный поиск без токена."""
    q = urllib.parse.urlencode({"q": f"{keyword} in:description",
                                "per_page": per_page, "sort": "published"})
    raw = _get(f"https://api.github.com/advisories?{q}")
    if not raw:
        return []
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return []
    out = []
    for a in data.get("advisories", []):
        cve = a.get("cve_id") or a.get("ghsa_id", "")
        out.append({"id": cve,
                    "note": (a.get("summary") or "")[:300],
                    "vector": "sqli" if "sql" in
                    (a.get("summary") or "").lower() else "other",
                    "source": "ghsa"})
    return out


def query_exploitdb(keyword: str) -> List[Dict]:
    """Exploit-DB search (HTML) — наличие публичных PoC по ключевому слову."""
    q = urllib.parse.urlencode({"search": keyword})
    raw = _get(f"https://www.exploit-db.com/search?{q}", timeout=10)
    if not raw:
        return []
    text = raw.decode("utf-8", "replace")
    ids = re.findall(r"/(\d{4,6})\b", text)[:10]
    return [{"id": f"EDB-{i}", "note": "public PoC listing",
             "vector": "poc", "source": "exploitdb"} for i in ids]


# ---------------------------------------------------------------------------
_KEYWORD = {
    "mysql": "mysql sql injection",
    "mariadb": "mariadb privilege escalation",
    "postgresql": "postgresql privilege escalation",
    "mssql": "microsoft sql server sql injection",
    "oracle": "oracle database sql injection",
}


def refresh_local_feed(dbms: Optional[str] = None,
                       offline_ok: bool = True) -> Dict[str, List[Dict]]:
    """Обновить сетевой кэш CVE и вернуть его структуру (как CVE_FEED).

    Вызывается на старте (или по команде `sqlo cve-update`). Сетевые сбои
    игнорируются (offline_ok) — слой остаётся работоспособным на локальном
    фиде. Кэш объединяется с предыдущим содержимым файла.
    """
    cache: Dict[str, List[Dict]] = {}
    if os.path.isfile(CACHE_PATH):
        try:
            with open(CACHE_PATH, encoding="utf-8") as fp:
                cache = json.load(fp)
        except Exception:
            cache = {}

    targets = [dbms] if dbms else list(_KEYWORD)
    for t in targets:
        found: List[Dict] = []
        kw = _KEYWORD.get(t, f"{t} sql injection")
        try:
            found += query_osv(t)
            found += query_ghsa(kw)
            found += query_nvd(kw)
        except Exception:
            if not offline_ok:
                raise
        merged = {e["id"]: e for e in cache.get(t, [])}
        for e in found:
            if e.get("id"):
                merged.setdefault(e["id"], e)
        cache[t] = list(merged.values())

    os.makedirs(os.path.dirname(CACHE_PATH), exist_ok=True)
    try:
        with open(CACHE_PATH, "w", encoding="utf-8") as fp:
            json.dump(cache, fp, indent=1, ensure_ascii=False)
    except OSError:
        pass
    return cache


def load_cached() -> Dict[str, List[Dict]]:
    """Прочитать сетевой кэш (пустой dict если нет)."""
    if os.path.isfile(CACHE_PATH):
        try:
            with open(CACHE_PATH, encoding="utf-8") as fp:
                return json.load(fp)
        except Exception:
            return {}
    return {}

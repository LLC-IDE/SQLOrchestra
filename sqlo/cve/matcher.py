"""
sqlo/cve/matcher.py — сопоставление banner/версии продукта с фидом CVE.

Используется после recon/detect_dbms: если оркестратор вытащил версию
(MySQL 5.5.28, PostgreSQL 9.6.11 ...), matcher отмечает применимые CVE
диапазоны из sqlo.cve.feed (и кэша сети).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional

from sqlo.cve.feed import CVE_FEED, cves_for_dbms


@dataclass
class MatchResult:
    dbms: str
    version: Optional[str]
    matches: List[dict] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"dbms": self.dbms, "version": self.version,
                "matches": self.matches}


_VER_RE = re.compile(
    r"(?:version|ver\.?)\D{0,3}(\d+\.\d+(?:\.\d+)?)"   # "version 5.5.28"
    r"|(\d+\.\d+\.\d+)", re.I)                          # bare x.y.z


def parse_version(banner: str) -> Optional[str]:
    """Извлечь первую x.y.z из баннера ('5.7.26-log', '9.6.11' и т.п.)."""
    if not banner:
        return None
    m = _VER_RE.search(banner)
    if m:
        return m.group(1) or m.group(2)
    m = re.search(r"\b(\d+\.\d+(?:\.\d+)?)\b", banner)
    return m.group(1) if m else None


def _vtuple(v: str):
    try:
        return tuple(int(x) for x in v.split("."))
    except ValueError:
        return (0,)


def _in_range(version: str, spec: str) -> bool:
    """spec: '<5.5.29,<5.6.9' — версия уязвима, если попадает в ЛЮБУЮ
    из конъюнктивных границ набора (типичная запись CPU-бюллетеней)."""
    vt = _vtuple(version)
    for clause in spec.split(","):
        clause = clause.strip()
        m = re.match(r"(>=|<=|==|>|<|=)?\s*(\d[\d.]*)", clause)
        if not m:
            continue
        op, bound = m.group(1) or "=", _vtuple(m.group(2))
        ok = {">": vt > bound, ">=": vt >= bound, "<": vt < bound,
              "<=": vt <= bound, "=": vt == bound, "==": vt == bound}[op]
        if ok:
            return True
    return False


def match_banner(dbms: str, banner: str,
                 extra_feed: Optional[dict] = None) -> MatchResult:
    """Сопоставить баннер версии с фидом.

    extra_feed — объединённый сетевой кэш (refresh_local_feed), та же
    структура что CVE_FEED; локальный фид всегда приоритетнее (не затирается).
    """
    version = parse_version(banner)
    res = MatchResult(dbms=dbms, version=version)
    entries = list(cves_for_dbms(dbms))
    if extra_feed:
        entries += [e for e in extra_feed.get(dbms, [])
                    if e["id"] not in {x["id"] for x in entries}]
    for e in entries:
        spec = e.get("versions", "")
        if version and spec and re.search(r"[<>]", spec):
            if _in_range(version, spec):
                res.matches.append(dict(e, applies=True))
        else:
            # без версионного ограничения или без версии — помечаем как
            # «проверить вручную» (applies=None), в отчёт попадает справочно
            res.matches.append(dict(e, applies=None if version is None
                                    else False))
    return res

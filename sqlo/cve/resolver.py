"""
sqlo/cve/resolver.py — CVEResolver: оркестрация CVE-слоя (п.13 ТЗ).

Точка входа для CLI/GUI/оркестратора:
  r = CVEResolver()
  plan = r.plan(dbms="mysql", banner="5.5.28-log", waf="cloudflare")
  # plan -> PoCPlan: применимые CVE, рекомендуемые техники sqlmap,
  # связанные tamper-цепочки, ссылки на публичные источники.

plan() ничего не отправляет в сеть по умолчанию (использует локальный фид
+ кэш); network=True вызывает refresh_local_feed (только при явном запросе,
например командой `sqlo cve-update`).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from sqlo.cve.feed import CVE_FEED, cves_for_waf
from sqlo.cve.matcher import MatchResult, match_banner
from sqlo.cve.sources import load_cached, refresh_local_feed


@dataclass
class PoCPlan:
    dbms: str
    version: Optional[str]
    applicable: List[dict] = field(default_factory=list)
    reference: List[dict] = field(default_factory=list)
    waf_notes: List[dict] = field(default_factory=list)
    sqlmap_args: List[str] = field(default_factory=list)
    tamper_chain: List[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"dbms": self.dbms, "version": self.version,
                "applicable": self.applicable,
                "reference": self.reference,
                "waf_notes": self.waf_notes,
                "sqlmap_args": self.sqlmap_args,
                "tamper_chain": self.tamper_chain}

    def summary_lines(self) -> List[str]:
        out = [f"CVE plan for {self.dbms}"
               + (f" {self.version}" if self.version else "")]
        for e in self.applicable:
            out.append(f"  [APPLIES] {e['id']} ({e.get('vector','?')}): "
                       f"{e.get('note','')[:100]}")
        for e in self.reference:
            out.append(f"  [ref]     {e['id']}: {e.get('note','')[:80]}")
        if self.sqlmap_args:
            out.append("  sqlmap:   " + " ".join(self.sqlmap_args))
        if self.tamper_chain:
            out.append("  tampers:  " + ",".join(self.tamper_chain))
        return out


# Вектор -> дополнительные аргументы sqlmap (публичные техники)
_VECTOR_ARGS = {
    "sqli": ["--technique=BEUSTQK", "--batch"],
    "auth-bypass": ["--level=3 --risk=2"],
    "privilege": ["--is-dba", "--os-cmd=id"],
    "oob": ["--dns-domain=<oob>"],
    "poc": ["manual review of EDB listing"],
}


class CVEResolver:
    """Сводный резолвер: фид + сетевой кэш + matcher + рекомендации."""

    def __init__(self, use_cache: bool = True):
        self.cache = load_cached() if use_cache else {}

    def update(self, dbms: Optional[str] = None) -> int:
        """Явное сетевое обновление кэша; возвращает число записей."""
        self.cache = refresh_local_feed(dbms)
        return sum(len(v) for v in self.cache.values())

    def match(self, dbms: str, banner: str) -> MatchResult:
        return match_banner(dbms, banner, extra_feed=self.cache)

    def plan(self, dbms: str, banner: str = "",
             waf: Optional[str] = None) -> PoCPlan:
        m = self.match(dbms, banner or "")
        p = PoCPlan(dbms=dbms, version=m.version)
        for e in m.matches:
            if e.get("applies"):
                p.applicable.append(e)
            else:
                p.reference.append(e)
        if waf:
            p.waf_notes = cves_for_waf(waf)
        vectors = {e.get("vector") for e in p.applicable}
        args: List[str] = []
        for v in vectors:
            args += _VECTOR_ARGS.get(v, [])
        p.sqlmap_args = list(dict.fromkeys(args))
        # tamper-рекомендация из того же фида, что и SQLMAP_TAMPER_MAP
        from sqlo.tamper.builtin import SQLMAP_TAMPER_MAP
        chain = SQLMAP_TAMPER_MAP.get(dbms, "space2comment,randomcase")
        p.tamper_chain = chain.split(",")
        return p


def feed_size() -> int:
    """Размер офлайн-фида (для статус-строки меню)."""
    return sum(len(v) for v in CVE_FEED.values())

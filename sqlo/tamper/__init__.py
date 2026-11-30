"""
sqlo/tamper/__init__.py — слой тамперов / фаззера (п.12 ТЗ).

Перенос BUILTIN_TAMPERS + SQLMAP_TAMPER_MAP из оригинала и расширение:
  - space2hash, space2morecomment, ifnull2ifx, equaltolike,
    versionedkeywords, nonrecursivereplacement, randomcase (улучшенный),
    charencode/charunicodeencode, apostophemask, between-all
  - TamperChain: композитные цепочки (комбинация 2-3 тамперов)
  - fuzz_mutate(): мутатор с приоритетом по профилю WAF (db_matrix.WAF_TECHNIQUES)
  - generate_tamper(): эмуляция sqlmap --generate-tamper (по образцу запроса)
"""
from sqlo.tamper.builtin import (
    BUILTIN_TAMPERS, SQLMAP_TAMPER_MAP, t_space2comment, t_randomcase,
    t_charencode, t_double_urlencode, t_between, t_unionall,
)
from sqlo.tamper.extra import (
    EXTRA_TAMPERS, TamperChain, mutate, generate_tamper_from_sample,
)

# Единый реестр всех доступных тамперов
ALL_TAMPERS = {**BUILTIN_TAMPERS, **EXTRA_TAMPERS}
try:  # внешние техники из db_matrix (как в оригинале)
    from db_matrix import WAF_TECHNIQUES as _WT
    ALL_TAMPERS.update(_WT)
except Exception:
    pass

__all__ = [
    "BUILTIN_TAMPERS", "EXTRA_TAMPERS", "ALL_TAMPERS", "SQLMAP_TAMPER_MAP",
    "TamperChain", "mutate", "generate_tamper_from_sample",
    "t_space2comment", "t_randomcase", "t_charencode", "t_double_urlencode",
    "t_between", "t_unionall",
]

"""
sqlo/payloads/__init__.py — слой пейлоадов SQLOrchestra.

Модули:
  detect   — детект-пейлоады по СУБД (перенос + расширение)
  grammar  — контекстно-aware генерация (GrammarGenerator)
  advanced — п.11 ТЗ: расширенные наборы (second-order, JSON/NoSQL auth,
             header-injection, wide-byte, stacked/RCE-цепочки, union-фишки)
  oob      — DNS/OOB канал (перенос OOBChannel)
"""
from sqlo.payloads.detect import (
    DETECT_PAYLOADS, TIME_BASED_DBMS, NOSQL_DBMS,
    ERROR_SIGNATURES, NOSQL_ERROR_SIGS, NOSQL_PROBE_KEYS,
)
from sqlo.payloads.advanced import (
    ADVANCED_PAYLOADS, SECOND_ORDER, JSON_NOSQL_AUTH, HEADER_INJECTION,
    WIDE_BYTE, STACKED_RCE, UNION_FINGERPRINT,
    STACKED_SAFE, HINT_FUZZ, ENCODING_SMUGGLE, NOSQL_TIME,
    build_union_probe, for_dbms, all_payloads_for, CATEGORIES,
)
from sqlo.payloads.grammar import GrammarGenerator
from sqlo.payloads.oob import OOBChannel, OOB_DOMAIN_DEFAULT

__all__ = [
    "DETECT_PAYLOADS", "TIME_BASED_DBMS", "NOSQL_DBMS",
    "ERROR_SIGNATURES", "NOSQL_ERROR_SIGS", "NOSQL_PROBE_KEYS",
    "ADVANCED_PAYLOADS", "SECOND_ORDER", "JSON_NOSQL_AUTH",
    "HEADER_INJECTION", "WIDE_BYTE", "STACKED_RCE", "UNION_FINGERPRINT",
    "STACKED_SAFE", "HINT_FUZZ", "ENCODING_SMUGGLE", "NOSQL_TIME",
    "GrammarGenerator", "OOBChannel", "OOB_DOMAIN_DEFAULT",
    "build_union_probe", "for_dbms", "all_payloads_for", "CATEGORIES",
]

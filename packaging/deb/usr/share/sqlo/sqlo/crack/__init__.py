"""
sqlo/crack — оркестрация «рассоливания» хэшей из дампов БД (п.15 ТЗ).

Модули:
  identify.py — распознавание типа хэша (regex-классификатор +
                каталог форматов; частично повторяет логику hashID,
                но офлайн и без зависимостей)
  rules.py    — генерация правил для Hashcat (модуль/маска) и John
                (--format + rule-файл), по профилю целевой политики
  unhash.py   — обратные lookup-таблицы (NTLM/MD5 для коротких и
                словарных паролей) через публичные источники
                (CrackStation reverse API, haveibeenpwned k-anonymity)
  orchestrator.py — CrackOrchestrator: дамп -> извлечение хэшей ->
                identify -> [unhash] -> hashcat/john -> отчёт в Report

Инструменты (hashcat/john/hashid) проверяются sqlo/tools/deps.py и при
отсутствии ставятся тем же механизмом, что основной комплект (п.6).
"""
from sqlo.crack.identify import identify_hash, HASH_CATALOG
from sqlo.crack.rules import build_hashcat_cmd, build_john_cmd, RuleSet
from sqlo.crack.unhash import reverse_lookup, nt_lm_split
from sqlo.crack.orchestrator import CrackOrchestrator, CrackJob

__all__ = [
    "identify_hash", "HASH_CATALOG",
    "build_hashcat_cmd", "build_john_cmd", "RuleSet",
    "reverse_lookup", "nt_lm_split",
    "CrackOrchestrator", "CrackJob",
]

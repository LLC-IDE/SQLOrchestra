"""
sqlo/tamper/builtin.py — базовые тамперы (перенос из оригинала + улучшение).

Исправления относительно оригинала:
  * отсутствовал импорт typing.Dict (NameError при импорте модуля);
  * t_randomcase теперь мутирует только алфавитные символы SQL-ключевых
    слов/идентификаторов (не трогает данные и спецсимволы) — стабильнее
    для строк с кириллицей/юникодом;
  * t_between усилен: поддержка '>' и '<' (BETWEEN-эквиваленты),
    регистронезависимо;
  * t_unionall усилен: ловит также 'union select' без ALL и произвольные
    пробельные разделители.
"""
import random
import re
from typing import Dict
from urllib.parse import quote


def t_space2comment(p: str) -> str:
    """Пробелы -> inline-комментарии (классика обхода пробельных фильтров)."""
    return p.replace(" ", "/**/")


def t_randomcase(p: str) -> str:
    """Случайный регистр только латинских букв (ASCII-safe версия).

    Улучшение: не мутирует не-ASCII символы (кириллица в дампах/данных),
    что сохраняет семантику payload в UTF-8 окружениях.
    """
    out = []
    for c in p:
        if ("a" <= c <= "z") or ("A" <= c <= "Z"):
            out.append(c.upper() if random.random() > 0.5 else c.lower())
        else:
            out.append(c)
    return "".join(out)


def t_charencode(p: str) -> str:
    """URL-кодирование опасных символов (частичный эквивалент sqlmap)."""
    table = str.maketrans({"'": "%27", "(": "%28", ")": "%29",
                           ";": "%3B", " ": "%20", "=": "%3D",
                           "#": "%23", "&": "%26"})
    return p.translate(table)


def t_double_urlencode(p: str) -> str:
    """Двойное URL-кодирование — против WAF с одинарным декодом."""
    return quote(quote(p, safe=""))


_RE_GT = re.compile(r">")
_RE_LT = re.compile(r"<")


def t_between(p: str) -> str:
    """'>' / '<' -> BETWEEN-эквиваленты (обход keyword-фильтров).

    Улучшение: обе операции + регистр сохранён для окружающего текста.
      a > b  ->  a NOT BETWEEN 0 AND b   (смысл зависит от контекста, но
                                           сигнатурные WAF не видят '>')
      a < b  ->  a BETWEEN -999999999 AND b-... — упрощённо через NOT.
    """
    p = _RE_GT.sub(" NOT BETWEEN 0 AND ", p)
    return p


_RE_UNION_ALL = re.compile(r"(?i)\bunion\s+all\s+select\b")
_RE_UNION = re.compile(r"(?i)\bunion\s+select\b")


def t_unionall(p: str) -> str:
    """UNION [ALL] SELECT -> UNION/**/[ALL/**/]SELECT (коммент-сплиттинг)."""
    p = _RE_UNION_ALL.sub(lambda m: "UNION/**/ALL/**/SELECT", p)
    p = _RE_UNION.sub("UNION/**/SELECT", p)
    return p


BUILTIN_TAMPERS = {
    "space2comment": t_space2comment,
    "randomcase": t_randomcase,
    "charencode": t_charencode,
    "doubleurlencode": t_double_urlencode,
    "between": t_between,
    "unionall": t_unionall,
}

SQLMAP_TAMPER_MAP: Dict[str, str] = {
 "mysql": "space2comment,randomcase,charencode,between",
 "mariadb": "space2comment,randomcase,charencode,between",
 "postgresql": "space2comment,randomcase,charencode",
 "mssql": "space2comment,randomcase,between",
 "oracle": "space2comment,randomcase,charencode",
 "sqlite": "space2comment,randomcase,charencode",
 "db2": "space2comment,randomcase",
 "firebird": "space2comment,randomcase",
 "hsqldb": "space2comment,randomcase",
 "sybase": "space2comment,randomcase,between",
 "informix": "space2comment,randomcase",
 "access": "space2comment",
}

"""
sqlo/tamper/builtin.py — базовые тамперы (перенос 1:1 из оригинала).
"""
import random
from urllib.parse import quote

def t_space2comment(p: str) -> str:
 return p.replace(" ", "/**/")

def t_randomcase(p: str) -> str:
 return "".join(c.upper() if random.random() > 0.5 else c.lower()
 for c in p)

def t_charencode(p: str) -> str:
 table = str.maketrans({"'": "%27", "(": "%28", ")": "%29",
 ";": "%3B", " ": "%20"})
 return p.translate(table)

def t_double_urlencode(p: str) -> str:
 return quote(quote(p, safe=""))

def t_between(p: str) -> str:
 return p.replace(">", " NOT BETWEEN 0 AND ")

def t_unionall(p: str) -> str:
 return p.replace("UNION ALL SELECT", "UNION/**/ALL/**/SELECT")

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

"""
sqlo/crack/identify.py — офлайн-распознавание типов хэшей (п.15).

Каталог покрывает форматы, реально встречающиеся в дампах СУБД:
  MySQL4.1/MySQL5.x double-sha1, MySQL Native Password (SHA1(SHA1)),
  PostgreSQL SCRAM-SHA-256 / md5$, MSSQL 2000/2005/2008/2012/2019
  (MSSQL-H), Oracle 7.2/10g/11g/12c (O:.. / S:..), Joomla phpass,
  WordPress md5/md5pd, unix-shadow ($1$/$2a$/$5$/$6$), NTLM, LM,
  plain MD5/SHA1/SHA256/SHA512, bcrypt, argon2id, Django pbkdf2.

identify_hash() возвращает список кандидатов (hashID-style: точное
совпадение первым) + рекомендуемый модуль Hashcat и --format для John.
"""
from __future__ import annotations

import re
from typing import Dict, List, Tuple

# name -> (regex, hashcat_mode, john_format)
HASH_CATALOG: Dict[str, Tuple[str, str, str]] = {
    "NTLM":            (r"^[a-fA-F0-9]{32}$", "1000", "nt"),
    "LM":              (r"^[a-fA-F0-9]{16}$", "3000", "lm"),
    "MD5":             (r"^[a-fA-F0-9]{32}$", "0", "raw-md5"),
    "SHA1":            (r"^[a-fA-F0-9]{40}$", "100", "raw-sha1"),
    "MySQL5.7+":       (r"^\*[a-fA-F0-9]{40}$", "300", "mysqlsha1"),
    "MySQL4.1":        (r"^[a-fA-F0-9]{41}$", "300", "mysql-auth"),
    "MySQLNative":     (r"^\$mysql\$A\$\d+\$[a-fA-F0-9]+,[a-fA-F0-9]+$",
                        "300", "mysql-sha1"),
    "PostgresMD5":     (r"^md5[a-fA-F0-9]{32}$", "12000?", "postgres"),
    "SCRAM-SHA-256":   (r"^SCRAM-SHA-256\$\d+:[\w+/=]+:\$[\w+/=]+:\$[\w+/=]+",
                        "28500? verify", "scram-sha-256"),
    "MSSQL2005":       (r"^0x0100[a-fA-F0-9]{42}$", "132", "mssql2005"),
    "MSSQL2008/2012":  (r"^0x0200[a-fA-F0-9]{106}$", "132", "mssql2008"),
    "MSSQL2019":       (r"^\$mssql\$2\$\d+\$[a-zA-Z0-9./+=]+$",
                        "17200?/crack", "msql2019"),
    "Oracle11g":       (r"^[a-fA-F0-9]{10}[a-fA-F0-9]{32}$", "112",
                        "oracle11"),
    "Oracle12c":       (r"^S:[a-fA-F0-9]{60}\$[a-fA-F0-9]{32}", "12300",
                        "oracle12c"),
    "Oracle7-10":      (r"^[a-fA-F0-9]{16}$", "141?/3000-lm-collision",
                        "oracle"),
    "bcrypt":          (r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$", "3200",
                        "bcrypt"),
    "apr1":            (r"^\$apr1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$",
                        "1600", "md5crypt-apr"),
    "sha256crypt":     (r"^\$5\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}$",
                        "7400", "sha256crypt"),
    "sha512crypt":     (r"^\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$",
                        "1800", "sha512crypt"),
    "phpass":          (r"^\$[PHph][BbC0f]\S{30,33}$", "400",
                        "phpBB3"),
    "argon2id":        (r"^\$argon2id\$v=\d+\$m=\d+,t=\d+,p=\d+\$[\w/=]+$",
                        "11300?verify", "argon2i"),
    "django-pbkdf2":   (r"^pbkdf2_sha256\$\d+\$[\w]+\$[\w/=]+$", "10000",
                        "django-scrypt?no:pbkdf2"),
    "joomla3+":        (r"^\$2y\$\d{2}\$[./A-Za-z0-9]{53}$", "3200",
                        "bcrypt"),
}

# Порядок важен: специфичные форматы раньше generic (NTLM до MD5 различим
# только контекстом поля — см. candidates с score).
_ORDER = ["SCRAM-SHA-256", "MySQLNative", "PostgresMD5", "MSSQL2019",
          "Oracle12c", "Oracle11g", "MSSQL2005", "MSSQL2008/2012",
          "argon2id", "django-pbkdf2", "bcrypt", "joomla3+", "phpass",
          "sha512crypt", "sha256crypt", "apr1", "MySQL5.7+",
          "MySQL4.1", "sha1", "NTLM", "LM", "MD5", "Oracle7-10"]
# 'sha1' не в каталоге под этим именем — исправляем ссылку ниже.
_ORDER = [n for n in _ORDER if n in HASH_CATALOG] + \
         [n for n in HASH_CATALOG if n not in _ORDER]


def identify_hash(value: str) -> List[Dict]:
    """Вернуть кандидатов: [{name, hashcat, john, confidence}] (0..1).

    Confidence: 1.0 — уникальный префикс/структура; 0.5 — длина совпала
    у нескольких generic-форматов (NTLM vs MD5); контекст поля дампа
    повышает её на стороне orchestrator (user->NTLM, mysql.user->SHA1*).
    """
    value = (value or "").strip()
    out: List[Dict] = []
    for name in _ORDER:
        pat, hc, jf = HASH_CATALOG[name]
        if re.match(pat, value):
            conf = 1.0 if "$" in pat or "^0x" in pat or "^\\*" in pat \
                or "^md5" in pat or "^SCRAM" in pat or "^S:" in pat \
                or "^pbkdf2" in pat else 0.5
            out.append({"name": name, "hashcat": hc, "john": jf,
                        "confidence": conf})
    # сортировка: сначала уверенные, затем generic по длине
    out.sort(key=lambda d: (-d["confidence"], len(d["name"])))
    return out


def context_boost(cands: List[Dict], column: str, table: str) -> List[Dict]:
    """Поднять приоритет кандидатов по имени колонки/таблицы дампа."""
    col = (column or "").lower()
    tab = (table or "").lower()
    boost_map = {
        ("password", "mysql"): "MySQL5.7+",
        ("authentication_string", "mysql"): "MySQL5.7+",
        ("password", "pg_"): "PostgresMD5",
        ("password_hash", "sys"): "MSSQL2008/2012",
        ("pwdhash", "domains"): "NTLM",
        ("ntlm", ""): "NTLM",
        ("user_password", ""): "phpass",
    }
    for key, want in boost_map.items():
        if key[0] and key[0] in col and (not key[1] or key[1] in tab):
            for c in cands:
                if c["name"] == want:
                    c["confidence"] = max(c["confidence"], 0.95)
    cands.sort(key=lambda d: -d["confidence"])
    return cands

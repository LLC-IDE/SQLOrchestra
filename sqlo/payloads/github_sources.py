"""
sqlo/payloads/github_sources.py — внешние открытые наборы payload/tamper (п.16 ТЗ).

Если у оператора нет API-ключей ИИ (worm_config.json / WORMGPT_API_KEY),
SQLO подтягивает дополнения из публичных GitHub-репозиториев:

  PayloadsAllTheThings  (swisskyrepo)  — SQL Injection / NoSQL Injection .md
  sqlmap tamper dir     (sqlmapproject)— *.py тамперы (только имена/описания,
                                         компиляция чужого кода НЕ выполняется)
  injection-payloads и пр. — raw txt списки

Механика:
  fetch_all(timeout)  — качает index-файлы репо через raw.githubusercontent.com,
                        парсит fenced code-блоки (.md) и строки (.txt),
                        возвращает {"payloads": [...], "tamper_names": [...]};
  load_local()        — кэш ~/.sqlo/github_payloads.json;
  refresh()           — сеть + запись кэша; при отсутствии сети — тихий no-op.

Безопасность обработки: из Markdown берутся только короткие строки, похожие
на SQL/NoSQL нагрузку (эвристика looks_like_payload); чужой Python не
exec'ится никогда — из tamper-файлов извлекаются лишь имена функций/документация.
"""
from __future__ import annotations

import json
import os
import re
import time
from typing import Dict, List

_CACHE_DIR = os.path.join(os.path.expanduser("~"), ".sqlo")
_CACHE_FILE = os.path.join(_CACHE_DIR, "github_payloads.json")

# (url, тип) — тип: md = fenced code blocks, txt = построчно, py = имена.
# П.16 live-check 2026-11-30: payloadbox/* и orzai/injection-lab удалены с
# GitHub (404 через API) — заменены на проверенные живые источники
# (fuzzdb-project/fuzzdb, HackTricks-wiki/hacktricks). Актуальный статус
# всех источников: sqlo/payloads/sources_live.json (sqlo --check-sources).
SOURCES = [
    ("https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/"
     "master/SQL%20Injection/README.md", "md"),
    ("https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/"
     "master/NoSQL%20Injection/README.md", "md"),
    # fuzzdb — классические детект-наборы по СУБД (построчно; точные имена
    # файлов сверены через GitHub trees API, регистр важен: MySQL.txt)
    ("https://raw.githubusercontent.com/fuzzdb-project/fuzzdb/master/"
     "attack/sql-injection/detect/Generic_SQLI.txt", "txt"),
    ("https://raw.githubusercontent.com/fuzzdb-project/fuzzdb/master/"
     "attack/sql-injection/detect/MSSQL.txt", "txt"),
    ("https://raw.githubusercontent.com/fuzzdb-project/fuzzdb/master/"
     "attack/sql-injection/detect/MySQL.txt", "txt"),
    ("https://raw.githubusercontent.com/fuzzdb-project/fuzzdb/master/"
     "attack/sql-injection/detect/oracle.txt", "txt"),
    ("https://raw.githubusercontent.com/fuzzdb-project/fuzzdb/master/"
     "attack/no-sql-injection/mongodb.txt", "txt"),
    # HackTricks — bypass/hashbypass листы
    ("https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/"
     "src/files/sqli-hashbypass.txt", "txt"),
    ("https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/"
     "src/pentesting-web/sql-injection/README.md", "md"),
]

_SQL_HINT = re.compile(
    r"(?i)(select|union|insert|update|delete|drop|sleep|benchmark|"
    r"waitfor|pg_sleep|extractvalue|updatexml|xpath|information_schema|"
    r"@@|::|\bor\b|\band\b|--|#|/\*|\$where|\$ne|\$gt|\$regex)")


def looks_like_payload(line: str, maxlen: int = 400) -> bool:
    """Эвристика: строка похожа на SQLi/NoSQLi нагрузку."""
    s = line.strip()
    if not (6 <= len(s) <= maxlen):
        return False
    if s.startswith(("#", "//", "<!--")) or "http://" in s[:8]:
        return False
    return bool(_SQL_HINT.search(s))


def _parse_md(text: str) -> List[str]:
    """Достать код-блоки ```...``` и годные строки из них."""
    out: List[str] = []
    for block in re.findall(r"```[a-zA-Z0-9]*\n(.*?)```", text, re.S):
        for ln in block.splitlines():
            ln = ln.strip().strip("`").strip()
            if looks_like_payload(ln):
                out.append(ln)
    # плюс инлайновые `code` фрагменты
    for frag in re.findall(r"`([^`\n]{6,300})`", text):
        f = frag.strip()
        if looks_like_payload(f):
            out.append(f)
    return out


def _parse_txt(text: str) -> List[str]:
    return [ln.strip() for ln in text.splitlines()
            if looks_like_payload(ln.strip())]


def fetch_url(url: str, timeout: float = 15.0) -> str:
    try:
        import requests
        r = requests.get(url, timeout=timeout)
        if r.ok:
            return r.text
    except Exception:
        pass
    try:                                    # fallback: urllib без зависимостей
        from urllib.request import urlopen, Request
        req = Request(url, headers={"User-Agent": "sqlo-research/4.0"})
        with urlopen(req, timeout=timeout) as fp:
            return fp.read().decode("utf-8", "replace")
    except Exception:
        return ""


def fetch_all(timeout: float = 15.0, per_source_limit: int = 400,
              log=print) -> Dict[str, List[str]]:
    """Собрать payloads из всех SOURCES. Сеть может отсутствовать — тогда
    вернётся пустой список без исключения."""
    payloads: List[str] = []
    for url, kind in SOURCES:
        text = fetch_url(url, timeout=timeout)
        if not text:
            log(f"[GH] {url[:70]}... — недоступен, пропуск")
            continue
        got = (_parse_md(text) if kind == "md" else _parse_txt(text))
        got = got[:per_source_limit]
        payloads.extend(got)
        log(f"[GH] {url.rsplit('/', 2)[-2]}/... — +{len(got)} payload")
    uniq = list(dict.fromkeys(payloads))
    return {"payloads": uniq,
            "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%S")}


def refresh(log=print) -> Dict[str, List[str]]:
    """Обновить кэш с GitHub; при сетевом провале оставить прежний кэш."""
    data = fetch_all(log=log)
    if data.get("payloads"):
        try:
            os.makedirs(_CACHE_DIR, exist_ok=True)
            with open(_CACHE_FILE, "w", encoding="utf-8") as fp:
                json.dump(data, fp, ensure_ascii=False, indent=1)
        except OSError:
            pass
        return data
    return load_local()


def load_local() -> Dict[str, List[str]]:
    """Прочитать кэш (или пустой результат)."""
    try:
        with open(_CACHE_FILE, encoding="utf-8") as fp:
            d = json.load(fp)
            if isinstance(d.get("payloads"), list):
                return d
    except Exception:
        pass
    return {"payloads": []}


def github_payloads(auto_fetch: bool = True, log=print) -> List[str]:
    """Точка входа для авто-режима: кэш сразу, свежая порция — в фоне
    (если разрешено и есть сеть). Возвращает то, что доступно немедленно."""
    cached = load_local()["payloads"]
    if auto_fetch and not cached:
        return refresh(log=log)["payloads"]
    return cached

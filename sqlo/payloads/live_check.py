# -*- coding: utf-8 -*-
"""
sqlo/payloads/live_check.py — п.16: живой аудит внешних payload-источников.

Проверяет доступность каждого URL из github_sources.SOURCES (HEAD/GET через
urllib, без сторонних зависимостей), складывает результат в
sources_live.json рядом с модулем. Используется:
  * CLI: `sqlo --check-sources` (печать таблицы + exit code);
  * gh_payloads-слоем: мёртвые источники помечаются, приоритет живых выше;
  * CI (`make check-sources`) — регулярная актуализация фидов.

Формат отчёта (dict): {"checked_at", "total", "alive", "results", "path"}.
"""
from __future__ import annotations

import json
import os
import time
import urllib.request
from typing import Callable, Dict, List, Optional

from . import github_sources as _gs

_HERE = os.path.dirname(os.path.abspath(__file__))
REPORT_PATH = os.path.join(_HERE, "sources_live.json")
_UA = "Mozilla/5.0 (X11; Linux x86_64) sqlo-livecheck/1.0"


def check_url(url: str, timeout: float = 12.0) -> Dict:
    """GET url; возвращает {url, ok, status, bytes} или ошибку.

    Читает весь тело только ради замера размера — raw-файлы маленькие
    (<200KB), overhead незначителен по сравнению с точностью статуса.
    """
    try:
        req = urllib.request.Request(url, headers={"User-Agent": _UA})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read()
        return {"url": url, "status": r.status, "bytes": len(body), "ok": True}
    except Exception as e:  # URLError/HTTPError/socket.timeout — единый статус
        return {"url": url, "status": getattr(e, "code", None),
                "ok": False, "err": str(e)[:140]}


def run(log: Optional[Callable[[str], None]] = None,
        timeout: float = 12.0,
        write_report: bool = True) -> Dict:
    """Обойти SOURCES, собрать отчёт, записать sources_live.json."""
    results: List[Dict] = []
    for url, kind in _gs.SOURCES:
        r = check_url(url, timeout=timeout)
        r["kind"] = kind
        results.append(r)
        if log:
            mark = "+" if r["ok"] else "-"
            size = str(r.get("bytes", "-"))
            short = url.split("github.com/")[-1][:72]
            log(f" [{mark}] {kind:<3} {size:>7}B  {short}")
    alive = sum(1 for r in results if r["ok"])
    rep = {"checked_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
           "total": len(results), "alive": alive, "results": results,
           "path": REPORT_PATH}
    if write_report:
        try:
            with open(REPORT_PATH, "w", encoding="utf-8") as f:
                json.dump(rep, f, indent=2, ensure_ascii=False)
        except OSError as e:
            rep["write_error"] = str(e)
    return rep


def load_status() -> Dict[str, bool]:
    """url -> alive (по последнему отчёту). Пустой dict, если отчёта нет."""
    try:
        with open(REPORT_PATH, encoding="utf-8") as f:
            data = json.load(f)
        return {r["url"]: bool(r.get("ok")) for r in data.get("results", [])}
    except (OSError, ValueError, KeyError):
        return {}

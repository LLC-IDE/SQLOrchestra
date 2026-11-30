"""
sqlo/payloads/live_check.py — живая проверка внешних источников payload/tamper.

Назначение (п.16/п.5 ТЗ): перед сетевой загрузкой убедиться, что репозитории
доступны; устаревшие URL (репо переехали/переименованы) автоматически
исправлять по GitHub redirect (301 + Location).

API:
  check_sources(timeout=8) -> list[dict]   # статус каждого SOURCES-URL
  fix_moved_urls()          -> int         # число обновлённых URL в SOURCES
  write_report(path=None)   -> str         # JSON-отчёт sources_live.json

Реализация без сторонних зависимостей: urllib. HEAD-запрос, при 405 — GET с
чтением первых байт. Redirect-цель извлекается из финального Response.url.
"""
from __future__ import annotations

import json
import os
import urllib.request
from typing import Dict, List

from .github_sources import SOURCES

_HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_REPORT = os.path.join(_HERE, "sources_live.json")


def _probe(url: str, timeout: float = 8.0) -> Dict[str, object]:
    """HEAD->GET фолбэк; вернуть {url, ok, status, final, moved}."""
    req = urllib.request.Request(url, method="HEAD",
                                headers={"User-Agent": "sqlo-livecheck"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"url": url, "ok": True, "status": r.status,
                    "final": r.geturl(), "moved": r.geturl() != url}
    except Exception as head_err:                      # noqa: BLE001
        # некоторые raw-CDN не любят HEAD — пробуем GET малым чтением
        try:
            greq = urllib.request.Request(
                url, headers={"User-Agent": "sqlo-livecheck"})
            with urllib.request.urlopen(greq, timeout=timeout) as r2:
                r2.read(64)
                return {"url": url, "ok": True, "status": r2.status,
                        "final": r2.geturl(), "moved": r2.geturl() != url}
        except Exception as get_err:                    # noqa: BLE001
            code = getattr(get_err, "code", None)
            return {"url": url, "ok": False, "status": code,
                    "final": "", "moved": False,
                    "error": f"{type(head_err).__name__}/{type(get_err).__name__}"}


def check_sources(timeout: float = 8.0) -> List[Dict[str, object]]:
    """Обойти все SOURCES, вернуть список статусов (без сайд-эффектов)."""
    return [_probe(u, timeout) for (u, _kind) in SOURCES]


def fix_moved_urls(timeout: float = 8.0) -> int:
    """Обновить в SOURCES URL, на которые GitHub отвечает 301-редиректом.

    Возвращает число исправленных записей. Мутирует модуль github_sources
    (SOURCES — список кортежей), только для переехавших raw-ссылок.
    """
    from . import github_sources as gs
    fixed = 0
    for i, (url, kind) in enumerate(list(gs.SOURCES)):
        st = _probe(url, timeout)
        if st["ok"] and st["moved"] and st["final"]:
            gs.SOURCES[i] = (st["final"], kind)
            fixed += 1
    return fixed


def write_report(path: str | None = None, timeout: float = 8.0) -> str:
    """Прогнать check_sources и сохранить JSON-отчёт; вернуть путь."""
    path = path or DEFAULT_REPORT
    results = check_sources(timeout)
    alive = sum(1 for r in results if r["ok"])
    doc = {"total": len(results), "alive": alive,
           "dead": len(results) - alive, "results": results}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
    return path

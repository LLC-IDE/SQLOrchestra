"""
sqlo/recon/__init__.py — слой разведки SQLOrchestra (п.2 ТЗ).

Модули:
  ports  — TCP/HTTP-разведка хоста (определение живых сервисов,
           HTTP-портов и прямых DB-портов) + разбор цели 'host[:port]'
           в список целей для авто-режима (--auto, п.16 ТЗ).
"""
from sqlo.recon.ports import (
    COMMON_HTTP_PORTS, DB_PORTS, probe_tcp, probe_http_service,
    scan_common_http_ports, resolve_target,
)

__all__ = [
    "COMMON_HTTP_PORTS", "DB_PORTS", "probe_tcp", "probe_http_service",
    "scan_common_http_ports", "resolve_target",
]

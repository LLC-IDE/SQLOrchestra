"""
sqlo/recon/ports.py — портовая разведка для --auto (п.16 ТЗ).

Логика:
  * если оператор дал host:port — проверяем именно его;
  * порт из диапазона DB_PORTS (3306/5432/...) => это не HTTP:
    возвращаем прямой DB-эндпоинт (own_sql умеет лить дамп напрямую);
  * иначе сканируем типовой набор HTTP-портов параллельно;
  * если портов не нашли — TCP-проба DB-портов (для прямого доступа).

Реализация улучшена относительно оригинала (sqli_orchestrator.probe_*):
  * сыроватый requests.Session заменён на socket-препробу (быстро,
    без TLS-шума), HTTP-верификация только после открытого порта;
  * net_iface-bind сохранён (если модуль в корне проекта);
  * никогда не бросает исключений — пустые списки вместо ошибок.
"""
from __future__ import annotations

import concurrent.futures
import socket
from typing import List, Optional, Tuple

try:
    from sqlo.core import compat
    compat.ensure_path()
    import net_iface                       # type: ignore
except Exception:
    net_iface = None

# Типовые веб-порты (перенос из оригинала + расширение)
COMMON_HTTP_PORTS = [80, 443, 8000, 8008, 8080, 8081, 8443, 8888,
                     3000, 5000, 9000, 9090, 8088, 8443, 4433, 7001,
                     8880, 9200, 5601]

# Прямые DB-порты: host:port такого рода => цель для own_sql без HTTP
DB_PORTS: dict[int, str] = {
    3306: "mysql", 33060: "mysqlx",
    5432: "postgresql",
    1433: "mssql",
    1521: "oracle",
    27017: "mongodb", 27018: "mongodb",
    6379: "redis",
    11211: "memcached",
    9042: "cassandra",
    9200: "elasticsearch",
}


def probe_tcp(host: str, port: int, timeout: float = 2.0) -> bool:
    """Открыт ли TCP-порт (с учётом bind-интерфейса, если задан)."""
    try:
        if net_iface is not None:
            iface = net_iface.get_active_iface()
            source = getattr(iface, "ip", None) if iface else None
        else:
            source = None
        with socket.create_connection((host, port), timeout=timeout,
                                      source_address=(source, 0)
                                      if source else None):
            return True
    except Exception:
        return False


def probe_http_service(host: str, port: int,
                       timeout: float = 3.0) -> Optional[str]:
    """Вернуть 'http'/'https', если на порте живой HTTP-сервис."""
    if not probe_tcp(host, port, timeout):
        return None
    try:
        import warnings
        import requests as _req
    except ImportError:
        # requests нет — считаем HTTP по открытому порту (эвристика)
        return "https" if port in (443, 8443, 4433) else "http"
    iface = net_iface.get_active_iface() if net_iface else None
    sess = _req.Session()
    try:
        if iface is not None:
            try:
                net_iface.bind_session(sess, iface)   # type: ignore
            except Exception:
                pass
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            for scheme in ("http", "https"):
                url = f"{scheme}://{host}:{port}/"
                try:
                    r = sess.get(url, timeout=timeout, verify=False,
                                 allow_redirects=False)
                    if r.status_code >= 100:
                        return scheme
                except Exception:
                    continue
    finally:
        sess.close()
    return None


def scan_common_http_ports(host: str, timeout: float = 2.0,
                           extra_ports: Optional[List[int]] = None,
                           max_workers: int = 16,
                           progress_cb=None) -> List[Tuple[int, str]]:
    """Параллельная проверка COMMON_HTTP_PORTS (+extra). progress_cb(port)."""
    ports = list(dict.fromkeys(COMMON_HTTP_PORTS + list(extra_ports or [])))
    results: List[Tuple[int, str]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        futures = {ex.submit(probe_http_service, host, p, timeout): p
                   for p in ports}
        for fut in concurrent.futures.as_completed(futures):
            try:
                scheme = fut.result()
            except Exception:
                scheme = None
            if progress_cb:
                try:
                    progress_cb(futures[fut], scheme)
                except Exception:
                    pass
            if scheme:
                results.append((futures[fut], scheme))
    return sorted(results)


def scan_db_ports(host: str, timeout: float = 1.5,
                  ports: Optional[List[int]] = None) -> List[Tuple[int, str]]:
    """Найти открытые прямые DB-порты => [(port, dbms)]."""
    cand = ports if ports is not None else sorted(DB_PORTS)
    out: List[Tuple[int, str]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        futures = {ex.submit(probe_tcp, host, p, timeout): p for p in cand}
        for fut in concurrent.futures.as_completed(futures):
            try:
                if fut.result():
                    p = futures[fut]
                    out.append((p, DB_PORTS.get(p, "unknown")))
            except Exception:
                pass
    return sorted(out)


def resolve_target(target: str, timeout: float = 2.0,
                   log=print) -> dict:
    """Разбор входа --auto: 'url' | 'host' | 'host:port'.

    Возвращает словарь:
      {"host": str, "http_urls": [...], "db_endpoints": [(port, dbms)],
       "given_port": int|None}
    """
    target = (target or "").strip()
    res = {"host": "", "http_urls": [], "db_endpoints": [],
           "given_port": None}
    if not target:
        return res
    if "://" in target:                      # полный URL — ничего не сканим
        from urllib.parse import urlparse
        u = urlparse(target)
        res["host"] = u.hostname or ""
        res["http_urls"] = [target]
        return res

    host = target
    port: Optional[int] = None
    if target.startswith("["):               # IPv6 literal [::1]:8080
        try:
            lit, rest = target[1:].split("]", 1)
            host = lit
            if rest.startswith(":"):
                port = int(rest[1:])
        except ValueError:
            host = target.strip("[]")
    elif ":" in target:
        h, _, p = target.rpartition(":")
        if p.isdigit():
            host, port = h, int(p)
        else:
            host = target
    res["host"] = host

    if port is not None:
        res["given_port"] = port
        if port in DB_PORTS:                 # прямой доступ к СУБД
            log(f"[AUTO] Порт {port} — это {DB_PORTS[port].upper()}: "
                f"HTTP-обход не нужен, идём прямым каналом.")
            res["db_endpoints"] = [(port, DB_PORTS[port])]
            return res
        scheme = probe_http_service(host, port, timeout=timeout + 1)
        if scheme:
            res["http_urls"] = [f"{scheme}://{host}:{port}/"]
            return res
        log(f"[AUTO] {host}:{port} не отвечает как HTTP — "
            f"ищу другие порты...")

    found = scan_common_http_ports(host, timeout=timeout)
    for p, s in found:
        url = f"{s}://{host}:{p}/" if p not in (80, 443) else f"{s}://{host}/"
        res["http_urls"].append(url)
        log(f"[AUTO] ✓ HTTP: {url}")
    if not res["http_urls"]:
        dbs = scan_db_ports(host, timeout=timeout)
        for p, d in dbs:
            log(f"[AUTO] ✓ Прямой DB-доступ: {host}:{p} ({d})")
        res["db_endpoints"] = dbs
    return res

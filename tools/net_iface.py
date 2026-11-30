"""
net_iface.py — выбор исходящего сетевого интерфейса для sqli_orchestrator.py

Публичные функции (вызываются из bootstrap в sqli_orchestrator.py ДО argparse):
    scan_and_strip_argv()  — вырезает наши флаги из sys.argv
    list_ifaces()          — печатает таблицу, sys.exit(0)

Флаги:
    --tap / --wlan / --eth / --iface NAME / --list-ifaces
"""
from __future__ import annotations

import fcntl
import os
import re
import socket
import struct
import sys
from dataclasses import dataclass
from typing import Optional, List


ETH_RE = re.compile(r'^(en[ospx]\w*|eth\d+|em\d+)', re.I)
WL_RE = re.compile(r'^(wl\w*|wlan\d+)', re.I)
TAP_RE = re.compile(r'^(tun\d+|tap\d+|wg\d+|utun\w*|ppp\d+|ipsec\w+|vpn\w*)',
                    re.I)

TYPE_FLAGS = {'--tap': 'tap', '--wlan': 'wlan', '--eth': 'eth'}


@dataclass
class NetIface:
    name: str
    kind: str
    state: str
    ipv4: Optional[str] = None

    def bind_target(self) -> Optional[str]:
        return self.ipv4 or self.name


def _classify(name: str) -> str:
    if TAP_RE.match(name):
        return 'tap'
    if WL_RE.match(name):
        return 'wlan'
    if ETH_RE.match(name):
        return 'eth'
    return 'other'


def _iface_ipv4(name: str) -> Optional[str]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        req = struct.pack('256s', name[:15].encode())
        resp = fcntl.ioctl(s.fileno(), 0x8915, req)
        return socket.inet_ntoa(resp[20:24])
    except OSError:
        return None
    finally:
        s.close()


def _all_ifaces() -> List[NetIface]:
    base = '/sys/class/net'
    if os.path.isdir(base):
        names = [n for n in os.listdir(base) if n != 'lo']
    else:
        try:
            names = [n for _, n in socket.if_nameindex() if n != 'lo']
        except Exception:
            return []
    out = []
    for name in names:
        state = 'unknown'
        try:
            with open(os.path.join(base, name, 'operstate')) as f:
                state = f.read().strip()
        except OSError:
            pass
        out.append(NetIface(name=name, kind=_classify(name),
                            state=state, ipv4=_iface_ipv4(name)))
    return out


_pending_explicit: Optional[str] = None
_pending_kind: Optional[str] = None
_active: Optional[NetIface] = None
_resolved = False


def scan_and_strip_argv() -> None:
    """Вырезать наши флаги из sys.argv, запомнить выбор."""
    global _pending_explicit, _pending_kind
    out = [sys.argv[0]]
    seen = []
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        a = args[i]
        if a in TYPE_FLAGS:
            k = TYPE_FLAGS[a]
            if k not in seen:
                seen.append(k)
            _pending_kind = k
            i += 1
            continue
        if a == '--iface' and i + 1 < len(args):
            _pending_explicit = args[i + 1]
            i += 2
            continue
        if a.startswith('--iface='):
            _pending_explicit = a.split('=', 1)[1]
            i += 1
            continue
        out.append(a)
        i += 1
    if len(seen) > 1:
        print(f"[IFACE] Несколько type-флагов {seen}; "
              f"использую последний ({_pending_kind})", file=sys.stderr)
    sys.argv = out


def list_ifaces() -> None:
    ifaces = _all_ifaces()
    if not ifaces:
        print("Нет доступных интерфейсов (или /sys/class/net недоступен)")
        return
    print(f"{'IFACE':<16} {'TYPE':<6} {'STATE':<8} {'IPv4'}")
    print(f"{'-'*16} {'-'*6} {'-'*8} {'-'*18}")
    for it in sorted(ifaces, key=lambda x: (x.kind, x.name)):
        print(f"{it.name:<16} {it.kind:<6} {it.state:<8} {it.ipv4 or '-'}")


def get_active_iface() -> Optional[NetIface]:
    global _active, _resolved
    if _resolved:
        return _active
    _resolved = True
    if _pending_explicit is None and _pending_kind is None:
        return None
    ifaces = _all_ifaces()
    if not ifaces:
        print("[IFACE] /sys/class/net пуст", file=sys.stderr)
        return None
    if _pending_explicit:
        for it in ifaces:
            if it.name == _pending_explicit:
                _active = it
                _log_choice(it, "explicit")
                return it
        print(f"[IFACE] {_pending_explicit!r} не найден; есть: "
              f"{[x.name for x in ifaces]}", file=sys.stderr)
        return None
    cands = [it for it in ifaces
             if it.kind == _pending_kind and it.state in ('up', 'unknown')]
    if not cands:
        print(f"[IFACE] Нет up-интерфейсов типа {_pending_kind!r}; есть: "
              f"{[(x.name, x.kind, x.state) for x in ifaces]}",
              file=sys.stderr)
        return None
    cands.sort(key=lambda it: (it.ipv4 is None, it.name))
    _active = cands[0]
    _log_choice(_active, f"type={_pending_kind}")
    return _active


def _log_choice(it: NetIface, how: str) -> None:
    root = hasattr(os, 'geteuid') and os.geteuid() == 0
    print(f"[IFACE] Выбран {it.name} ({it.kind}, {it.state}, "
          f"bind={it.bind_target()}, root={'yes' if root else 'no'}) [{how}]")


# ----- bind helpers -----

def bind_curl_kwargs(iface: Optional[NetIface] = None) -> dict:
    if iface is None:
        iface = get_active_iface()
    if iface is None:
        return {}
    t = iface.bind_target()
    return {'interface': t} if t else {}


def bind_session(session, iface: Optional[NetIface] = None) -> None:
    if iface is None:
        iface = get_active_iface()
    if iface is None or not iface.ipv4:
        return
    try:
        from requests.adapters import HTTPAdapter
    except ImportError:
        return

    class _Src(HTTPAdapter):
        def __init__(self, src, *a, **kw):
            self._src = src
            super().__init__(*a, **kw)

        def init_poolmanager(self, *a, **kw):
            kw['source_address'] = self._src
            return super().init_poolmanager(*a, **kw)

        def proxy_manager_for(self, *a, **kw):
            kw['source_address'] = self._src
            return super().proxy_manager_for(*a, **kw)

    src = (iface.ipv4, 0)
    for p in ('http://', 'https://'):
        session.mount(p, _Src(src))


def subprocess_env(iface: Optional[NetIface] = None) -> dict:
    if iface is None:
        iface = get_active_iface()
    if iface is None:
        return {}
    env = dict(os.environ)
    env['SQLI_IFACE'] = iface.name
    if iface.ipv4:
        env['SQLI_BIND_IP'] = iface.ipv4
    return env


def sqlmap_args(iface: Optional[NetIface] = None) -> List[str]:
    if iface is None:
        iface = get_active_iface()
    if iface is None:
        return []
    return [f'--interface={iface.bind_target()}']

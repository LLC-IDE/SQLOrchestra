"""
sqlo/tools/launcher.py — единый запуск внешних инструментов.

Использует net_iface (bind к выбранному интерфейсу, если он есть в
корне проекта) и даёт структурированный результат ToolRun вместо
сырого stdout, как в оригинале (subprocess.run внутри методов класса).

Применение:
    from sqlo.tools.launcher import run_tool
    r = run_tool("sqlmap", ["-u", url, "--batch"])
    if r.ok: ...
"""
from __future__ import annotations

import os
import subprocess
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

try:                                   # bind-слой оригинала (опционально)
    from sqlo.core import compat
    compat.ensure_path()
    import net_iface                   # type: ignore
except Exception:                      # нет плоского модуля — работаем без bind
    net_iface = None


@dataclass
class ToolRun:
    tool: str
    cmd: List[str]
    rc: int = -1
    stdout: str = ""
    stderr: str = ""
    elapsed: float = 0.0
    timed_out: bool = False
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.rc == 0 and not self.error

    @property
    def output(self) -> str:
        return self.stdout + ("\n" + self.stderr if self.stderr else "")

    def grep(self, *patterns: str) -> Dict[str, bool]:
        """Быстрая сверка выхода с маркерами (регр. тесты / парсинг)."""
        low = self.output.lower()
        return {p: p.lower() in low for p in patterns}

    def as_dict(self) -> dict:
        return {"tool": self.tool, "cmd": " ".join(self.cmd), "rc": self.rc,
                "elapsed": round(self.elapsed, 1),
                "timed_out": self.timed_out, "error": self.error,
                "bytes": len(self.output)}


def _bind_args(extra: Optional[List[str]] = None) -> List[str]:
    """Аргументы привязки к интерфейсу (sqlmap-style --interface/--source-ip)."""
    if net_iface is None:
        return list(extra or [])
    try:
        return list(net_iface.sqlmap_args()) + list(extra or [])
    except Exception:
        return list(extra or [])


def _bind_env() -> Optional[Dict[str, str]]:
    if net_iface is None:
        return None
    try:
        env = net_iface.subprocess_env()
        return env or None
    except Exception:
        return None


def run_tool(binary: str, args: List[str], timeout: float = 600.0,
             bind: bool = True, cwd: Optional[str] = None,
             env_extra: Optional[Dict[str, str]] = None) -> ToolRun:
    """Запустить инструмент; никогда не бросает — всё в ToolRun.error."""
    path = shutil_which(binary)
    if not path:
        return ToolRun(tool=binary, cmd=[binary] + args,
                       error=f"{binary}: not found in PATH")
    cmd = [path] + (list(args) + _bind_args() if bind else list(args))
    env = dict(os.environ)
    if bind:
        be = _bind_env()
        if be:
            env.update(be)
    if env_extra:
        env.update(env_extra)
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, cwd=cwd, env=env)
        return ToolRun(tool=binary, cmd=cmd, rc=p.returncode,
                       stdout=p.stdout or "", stderr=p.stderr or "",
                       elapsed=time.time() - t0)
    except subprocess.TimeoutExpired as e:
        return ToolRun(tool=binary, cmd=cmd,
                       stdout=(e.stdout or b"").decode(errors="replace")
                       if isinstance(e.stdout, bytes) else (e.stdout or ""),
                       elapsed=time.time() - t0, timed_out=True,
                       error=f"timeout after {timeout}s")
    except OSError as e:
        return ToolRun(tool=binary, cmd=cmd, elapsed=time.time() - t0,
                       error=str(e))


def shutil_which(name: str) -> Optional[str]:
    import shutil
    return shutil.which(name)

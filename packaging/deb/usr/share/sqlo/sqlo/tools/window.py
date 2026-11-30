"""
sqlo/tools/window.py — запуск команды в НОВОМ окне терминала (п.4 ТЗ).

Поддержка:
  * Linux (X11/Wayland): wt, gnome-terminal, konsole, xfce4-terminal,
    tilix, xterm;
  * WSL из-под Windows-хоста: wsl.exe -> wt.exe или conhost (вторая
    консоль на WSL); если запуск внутри WSL и есть доступ к
    wsl.exe/wininterop — эскалируем через Windows Terminal;
  * Windows: cmd /c start, PowerShell Start-Process, wt.exe.

spawn_new_terminal(argv) -> Optional[int]:
    None  — окно открыть не удалось (вызывающий продолжает в текущем),
    int   — код запуска дочернего процесса (обычно 0 = окно создано).
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from typing import List, Optional


def _is_wsl() -> bool:
    """True если мы внутри WSL (Microsoft kernel в uname)."""
    if sys.platform != "linux":
        return False
    try:
        with open("/proc/version", encoding="utf-8", errors="ignore") as fp:
            v = fp.read().lower()
        return "microsoft" in v or "wsl" in v
    except OSError:
        return False


def _win_cmd(argv: List[str]) -> str:
    """Собрать windows-cmd строку запуска sqlo с аргументами."""
    quoted = " ".join(f'"{a}"' if " " in a else a for a in argv)
    exe = shutil.which("sqlo") or shutil.which("sqlo.exe")
    if exe:                                   # установленный лаунчер (п.3)
        return f'{exe} {quoted}'
    orch = os.path.join(os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "sqli_orchestrator.py")
    return f'"{sys.executable}" "{orch}" {quoted}'


def _try_spawn(cmd: List[str]) -> Optional[int]:
    try:
        p = subprocess.Popen(cmd)
        return p.returncode if p.poll() is not None else 0
    except (OSError, ValueError):
        return None


def spawn_new_terminal(argv: List[str]) -> Optional[int]:
    """Открыть новое окно терминала, выполнив в нём sqlo argv."""
    if sys.platform.startswith("win"):
        # 1) Windows Terminal
        rc = _try_spawn(["wt.exe", "cmd", "/k", _win_cmd(argv)]) \
             if shutil.which("wt.exe") or shutil.which("wt") else None
        if rc is not None:
            return rc
        # 2) классическая консоль
        return _try_spawn(
            ["cmd.exe", "/c", "start", "", "cmd.exe", "/k", _win_cmd(argv)])

    if _is_wsl():
        # Внутри WSL: вторая консоль на WSL через wsl.exe + wt/conhost
        wsl = "/mnt/c/Windows/System32/wsl.exe"
        wt = "/mnt/c/Users/Default/AppData/Local/Microsoft/WindowsTerminal/wt.exe"
        if not os.path.exists(wsl):
            wsl = shutil.which("wsl.exe") or ""
        if wsl and os.path.exists(wsl):
            inner = _win_cmd(argv)
            rc = _try_spawn([wsl, "--cd", os.getcwd(), wt,
                             "wsl", "-d", os.environ.get("WSL_DISTRO_NAME", ""),
                             str(inner)]) if os.path.exists(wt) else None
            if rc is not None:
                return rc
            return _try_spawn([wsl, "--cd", os.getcwd(), "bash", "-lic",
                               "; ".join(_shq(a) for a in _self_cmd(argv))])
        # fallback: обычный GUI-терминал внутри дистрибутива
        return _linux_terminal(argv)

    return _linux_terminal(argv)


def _shq(s: str) -> str:
    """POSIX quoting."""
    return "'" + s.replace("'", "'\\''") + "'"


def _project_root() -> str:
    return os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))))


def _self_cmd(argv: List[str]) -> List[str]:
    exe = shutil.which("sqlo")
    if exe:
        return [exe] + argv
    root = _project_root()
    if os.path.isfile(os.path.join(root, "bin", "sqlo_cli.py")):
        # dev-раскладка: python3 -m bin.sqlo_cli из корня проекта
        return [sys.executable, "-m", "bin.sqlo_cli"] + argv
    orch = os.path.join(root, "sqli_orchestrator.py")
    return [sys.executable, orch] + argv


def _linux_terminal(argv: List[str]) -> Optional[int]:
    cmd = _self_cmd(argv)
    line = " ".join(_shq(c) for c in cmd)
    keep = f"{line}; exec bash"          # окно не закрывается после конца
    candidates: List[List[str]] = []
    if shutil.which("wt"):
        candidates.append(["wt", "--", "bash", "-lc", keep])
    if shutil.which("gnome-terminal"):
        candidates.append(["gnome-terminal", "--", "bash", "-lc", keep])
    if shutil.which("konsole"):
        candidates.append(["konsole", "-e", "bash", "-lc", keep])
    if shutil.which("xfce4-terminal"):
        candidates.append(["xfce4-terminal", "-e", f"bash -lc {keep}"])
    if shutil.which("tilix"):
        candidates.append(["tilix", "-e", "bash", "-lc", keep])
    if shutil.which("xterm"):
        candidates.append(["xterm", "-hold", "-e", "bash", "-lc", keep])
    for c in candidates:
        rc = _try_spawn(c)
        if rc is not None:
            return rc
    return None

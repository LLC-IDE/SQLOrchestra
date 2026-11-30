"""
sqlo/tools/deps.py — проверка доступности и автоустановка инструментов (п.6 ТЗ).

Основной комплект:  sqlmap, ghauri, nmap, sqlninja (+perl), curl_cffi, dnspython
Crack-комплект (п.15): hashcat, john, hashid (опц.)
Доп.               : nikto, whatweb, subfinder (recon-бонус, не блокирует)

Механика:
  which()          — shutil.which + кэш;
  tool_version()   — быстрый version-probe (subprocess, таймаут);
  check_all()      — сверка каталога TOOLKIT с системой, progress_cb
                     поштучно (для синхронной анимации шприца п.7);
  install_missing()— установка по стратегии kind: pip / apt / pip-git / perl-cpan.

Установка требует root для apt (sudo автоматически, если не EUID==0);
pip-ставки идут в текущее окружение (--user fallback). Всё идемпотентно:
повторный запуск ничего не переустанавливает. Результат кэшируется в
~/.sqlo/tools_state.json, чтобы второй старт был мгновенным.

Никакого сетевого трафика при проверке — только локальный PATH.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

# ---------------------------------------------------------------------------
# Каталог инструментов
# ---------------------------------------------------------------------------


@dataclass
class ToolSpec:
    name: str                      # отображаемое имя
    binary: str                    # что ищем в PATH ('' => python-модуль)
    kind: str                      # 'pip' | 'apt' | 'pip-git' | 'module' | 'perl-cpan' | 'script'
    core: bool = True              # входит ли в основной комплект (блокирующий)
    version_args: List[str] = field(default_factory=lambda: ["--version"])
    pip_pkg: str = ""              # для kind=pip
    apt_pkg: str = ""              # для kind=apt
    git_url: str = ""              # для kind=pip-git
    module: str = ""               # для kind=module (import-name)
    hint: str = ""                 # ручной фолбэк, если автоустановка упала


CORE_TOOLS: List[ToolSpec] = [
    ToolSpec("sqlmap", "sqlmap", "pip", core=True, pip_pkg="sqlmap"),
    ToolSpec("ghauri", "ghauri", "pip", core=True, pip_pkg="ghauri",
             git_url="https://github.com/r0oth3x49/ghauri.git"),
    ToolSpec("nmap", "nmap", "apt", core=True, apt_pkg="nmap"),
    ToolSpec("sqlninja", "sqlninja", "apt", core=False, apt_pkg="sqlninja",
             hint="git clone https://github.com/sqlmapproject/sqlninja && "
                  "cp sqlninja /usr/local/bin/ (Perl, нужен perl-mssql scanner)"),
    ToolSpec("perl", "perl", "apt", core=False, apt_pkg="perl"),
    ToolSpec("curl_cffi", "", "module", core=True, module="curl_cffi",
             pip_pkg="curl_cffi", hint="pip install curl_cffi"),
    ToolSpec("dnspython", "", "module", core=False, module="dns.resolver",
             pip_pkg="dnspython", hint="pip install dnspython"),
]

CRACK_TOOLS: List[ToolSpec] = [
    ToolSpec("hashcat", "hashcat", "apt", core=False, apt_pkg="hashcat",
             version_args=["--version"],
             hint="apt install hashcat | brew install hashcat"),
    ToolSpec("john", "john", "apt", core=False, apt_pkg="john",
             version_args=["--list=formats"],
             hint="apt install john | macports john"),
    ToolSpec("hashid", "hashid", "pip", core=False, pip_pkg="hashID",
             version_args=["--help"]),
]

EXTRA_TOOLS: List[ToolSpec] = [
    ToolSpec("nikto", "nikto", "apt", core=False, apt_pkg="nikto"),
    ToolSpec("whatweb", "whatweb", "apt", core=False, apt_pkg="whatweb"),
    ToolSpec("subfinder", "subfinder", "script", core=False,
             hint="go install github.com/projectdiscovery/subfinder/v2/cmd/"
                  "subfinder@latest"),
]

TOOLKIT: List[ToolSpec] = CORE_TOOLS + CRACK_TOOLS + EXTRA_TOOLS

_STATE_DIR = os.path.join(os.path.expanduser("~"), ".sqlo")
_STATE_FILE = os.path.join(_STATE_DIR, "tools_state.json")
_check_cache: Dict[str, dict] = {}


# ---------------------------------------------------------------------------
# Базовые примитивы
# ---------------------------------------------------------------------------

def which(binary: str) -> Optional[str]:
    """PATH-поиск бинаря (кэш на процесс)."""
    if not binary:
        return None
    if binary in _check_cache and "path" in _check_cache[binary]:
        return _check_cache[binary]["path"]
    p = shutil.which(binary)
    _check_cache.setdefault(binary, {})["path"] = p
    return p


def _module_ok(import_name: str) -> bool:
    try:
        __import__(import_name)
        return True
    except Exception:
        return False


def tool_version(spec: ToolSpec, timeout: float = 4.0) -> str:
    """Вернуть строку версии или '' (probe не критичен)."""
    if spec.kind == "module":
        return "installed" if _module_ok(spec.module) else ""
    path = which(spec.binary)
    if not path:
        return ""
    try:
        r = subprocess.run([path] + list(spec.version_args),
                           capture_output=True, text=True, timeout=timeout)
        out = (r.stdout or r.stderr or "").strip().splitlines()
        return out[0][:80] if out else ""
    except Exception:
        return ""


def _load_state() -> dict:
    try:
        with open(_STATE_FILE, encoding="utf-8") as fp:
            return json.load(fp)
    except Exception:
        return {}


def _save_state(state: dict) -> None:
    try:
        os.makedirs(_STATE_DIR, exist_ok=True)
        with open(_STATE_FILE, "w", encoding="utf-8") as fp:
            json.dump(state, fp, indent=1)
    except Exception:
        pass


def is_first_run() -> bool:
    """True, если цикл проверки/установки комплекта ещё ни разу не выполнялся
    (п.6 ТЗ: на первом запуске оркестратор сам прогоняет check_and_install)."""
    st = _load_state()
    return not st.get("last_check")


# ---------------------------------------------------------------------------
# Проверка
# ---------------------------------------------------------------------------

def check_one(spec: ToolSpec) -> dict:
    """Статус одного инструмента: {name, present, version, core}."""
    if spec.kind == "module":
        present = _module_ok(spec.module)
        ver = "ok" if present else ""
    else:
        present = which(spec.binary) is not None
        ver = tool_version(spec) if present else ""
    return {"name": spec.name, "present": present, "version": ver,
            "core": spec.core, "kind": spec.kind}


def check_all(tools: Optional[List[ToolSpec]] = None,
              progress_cb: Optional[Callable[[dict], None]] = None,
              step_delay: float = 0.0) -> List[dict]:
    """Сверить каталог с системой. progress_cb(status_dict) — по одному
    инструменту (CLI использует это как «тики» под кадр анимации шприца)."""
    results = []
    for spec in (tools or TOOLKIT):
        st = check_one(spec)
        results.append(st)
        if progress_cb:
            progress_cb(st)
        if step_delay:
            time.sleep(step_delay)
    return results


def missing(results: Optional[List[dict]] = None,
            core_only: bool = True) -> List[ToolSpec]:
    """Список ToolSpec, которых нет (по умолчанию — только основной комплект)."""
    results = results or check_all()
    by_name = {r["name"]: r for r in results}
    out = []
    for spec in TOOLKIT:
        if core_only and not spec.core:
            continue
        r = by_name.get(spec.name)
        if r and not r["present"]:
            out.append(spec)
    return out


# ---------------------------------------------------------------------------
# Установка
# ---------------------------------------------------------------------------

def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _run(cmd: List[str], timeout: float = 900.0) -> bool:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout)
        return r.returncode == 0
    except Exception:
        return False


def install_tool(spec: ToolSpec, interactive: bool = True) -> bool:
    """Установить один инструмент по его kind. True => стал доступен."""
    ok = False
    if spec.kind == "module" or (spec.kind == "pip" and spec.pip_pkg):
        pkg = spec.pip_pkg or spec.pip_pkg
        # сначала обычный pip, потом --user
        ok = _run([sys.executable, "-m", "pip", "install", "--quiet", pkg]) \
            or _run([sys.executable, "-m", "pip", "install", "--quiet",
                     "--user", pkg])
        if not ok and spec.git_url:
            ok = _run([sys.executable, "-m", "pip", "install", "--quiet",
                       "git+" + spec.git_url])
    elif spec.kind == "apt":
        pkgs = ["apt-get", "update", "-qq"]
        sudo = [] if _is_root() else (["sudo", "-n"] if not interactive
                                      else ["sudo"])
        _run(sudo + pkgs, timeout=300)
        apt_pkg = spec.apt_pkg or spec.name
        ok = _run(sudo + ["apt-get", "install", "-y", "-qq", apt_pkg],
                  timeout=1200)
        if not ok and spec.hint and interactive:
            print(f"  [i] {spec.name}: автоустановка не удалась. {spec.hint}")
    elif spec.kind == "pip-git" and spec.git_url:
        ok = _run([sys.executable, "-m", "pip", "install", "--quiet",
                   "git+" + spec.git_url])
    elif spec.kind == "perl-cpan":
        ok = _run(["cpan", "-T", spec.pip_pkg or spec.name])
    if ok:
        _check_cache.pop(spec.binary, None)   # сбросить кэш which()
    state = _load_state()
    state[spec.name] = {"installed": ok, "ts": time.time()}
    _save_state(state)
    return ok


def install_missing(results: Optional[List[dict]] = None,
                    core_only: bool = True,
                    interactive: bool = True,
                    per_tool_cb: Optional[Callable[[str, bool], None]] = None
                    ) -> Dict[str, bool]:
    """Установить всё отсутствующее. per_tool_cb(name, ok) — прогресс."""
    out: Dict[str, bool] = {}
    for spec in missing(results, core_only=core_only):
        ok = install_tool(spec, interactive=interactive)
        out[spec.name] = ok
        if per_tool_cb:
            per_tool_cb(spec.name, ok)
    return out


def check_and_install(interactive: bool = True,
                      status_cb: Optional[Callable[[str], None]] = None
                      ) -> List[dict]:
    """Полный цикл первого запуска (п.6): проверить основной комплект,
    доустановить отсутствующее, перепроверить; вернуть финальные статусы.

    status_cb(text) — сообщения для печати поверх анимации шприца (п.7).
    """
    say = status_cb or (lambda m: None)
    say("Проверка основного комплекта инструментов...")
    results = check_all(CORE_TOOLS)
    need = [r for r in results if not r["present"]]
    if need:
        names = ", ".join(r["name"] for r in need)
        say(f"Отсутствует: {names} — устанавливаем...")
        done = install_missing(results, core_only=True,
                               interactive=interactive)
        for name, ok in done.items():
            say(f"  {'OK' if ok else 'FAIL'}: {name}")
        results = check_all(CORE_TOOLS)
    else:
        say("Основной комплект на месте.")
    # crack-слой: не блокируем, но проверяем и тихо пробуем поставить
    crack = check_all(CRACK_TOOLS)
    lapsed = [s for s, r in zip(CRACK_TOOLS, crack) if not r["present"]]
    if lapsed:
        say("Crack-комплект (hashcat/john) частично отсутствует — "
           "пробуем доустановить (не критично)...")
        for spec in lapsed:
            ok = install_tool(spec, interactive=False)
            say(f"  {'OK' if ok else 'пропуск'}: {spec.name}")
        crack = check_all(CRACK_TOOLS)
    final = results + crack + check_all(EXTRA_TOOLS)
    _save_state({"last_check": time.time(),
                 "status": {f["name"]: f["present"] for f in final}})
    return final

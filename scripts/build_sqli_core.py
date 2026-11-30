#!/usr/bin/env python3
"""Сборка C++-ядра sqli_core через pybind11.

Запуск:  python build_sqli_core.py
Результат: sqli_core.<abi>.so / .pyd рядом со скриптом (в scripts/).
Модуль опционален: Python-код работает без него (fallback), но CI
использует его для smoke-теста мутаций и diff-скоринга.
"""

import os
import sys
import subprocess


def ensure_pybind11():
    try:
        import pybind11  # noqa: F401
    except ImportError:
        print("[*] Устанавливаю pybind11...")
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install", "--quiet", "pybind11"]
        )
    import pybind11
    return pybind11


def sysconfig_include():
    import sysconfig
    inc = sysconfig.get_path("include")
    if not inc or not os.path.isdir(inc):
        raise RuntimeError(
            f"Python headers not found (sysconfig include = {inc!r}). "
            "Install python3-dev / python3-devel."
        )
    return inc


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    os.chdir(here)

    pybind11 = ensure_pybind11()
    include = pybind11.get_include()
    ext = ".pyd" if sys.platform == "win32" else (
        ".dylib" if sys.platform == "darwin" else ".so"
    )
    out = f"sqli_core{ext}"

    cmd = [
        "g++", "-O3", "-shared", "-std=c++17", "-fPIC",
        f"-I{include}",
        f"-I{sysconfig_include()}",
        "sqli_core.cpp",
        "-o", out,
    ]
    if sys.platform == "darwin":
        cmd[1:1] = ["-undefined", "dynamic_lookup"]

    print("[*] Компиляция:", " ".join(cmd))
    subprocess.check_call(cmd)
    print(f"[+] Готово: {os.path.join(here, out)}")

    # smoke-тест собранного модуля
    sys.path.insert(0, here)
    import sqli_core
    m = sqli_core.mutate("' AND 1=1-- -", 6)
    assert len(m) >= 8, f"too few mutations: {len(m)}"
    same = sqli_core.diff_score(
        "<html><body>User: admin</body></html>",
        "<html><body>User: admin</body></html>",
    )
    diff = sqli_core.diff_score(
        "<html><body>User: admin</body></html>",
        "<html><body>Error: syntax near 'x'</body></html>",
    )
    assert same > 0.95 and diff < 0.82, (same, diff)
    print(f"[+] Smoke OK: mut={len(m)} same={same:.2f} diff={diff:.2f}")


if __name__ == "__main__":
    main()

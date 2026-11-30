"""
sqlo/tools — слой внешних инструментов (п.6 ТЗ).

  deps.py — декларативный каталог инструментов, проверка PATH/версий,
            автоустановка отсутствующего основного комплекта
            (sqlmap, ghauri, nmap, sqlninja + crack-комплект hashcat/john),
            кэш результатов;
  launcher.py — запуск инструмента subprocess с bind-интерфейсом и
            парсингом вывода в структурированный вид.

Точка входа для оркестратора/CLI: `check_and_install()` — вызывается на
старте после выбора режима CLI/GUI под анимацию шприца (brand.animate_syringe).
"""
from sqlo.tools.deps import (
    TOOLKIT, CORE_TOOLS, CRACK_TOOLS,
    which, tool_version, check_all, missing,
    install_tool, install_missing, check_and_install,
)
from sqlo.tools.launcher import run_tool, ToolRun

__all__ = [
    "TOOLKIT", "CORE_TOOLS", "CRACK_TOOLS",
    "which", "tool_version", "check_all", "missing",
    "install_tool", "install_missing", "check_and_install",
    "run_tool", "ToolRun",
]

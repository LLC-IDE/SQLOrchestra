"""
bin/sqlo_cli.py — лаунчер CLI `sqlo` (п.3 ТЗ: команда вместо python ...).

Просто импортирует main() оркестратора и вызывает её с sys.argv[1:],
предварительно добавив корень проекта в sys.path (для исходной, не
deb-установки). Все флаги (--auto/--gui/--new-window/...) наследуются
оркестратором — дублирования логики нет.
"""
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)


def main() -> int:
    import sqli_orchestrator
    sys.argv[0] = "sqlo"
    sqli_orchestrator.main()
    return 0


if __name__ == "__main__":
    sys.exit(main())

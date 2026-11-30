"""bin/sqlo_gui.py — лаунчер GUI `sqlo-gui` (п.3/п.5 ТЗ)."""
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)


def main() -> int:
    from sqlo.ui.app import run_gui
    return run_gui(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main())

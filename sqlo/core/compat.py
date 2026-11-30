"""
sqlo/core/compat.py — совместимость с плоскими модулями оригинала.

Проект исторически состоял из файлов в корне (db_matrix.py, models.py,
net_iface.py, origin_finder.py, deep_finder.py, asn_shodan.py,
sqli_orchestrator.py). Новый пакет sqlo/ импортирует их по тем же именам;
чтобы запуск работал из любой рабочей директории (после установки deb/rpm/
windows-пакета), корень проекта добавляется в sys.path один раз.

Поиск корня:
  1) переменная окружения SQLO_HOME (ставится deb/rpm wrapper'ом);
  2) эвристика: рядом с пакетом sqlo/ лежит sqli_orchestrator.py;
  3) каталог установки pip (/usr/share/sqlo и т.п.).
"""
from __future__ import annotations

import os
import sys

_MARKER = "sqli_orchestrator.py"


def project_root() -> str:
    """Вернуть каталог с плоскими модулями оригинала (или '')."""
    env = os.environ.get("SQLO_HOME", "")
    if env and os.path.isfile(os.path.join(env, _MARKER)):
        return env
    here = os.path.dirname(os.path.abspath(__file__))          # .../sqlo/core
    for cand in (os.path.dirname(os.path.dirname(here)),         # .../sqlo/../
                 os.getcwd(),
                 "/usr/share/sqlo",
                 "/opt/sqlo"):
        if os.path.isfile(os.path.join(cand, _MARKER)):
            return cand
    return ""


def tools_dir(root: str = "") -> str:
    """Каталог tools/ с перенесёнными standalone-модулями (net_iface и др.)."""
    root = root or project_root()
    cand = os.path.join(root, "tools")
    return cand if os.path.isdir(cand) else ""


def ensure_path() -> None:
    """Однократно добавить корень проекта и tools/ в sys.path.

    Исторически плоские модули лежали в корне; при уборке репозитория
    standalone-инструменты (net_iface, origin_hunter, asn_shodan,
    deep_finder, oob_dns_server) переехали в tools/. Чтобы старые
    `import net_iface` работали без правок, оба каталога добавляются
    в sys.path. Корень остаётся приоритетным (db_matrix, models).
    """
    root = project_root()
    if root and root not in sys.path:
        sys.path.insert(0, root)
    td = tools_dir(root)
    if td and td not in sys.path:
        sys.path.insert(1 if root in sys.path else 0, td)


ensure_path()

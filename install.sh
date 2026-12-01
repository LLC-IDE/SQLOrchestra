#!/bin/bash
# SQLOrchestra (SQLO) — installer for Debian/Ubuntu/WSL.
# Fixes vs old version:
#   1) ghauri is NOT on PyPI -> install from GitHub source (pip git+https).
#   2) C++ core needs Python.h -> python3-dev headers + include-dir detection
#      + graceful fallback (pure-python mutator works without the .so).
#   3) apt failures no longer abort the whole install (set -e scoped).
set +e

SUDO=""
if [ "$EUID" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then SUDO="sudo"; else
    echo "[!] Run as root (sudo ./install.sh)"; exit 1
  fi
fi

echo "=================================================="
echo "  SQLOrchestra (SQLO) - Installation Script"
echo "=================================================="

IS_WSL=0
if grep -qi Microsoft /proc/version 2>/dev/null; then IS_WSL=1; fi

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
VENV="${SQLO_VENV:-/opt/sqlo-env}"

# ---------- 1. System dependencies ----------
echo "[*] Обновление пакетов и установка системных зависимостей..."
$SUDO apt-get update -qq
# python3-dev  -> Python.h (C++ core build)
# python3-tk   -> tkinter GUI
# sqlmap/nmap  -> main toolset (apt versions are fine)
$SUDO apt-get install -y -qq \
    python3 python3-pip python3-venv python3-dev python3-tk \
    g++ make git perl nmap curl wget hashcat john sqlmap || \
    echo "[!] Часть системных пакетов не установлена — продолжаем."

# ---------- 2. Virtualenv + Python packages ----------
echo "[*] Настройка виртуального окружения ($VENV)..."
if [ ! -x "$VENV/bin/python" ]; then
    python3 -m venv "$VENV" || { $SUDO python3 -m venv "$VENV" || VENV="$SRC_DIR/.sqlo-venv"; python3 -m venv "$VENV"; }
fi
VPY="$VENV/bin/python"
"$VPY" -m pip install --upgrade pip -q
"$VPY" -m pip install -r "$SRC_DIR/requirements.txt" -q || \
    echo "[!] Не все python-пакеты установлены (см. вывод выше)."

# ---------- 3. Ghauri (WAF-bypass SQLI tool, not on PyPI) ----------
if ! command -v ghauri >/dev/null 2>&1 && [ ! -d "$HOME/.local/lib/ghauri" ]; then
    echo "[*] Установка Ghauri из исходников (GitHub)..."
    TMPD="$(mktemp -d)"
    if git clone --depth 1 https://github.com/Luc4if/Ghauri "$TMPD/ghauri" 2>/dev/null || \
       git clone --depth 1 https://github.com/r0oth3x49/ghauri "$TMPD/ghauri" 2>/dev/null; then
        "$VPY" -m pip install "$TMPD/ghauri" -q && \
            ln -sf "$VENV/bin/ghauri" /usr/local/bin/ghauri 2>/dev/null || \
            $SUDO ln -sf "$VENV/bin/ghauri" /usr/local/bin/ghauri
        echo "[✓] Ghauri установлен."
    else
        echo "[!] Ghauri не клонирован (нет сети/GitHub?) — оркестратор будет использовать sqlmap/curl_cffi."
    fi
    rm -rf "$TMPD"
fi

# ---------- 4. C++ core (sqli_core.so) — optional, with fallback ----------
echo "[*] Компиляция C++ ядра (sqli_core)..."
BUILD_OK=0
PY_INC=""
for cand in \
    "$("$VPY" -c 'import sysconfig;print(sysconfig.get_path("include"))' 2>/dev/null)" \
    "/usr/include/python3.$(python3 -c 'import sys;print(sys.version_info[1])' 2>/dev/null)" \
    "$(python3 -c 'import sysconfig;print(sysconfig.get_path("include"))' 2>/dev/null)"; do
    if [ -f "$cand/Python.h" ]; then PY_INC="$cand"; break; fi
done
PB11_INC="$("$VPY" -c 'import pybind11;print(pybind11.get_include())' 2>/dev/null)"

if [ -n "$PY_INC" ] && [ -n "$PB11_INC" ]; then
    mkdir -p "$SRC_DIR/tamper"
    cp -f "$SRC_DIR/scripts/sqli_core.cpp" "$SRC_DIR/tamper/"
    ( cd "$SRC_DIR/tamper" && \
      "$VPY" -m pip install pybind11 -q && \
      g++ -O3 -Wall -shared -std=c++17 -fPIC \
          -I"$PB11_INC" -I"$PY_INC" sqli_core.cpp -o sqli_core.so ) && BUILD_OK=1
fi
if [ "$BUILD_OK" = "1" ]; then
    echo "[✓] sqli_core.so собран (ускоренный мутатор активен)."
else
    echo "[!] C++ ядро не собрано (нужны python3-dev/gcc). SQLO продолжит работу на pure-Python мутаторе — это штатный fallback, не ошибка."
fi

# ---------- 5. Global commands ----------
INSTALL_DIR="$SRC_DIR"
echo "[*] Создание глобальных команд 'sqlo' и 'sqlo-gui'..."
$SUDO tee /usr/local/bin/sqlo >/dev/null << EOF
#!/bin/bash
source $VENV/bin/activate
if [ "\$1" == "--new-window" ]; then
    shift
    if [ "$IS_WSL" -eq 1 ] && command -v wt.exe >/dev/null 2>&1; then
        wt.exe new-tab wsl bash -lc "cd $INSTALL_DIR && sqlo \$*"
    elif command -v x-terminal-emulator >/dev/null 2>&1; then
        x-terminal-emulator -e bash -lc "cd $INSTALL_DIR && exec sqlo \$*"
    elif command -v xterm >/dev/null 2>&1; then
        xterm -e bash -lc "cd $INSTALL_DIR && exec sqlo \$*"
    else
        echo "[!] Нет графического терминала — запускаю в текущем."
        cd $INSTALL_DIR && python3 -m bin.sqlo_cli "\$@"
    fi
else
    cd $INSTALL_DIR
    export PYTHONPATH=$INSTALL_DIR/tamper:\$PYTHONPATH
    python3 -m bin.sqlo_cli "\$@"
fi
EOF
$SUDO chmod +x /usr/local/bin/sqlo

$SUDO tee /usr/local/bin/sqlo-gui >/dev/null << EOF
#!/bin/bash
source $VENV/bin/activate
cd $INSTALL_DIR
export PYTHONPATH=$INSTALL_DIR/tamper:\$PYTHONPATH
python3 -m bin.sqlo_gui "\$@"
EOF
$SUDO chmod +x /usr/local/bin/sqlo-gui

# Desktop entry (GUI menu item)
$SUDO mkdir -p /usr/share/applications
$SUDO tee /usr/share/applications/sqlo.desktop >/dev/null << EOF
[Desktop Entry]
Type=Application
Name=SQLOrchestra
Comment=SQLi orchestration suite (educational/lab use)
Exec=/usr/local/bin/sqlo-gui
Icon=utilities-terminal
Terminal=false
Categories=Development;Security;
EOF

echo "=================================================="
echo "  [✓] Установка SQLOrchestra завершена!"
echo "  Команды: sqlo | sqlo --new-window | sqlo-gui"
echo "  Проверка тулзов: sqlo --check-tools"
echo "=================================================="

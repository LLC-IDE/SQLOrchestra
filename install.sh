#!/bin/bash
set -e

echo "=================================================="
echo "  SQLOrchestra (SQLO) - Installation Script"
echo "=================================================="

if [ "$EUID" -ne 0 ]; then
  echo "[!] Пожалуйста, запустите от имени root (sudo ./install.sh)"
  exit 1
fi

if grep -q Microsoft /proc/version; then
    echo "[*] Обнаружена среда WSL. Настройка путей..."
    IS_WSL=1
else
    IS_WSL=0
fi

echo "[*] Обновление пакетов и установка системных зависимостей..."
apt-get update -qq
apt-get install -y -qq python3 python3-pip python3-venv g++ make perl nmap curl wget hashcat john

echo "[*] Настройка виртуального окружения и Python-пакетов..."
python3 -m venv /opt/sqlo-env
source /opt/sqlo-env/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

if ! command -v ghauri &> /dev/null; then
    echo "[*] Установка Ghauri..."
    pip install ghauri || echo "[!] Не удалось установить ghauri через pip."
fi

echo "[*] Компиляция C++ ядра (sqli_core)..."
mkdir -p tamper && cp scripts/sqli_core.cpp tamper/ && cd tamper
python3 -c "import pybind11, subprocess; subprocess.check_call(['g++', '-O3', '-Wall', '-shared', '-std=c++17', '-fPIC', f'-I{pybind11.get_include()}', 'sqli_core.cpp', '-o', 'sqli_core.so'])"
cd ..

INSTALL_DIR="$(pwd)"

echo "[*] Создание глобальных команд 'sqlo' и 'sqlo-gui'..."
cat << EOF > /usr/local/bin/sqlo
#!/bin/bash
source /opt/sqlo-env/bin/activate
if [ "\$1" == "--new-window" ]; then
    if [ "$IS_WSL" -eq 1 ]; then
        # Для WSL: открываем новое окно Windows Terminal, которое запускает wsl
        wt.exe new-tab wsl bash -c "source /opt/sqlo-env/bin/activate && cd $INSTALL_DIR && python3 -m bin.sqlo_cli; exec bash"
    else
        x-terminal-emulator -e bash -c "source /opt/sqlo-env/bin/activate && cd $INSTALL_DIR && python3 -m bin.sqlo_cli; exec bash"
    fi
else
    cd $INSTALL_DIR
    python3 -m bin.sqlo_cli "\$@"
fi
EOF
chmod +x /usr/local/bin/sqlo

cat << EOF > /usr/local/bin/sqlo-gui
#!/bin/bash
source /opt/sqlo-env/bin/activate
cd $INSTALL_DIR
python3 -m bin.sqlo_gui "\$@"
EOF
chmod +x /usr/local/bin/sqlo-gui

echo "=================================================="
echo "  [✓] Установка SQLOrchestra завершена успешно!"
echo "  Используйте команды: 'sqlo', 'sqlo --new-window' или 'sqlo-gui'"
echo "=================================================="
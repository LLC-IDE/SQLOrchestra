@echo off
setlocal EnableDelayedExpansion
echo ==================================================
echo   SQLOrchestra (SQLO) - Installation Script (Windows)
echo ==================================================

net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [!] Пожалуйста, запустите этот скрипт от имени Администратора.
    pause
    exit /b 1
)

echo [*] Проверка и установка Python...
python --version >nul 2>&1
if %errorLevel% neq 0 (
    winget install Python.Python.3.12
)

echo [*] Проверка и установка инструментов (hashcat, john, nmap)...
where hashcat >nul 2>&1
if %errorLevel% neq 0 winget install hashcat.hashcat

where john >nul 2>&1
if %errorLevel% neq 0 winget install openwall.john

where nmap >nul 2>&1
if %errorLevel% neq 0 echo [!] Внимание: nmap не найден. Установите его вручную (nmap.org).

where perl >nul 2>&1
if %errorLevel% neq 0 echo [!] Внимание: perl не найден. Установите Strawberry Perl для работы sqlninja.

echo [*] Настройка Python окружения...
python -m venv "%~dp0sqlo-env"
call "%~dp0sqlo-env\Scripts\activate.bat"
python -m pip install --upgrade pip
pip install -r requirements.txt

echo [*] Попытка компиляции C++ ядра...
if not exist tamper mkdir tamper
copy scripts\sqli_core.cpp tamper\ >nul
if not exist scripts\build_sqli_core.py (echo skip) 
cd tamper
python -c "import pybind11, subprocess; subprocess.check_call(['g++' if 'g++' in subprocess.run(['where', 'g++'], capture_output=True).text else 'cl', '-O3', '-shared', '-std=c++17', f'-I{pybind11.get_include()}', 'sqli_core.cpp', '-o', 'sqli_core.pyd'])" 2>nul || echo [!] Не удалось скомпилировать C++ ядро. Будет использован Python fallback.
cd ..

echo [*] Создание ярлыков запуска...
:: Проверка наличия Windows Terminal для красивого открытия нового окна
where wt >nul 2>&1
if %errorLevel% equ 0 (
    echo start wt new-tab cmd /k "cd /d %~dp0 ^&^& call sqlo-env\Scripts\activate.bat ^&^& python -m bin.sqlo_cli %%*" > "%~dp0sqlo.cmd"
    echo start wt new-tab cmd /k "cd /d %~dp0 ^&^& call sqlo-env\Scripts\activate.bat ^&^& python -m bin.sqlo_gui %%*" > "%~dp0sqlo-gui.cmd"
) else (
    echo start cmd /k "cd /d %~dp0 ^&^& call sqlo-env\Scripts\activate.bat ^&^& python -m bin.sqlo_cli %%*" > "%~dp0sqlo.cmd"
    echo start cmd /k "cd /d %~dp0 ^&^& call sqlo-env\Scripts\activate.bat ^&^& python -m bin.sqlo_gui %%*" > "%~dp0sqlo-gui.cmd"
)

echo ==================================================
echo  [✓] Установка завершена!
echo  Используйте файлы 'sqlo.cmd' или 'sqlo-gui.cmd' в папке проекта.
echo ==================================================
pause
@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

set PY_CMD=
py -3 --version >nul 2>&1
if %errorlevel%==0 set "PY_CMD=py -3"
if not defined PY_CMD (
    python --version >nul 2>&1
    if %errorlevel%==0 set "PY_CMD=python"
)
if not defined PY_CMD (
    python3 --version >nul 2>&1
    if %errorlevel%==0 set "PY_CMD=python3"
)

if not defined PY_CMD (
    echo ======================================================================
    echo  [!] Python 3 n'est pas installe sur cet ordinateur.
    echo      Telechargez Python gratuitement ici : https://www.python.org/downloads/
    echo      IMPORTANT : cochez la case "Add Python to PATH" pendant l'installation.
    echo.
    echo  [!] Python 3 is not installed on this computer.
    echo      Download Python for free at: https://www.python.org/downloads/
    echo      IMPORTANT: check "Add Python to PATH" during installation.
    echo ======================================================================
    echo.
    pause
    exit /b 1
)

%PY_CMD% scanner.py
echo.
pause

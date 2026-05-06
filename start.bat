@echo off
title QSentinel — PQC Migration Analyzer
color 0B
cd /d "%~dp0"

echo.
echo  ==========================================
echo   QSentinel  --  PQC Migration Analyzer
echo  ==========================================
echo.

:: ── Check Python ────────────────────────────────────
python --version >nul 2>&1
if errorlevel 1 (
    color 0C
    echo  [ERROR] Python not found. Install from https://python.org
    pause
    exit /b 1
)

:: ── Create venv if missing ───────────────────────────
if not exist ".venv\Scripts\activate.bat" (
    echo  [1/3] Creating virtual environment...
    python -m venv .venv
    if errorlevel 1 (
        color 0C
        echo  [ERROR] Failed to create venv.
        pause
        exit /b 1
    )
)

:: ── Activate venv ────────────────────────────────────
call .venv\Scripts\activate.bat

:: ── Install / update dependencies ────────────────────
echo  [2/3] Checking dependencies...
pip install -r requirements.txt --quiet --disable-pip-version-check
if errorlevel 1 (
    color 0C
    echo  [ERROR] pip install failed.
    pause
    exit /b 1
)

:: ── Launch GUI ───────────────────────────────────────
echo  [3/3] Starting QSentinel GUI...
echo.
echo  Opening browser at http://127.0.0.1:7474
echo  Close this window to stop the server.
echo.

python -m qsentinel gui --port 7474

pause

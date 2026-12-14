@echo off
setlocal
title AutoDefend SIEM - Clean Database Reset
cd /d "%~dp0"
chcp 65001 >nul

echo ===============================================================================
echo              AUTODEFEND ENTERPRISE SIEM — DATABASE RESET
echo ===============================================================================
echo.
echo [*] Cleaning server database and resetting to pristine state...
echo.

python clean_database.py
if %errorlevel% neq 0 (
    py clean_database.py
)

echo.
pause

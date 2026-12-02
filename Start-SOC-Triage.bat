@echo off
chcp 65001 >nul
title SOC Triage Toolkit - Blue Team L1 Triage Suite
cd /d "%~dp0"
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0SOC-Triage-Toolkit.ps1" %*
if errorlevel 1 (
    echo.
    echo [!] The application exited with an error.
    pause
)

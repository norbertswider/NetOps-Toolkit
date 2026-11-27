@echo off
title NetOps Toolkit - Local DNS, Email & Security Diagnostics
cd /d "%~dp0"
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0NetOpsToolkit.ps1"
if errorlevel 1 (
    echo.
    echo [!] The application exited with an error.
    pause
)

@echo off
setlocal
set "HOST_DIR=%~dp0"
if "%HOST_DIR:~-1%"=="\" set "HOST_DIR=%HOST_DIR:~0,-1%"
set "TMP_WSB=%TEMP%\SOC-Triage-Sandbox-Auto.wsb"

> "%TMP_WSB%" (
    echo ^<Configuration^>
    echo   ^<VGpu^>Disable^</VGpu^>
    echo   ^<Networking^>Disable^</Networking^>
    echo   ^<MappedFolders^>
    echo     ^<MappedFolder^>
    echo       ^<HostFolder^>%HOST_DIR%^</HostFolder^>
    echo       ^<SandboxFolder^>C:\SOC-Triage-Toolkit^</SandboxFolder^>
    echo       ^<ReadOnly^>true^</ReadOnly^>
    echo     ^</MappedFolder^>
    echo   ^</MappedFolders^>
    echo   ^<LogonCommand^>
    echo     ^<Command^>cmd /c start "" "C:\SOC-Triage-Toolkit\Start-SOC-Triage.bat" -Mode OFFLINE^</Command^>
    echo   ^</LogonCommand^>
    echo ^</Configuration^>
)

echo Launching Windows Sandbox (ReadOnly + Offline Air-Gap)...
start "" "%TMP_WSB%"
endlocal

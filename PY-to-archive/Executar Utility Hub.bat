@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"

set "APP=Py source finder.py"
if not exist "%APP%" (
    echo Nao encontrei "%APP%" nesta pasta.
    pause
    exit /b 2
)

set "BOOTSTRAP=%~dp0bootstrap_utility_hub.ps1"
if not exist "%BOOTSTRAP%" (
    echo Nao encontrei "bootstrap_utility_hub.ps1" nesta pasta.
    pause
    exit /b 2
)

"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%BOOTSTRAP%" %*
set "APP_EXIT=%ERRORLEVEL%"

if not "%APP_EXIT%"=="0" (
    echo.
    echo O Utility Hub terminou com o codigo %APP_EXIT%.
    pause
)
exit /b %APP_EXIT%

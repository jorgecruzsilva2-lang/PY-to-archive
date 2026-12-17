@echo off
setlocal
cd /d "%~dp0"

set "APP=Py source finder.py"
if not exist "%APP%" (
    echo Nao encontrei "%APP%" nesta pasta.
    pause
    exit /b 2
)

if exist "C:\Python314\python.exe" (
    "C:\Python314\python.exe" "%APP%" %*
    goto :finished
)

where py >nul 2>&1
if not errorlevel 1 (
    py -3 "%APP%" %*
    goto :finished
)

where python >nul 2>&1
if not errorlevel 1 (
    python "%APP%" %*
    goto :finished
)

echo Python nao foi encontrado. Instale o Python 3.14 ou adicione-o ao PATH.
set "APP_EXIT=9009"
goto :show_result

:finished
set "APP_EXIT=%ERRORLEVEL%"

:show_result
if not "%APP_EXIT%"=="0" (
    echo.
    echo O Utility Hub terminou com o codigo %APP_EXIT%.
    pause
)
exit /b %APP_EXIT%

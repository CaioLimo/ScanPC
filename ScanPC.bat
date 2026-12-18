@echo off
rem ScanPC - abre o scanner como administrador
cd /d "%~dp0"
if not exist "%~dp0ScanPC.ps1" (
    echo.
    echo  ERRO: o arquivo ScanPC.ps1 nao esta nesta pasta:
    echo    %~dp0
    echo.
    echo  Voce provavelmente abriu o .bat de dentro do ZIP.
    echo  Extraia o ZIP inteiro primeiro ^(botao direito ^> Extrair tudo / Extrair aqui^)
    echo  e rode o ScanPC.bat da pasta extraida.
    echo.
    pause
    exit /b 1
)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Pedindo permissao de administrador...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0ScanPC.ps1" %*
echo.
pause

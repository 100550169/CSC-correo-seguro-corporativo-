@echo off
rem ==========================================================================
rem  iniciar_csc.bat - Arranca CSC (Correo Seguro Corporativo) y abre el
rem  navegador en http://127.0.0.1:5000 cuando el servidor ya responde.
rem
rem  Lo usa el acceso directo del escritorio. Cerrar esta ventana (o Ctrl+C)
rem  detiene el servidor.
rem ==========================================================================
chcp 65001 >nul
title CSC - Correo Seguro Corporativo
cd /d "%~dp0.."
set "URL=http://127.0.0.1:5000"

if not exist ".venv\Scripts\python.exe" goto :sin_venv

rem Si ya hay un servidor escuchando en el puerto 5000, solo se abre el navegador.
netstat -ano | findstr /R /C:"127.0.0.1:5000 .*LISTENING" >nul
if not errorlevel 1 goto :ya_en_marcha

echo.
echo   CSC - Correo Seguro Corporativo
echo   --------------------------------
echo   Arrancando el servidor en %URL%
echo   El navegador se abrira solo en cuanto este listo.
echo   Para detener la aplicacion, cierra esta ventana o pulsa Ctrl+C.
echo.

rem Espera en segundo plano a que el servidor responda y abre el navegador.
start "" /b powershell -NoProfile -WindowStyle Hidden -Command "for($i=0;$i -lt 60;$i++){try{Invoke-WebRequest -UseBasicParsing -TimeoutSec 1 '%URL%/' | Out-Null; Start-Process '%URL%'; break}catch{Start-Sleep -Milliseconds 500}}"

".venv\Scripts\python.exe" run.py
echo.
echo   El servidor se ha detenido.
pause
exit /b 0

:ya_en_marcha
echo La aplicacion ya estaba en marcha. Abriendo el navegador...
start "" "%URL%"
timeout /t 2 >nul
exit /b 0

:sin_venv
echo.
echo   [ERROR] No se encuentra el entorno virtual .venv en:
echo   %CD%
echo.
echo   Crealo una vez con:
echo     python -m venv .venv
echo     .venv\Scripts\pip install -r requirements.txt
echo.
pause
exit /b 1

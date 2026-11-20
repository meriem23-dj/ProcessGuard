@echo off
set "ELECTRON_RUN_AS_NODE="
cd /d "%~dp0"
echo ========================================================
echo  ProcessGuard - Supervision Securisee des Processus
echo ========================================================
echo [1/2] Lancement de l'API Flask Backend (http://127.0.0.1:5000)...
start /B "" python -m backend.app
timeout /t 1 /nobreak >nul
echo [2/2] Demarrage de l'application Electron Desktop...
cd frontend\electron
start "" "node_modules\electron\dist\electron.exe" .
echo Application lancee avec succes.

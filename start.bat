@echo off
setlocal
cd /d "%~dp0"
echo === Phishing Email Analyzer ===

where python >nul 2>&1 || (echo Python 3.11+ is missing. Install it from https://python.org and tick "Add to PATH". & goto :fail)
where npm >nul 2>&1 || (echo Node.js 20.9+ is missing. Install it from https://nodejs.org & goto :fail)

echo [1/3] Backend packages...
if not exist backend\.venv\Scripts\python.exe python -m venv backend\.venv
backend\.venv\Scripts\python.exe -m pip install -q -r backend\requirements.txt || goto :fail

echo [2/3] Frontend packages...
pushd frontend
call :check_frontend && goto :frontend_ok
echo Installing, this can take a few minutes...
if exist node_modules rmdir /s /q node_modules
if exist .next rmdir /s /q .next
call npm install
call :check_frontend && goto :frontend_ok
echo Installing the Microsoft Visual C++ runtime...
winget install -e --id Microsoft.VCRedist.2015+.x64 --accept-source-agreements --accept-package-agreements
call :check_frontend && goto :frontend_ok
popd
echo Frontend packages still do not load. Send a photo of this window.
goto :fail

:frontend_ok
popd
echo [3/3] Starting...
start "Phishing-Backend" /d "%~dp0backend" cmd /k ".venv\Scripts\python.exe -m uvicorn main:app --port 8000"
start "Phishing-Frontend" /d "%~dp0frontend" cmd /k "npm run dev -- -p 3000"

set /a tries=0
:wait
set /a tries+=1
if %tries% gtr 90 (echo The app did not start. Check the two other windows. & goto :fail)
ping -n 3 127.0.0.1 >nul
curl -s -f -o nul http://localhost:8000/api/health || goto :wait
curl -s -f -o nul http://localhost:3000 || goto :wait
start "" http://localhost:3000
echo Ready. Close the two other windows to stop the app.
pause
exit /b 0

:check_frontend
if not exist node_modules\.bin\next.cmd exit /b 1
node -e "require('lightningcss'); require('@tailwindcss/oxide')" >nul 2>&1
exit /b %errorlevel%

:fail
pause
exit /b 1

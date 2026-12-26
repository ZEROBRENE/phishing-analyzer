@echo off
setlocal
cd /d "%~dp0"

echo === Phishing Email Analyzer - Launcher ===

REM Backend
if not exist backend\.venv (
  echo Creating Python virtual environment...
  python -m venv backend\.venv
)
call backend\.venv\Scripts\activate.bat
echo Installing/updating backend dependencies...
pip install -q -r backend\requirements.txt

if not exist backend\.env (
  copy backend\.env.example backend\.env >nul
)

echo Starting backend on http://localhost:8000 ...
start "Phishing-Backend" cmd /k "cd /d %~dp0backend && %~dp0backend\.venv\Scripts\python.exe -m uvicorn main:app --reload --host 127.0.0.1 --port 8000"

REM Frontend
if not exist frontend\node_modules\.bin\next.cmd (
  echo Installing frontend dependencies...
  pushd frontend
  call npm install
  popd
)
if not exist frontend\node_modules\.bin\next.cmd (
  echo Frontend install failed. Check that Node.js 20.9+ is installed and read the npm error above.
  pause
  exit /b 1
)

echo Starting frontend on http://localhost:3000 ...
start "Phishing-Frontend" cmd /k "cd /d %~dp0frontend && npm run dev"

echo.
echo Backend:  http://localhost:8000  (docs: /docs)
echo Frontend: http://localhost:3000
echo.
echo Close the two opened windows to stop.
pause

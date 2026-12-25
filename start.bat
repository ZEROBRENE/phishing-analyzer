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
pip install -q -r backend\requirements.txt 2>nul || pip install -q fastapi uvicorn python-magic extract-msg fpdf2 tldextract

if not exist backend\.env (
  copy backend\.env.example backend\.env >nul
)

echo Starting backend on http://localhost:8000 ...
start "Phishing-Backend" cmd /k "cd /d %~dp0backend && %~dp0backend\.venv\Scripts\python.exe -m uvicorn main:app --reload --host 0.0.0.0 --port 8000"

REM Frontend
if not exist frontend\node_modules (
  echo Installing frontend dependencies...
  cd frontend && npm install && cd ..
)

echo Starting frontend on http://localhost:3000 ...
start "Phishing-Frontend" cmd /k "cd /d %~dp0frontend && npm run dev"

echo.
echo Backend:  http://localhost:8000  (docs: /docs)
echo Frontend: http://localhost:3000
echo.
echo Close the two opened windows to stop.
pause

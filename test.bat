@echo off
setlocal
cd /d "%~dp0"

if not exist backend\.venv (
  python -m venv backend\.venv
)
call backend\.venv\Scripts\activate.bat
pip install -q -r backend\requirements.txt 2>nul || pip install -q fastapi uvicorn python-magic extract-msg fpdf2 tldextract pytest pytest-cov

echo Running backend tests...
cd backend
python -m pytest -v
cd ..

echo.
echo Running frontend lint + build...
cd frontend
if not exist node_modules npm install
npm run lint
npm run build
cd ..

echo.
echo Done.
pause

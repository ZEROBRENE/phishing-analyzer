# Phishing Email Analyzer

A full-stack phishing email analyzer that scores emails for phishing risk using 30+ rule-based indicators, parses `.eml`/`.msg`/raw text, generates PDF reports, and presents results in a dark-themed Next.js dashboard.

![Risk gauge](https://img.shields.io/badge/risk-0--100-blue) ![License](https://img.shields.io/badge/license-MIT-green)

## Features

- **40+ phishing indicators** — sender reputation, URL analysis, urgency language, brand impersonation, attachments, header anomalies, and more.
- **Multi-format input** — upload `.eml`/`.msg` files or paste raw email text.
- **0–100 risk score** with Critical / High / Medium / Low categories.
- **PDF report generation** via fpdf2 for sharing findings.
- **Next.js + Tailwind frontend** with an SVG risk gauge, indicator breakdown, and raw email inspector.
- **GitHub Actions CI** for backend tests and frontend builds.

## Architecture

```
phishing-analyzer/
├── backend/          # FastAPI API (Python)
│   ├── main.py
│   ├── parser.py
│   ├── scorer.py
│   ├── reporter.py
│   └── tests/
├── frontend/         # Next.js app (TypeScript/Tailwind)
└── .github/workflows # CI
```

## Prerequisites

- Python 3.11+
- Node.js 20+
- (optional) `libmagic` for file-type detection

## Quick start

### One-click (Windows)

1. Install [Python 3.11+](https://python.org) (tick **Add to PATH**) and [Node.js 20.9+](https://nodejs.org).
2. Download the project and double-click `start.bat`.

It installs the backend and frontend packages, starts both servers and opens http://localhost:3000 in your browser. The first run needs internet and takes a few minutes. Close the two server windows to stop the app.

### Backend (manual)

```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
pip install -r requirements.txt pytest httpx
cp .env.example .env   # edit ALLOWED_ORIGINS as needed
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

Backend runs at http://localhost:8000. Health check: `GET /api/health`.

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Frontend runs at http://localhost:3000 and calls the backend on port 8000, so keep both running.

## Scoring

| Score | Risk level |
|-------|------------|
| 80-100 | Critical |
| 60-79 | High |
| 25-59 | Medium |
| 0-24 | Low |

Overlapping signals count once. Strong combinations (credential lure, payment request, executive gift-card scam) set a minimum score. Defanged links such as `example[.]com` are read as normal links. Sample emails are in `backend/tests/samples/`.

These are rules, not a guarantee: a low score does not prove an email is safe.

## API

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/health` | Health check |
| GET | `/api/indicators` | List all scoring indicators |
| POST | `/api/analyze` | Analyze an email (file upload or `raw_text`) |

### Analyze example

```bash
# Upload a file
curl -X POST http://localhost:8000/api/analyze -F "file=@sample.eml"

# Raw text
curl -X POST http://localhost:8000/api/analyze -d "raw_text=From: ... "
```

## Tests

### One-click (Windows)

Double-click `test.bat` to run backend pytest plus frontend lint and build.

### Manual

```bash
cd backend
pytest -v
```

```bash
cd frontend
npm run lint
npm run build
```

## Configuration

Backend environment variables (see `backend/.env.example`):

- `HOST`, `PORT`, `DEBUG`
- `ALLOWED_ORIGINS` — comma-separated CORS origins
- `MAGIC_LIB` — optional path to libmagic

## License

MIT — see [LICENSE](LICENSE).

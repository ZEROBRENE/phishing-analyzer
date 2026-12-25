# Phishing Email Analyzer Design Document

## Intent and Why
Build a modern, robust Phishing Email Analyzer web application that allows users to upload `.eml` or `.msg` files (or paste raw email text) to receive an instant, rule-based risk score (0-100), a detailed indicator breakdown across ~30 checks, raw email inspection, and downloadable PDF reports.

## Goals, Non-Goals, and Anti-Goals
- **Goals**:
  - Accurate rule-based scoring across 30+ indicators (Sender, URLs, Attachments, Content, Structure).
  - Support for `.eml`, `.msg`, and raw text.
  - Dark mode frontend with a risk gauge and expandable indicator list.
  - PDF report export.
  - Automated tests for every scoring indicator (pytest).
  - End-to-end UI testing (webapp-testing).
  - Private GitHub repository created and pushed.
- **Non-Goals**:
  - Machine learning based classification (strict rule-based heuristic scoring as requested).
  - Real-time mail server integration (offline analyzer).
- **Anti-Goals**:
  - Complex multi-tenant auth (keep it simple/local or direct use).

## Constraints
- Windows 10 environment (Git Bash shell).
- Stack: FastAPI (backend) + Next.js/Tailwind (frontend).

## Approaches
1. **Monorepo (Chosen)**: FastAPI backend and Next.js frontend in one repository. Simplifies local running, CI/CD, and repository sharing.
2. **Polyrepo**: Separate repos. Rejected for excessive overhead in a standalone tool.

## Technical Design

### Backend (Python / FastAPI)
- **Parser (`app/services/parser.py`)**: Uses standard library `email` package for `.eml`, `extract-msg` for `.msg`, and handles raw text parsing. Extracts headers, body (HTML/plain), links, and attachments.
- **Scoring Engine (`app/services/scorer.py`)**: Evaluates ~30 indicators split into categories:
  - **Critical (25 pts)**: Executable attachment, IP-based URL, SPF+DKIM+DMARC missing.
  - **High (15 pts)**: Domain mismatch, lookalike domain, urgency + threat combo.
  - **Medium (8 pts)**: Shortened URL, hidden text (white-on-white), excessive links (>10).
  - **Low (3 pts)**: Single urgency keyword, HTML-heavy, no DMARC.
- **Endpoints (`app/main.py`)**:
  - `POST /api/analyze`: Accepts multipart file or JSON text. Returns score, indicators hit, parsed metadata.
  - `GET /api/health`: Health check.
  - `GET /api/indicators`: Returns full rule registry.
  - `GET /api/report/pdf`: Generates PDF report.

### Frontend (Next.js / TypeScript / Tailwind)
- **Theme**: Dark theme, clean, professional dashboard using Tailwind.
- **Components**:
  - File Dropzone / Text Paste tab.
  - Risk Gauge (Red/Yellow/Green SVG gauge with 0-100 score).
  - Categorized Accordion for Indicator Hits (Critical, High, Medium, Low).
  - Raw Email Preview tab (headers, body, links table, attachments table).
  - "Export PDF Report" button.

### Testing & CI
- **Backend Tests**: `pytest` covering every single indicator and edge case.
- **Frontend/E2E Tests**: Playwright / webapp-testing.
- **CI**: GitHub Actions workflow (`.github/workflows/ci.yml`).

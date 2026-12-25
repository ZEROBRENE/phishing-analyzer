from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Body
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, FileResponse
from starlette.background import BackgroundTask
from typing import Optional, Dict, Any
import os

from scorer import analyze_email, INDICATOR_REGISTRY
from reporter import generate_pdf_report

app = FastAPI(title="Phishing Email Analyzer", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        o.strip()
        for o in os.getenv(
            "ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000"
        ).split(",")
        if o.strip()
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
async def health():
    """Health check endpoint."""
    return {"status": "healthy", "service": "phishing-analyzer"}


@app.get("/api/indicators")
async def indicators():
    """Return the full list of scoring indicators with descriptions."""
    return {
        "indicators": [
            {
                "id": k,
                "name": v["name"],
                "category": v["category"],
                "weight": v["weight"],
                "description": v["description"],
            }
            for k, v in INDICATOR_REGISTRY.items()
        ]
    }


@app.post("/api/analyze")
async def analyze(
    file: Optional[UploadFile] = File(None),
    raw_text: Optional[str] = Form(None),
):
    """Analyze an email for phishing indicators.

    Accepts either:
    - A multipart/form-data upload of .eml or .msg file
    - A JSON body with raw_text field containing raw email text
    """
    # Parse the input
    file_path = None
    raw = None

    if file:
        # Save uploaded file temporarily
        ext = os.path.splitext(file.filename)[1].lower()
        allowed_exts = [".eml", ".msg", ".txt"]
        if ext not in allowed_exts:
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported file type: {ext}. Allowed: .eml, .msg, .txt",
            )

        # Save to temp file
        import tempfile
        with tempfile.NamedTemporaryFile(
            suffix=ext, delete=False, mode="wb"
        ) as tmp:
            content = await file.read()
            tmp.write(content)
            file_path = tmp.name
            raw = None  # We have a file, not raw text
    elif raw_text:
        raw = raw_text
        file_path = None
    else:
        raise HTTPException(
            status_code=400,
            detail="Either an .eml/.msg file or raw_text must be provided",
        )

    try:
        result = analyze_email(file_path=file_path, raw_text=raw)
    except Exception as e:
        # Clean up temp file if it exists
        if file_path and os.path.exists(file_path):
            try:
                os.unlink(file_path)
            except Exception:
                pass
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        # Clean up temp file
        if file_path and os.path.exists(file_path):
            try:
                os.unlink(file_path)
            except Exception:
                pass

    return JSONResponse(content=result)


@app.post("/api/report/pdf")
async def export_pdf(data: Dict[str, Any] = Body(...)):
    """Generate and return a PDF report for the provided analysis data."""
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
        pdf_path = tmp.name

    try:
        generate_pdf_report(data, pdf_path)
        return FileResponse(
            pdf_path,
            media_type="application/pdf",
            filename="phishing_report.pdf",
            background=BackgroundTask(os.unlink, pdf_path),
        )
    except Exception as e:
        if os.path.exists(pdf_path):
            os.unlink(pdf_path)
        raise HTTPException(status_code=500, detail=str(e))


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)

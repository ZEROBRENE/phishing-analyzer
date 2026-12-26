import os

import pytest
from fastapi.testclient import TestClient

from main import app
from scorer import analyze_email

client = TestClient(app)
MAIL = "From: PayPal <service@paypal.com>\r\nTo: a@b.com\r\nSubject: Receipt \u2014 caf\u00e9\r\n\r\nSee https://paypal.com/activity"


def test_crlf_paste_keeps_body_and_links():
    parsed = analyze_email(raw_text=MAIL)["parsed"]
    assert parsed["links"] == ["https://paypal.com/activity"]


def test_normal_mail_is_low_risk():
    assert analyze_email(raw_text=MAIL)["risk_level"] == "Low"


def test_indicators_endpoint():
    assert client.get("/api/indicators").status_code == 200


def test_pdf_with_unicode():
    data = client.post("/api/analyze", data={"raw_text": MAIL + " http://10.0.0.1/login"}).json()
    res = client.post("/api/report/pdf", json=data)
    assert res.status_code == 200 and res.content.startswith(b"%PDF")


def test_txt_upload():
    res = client.post("/api/analyze", files={"file": ("mail.txt", MAIL)})
    assert res.status_code == 200


def _level(sender, subject, body, auth=True):
    head = f"From: {sender}\nSubject: {subject}\n"
    if auth:
        head += "Authentication-Results: x; spf=pass; dkim=pass; dmarc=pass\n"
    return analyze_email(raw_text=head + "\n" + body)["risk_level"]


def test_real_password_reset_is_low():
    assert _level("GitHub <noreply@github.com>", "Reset your password",
                  "https://github.com/password_reset/abc This link expires in 24 hours.") == "Low"


def test_phish_without_auth_headers_is_high():
    assert _level("alerts@secure-notice.com", "Verify your account",
                  "Your account is locked. Verify your account: https://secure-notice.com/verify",
                  auth=False) == "High"


def test_gift_card_scam_is_high():
    assert _level("boss@gmail-office.com", "Quick favour",
                  "I am the CEO. Buy gift cards urgently and keep it confidential.") == "High"


@pytest.mark.parametrize("name, low, high", [("high", 90, 100), ("medium", 50, 60), ("low", 0, 15)])
def test_sample_emails(name, low, high):
    path = os.path.join(os.path.dirname(__file__), "samples", name + ".txt")
    with open(path, encoding="utf-8") as f:
        # browsers submit textareas with CRLF line endings
        data = {"raw_text": f.read().replace("\n", "\r\n")}
    score = client.post("/api/analyze", data=data).json()["score"]
    assert low <= score <= high

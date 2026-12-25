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

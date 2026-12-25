"""Indicator unit tests for the Phishing Email Analyzer."""
import sys
import os

# Add the parent directory to the path so we can import scorer
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scorer import (
    analyze_email, check_executable_attachment, check_ip_based_url,
    check_lookalike_domain, check_urgency_threat_combo, check_shortened_url,
    check_hidden_text, check_single_urgency, check_double_extension,
    check_threat_keyword, check_spf, check_dkim, check_dmarc,
    check_all_auth_fail, check_display_name_spoof, check_anchor_url_mismatch,
    check_excessive_subdomains, check_punycode_homoglyph, check_excessive_links,
    check_iframe_present, check_excessive_exclamation, check_mismatched_greeting,
    check_archive_with_executable, check_unusual_attachment_type,
    check_missing_from_header, check_missing_reply_to, check_html_heavy,
    check_credential_harvest_path, check_suspicious_tld,
)


def _hit(func, email):
    """Call an indicator and return (hit_bool, evidence)."""
    return func(email)


# Helper to create a dummy email structure for tests
def create_dummy_email(html="", plain="", from_addr="sender@example.com",
                       attachments=None, links=None, headers=None, auth_results=None):
    return {
        "from": from_addr,
        "html_body": html,
        "plain_body": plain,
        "attachments": attachments or [],
        "links": links or [],
        "headers": headers or {"from": from_addr},
        "auth_results": auth_results or {},
    }


def test_critical_executable_attachment():
    email = create_dummy_email(attachments=[{"filename": "malware.exe", "extension": ".exe"}])
    hit, _ = _hit(check_executable_attachment, email)
    assert hit is True

    email = create_dummy_email(attachments=[{"filename": "doc.pdf", "extension": ".pdf"}])
    hit, _ = _hit(check_executable_attachment, email)
    assert hit is False


def test_critical_ip_based_url():
    email = create_dummy_email(links=["http://192.168.1.1/login"])
    hit, _ = _hit(check_ip_based_url, email)
    assert hit is True

    email = create_dummy_email(links=["https://example.com/page"])
    hit, _ = _hit(check_ip_based_url, email)
    assert hit is False


def test_high_lookalike_domain():
    assert _hit(check_lookalike_domain, {"from": "support@goog1e.com"})[0] is True
    assert _hit(check_lookalike_domain, {"from": "security@apple-verify.com"})[0] is True
    assert _hit(check_lookalike_domain, {"from": "support@google.com"})[0] is False


def test_high_urgency_threat_combo():
    email = create_dummy_email(plain="Your account will be suspended. Act now!")
    hit, _ = _hit(check_urgency_threat_combo, email)
    assert hit is True

    email = create_dummy_email(plain="Just saying hi")
    hit, _ = _hit(check_urgency_threat_combo, email)
    assert hit is False


def test_medium_shortened_url():
    email = create_dummy_email(links=["https://bit.ly/3abc123"])
    hit, _ = _hit(check_shortened_url, email)
    assert hit is True


def test_medium_hidden_text():
    email = create_dummy_email(html='<p style="color: #ffffff">Hidden text here</p>')
    hit, _ = _hit(check_hidden_text, email)
    assert hit is True


def test_low_single_urgency():
    email = create_dummy_email(plain="This is urgent")
    hit, _ = _hit(check_single_urgency, email)
    assert hit is True


def test_double_extension():
    email = create_dummy_email(attachments=[{"filename": "report.pdf.exe", "extension": ".exe"}])
    hit, _ = _hit(check_double_extension, email)
    assert hit is True


def test_threat_keyword():
    email = create_dummy_email(plain="Unauthorized access detected")
    hit, _ = _hit(check_threat_keyword, email)
    assert hit is True


def test_spf_fail():
    email = create_dummy_email(auth_results={"spf": "fail"})
    hit, _ = _hit(check_spf, email)
    assert hit is True

    email = create_dummy_email(auth_results={"spf": "pass"})
    hit, _ = _hit(check_spf, email)
    assert hit is False


def test_dkim_fail():
    email = create_dummy_email(auth_results={"dkim": "fail"})
    hit, _ = _hit(check_dkim, email)
    assert hit is True


def test_dmarc_fail():
    email = create_dummy_email(auth_results={"dmarc": "fail"})
    hit, _ = _hit(check_dmarc, email)
    assert hit is True


def test_all_auth_fail():
    email = create_dummy_email(auth_results={"spf": "fail", "dkim": "fail", "dmarc": "fail"})
    hit, _ = _hit(check_all_auth_fail, email)
    assert hit is True


def test_display_name_spoof():
    email = create_dummy_email(from_addr="PayPal <support@random.com>")
    hit, _ = _hit(check_display_name_spoof, email)
    assert hit is True


def test_analyze_email_end_to_end():
    raw = '''From: alice@company.com
To: bob@company.com
Subject: Project update
Date: Fri, 25 Dec 2026 10:00:00 +0000
Authentication-Results: spf=pass; dkim=pass; dmarc=pass

Hi Bob,

Here is the updated project plan.

https://company.com/internal/docs/project-plan

Thanks,
Alice'''
    result = analyze_email(raw_text=raw)
    assert result["score"] < 25
    assert result["risk_level"] == "Low"
    assert isinstance(result["indicators"], list)
    assert isinstance(result["parsed"], dict)

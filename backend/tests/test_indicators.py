"""Indicator unit tests for the Phishing Email Analyzer."""
import sys
import os

# Add the parent directory to the path so we can import scorer
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scorer import (
    analyze_email, check_executable_attachment, check_ip_based_url,
    check_lookalike_domain, check_urgency_threat_combo, check_shortened_url,
    check_hidden_text, check_single_urgency
)

# Helper to create a dummy email structure for tests
def create_dummy_email(html="", plain="", from_addr="sender@example.com", attachments=None, links=None):
    return {
        "from": from_addr,
        "html_body": html,
        "plain_body": plain,
        "attachments": attachments or [],
        "links": links or [],
        "headers": {"from": from_addr}
    }

def test_critical_executable_attachment():
    email = create_dummy_email(attachments=[{"filename": "malware.exe", "extension": ".exe"}])
    assert check_executable_attachment(email) is True

def test_critical_ip_based_url():
    email = create_dummy_email(links=["http://192.168.1.1/login"])
    assert check_ip_based_url(email) is True

def test_high_lookalike_domain():
    assert check_lookalike_domain({"from": "support@goog1e.com"}) is True
    assert check_lookalike_domain({"from": "security@apple-verify.com"}) is True
    assert check_lookalike_domain({"from": "support@google.com"}) is False

def test_high_urgency_threat_combo():
    email = create_dummy_email(plain="Your account will be suspended. Act now!")
    assert check_urgency_threat_combo(email) is True

    email = create_dummy_email(plain="Just saying hi")
    assert check_urgency_threat_combo(email) is False

def test_medium_shortened_url():
    email = create_dummy_email(links=["https://bit.ly/3abc123"])
    assert check_shortened_url(email) is True

def test_medium_hidden_text():
    email = create_dummy_email(html='<p style="color: #ffffff">Hidden text here</p>')
    assert check_hidden_text(email) is True

def test_low_single_urgency():
    email = create_dummy_email(plain="This is urgent")
    assert check_single_urgency(email) is True

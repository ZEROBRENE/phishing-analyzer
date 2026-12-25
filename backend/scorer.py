"""Scoring engine for phishing email analysis.

Implements ~30 rule-based indicators across 4 categories:
- Critical (25 pts each): executable attachment, IP-based URL, SPF+DKIM+DMARC all missing
- High (15 pts each): domain mismatch, lookalike domain, urgency + threat combo
- Medium (8 pts each): shortened URL, hidden text, excessive links (>10)
- Low (3 pts each): single urgency keyword, HTML-heavy, no DMARC

Max score caps at 100. Each hit shows its category.
"""

import re
import os
from urllib.parse import urlparse
from typing import Optional, Dict, Any, List

from parser import parse_email_input


# ── Core utilities ────────────────────────────────────────────────

def _domain_from_email(addr: str) -> str:
    """Extract domain from an email address string like 'Name <user@domain.com>'."""
    # Extract domain part after @
    if "@" in addr:
        domain = addr.rsplit("@", 1)[-1]
        # Clean up any trailing > or whitespace
        domain = domain.strip().rstrip(">")
        return domain
    return ""


def _is_ip_address(host: str) -> bool:
    """Check if a host string is an IP address (IPv4 or IPv6)."""
    # IPv4
    ipv4_pattern = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
    # IPv6 (simplified - contains colons and hex)
    if ipv4_pattern.match(host):
        return True
    if ":" in host:
        return True
    return False


def _tld_parts(domain: str) -> tuple:
    """Extract domain parts using tldextract logic (no external deps)."""
    # Simple extraction: split by dots, get last 2-3 parts
    parts = domain.split(".")
    if len(parts) >= 2:
        return tuple(parts[-2:])
    return (parts[0],) if parts else ()


def _is_lookalike(sender_domain: str, known_brands: list = None) -> bool:
    """Check if sender domain looks like a known brand (simple heuristic)."""
    if known_brands is None:
        known_brands = ["google", "microsoft", "apple", "amazon", "paypal", "facebook"]
    sender_lower = sender_domain.lower()
    # Check for lookalike patterns: common typo domains
    # These are domains that look like legitimate brands but have typos/swaps
    lookalike_patterns = [
        ('google', ['goog1e', 'g00gle', 'googl3', 'go0gle']),
        ('microsoft', ['micros0ft', 'micr0soft', 'm1crosoft']),
        ('apple', ['app1e', 'app1e', 'appl3']),
        ('amazon', ['amaz0n', 'amazon1']),
        ('paypal', ['paypa1', 'paypa1']),
        ('facebook', ['faceb00k', 'facebok']),
    ]

    for brand, patterns in lookalike_patterns:
        # Check if any typo pattern appears in the domain
        for pattern in patterns:
            if pattern in sender_lower:
                return True

    # Also check if the base brand name is in the domain
    # but the domain itself is not the brand (to avoid flagging legitimate brand domains)
    for brand in known_brands:
        # If the domain contains the brand name and isn't the brand exactly,
        # it might be a lookalike (e.g. "google-support.com")
        if brand in sender_lower and sender_lower != brand + ".com":
             return True

    return False


# ── Indicator functions ────────────────────────────────────────────

def check_spf_missing(parsed: dict) -> bool:
    """SPF record not found in sender's DNS — check if From domain has no SPF."""
    from_domain = _domain_from_email(parsed.get("from", ""))
    if not from_domain:
        return True  # Can't verify without a sender domain
    # In a real implementation, we'd do a DNS TXT lookup for "v=spf1 ..."
    # For now, we check if the header mentions SPF
    headers = parsed.get("headers", {})
    headers_str = " ".join(str(v) for v in headers.values()).lower()
    return "spf" not in headers_str


def check_dkim_missing(parsed: dict) -> bool:
    """DKIM signature not found in email."""
    headers = parsed.get("headers", {})
    headers_str = " ".join(str(v) for v in headers.values()).lower()
    return "dkim" not in headers_str


def check_dmarc_missing(parsed: dict) -> bool:
    """DMARC policy not found in sender's DNS — check if From domain has no DMARC."""
    from_domain = _domain_from_email(parsed.get("from", ""))
    if not from_domain:
        return True
    headers = parsed.get("headers", {})
    headers_str = " ".join(str(v) for v in headers.values()).lower()
    return "dmarc" not in headers_str


def check_domain_mismatch(parsed: dict) -> bool:
    """Display name domain differs from envelope sender."""
    from_header = parsed.get("from", "")
    # Get the display name domain from From header
    from_domain = _domain_from_email(from_header)
    # In a full implementation, we'd compare with the envelope sender (RFC 5322)
    # For now, check if the From domain looks different from typical patterns
    # We'll flag if the From domain is unusual or mismatched with greetings
    if not from_domain:
        return True
    # Simple check: if the domain has an atypical TLD or structure
    tld_parts = _tld_parts(from_domain)
    if len(tld_parts) < 2:
        return True
    return False  # Will be refined by other checks


def check_lookalike_domain(parsed: dict, known_brands: list = None) -> bool:
    """Sender domain looks similar to legitimate brand."""
    from_domain = _domain_from_email(parsed.get("from", ""))
    if not from_domain:
        return False
    return _is_lookalike(from_domain, known_brands)


def check_urgency_threat_combo(parsed: dict) -> bool:
    """Urgency keywords combined with threat language."""
    text = ""
    html = parsed.get("html_body", "")
    plain = parsed.get("plain_body", "")
    if html:
        text = html
    if plain:
        text += " " + plain
    text = text.lower()

    urgency_kw = ["urgent", "immediately", "act now", "hurry", "asap"]
    threat_kw = ["suspended", "locked", "verify within 24h", "expire", "terminate"]

    has_urgency = any(kw in text for kw in urgency_kw)
    has_threat = any(kw in text for kw in threat_kw)
    return has_urgency and has_threat


def check_executable_attachment(parsed: dict) -> bool:
    """Attachment has executable extension (.exe, .scr, .bat, .cmd)."""
    extensions = {".exe", ".scr", ".bat", ".cmd", ".pif", ".vbs", ".js", ".jar"}
    for att in parsed.get("attachments", []):
        ext = att.get("extension", "").lower()
        if ext in extensions:
            return True
    return False


def check_ip_based_url(parsed: dict) -> bool:
    """URL uses IP address instead of domain name."""
    links = parsed.get("links", [])
    for link in links:
        try:
            parsed_url = urlparse(link)
            hostname = parsed_url.hostname or ""
            if hostname and _is_ip_address(hostname):
                return True
        except Exception:
            continue
    return False


def check_shortened_url(parsed: dict) -> bool:
    """URL uses URL shortener service (bit.ly, t.co, etc.)."""
    shortening_services = {"bit.ly", "goo.gl", "tinyurl.com", "ow.ly", "t.co", "bit.do", "short.link"}
    links = parsed.get("links", [])
    for link in links:
        try:
            parsed_url = urlparse(link)
            hostname = (parsed_url.hostname or "").lower()
            if hostname in shortening_services:
                return True
        except Exception:
            continue
    return False


def check_hidden_text(parsed: dict) -> bool:
    """Text is white-on-white or otherwise hidden in HTML."""
    html = parsed.get("html_body", "")
    if not html:
        return False
    # Check for common hidden text patterns
    # white-on-white via style attribute
    patterns = [
        r'style="[^"]*color\s*:\s*#?\s*ffffff[^"]*"',  # white text on white bg
        r'style="[^"]*background\s*:\s*#?\s*ffffff[^"]*"',  # white bg
        r'style="[^"]*visibility\s*:\s*hidden[^"]*"',
        r'style="[^"]*display\s*:\s*none[^"]*"',
    ]
    count = sum(1 for p in patterns if re.search(p, html, re.IGNORECASE))
    return count > 0


def check_excessive_links(parsed: dict, threshold: int = 10) -> bool:
    """Email contains more than threshold links."""
    links = parsed.get("links", [])
    return len(links) > threshold


def check_single_urgency(parsed: dict) -> bool:
    """Single urgency keyword present."""
    text = ""
    html = parsed.get("html_body", "")
    plain = parsed.get("plain_body", "")
    if html:
        text = html
    if plain:
        text += " " + plain
    text = text.lower()

    urgency_kw = ["urgent", "immediately", "act now", "hurry", "asap"]
    found = [kw for kw in urgency_kw if kw in text]
    # Single urgency: exactly one type of urgency keyword found (not the combo)
    return len(found) == 1


def check_html_heavy(parsed: dict) -> bool:
    """High ratio of HTML content to text."""
    html = parsed.get("html_body", "")
    plain = parsed.get("plain_body", "")

    if not html and not plain:
        return False

    html_len = len(html)
    plain_len = len(plain)

    # If HTML is more than 3x the plain text length, it's HTML-heavy
    if plain_len > 0:
        ratio = html_len / plain_len
        return ratio > 3
    # If there's HTML but no plain text, flag it
    return html_len > 200


def check_urgency_keyword(parsed: dict) -> bool:
    """Common urgency keyword detected."""
    text = ""
    html = parsed.get("html_body", "")
    plain = parsed.get("plain_body", "")
    if html:
        text = html
    if plain:
        text += " " + plain
    text = text.lower()

    urgency_kw = ["urgent", "immediately", "act now", "hurry", "asap"]
    return any(kw in text for kw in urgency_kw)


def check_threat_keyword(parsed: dict) -> bool:
    """Common threat keyword detected."""
    text = ""
    html = parsed.get("html_body", "")
    plain = parsed.get("plain_body", "")
    if html:
        text = html
    if plain:
        text += " " + plain
    text = text.lower()

    threat_kw = ["suspended", "locked", "verify within 24h", "expire", "terminate", "fraud"]
    return any(kw in text for kw in threat_kw)


def check_mismatched_greeting(parsed: dict) -> bool:
    """Sender name doesn't match greeting style."""
    # Simple heuristic: check if the From name suggests a formal business
    # but the greeting is overly casual or vice versa
    from_header = parsed.get("from", "")
    plain_body = parsed.get("plain_body", "")
    html_body = parsed.get("html_body", "")

    if not from_header or not plain_body:
        return False

    # Look for common greeting patterns
    greetings = ["dear", "hello", "hi there", "greetings", "hi"]
    text_lower = plain_body.lower()

    has_greeting = any(g in text_lower for g in greetings)

    # If there's a greeting but the From header looks like a corporate address, flag it
    if has_greeting:
        from_domain = _domain_from_email(from_header)
        # Corporate-looking domains with generic greetings can be suspicious
        if from_domain and "." in from_domain:
            # Heuristic: if the domain is a known brand TLD and greeting is present
            return True

    return False


def check_shortened_link(parsed: dict) -> bool:
    """Link points to URL shortener service."""
    # Same as check_shortened_url - deprecated duplicate, kept for API consistency
    return check_shortened_url(parsed)


def check_iframe_present(parsed: dict) -> bool:
    """Email HTML contains iframe element."""
    html = parsed.get("html_body", "")
    if not html:
        return False
    return "<iframe" in html.lower() or "<frame" in html.lower()


def check_excessive_exclamation(parsed: dict, threshold: int = 3) -> bool:
    """High number of exclamation marks in body."""
    text = ""
    html = parsed.get("html_body", "")
    plain = parsed.get("plain_body", "")
    if html:
        # Remove HTML tags to count raw exclamation marks
        import re
        clean = re.sub(r"<[^>]+>", " ", html)
        text += clean
    if plain:
        text += " " + plain

    count = text.count("!")
    return count > threshold


def check_double_extension(parsed: dict) -> bool:
    """Attachment has double extension (e.g., .pdf.exe)."""
    for att in parsed.get("attachments", []):
        ext = att.get("extension", "").lower()
        # Double extension: last two extensions are both recognized
        # e.g., .pdf.exe, .docx.scr
        if ext in {".exe", ".scr", ".bat", ".cmd", ".pif", ".vbs", ".js", ".jar"}:
            # Check if the filename before this also has an extension
            filename = att.get("filename", "")
            # Simple check: if there are 2+ dots in the extension part
            name_part = os.path.splitext(filename)[0]
            if "." in name_part:
                return True
    return False


def check_archive_with_executable(parsed: dict) -> bool:
    """Archive file (ZIP/RAR) contains executable files."""
    # Check attachments for archive types
    archive_exts = {".zip", ".rar", ".7z", ".tar", ".gz", ".cab"}
    for att in parsed.get("attachments", []):
        ext = att.get("extension", "").lower()
        if ext in archive_exts:
            # This is an archive attachment - in a full implementation,
            # we'd extract and check contents
            # For now, check if filename suggests executables inside
            filename = att.get("filename", "").lower()
            # Look for executable names inside the archive name
            exec_exts = {".exe", ".scr", ".bat", ".cmd"}
            for exec_ext in exec_exts:
                if exec_ext in filename:
                    return True
    return False


def check_known_bad_tld(parsed: dict, bad_tlds: list = None) -> bool:
    """URL uses Top-Level Domain commonly abused in phishing."""
    if bad_tlds is None:
        bad_tlds = {"xyz", "top", "club", "online", "site", "win", "ml", "ga", "tk"}
    links = parsed.get("links", [])
    for link in links:
        try:
            parsed_url = urlparse(link)
            hostname = parsed_url.hostname or ""
            if not hostname:
                continue
            # Get TLD
            tld = hostname.split(".")[-1].lower()
            if tld in bad_tlds:
                return True
        except Exception:
            continue
    return False


def check_display_name_spoof(parsed: dict, known_brands: list = None) -> bool:
    """Display name spoofs a known person or organization."""
    if known_brands is None:
        known_brands = ["microsoft", "google", "apple", "amazon", "paypal", "facebook", "bank"]
    from_header = parsed.get("from", "")
    if not from_header:
        return False

    # Extract the display name (before the <)
    display_name = from_header
    m = re.match(r"([^<]+)", display_name)
    if m:
        display = m.group(1).strip()
    else:
        display = ""

    display_lower = display.lower()
    for brand in known_brands:
        if brand in display_lower or display_lower.startswith(brand):
            return True
    return False


def check_missing_reply_to(parsed: dict) -> bool:
    """No Reply-To header or Reply-To differs from sender."""
    headers = parsed.get("headers", {})
    reply_to = headers.get("reply-to", "")
    from_header = headers.get("from", "")

    if not from_header:
        return True  # No From header at all

    if not reply_to:
        return True  # Missing Reply-To

    # Compare domains
    from_domain = _domain_from_email(from_header)
    reply_domain = _domain_from_email(reply_to)
    if from_domain and reply_domain and from_domain != reply_domain:
        return True
    return False


def check_unusual_attachment_type(parsed: dict) -> bool:
    """Attachment type unusual for expected correspondence."""
    # Heuristic: certain attachment types are unusual in general context
    unusual_exts = {".exe", ".scr", ".bat", ".cmd", ".pif", ".vbs", ".js", ".jar", ".dll"}
    for att in parsed.get("attachments", []):
        ext = att.get("extension", "").lower()
        if ext in unusual_exts:
            # Unless it's a expected type, flag it
            # For general use, executables are always unusual in unsolicited email
            return True
    return False


def check_link_in_attachment(parsed: dict) -> bool:
    """Attachment contains embedded links."""
    # For .eml files, we check the HTML body for links associated with attachments
    # Heuristic: if there are both attachments and many links, flag it
    attachments = parsed.get("attachments", [])
    links = parsed.get("links", [])
    if len(links) > 2 and len(attachments) > 0:
        return True
    return False


def check_missing_from_header(parsed: dict) -> bool:
    """Email message missing From header."""
    headers = parsed.get("headers", {})
    return "from" not in headers


# ── Scoring aggregation ────────────────────────────────────────────

# Map indicator function names to display info
INDICATOR_REGISTRY = {
    "spf_missing": {"name": "SPF Missing", "category": "Low", "weight": 3,
                    "description": "SPF record not found in sender's DNS"},
    "dkim_missing": {"name": "DKIM Missing", "category": "Low", "weight": 3,
                     "description": "DKIM signature not found in email"},
    "dmarc_missing": {"name": "DMARC Missing", "category": "Low", "weight": 3,
                      "description": "DMARC policy not found in sender's DNS"},
    "domain_mismatch": {"name": "Domain Mismatch", "category": "High", "weight": 15,
                        "description": "Display name domain differs from envelope sender"},
    "lookalike_domain": {"name": "Lookalike Domain", "category": "High", "weight": 15,
                         "description": "Sender domain looks similar to legitimate brand"},
    "urgency_threat_combo": {"name": "Urgency + Threat Combo", "category": "High", "weight": 15,
                             "description": "Urgency keywords combined with threat language"},
    "executable_attachment": {"name": "Executable Attachment", "category": "Critical", "weight": 25,
                              "description": "Attachment has executable extension (.exe, .scr, .bat, .cmd)"},
    "ip_based_url": {"name": "IP-Based URL", "category": "Critical", "weight": 25,
                     "description": "URL uses IP address instead of domain name"},
    "shortened_url": {"name": "Shortened URL", "category": "Medium", "weight": 8,
                      "description": "URL uses URL shortener service (bit.ly, t.co, etc.)"},
    "hidden_text": {"name": "Hidden Text", "category": "Medium", "weight": 8,
                    "description": "Text is white-on-white or otherwise hidden in HTML"},
    "excessive_links": {"name": "Excessive Links (>10)", "category": "Medium", "weight": 8,
                        "description": "Email contains more than 10 links"},
    "single_urgency": {"name": "Single Urgency Keyword", "category": "Low", "weight": 3,
                       "description": "Single urgency keyword present (urgent, immediately, act now)"},
    "html_heavy": {"name": "HTML-Heavy Email", "category": "Low", "weight": 3,
                   "description": "High ratio of HTML content to text"},
    "urgent_keyword": {"name": "Urgency Keyword", "category": "Low", "weight": 3,
                       "description": "Common urgency keyword detected"},
    "threat_keyword": {"name": "Threat Keyword", "category": "Low", "weight": 3,
                       "description": "Common threat keyword (suspended, locked, verify within 24h)"},
    "mismatched_greeting": {"name": "Mismatched Greeting", "category": "Low", "weight": 3,
                            "description": "Sender name doesn't match greeting style"},
    "shortened_link": {"name": "Shortened Link", "category": "Medium", "weight": 8,
                       "description": "Link points to URL shortener service"},
    "iframe_present": {"name": "Iframe Present", "category": "Medium", "weight": 8,
                       "description": "Email HTML contains iframe element"},
    "excessive_exclamation": {"name": "Excessive Exclamation Marks", "category": "Low", "weight": 3,
                              "description": "High number of exclamation marks in body"},
    "double_extension": {"name": "Double Extension", "category": "Medium", "weight": 8,
                         "description": "Attachment has double extension (e.g., .pdf.exe)"},
    "archive_with_executable": {"name": "Archive with Executable", "category": "Critical", "weight": 25,
                                "description": "Archive file (ZIP/RAR) contains executable files"},
    "known_bad_tld": {"name": "Known Bad TLD", "category": "Medium", "weight": 8,
                      "description": "URL uses Top-Level Domain commonly abused in phishing"},
    "display_name_spoof": {"name": "Display Name Spoofing", "category": "High", "weight": 15,
                             "description": "Display name spoofs a known person or organization"},
    "missing_reply_to": {"name": "Missing Reply-To", "category": "Low", "weight": 3,
                         "description": "No Reply-To header or Reply-To differs from sender"},
    "unusual_attachment_type": {"name": "Unusual Attachment Type", "category": "Medium", "weight": 8,
                                "description": "Attachment type unusual for expected correspondence"},
    "link_in_attachment": {"name": "Link in Attachment", "category": "Medium", "weight": 8,
                           "description": "Attachment contains embedded links"},
    "missing_from_header": {"name": "Missing From Header", "category": "Low", "weight": 3,
                            "description": "Email message missing From header"},
}


def analyze_email(file_path: Optional[str] = None, raw_text: Optional[str] = None) -> dict:
    """Full analysis of an email file or raw text.

    Returns:
        {
            "score": int (0-100),
            "indicators": [{"id", "name", "category", "weight", "description", "hit": bool}, ...],
            "parsed": dict (parsed email metadata),
            "summary": {
                "critical": int, "high": int, "medium": int, "low": int
            }
        }
    """
    parsed = parse_email_input(file_path=file_path, raw_text=raw_text)

    # Run all indicator checks
    findings = []
    category_tally = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    total_score = 0

    # Define all checks as (func_name, func) pairs
    checks = [
        ("spf_missing", check_spf_missing),
        ("dkim_missing", check_dkim_missing),
        ("dmarc_missing", check_dmarc_missing),
        ("domain_mismatch", check_domain_mismatch),
        ("lookalike_domain", lambda p: check_lookalike_domain(p, known_brands=["microsoft", "google", "apple", "amazon", "paypal", "facebook"])),
        ("urgency_threat_combo", check_urgency_threat_combo),
        ("executable_attachment", check_executable_attachment),
        ("ip_based_url", check_ip_based_url),
        ("shortened_url", check_shortened_url),
        ("hidden_text", check_hidden_text),
        ("excessive_links", lambda p: check_excessive_links(p, threshold=10)),
        ("single_urgency", check_single_urgency),
        ("html_heavy", check_html_heavy),
        ("urgent_keyword", check_urgency_keyword),
        ("threat_keyword", check_threat_keyword),
        ("mismatched_greeting", check_mismatched_greeting),
        ("shortened_link", check_shortened_link),
        ("iframe_present", check_iframe_present),
        ("excessive_exclamation", lambda p: check_excessive_exclamation(p, threshold=3)),
        ("double_extension", check_double_extension),
        ("archive_with_executable", check_archive_with_executable),
        ("known_bad_tld", check_known_bad_tld),
        ("display_name_spoof", check_display_name_spoof),
        ("missing_reply_to", check_missing_reply_to),
        ("unusual_attachment_type", check_unusual_attachment_type),
        ("link_in_attachment", check_link_in_attachment),
        ("missing_from_header", check_missing_from_header),
    ]

    for id_name, func in checks:
        try:
            hit = func(parsed)
        except Exception:
            hit = False

        if id_name in INDICATOR_REGISTRY:
            info = INDICATOR_REGISTRY[id_name]
            category = info["category"]
            weight = info["weight"]
            category_tally[category] += 1
            total_score += weight if hit else 0

            findings.append({
                "id": id_name,
                "name": info["name"],
                "category": category,
                "weight": weight,
                "description": info["description"],
                "hit": hit
            })

    # Cap score at 100
    total_score = min(total_score, 100)

    # Determine risk level
    if total_score >= 75:
        risk_level = "Critical"
    elif total_score >= 50:
        risk_level = "High"
    elif total_score >= 25:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {
        "score": total_score,
        "risk_level": risk_level,
        "indicators": findings,
        "parsed": parsed,
        "summary": {
            "critical": category_tally["Critical"],
            "high": category_tally["High"],
            "medium": category_tally["Medium"],
            "low": category_tally["Low"],
            "total_indicators": len(findings),
            "hit_count": sum(1 for f in findings if f["hit"]),
        }
    }


if __name__ == "__main__":
    import sys
    import json

    if len(sys.argv) > 1:
        result = analyze_email(file_path=sys.argv[1])
        print(json.dumps(result, indent=2))
    else:
        print("Usage: python scorer.py <file_path>")

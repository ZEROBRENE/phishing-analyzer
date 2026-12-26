"""Email parsing utilities for .eml, .msg, and raw text.

Produces a normalized dict with lowercase header keys and a parsed
auth_results block (SPF/DKIM/DMARC from the Authentication-Results header)
so the scoring engine can make real decisions instead of stubbed guesses.
"""
import os
import re
import email
from email import policy
from email.parser import BytesParser
from typing import Optional, Dict, Any, List


KNOWN_BRANDS = [
    "microsoft", "google", "apple", "amazon", "paypal", "facebook",
    "netflix", "linkedin", "chase", "bankofamerica", "wellsfargo", "hsbc",
    "dhl", "fedex", "ups", "adobe", "dropbox", "spotify",
]

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "club", "online", "site", "win", "loan", "bid",
    "date", "racing", "stream", "download", "review", "cf", "ga", "gq", "ml",
    "tk", "buzz",
}

SHORTENERS = {
    "bit.ly", "goo.gl", "tinyurl.com", "ow.ly", "t.co", "bit.do", "short.link",
    "rebrand.ly", "tiny.cc", "is.gd", "buff.ly", "cutt.ly", "s.id",
}

HARVEST_PATHS = {
    "/login", "/signin", "/sign-in", "/verify", "/verification", "/account",
    "/secure", "/update", "/confirm", "/password", "/reset", "/activate",
    "/webscr",
}

EXECUTABLE_EXTS = {".exe", ".scr", ".bat", ".cmd", ".pif", ".vbs", ".js",
                   ".jar", ".dll", ".com", ".msi", ".wsf", ".hta"}
DOUBLE_EXT_EXEC = {".exe", ".scr", ".bat", ".cmd", ".pif", ".vbs", ".js",
                   ".jar", ".dll", ".msi"}
ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".tar", ".gz", ".cab"}

URGENCY_KW = ["urgent", "immediately", "act now", "hurry", "asap",
              "expires today", "within 24 hours", "24h", "suspended", "locked",
              "deactivated", "expire", "terminate", "final notice"]
THREAT_KW = ["suspended", "locked", "verify within 24h", "expire", "terminate",
             "fraud", "unauthorized", "breach", "compromised", "unusual activity",
             "unusual sign-in", "security alert"]
CREDENTIAL_KW = ["password", "verify your account", "update your payment",
                 "credit card", "ssn", "social security", "bank account",
                 "login credentials", "sign in to confirm", "confirm your identity",
                 "confirm your email", "validate your account"]
GREETING_KW = ["dear customer", "dear user", "dear account holder",
               "dear valued customer", "dear sir/madam", "dear client",
               "hello customer", "dear member"]

HIDDEN_PATTERNS = [
    (r"color\s*:\s*#?\s*ffffff", "white text"),
    (r"background\s*:\s*#?\s*ffffff", "white background"),
    (r"visibility\s*:\s*hidden", "visibility hidden"),
    (r"display\s*:\s*none", "display none"),
    (r"font-size\s*:\s*0", "zero font-size"),
    (r"color\s*:\s*rgba\s*\(\s*255", "rgba white text"),
]

LOOKALIKE_SWAPS = {
    "google": ["goog1e", "g00gle", "googl3", "go0gle"],
    "microsoft": ["micros0ft", "micr0soft", "m1crosoft"],
    "apple": ["app1e", "appl3"],
    "amazon": ["amaz0n", "amaz0n1", "arnazon"],
    "paypal": ["paypa1", "payp4l"],
    "facebook": ["faceb00k", "facebok"],
    "netflix": ["netfl1x", "n3tflix"],
    "linkedin": ["linked1n", "l1nkedin"],
    "chase": ["ch4se"],
}


def _lower_headers(msg) -> Dict[str, str]:
    """Return message headers as a lowercase-keyed dict (last value wins)."""
    headers: Dict[str, str] = {}
    for key, value in msg.items():
        headers[key.strip().lower()] = str(value)
    return headers


def _parse_auth_results(headers: Dict[str, str]) -> Dict[str, str]:
    """Parse the Authentication-Results header into {spf/dkim/dmarc: result}."""
    ar: Dict[str, str] = {}
    raw = headers.get("authentication-results", "")
    if not raw:
        return ar
    for part in re.split(r";\s*", raw):
        part = part.strip()
        if not part:
            continue
        m = re.match(r"(spf|dkim|dmarc)\s*=\s*([a-z0-9_.-]+)", part, re.IGNORECASE)
        if m:
            ar[m.group(1).lower()] = m.group(2).lower()
    return ar


def _extract_urls(html: str, plain: str) -> List[str]:
    """Collect every http(s) URL from HTML hrefs and plain text."""
    links: List[str] = []
    seen = set()

    def add(u: str) -> None:
        u = u.strip().rstrip(".,);]>'\"")
        if u and u not in seen:
            seen.add(u)
            links.append(u)

    for u in re.findall(r"https?://[^\s<>" r"\\)\],;]+", plain):
        add(u)
    for m in re.finditer(r'href\s*=\s*["\']([^"\']+)', html, re.IGNORECASE):
        add(m.group(1))
    return links


def _extract_anchors(html: str) -> Dict[str, str]:
    """Map href -> visible anchor text for <a> tags."""
    anchors: Dict[str, str] = {}
    for m in re.finditer(
        r"<a\s+[^>]*href\s*=\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a>",
        html, re.IGNORECASE | re.DOTALL,
    ):
        href = m.group(1)
        text = re.sub(r"<[^>]+>", " ", m.group(2))
        text = re.sub(r"\s+", " ", text).strip()
        anchors[href] = text
    return anchors


def parse_eml_file(file_path: str) -> Dict[str, Any]:
    """Parse an .eml file and extract headers, body, links, attachments."""
    with open(file_path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)
    return _parse_message(msg)


def _decode(payload: Optional[bytes], charset: Optional[str]) -> str:
    if not payload:
        return ""
    try:
        return payload.decode(charset or "utf-8", errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


def _parse_message(msg) -> Dict[str, Any]:
    headers = _lower_headers(msg)
    plain_body = ""
    html_body = ""
    attachments: List[Dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            disposition = (part.get("Content-Disposition") or "").lower()
            payload = part.get_payload(decode=True)
            text = _decode(payload, part.get_content_charset())
            is_attachment = "attachment" in disposition or part.get_content_disposition() == "attachment"

            if content_type == "text/plain" and not is_attachment:
                plain_body = text
            elif content_type == "text/html" and not is_attachment:
                html_body = text

            if is_attachment:
                filename = part.get_filename() or "unknown"
                ext = os.path.splitext(filename)[1].lower()
                attachments.append({
                    "filename": filename,
                    "extension": ext,
                    "content_type": content_type,
                    "size": len(payload) if payload else 0,
                })
    else:
        content_type = msg.get_content_type()
        payload = msg.get_payload(decode=True)
        text = _decode(payload, msg.get_content_charset())
        if content_type == "text/html":
            html_body = text
        else:
            plain_body = text

    links = _extract_urls(html_body, plain_body)
    auth_results = _parse_auth_results(headers)

    return {
        "headers": headers,
        "auth_results": auth_results,
        "body": plain_body or html_body,
        "html_body": html_body,
        "plain_body": plain_body,
        "subject": headers.get("subject", ""),
        "from": headers.get("from", "") or "",
        "to": headers.get("to", "") or "",
        "date": headers.get("date", "") or "",
        "reply_to": headers.get("reply-to", "") or "",
        "return_path": headers.get("return-path", "") or "",
        "received": list(msg.get_all("received") or []),
        "links": links,
        "attachments": attachments,
    }


def _refang(text: str) -> str:
    """Undo 'defanged' links (hxxp, [.]) so they are analyzed like real ones."""
    text = re.sub(r"\[\.\]|\(\.\)|\[dot\]", ".", text, flags=re.IGNORECASE)
    return re.sub(r"\bhxxp(s?)://", r"http\1://", text, flags=re.IGNORECASE)


def parse_raw_text(raw_text: str) -> Dict[str, Any]:
    """Parse pasted email source (headers, blank line, body).

    Goes through the same parser as .eml files, so CRLF line endings (which
    browsers send), folded headers and MIME parts are all handled.
    """
    text = _refang(raw_text).replace("\r\n", "\n").replace("\r", "\n").lstrip("\ufeff\n ")
    first_line = text.split("\n", 1)[0]
    if not re.match(r"[!-9;-~]+:", first_line):
        text = "\n" + text  # no headers at all: treat everything as body
    msg = email.message_from_bytes(text.encode("utf-8"), policy=policy.default)
    return _parse_message(msg)


def parse_msg_file(file_path: str) -> Dict[str, Any]:
    """Parse a .msg file (Outlook format) using extract-msg."""
    try:
        import extract_msg
    except Exception as exc:
        raise ValueError(f"extract-msg not available to parse .msg: {exc}") from exc

    msg = extract_msg.Message(file_path)
    try:
        headers: Dict[str, str] = {}
        if getattr(msg, "header", None) is not None:
            headers = _lower_headers(msg.header)
        if msg.subject:
            headers["subject"] = msg.subject
        if msg.sender:
            headers["from"] = msg.sender
        if msg.to:
            headers["to"] = msg.to
        if msg.date:
            headers["date"] = str(msg.date)
        if getattr(msg, "reply_to", None):
            headers["reply-to"] = msg.reply_to

        body = msg.body or ""
        html_body = msg.htmlBody or ""
        if isinstance(html_body, bytes):
            html_body = html_body.decode("utf-8", errors="replace")
        auth_results = _parse_auth_results(headers)
        links = _extract_urls(html_body, body)

        attachments: List[Dict[str, Any]] = []
        if msg.attachments:
            for attachment in msg.attachments:
                filename = attachment.longFilename or attachment.shortFilename or "unknown"
                ext = os.path.splitext(filename)[1].lower()
                attachments.append({
                    "filename": filename,
                    "extension": ext,
                    "content_type": getattr(attachment, "mimeType", "application/octet-stream") or "application/octet-stream",
                    "size": len(attachment.data) if isinstance(attachment.data, bytes) else 0,
                })

        return {
            "headers": headers,
            "auth_results": auth_results,
            "body": body,
            "html_body": html_body,
            "plain_body": body,
            "subject": msg.subject or "",
            "from": msg.sender or "",
            "to": msg.to or "",
            "date": str(msg.date or ""),
            "reply_to": headers.get("reply-to", ""),
            "return_path": headers.get("return-path", "") or "",
            "received": [],
            "links": links,
            "attachments": attachments,
        }
    finally:
        try:
            msg.close()
        except Exception:
            pass


def parse_email_input(file_path: Optional[str] = None, raw_text: Optional[str] = None) -> Dict[str, Any]:
    """Entry point: parse either a file or raw text.

    Raises ValueError on missing/unsupported input so callers surface real
    errors instead of silently returning dummy results.
    """
    if file_path and os.path.exists(file_path):
        ext = os.path.splitext(file_path)[1].lower()
        if ext == ".eml":
            return parse_eml_file(file_path)
        elif ext == ".msg":
            return parse_msg_file(file_path)
        elif ext == ".txt":
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                return parse_raw_text(f.read())
        else:
            raise ValueError(f"Unsupported file type: {ext}")
    elif raw_text is not None:
        return parse_raw_text(raw_text)
    else:
        raise ValueError("No email input provided")

"""Email parsing utilities for .eml, .msg, and raw text."""
import os
import email
from email import policy
from email.parser import BytesParser
from typing import Optional, Dict, Any, List
import re


def parse_eml_file(file_path: str) -> Dict[str, Any]:
    """Parse an .eml file and extract headers, body, links, and attachments."""
    with open(file_path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    result = {
        "headers": {},
        "body": "",
        "html_body": "",
        "plain_body": "",
        "subject": msg.subject or "",
        "from": str(msg["from"]) if msg["from"] else "",
        "to": str(msg["to"]) if msg["to"] else "",
        "date": str(msg["date"]) if msg["date"] else "",
        "links": [],
        "attachments": [],
    }

    # Extract headers
    for header in msg.headers:
        result["headers"][header] = msg[header]

    # Extract body parts
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = part.get("Content-Disposition", "")

            if content_type == "text/plain":
                try:
                    payload = part.get_payload(decode=True)
                    result["plain_body"] = payload.decode("utf-8", errors="replace") if payload else ""
                except Exception:
                    result["plain_body"] = ""
            elif content_type == "text/html":
                try:
                    payload = part.get_payload(decode=True)
                    result["html_body"] = payload.decode("utf-8", errors="replace") if payload else ""
                except Exception:
                    result["html_body"] = ""

            # Handle attachments
            if "attachment" in content_disposition.lower() or part.get_content_disposition() == "attachment":
                filename = part.get_filename()
                if filename:
                    ext = os.path.splitext(filename)[1].lower()
                    attachment_info = {
                        "filename": filename,
                        "extension": ext,
                        "content_type": content_type,
                        "size": len(part.get_payload(decode=True)) if part.get_payload(decode=True) else 0,
                    }
                    result["attachments"].append(attachment_info)
    else:
        # Single part message
        content_type = msg.get_content_type()
        try:
            payload = msg.get_payload(decode=True)
            if content_type == "text/plain":
                result["plain_body"] = payload.decode("utf-8", errors="replace") if payload else ""
            elif content_type == "text/html":
                result["html_body"] = payload.decode("utf-8", errors="replace") if payload else ""
        except Exception:
            pass

    # Extract links from HTML body
    if result["html_body"]:
        hrefs = re.findall(r'href=[\"\']?([^\^\"\'\>\s]+)', result["html_body"])
        result["links"] = hrefs

    return result


def parse_raw_text(raw_text: str) -> Dict[str, Any]:
    """Parse raw email text string."""
    parts = raw_text.split("\n\n", 1)
    headers_text = parts[0] if len(parts) > 0 else raw_text
    body_text = parts[1] if len(parts) > 1 else ""

    result = {
        "headers": {},
        "body": body_text,
        "html_body": "",
        "plain_body": "",
        "subject": "",
        "from": "",
        "to": "",
        "date": "",
        "links": [],
        "attachments": [],
    }

    for line in headers_text.split("\n"):
        if ":" in line:
            key, value = line.split(":", 1)
            result["headers"][key.strip()] = value.strip()
        if line.lower().startswith("subject:"):
            result["subject"] = line.split(":", 1)[1].strip()
        if line.lower().startswith("from:"):
            result["from"] = line.split(":", 1)[1].strip()
        if line.lower().startswith("to:"):
            result["to"] = line.split(":", 1)[1].strip()
        if line.lower().startswith("date:"):
            result["date"] = line.split(":", 1)[1].strip()

    result["plain_body"] = body_text
    result["html_body"] = body_text

    hrefs = re.findall(r'https?://[^\s<>"]+[^\s<>\"\)\],;]', body_text)
    result["links"] = hrefs

    return result


def parse_msg_file(file_path: str) -> Dict[str, Any]:
    """Parse a .msg file (Outlook format) using extract-msg."""
    try:
        import extract_msg
        msg = extract_msg.Message(file_path)

        result = {
            "headers": {
                "subject": msg.subject or "",
                "from": msg.sender or "",
                "to": msg.to or "",
                "date": msg.date or "",
            },
            "body": msg.body or "",
            "html_body": msg.htmlBody or "",
            "plain_body": msg.body or "",
            "subject": msg.subject or "",
            "from": msg.sender or "",
            "to": msg.to or "",
            "date": msg.date or "",
            "links": [],
            "attachments": [],
        }

        if result["html_body"]:
            hrefs = re.findall(r'href=[\"\']?([^\^\"\'\>\s]+)', result["html_body"])
            result["links"] = list(set(hrefs))

        if msg.attachments:
            for attachment in msg.attachments:
                filename = attachment.longFilename or attachment.shortFilename or "unknown"
                ext = os.path.splitext(filename)[1].lower()
                attachment_info = {
                    "filename": filename,
                    "extension": ext,
                    "content_type": getattr(attachment, 'mimeType', 'application/octet-stream'),
                    "size": attachment.fileSize if hasattr(attachment, 'fileSize') else 0,
                }
                result["attachments"].append(attachment_info)

        msg.close()
        return result

    except Exception:
        return parse_eml_file(file_path)


def parse_email_input(file_path: Optional[str] = None, raw_text: Optional[str] = None) -> Dict[str, Any]:
    """Entry point: parse either a file or raw text."""
    if file_path and os.path.exists(file_path):
        ext = os.path.splitext(file_path)[1].lower()
        if ext == ".eml":
            return parse_eml_file(file_path)
        elif ext == ".msg":
            return parse_msg_file(file_path)
        else:
            if raw_text:
                return parse_raw_text(raw_text)
            return {"error": f"Unsupported file type: {ext}"}
    elif raw_text:
        return parse_raw_text(raw_text)
    else:
        return {"error": "No input provided"}

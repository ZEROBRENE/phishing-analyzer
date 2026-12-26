"""Real phishing email analysis engine.

Runs ~30 rule-based indicators across four categories and returns an
email-specific score (0-100) plus per-indicator evidence extracted from
the specific email being analyzed.

Categories / weights:
  Critical (25 pts): executable attachment, IP-based URL, SPF+DKIM+DMARC all missing/fail
  High      (15 pts): From/Reply-To/Return-Path mismatch, lookalike domain,
                        urgency+threat combo, display-name spoofing
  Medium    ( 8 pts): shortened URL, suspicious TLD, credential-harvesting path,
                        excessive links (>10), executable in archive name,
                        iframe, double-extension attachment
  Low       ( 3 pts): single urgency keyword, threat keyword, no DMARC,
                        mismatched greeting, missing From, missing Reply-To,
                        HTML-heavy, excessive exclamation marks

Max score caps at 100. Only triggered indicators are returned with exact
evidence (domains, headers, URLs).
"""

import re
from urllib.parse import urlparse
from typing import Optional, Dict, Any, List

from parser import parse_email_input, _extract_anchors


# ── Core utilities ──────────────────────────────────────────────────

def _domain_from_email(addr: str) -> str:
    """Extract domain from 'Name <user@domain.com>' or 'user@domain.com'."""
    if not addr:
        return ""
    m = re.search(r"@([^\s>]+)", addr)
    if not m:
        return ""
    domain = m.group(1).strip().rstrip(">").rstrip(")")
    return domain.lower()


def _is_ip_address(host: str) -> bool:
    host = host.strip().strip("[]")
    if re.match(r"^(\d{1,3}\.){3}\d{1,3}$", host):
        return True
    if ":" in host:
        return True
    return False


def _tld(domain: str) -> str:
    parts = domain.split(".")
    return parts[-1].lower() if parts else ""


def _sld(domain: str) -> str:
    """Second-level domain (e.g. 'google' from 'google.com')."""
    parts = domain.lower().split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "net", "org", "ac", "gov"):
        return parts[-3]  # amazon.co.uk -> amazon
    return parts[-2] if len(parts) >= 2 else parts[0]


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

URGENCY_KW = ["urgent", "immediately", "act now", "hurry", "asap",
              "expires today", "within 24 hours", "in 24 hours", "24h", "deactivated", "final notice"]

THREAT_KW = ["suspended", "locked", "verify within 24h", "expire", "terminate",
             "fraud", "unauthorized", "breach", "compromised", "unusual activity",
             "unusual sign-in", "security alert"]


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
SUSPICIOUS_ATTACH_EXTS = {".html", ".htm", ".iso", ".lnk", ".zip", ".js", ".vbs", ".hta"}
BEC_KW = ["wire transfer", "urgent payment", "gift card", "confidential", "do not share",
           "ceo", "cfo", "executive", "board", "vendor payment", "change bank details",
           "update payment", "invoice attached", "payroll"]
EXECUTIVE_TITLES = ["ceo", "cfo", "coo", "president", "director", "chairman"]

CREDENTIAL_KW = ["password", "verify your account", "update your payment",
                 "credit card", "ssn", "social security", "bank account",
                 "login credentials", "sign in to confirm", "confirm your identity",
                 "confirm your email", "validate your account", "verify your identity",
                 "click here to verify"]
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


def _has_kw(kw: str, text: str) -> bool:
    """Whole-word match, so 'ssn' does not fire on 'classname'."""
    end = r"(?!\w)" if len(kw) <= 5 else ""
    return re.search(r"(?<!\w)" + re.escape(kw) + end, text) is not None


def _brand_in(text: str, brands: List[str]) -> str:
    """Return the first known brand found in text, else ''."""
    tl = text.lower()
    for b in brands:
        # short names (ups, dhl, chase) must be whole words: not "groups"
        pat = r"(?<![a-z])" + b + r"(?![a-z])" if len(b) <= 5 else b
        if re.search(pat, tl):
            return b
    return ""


def _text_of(parsed: Dict[str, Any]) -> str:
    parts = []
    html = parsed.get("html_body") or ""
    plain = parsed.get("plain_body") or ""
    if html:
        clean = re.sub(r"<script.*?</script>", " ", html, flags=re.IGNORECASE | re.DOTALL)
        clean = re.sub(r"<style.*?</style>", " ", clean, flags=re.IGNORECASE | re.DOTALL)
        clean = re.sub(r"<[^>]+>", " ", clean)
        parts.append(clean)
    if plain:
        parts.append(plain)
    return " ".join(parts).lower()


# ── Indicator functions ────────────────────────────────────────────
# Each returns (bool, evidence_string). evidence is human-readable and
# specific to the analyzed email.

def check_spf(parsed: Dict[str, Any]):
    ar = parsed.get("auth_results", {})
    spf = ar.get("spf", "")
    if not ar:
        return False, ""  # no Authentication-Results header: cannot judge
    if not spf:
        return True, "SPF not present in Authentication-Results header"
    if spf in ("fail", "softfail", "neutral", "none", "temperror", "permerror"):
        return True, f"SPF result '{spf}' in Authentication-Results header"
    return False, ""


def check_dkim(parsed: Dict[str, Any]):
    ar = parsed.get("auth_results", {})
    dkim = ar.get("dkim", "")
    if not ar:
        return False, ""  # no Authentication-Results header: cannot judge
    if not dkim:
        return True, "DKIM not present in Authentication-Results header"
    if dkim in ("fail", "neutral", "none", "temperror", "permerror"):
        return True, f"DKIM result '{dkim}' in Authentication-Results header"
    return False, ""


def check_dmarc(parsed: Dict[str, Any]):
    ar = parsed.get("auth_results", {})
    dmarc = ar.get("dmarc", "")
    if not ar:
        return False, ""  # no Authentication-Results header: cannot judge
    if not dmarc:
        return True, "DMARC not present in Authentication-Results header"
    if dmarc in ("fail", "neutral", "none", "temperror", "permerror"):
        return True, f"DMARC result '{dmarc}' in Authentication-Results header"
    return False, ""


def check_all_auth_fail(parsed: Dict[str, Any]):
    """SPF + DKIM + DMARC all missing or failing (Critical)."""
    ar = parsed.get("auth_results", {})
    spf = ar.get("spf", "")
    dkim = ar.get("dkim", "")
    dmarc = ar.get("dmarc", "")
    if not ar:
        return False, ""

    def bad(r):
        return not r or r in ("fail", "softfail", "neutral", "none", "temperror", "permerror")

    if bad(spf) and bad(dkim) and bad(dmarc):
        return True, f"SPF={spf or 'missing'}, DKIM={dkim or 'missing'}, DMARC={dmarc or 'missing'}"
    return False, ""


def _from_replyto_returnpath_mismatch(parsed: Dict[str, Any]):
    from_domain = _domain_from_email(parsed.get("from", ""))
    reply_to = parsed.get("reply_to") or parsed.get("headers", {}).get("reply-to", "")
    reply_domain = _domain_from_email(reply_to)
    return_path = parsed.get("return_path") or parsed.get("headers", {}).get("return-path", "")
    rp_domain = _domain_from_email(return_path.strip("<>"))

    mismatches = []
    if from_domain and reply_domain and from_domain != reply_domain:
        mismatches.append(f"From ({from_domain}) != Reply-To ({reply_domain})")
    if from_domain and rp_domain and from_domain != rp_domain:
        mismatches.append(f"From ({from_domain}) != Return-Path ({rp_domain})")
    if mismatches:
        return True, "; ".join(mismatches)
    return False, ""


def check_lookalike_domain(parsed: Dict[str, Any]):
    from_domain = _domain_from_email(parsed.get("from", ""))
    if not from_domain:
        return False, ""
    sld_ = _sld(from_domain)

    # Direct typo swaps
    for brand, swaps in LOOKALIKE_SWAPS.items():
        for swap in swaps:
            if swap in sld_:
                return True, f"Sender domain '{from_domain}' mimics brand '{brand}' via '{swap}'"

    # Brand embedded in domain but not the exact brand domain
    brand = _brand_in(sld_, [b for b in KNOWN_BRANDS])
    if brand and sld_ != brand:
        return True, f"Sender domain '{from_domain}' embeds brand '{brand}' but is not '{brand}.com'"

    return False, ""


def check_display_name_spoof(parsed: Dict[str, Any]):
    from_header = parsed.get("from", "") or ""
    if not from_header:
        return False, ""
    m = re.match(r"([^<]+)", from_header)
    display = m.group(1).strip().strip('"').strip() if m else ""
    if not display:
        return False, ""
    brand = _brand_in(display, KNOWN_BRANDS)
    if brand and _sld(_domain_from_email(from_header)) != brand:
        return True, f"Display name '{display}' spoofs brand '{brand}'"
    return False, ""


def check_urgency_threat_combo(parsed: Dict[str, Any]):
    text = _text_of(parsed)
    found_u = [kw for kw in URGENCY_KW if _has_kw(kw, text)]
    found_t = [kw for kw in THREAT_KW if _has_kw(kw, text)]
    if found_u and found_t:
        return True, f"Urgency ({', '.join(found_u[:3])}) + threat ({', '.join(found_t[:3])})"
    return False, ""


def check_single_urgency(parsed: Dict[str, Any]):
    text = _text_of(parsed)
    found = [kw for kw in URGENCY_KW if _has_kw(kw, text)]
    # only flag standalone urgency (not already caught by combo)
    found_t = [kw for kw in THREAT_KW if _has_kw(kw, text)]
    if found and not found_t:
        return True, f"Urgency keyword(s): {', '.join(found[:3])}"
    return False, ""


def check_threat_keyword(parsed: Dict[str, Any]):
    text = _text_of(parsed)
    found = [kw for kw in THREAT_KW if _has_kw(kw, text)]
    if found:
        return True, f"Threat keyword(s): {', '.join(found[:3])}"
    return False, ""


def check_executable_attachment(parsed: Dict[str, Any]):
    for att in parsed.get("attachments", []):
        ext = (att.get("extension") or "").lower()
        if ext in EXECUTABLE_EXTS:
            return True, f"Executable attachment: {att.get('filename')} ({ext})"
    return False, ""


def check_double_extension(parsed: Dict[str, Any]):
    for att in parsed.get("attachments", []):
        fname = (att.get("filename") or "").lower()
        # e.g. report.pdf.exe -> base part still has a dot
        if "." in fname:
            parts = fname.split(".")
            if len(parts) >= 3 and ("." + parts[-1]) in DOUBLE_EXT_EXEC:
                return True, f"Double-extension attachment: {att.get('filename')}"
    return False, ""


def check_ip_based_url(parsed: Dict[str, Any]):
    for link in parsed.get("links", []):
        try:
            host = urlparse(link).hostname or ""
            if host and _is_ip_address(host):
                return True, f"IP-based URL: {link}"
        except Exception:
            continue
    return False, ""


def check_shortened_url(parsed: Dict[str, Any]):
    for link in parsed.get("links", []):
        try:
            host = (urlparse(link).hostname or "").lower()
            if host in SHORTENERS:
                return True, f"Shortened URL: {link}"
        except Exception:
            continue
    return False, ""


def check_suspicious_tld(parsed: Dict[str, Any]):
    for link in parsed.get("links", []):
        try:
            host = urlparse(link).hostname or ""
            t = _tld(host)
            if t in SUSPICIOUS_TLDS:
                return True, f"Suspicious TLD .{t} in URL: {link}"
        except Exception:
            continue
    return False, ""


def check_credential_harvest_path(parsed: Dict[str, Any]):
    for link in parsed.get("links", []):
        try:
            path = (urlparse(link).path or "").lower()
            if any(re.search(re.escape(p) + r"(?![a-z0-9_])", path) for p in HARVEST_PATHS):
                return True, f"Credential-harvesting path in URL: {link}"
        except Exception:
            continue
    return False, ""


def check_anchor_url_mismatch(parsed: Dict[str, Any]):
    html = parsed.get("html_body") or ""
    anchors = _extract_anchors(html)
    for href, text in anchors.items():
        try:
            host = urlparse(href).hostname or ""
            if not host:
                continue
            clean_text = re.sub(r"http[s]?://", "", text).strip().rstrip("/").lower()
            shown = re.match(r"(?:www\.)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]\S*)?$", clean_text)
            if not shown:
                continue  # "Click here" etc. claims no destination
            claimed = shown.group(1)
            actual = host[4:] if host.startswith("www.") else host
            if actual != claimed and not actual.endswith("." + claimed):
                return True, f"Anchor text '{text}' != URL host '{host}'"
        except Exception:
            continue
    return False, ""


def check_excessive_subdomains(parsed: Dict[str, Any], threshold: int = 3):
    for link in parsed.get("links", []):
        try:
            host = urlparse(link).hostname or ""
            dots = host.count(".")
            if dots >= threshold and not _is_ip_address(host):
                return True, f"Excessive subdomains in URL: {link}"
        except Exception:
            continue
    return False, ""


def check_punycode_homoglyph(parsed: Dict[str, Any]):
    for link in parsed.get("links", []):
        try:
            host = urlparse(link).hostname or ""
            if host.startswith("xn--"):
                return True, f"Punycode/IDN homoglyph domain: {host}"
        except Exception:
            continue
    return False, ""


def check_excessive_links(parsed: Dict[str, Any], threshold: int = 10):
    links = parsed.get("links", [])
    if len(links) > threshold:
        return True, f"{len(links)} links (threshold {threshold})"
    return False, ""


def check_hidden_text(parsed: Dict[str, Any]):
    html = parsed.get("html_body") or ""
    if not html:
        return False, ""
    hits = [name for pat, name in HIDDEN_PATTERNS if re.search(pat, html, re.IGNORECASE)]
    if hits:
        return True, f"Hidden text: {', '.join(hits[:3])}"
    return False, ""


def check_iframe_present(parsed: Dict[str, Any]):
    html = parsed.get("html_body") or ""
    if "<iframe" in html.lower() or "<frame" in html.lower():
        return True, "Iframe/frame element present in HTML"
    return False, ""


def check_excessive_exclamation(parsed: Dict[str, Any], threshold: int = 3):
    text = _text_of(parsed)
    count = text.count("!")
    if count > threshold:
        return True, f"{count} exclamation marks (threshold {threshold})"
    return False, ""


def check_mismatched_greeting(parsed: Dict[str, Any]):
    text = _text_of(parsed)
    from_header = parsed.get("from", "") or ""
    has_greeting = any(g in text for g in GREETING_KW)
    if not has_greeting:
        return False, ""
    from_domain = _domain_from_email(from_header)
    if from_domain and "." in from_domain:
        brand = _brand_in(from_domain, KNOWN_BRANDS)
        if brand and _sld(from_domain) != brand:
            return True, f"Generic greeting with brand-embedding domain '{from_domain}'"
    return False, ""


def check_archive_with_executable(parsed: Dict[str, Any]):
    for att in parsed.get("attachments", []):
        ext = (att.get("extension") or "").lower()
        fname = (att.get("filename") or "").lower()
        if ext in ARCHIVE_EXTS:
            for exec_ext in DOUBLE_EXT_EXEC:
                if exec_ext in fname:
                    return True, f"Archive attachment suggests executable inside: {att.get('filename')}"
    return False, ""


def check_unusual_attachment_type(parsed: Dict[str, Any]):
    for att in parsed.get("attachments", []):
        ext = (att.get("extension") or "").lower()
        if ext in EXECUTABLE_EXTS:
            return True, f"Unusual attachment type: {att.get('filename')} ({ext})"
    return False, ""


def check_missing_from_header(parsed: Dict[str, Any]):
    headers = parsed.get("headers", {})
    if not headers.get("from"):
        return True, "Missing From header"
    return False, ""


def check_missing_reply_to(parsed: Dict[str, Any]):
    headers = parsed.get("headers", {})
    if not headers.get("reply-to"):
        return True, "Missing Reply-To header"
    return False, ""


def check_html_heavy(parsed: Dict[str, Any]):
    html = parsed.get("html_body") or ""
    plain = parsed.get("plain_body") or ""
    if not html and not plain:
        return False, ""
    if plain and len(html) > 3 * len(plain):
        return True, f"HTML-heavy ({len(html)} HTML chars vs {len(plain)} plain)"
    if html and not plain and len(html) > 200:
        return True, "HTML body with no plain-text alternative"
    return False, ""


def check_credential_lure(parsed: Dict[str, Any]):
    """Account threat + request for credentials + login link, on unverified mail."""
    ar = parsed.get("auth_results", {})
    if all(ar.get(k) == "pass" for k in ("spf", "dkim", "dmarc")):
        return False, ""
    text = _text_of(parsed)
    asks = [kw for kw in CREDENTIAL_KW if kw != "password" and _has_kw(kw, text)]
    threat = [kw for kw in THREAT_KW if _has_kw(kw, text)]
    threat_hit, threat_evidence = check_account_threat(parsed)
    if threat_hit:
        threat.append(threat_evidence)
    link_hit, link = check_credential_harvest_path(parsed)
    if not link_hit:
        link_hit, link = check_deceptive_domain(parsed)
    if asks and threat and link_hit:
        return True, f"Asks to '{asks[0]}' under threat ('{threat[0]}'). {link}"
    return False, ""


def check_payment_scam(parsed: Dict[str, Any]):
    """Executive claim + gift card / wire request + pressure or secrecy."""
    text = f"{parsed.get('from', '')} {parsed.get('subject', '')} {_text_of(parsed)}".lower()
    title = [t for t in EXECUTIVE_TITLES if _has_kw(t, text)]
    money = [kw for kw in ("gift card", "wire transfer", "change bank details") if _has_kw(kw, text)]
    pressure = [kw for kw in ("urgent", "urgently", "immediately", "confidential", "do not share")
                if _has_kw(kw, text)]
    if title and money and pressure:
        return True, f"'{title[0]}' asks for '{money[0]}' ({pressure[0]})"
    return False, ""


LURE_WORDS = {"secure", "security", "login", "signin", "verify", "verification",
              "account", "accounts", "update", "confirm", "auth", "support"}


def check_deceptive_domain(parsed: Dict[str, Any]):
    """Domain stitched together from trust words, e.g. verify-account-secure.com."""
    hosts = [urlparse(u).hostname or "" for u in parsed.get("links", [])]
    hosts.append(_domain_from_email(parsed.get("from", "")))
    for host in hosts:
        words = set(_sld(host).split("-")) if host else set()
        if len(words & LURE_WORDS) >= 2:
            return True, f"Domain built from trust words: {host}"
    return False, ""


def check_account_threat(parsed: Dict[str, Any]):
    text = f"{parsed.get('subject', '')} {_text_of(parsed)}".lower()
    m = re.search(r"account\b[^.!?\n]{0,40}?\b(?:will be|has been|is being)\s+(?:permanently\s+)?"
                  r"(?:deactivated|closed|suspended|locked|terminated|deleted|disabled)", text)
    return (True, f"Threatens the account: '{m.group(0)}'") if m else (False, "")


def check_insecure_link(parsed: Dict[str, Any]):
    for link in parsed.get("links", []):
        if link.lower().startswith("http://"):
            return True, f"Unencrypted link: {link}"
    return False, ""


def check_generic_greeting(parsed: Dict[str, Any]):
    text = _text_of(parsed)
    for greeting in GREETING_KW:
        if greeting in text:
            return True, f"Generic greeting: '{greeting}'"
    return False, ""


def check_payment_link(parsed: Dict[str, Any]):
    """Asks to confirm payment details through a link, on unverified mail."""
    ar = parsed.get("auth_results", {})
    if all(ar.get(k) == "pass" for k in ("spf", "dkim", "dmarc")):
        return False, ""
    m = re.search(r"\b(?:confirm|verify|update|validate)\b[^.!?\n]{0,30}?"
                  r"\b(?:payment|billing|bank|card)\b", _text_of(parsed))
    if m and parsed.get("links"):
        return True, f"'{m.group(0)}' through a link: {parsed['links'][0]}"
    return False, ""


# ── Registry ────────────────────────────────────────────────────────


def check_homoglyph_lookalike(parsed):
    from_domain = _domain_from_email(parsed.get("from", ""))
    if not from_domain: return False, ""
    sld_ = _sld(from_domain)
    for brand, swaps in LOOKALIKE_SWAPS.items():
        for swap in swaps:
            if swap in sld_:
                return True, "Homoglyph lookalike domain '%s' mimics '%s'" % (from_domain, brand)
    for brand in KNOWN_BRANDS:
        norm = sld_.replace("0","o").replace("1","l").replace("3","e").replace("4","a").replace("5","s")
        if brand in norm and brand not in sld_:
            return True, "Lookalike brand domain: %s (mimics %s)" % (from_domain, brand)
    return False, ""


def check_hidden_html_links_forms(parsed):
    html = parsed.get("html_body") or ""
    if not html: return False, ""
    low = html.lower()
    hits = []
    if "<form" in low: hits.append("hidden form")
    if "opacity" in low and "0" in low: hits.append("opacity 0 element")
    if ("display:none" in low.replace(" ","") or "display: none" in low) and "<a" in low:
        hits.append("hidden link")
    if hits: return True, ", ".join(hits)
    return False, ""


def check_base64_obfuscated(parsed):
    text = (parsed.get("html_body") or "") + " " + (parsed.get("plain_body") or "")
    if re.search(r"[A-Za-z0-9+/]{40,}={0,2}", text):
        if "base64" in text.lower() or "atob" in text.lower() or "<script" in text.lower():
            return True, "Base64/obfuscated payload detected"
    if "atob(" in text.lower() or "eval(" in text.lower() or "unescape(" in text.lower():
        return True, "Obfuscated script (atob/eval/unescape) detected"
    return False, ""


def check_suspicious_attachment_types(parsed):
    for att in parsed.get("attachments", []):
        ext = (att.get("extension") or "").lower()
        if ext in SUSPICIOUS_ATTACH_EXTS:
            return True, "Suspicious attachment type: %s (%s)" % (att.get("filename"), ext)
    return False, ""


def check_bec_executive_impersonation(parsed):
    from_header = (parsed.get("from") or "").lower()
    subject = (parsed.get("subject") or "").lower()
    text = _text_of(parsed)
    hits = []
    for t in EXECUTIVE_TITLES:
        if _has_kw(t, from_header) or _has_kw(t, subject):
            hits.append(t)
    bec_hits = [kw for kw in BEC_KW if _has_kw(kw, text) or _has_kw(kw, subject)]
    if hits and bec_hits:
        return True, "Executive impersonation (%s) + BEC keywords (%s)" % (", ".join(hits), ", ".join(bec_hits[:3]))
    if bec_hits and len(bec_hits) >= 2:
        return True, "BEC keywords: %s" % ", ".join(bec_hits[:4])
    return False, ""



def check_url_with_at_symbol(parsed):
    for link in parsed.get("links", []):
        if "@" in link.split("//")[-1].split("/")[0]:
            return True, "URL contains @ symbol (credential phishing): %s" % link
    return False, ""

INDICATOR_REGISTRY = {
    "deceptive_domain": {"name": "Deceptive Domain", "category": "High", "weight": 20,
                         "description": "Domain stitched together from words like secure, verify, login"},
    "account_threat": {"name": "Account Closure Threat", "category": "High", "weight": 15,
                       "description": "Says your account will be closed, locked or deactivated"},
    "payment_link": {"name": "Payment Details Request", "category": "High", "weight": 25,
                     "description": "Asks you to confirm payment details through a link"},
    "insecure_link": {"name": "Unencrypted Link", "category": "Medium", "weight": 8,
                      "description": "Link uses http instead of https"},
    "generic_greeting": {"name": "Generic Greeting", "category": "Low", "weight": 5,
                         "description": "Does not address you by name"},
    "credential_lure": {"name": "Credential Theft Lure", "category": "High", "weight": 25,
                        "description": "Threatens the account and asks you to sign in through a link"},
    "payment_scam": {"name": "Executive Payment Scam", "category": "High", "weight": 25,
                     "description": "Claimed executive asks for gift cards or a transfer under pressure"},
    "spf_missing": {"name": "SPF Missing/Fail", "category": "Critical", "weight": 25,
                    "description": "SPF missing or failing in Authentication-Results"},
    "dkim_missing": {"name": "DKIM Missing/Fail", "category": "Critical", "weight": 25,
                     "description": "DKIM missing or failing in Authentication-Results"},
    "dmarc_missing": {"name": "DMARC Missing/Fail", "category": "Critical", "weight": 25,
                      "description": "DMARC missing or failing in Authentication-Results"},
    "all_auth_fail": {"name": "All Auth Failing (SPF+DKIM+DMARC)", "category": "Critical", "weight": 25,
                      "description": "SPF, DKIM and DMARC all missing or failing"},
    "executable_attachment": {"name": "Executable Attachment", "category": "Critical", "weight": 25,
                              "description": "Attachment has an executable extension"},
    "ip_based_url": {"name": "IP-Based URL", "category": "Critical", "weight": 25,
                     "description": "URL uses an IP address instead of a domain"},
    "domain_mismatch": {"name": "From/Reply-To Mismatch", "category": "High", "weight": 15,
                        "description": "From domain differs from Reply-To / Return-Path domain"},
    "lookalike_domain": {"name": "Lookalike Domain", "category": "High", "weight": 15,
                         "description": "Sender domain mimics a known brand"},
    "urgency_threat_combo": {"name": "Urgency + Threat Combo", "category": "High", "weight": 15,
                             "description": "Urgency keywords combined with threat language"},
    "display_name_spoof": {"name": "Display Name Spoofing", "category": "High", "weight": 15,
                           "description": "Display name spoofs a known brand"},
    "shortened_url": {"name": "Shortened URL", "category": "Medium", "weight": 8,
                      "description": "URL uses a link-shortening service"},
    "suspicious_tld": {"name": "Suspicious TLD", "category": "Medium", "weight": 8,
                       "description": "URL uses a TLD commonly abused in phishing (.xyz, .top, …)"},
    "credential_harvest_path": {"name": "Credential Harvesting Path", "category": "Medium", "weight": 8,
                                "description": "URL path suggests credential harvesting (/login, /verify, …)"},
    "anchor_url_mismatch": {"name": "Anchor/URL Mismatch", "category": "Medium", "weight": 8,
                            "description": "Visible link text does not match the actual URL host"},
    "excessive_subdomains": {"name": "Excessive Subdomains", "category": "Medium", "weight": 8,
                             "description": "URL has an unusual number of subdomains"},
    "punycode_homoglyph": {"name": "Punycode Domain", "category": "Medium", "weight": 8,
                           "description": "URL uses an IDN/punycode domain (possible homoglyph)"},
    "excessive_links": {"name": "Excessive Links", "category": "Medium", "weight": 8,
                        "description": "More than 10 links in the email"},
    "hidden_text": {"name": "Hidden Text", "category": "Medium", "weight": 8,
                    "description": "Hidden text detected in HTML body"},
    "iframe_present": {"name": "Iframe Present", "category": "Medium", "weight": 8,
                       "description": "HTML contains iframe/frame element"},
    "double_extension": {"name": "Double Extension", "category": "Medium", "weight": 8,
                         "description": "Attachment uses a double extension (e.g. .pdf.exe)"},
    "archive_with_executable": {"name": "Archive with Executable", "category": "Medium", "weight": 8,
                                "description": "Archive attachment filename suggests executables inside"},
    "single_urgency": {"name": "Urgency Keyword", "category": "Low", "weight": 3,
                       "description": "Standalone urgency keyword (no threat combo)"},
    "threat_keyword": {"name": "Threat Keyword", "category": "Low", "weight": 3,
                       "description": "Threat keyword detected"},
    "html_heavy": {"name": "HTML-Heavy Email", "category": "Low", "weight": 3,
                   "description": "HTML body much larger than plain-text alternative"},
    "excessive_exclamation": {"name": "Excessive Exclamation Marks", "category": "Low", "weight": 3,
                              "description": "More than 3 exclamation marks in body"},
    "mismatched_greeting": {"name": "Mismatched Greeting", "category": "Low", "weight": 3,
                            "description": "Generic greeting with suspicious sender domain"},
    "unusual_attachment_type": {"name": "Unusual Attachment Type", "category": "Low", "weight": 3,
                                "description": "Attachment has an executable/unsual extension"},
    "missing_from_header": {"name": "Missing From Header", "category": "Low", "weight": 3,
                            "description": "Email is missing a From header"},
    "missing_reply_to": {"name": "Missing Reply-To", "category": "Low", "weight": 0,
                         "description": "Email is missing a Reply-To header"},
    "homoglyph_lookalike": {"name": "Homoglyph/Lookalike Brand Domain", "category": "High", "weight": 15,
                            "description": "Sender domain uses homoglyphs to mimic a brand"},
    "hidden_html_links_forms": {"name": "Hidden HTML Links/Forms", "category": "Medium", "weight": 8,
                                "description": "Hidden links or forms in HTML body"},
    "base64_obfuscated": {"name": "Base64/Obfuscated Payload", "category": "High", "weight": 15,
                          "description": "Base64 or obfuscated payload detected"},
    "suspicious_attachment_type": {"name": "Suspicious Attachment Type", "category": "Medium", "weight": 8,
                                    "description": "Attachment with suspicious extension (.html/.iso/.lnk/.zip)"},
    "bec_executive_impersonation": {"name": "BEC/Executive Impersonation", "category": "High", "weight": 15,
                                    "description": "Executive impersonation or BEC patterns"},
    "url_with_at_symbol": {"name": "URL With @ Symbol", "category": "Medium", "weight": 8,
                           "description": "URL contains @ symbol (credential phishing)"},
}

_CHECKS = [
    ("deceptive_domain", check_deceptive_domain),
    ("account_threat", check_account_threat),
    ("payment_link", check_payment_link),
    ("insecure_link", check_insecure_link),
    ("generic_greeting", check_generic_greeting),
    ("credential_lure", check_credential_lure),
    ("payment_scam", check_payment_scam),
    ("spf_missing", check_spf),
    ("dkim_missing", check_dkim),
    ("dmarc_missing", check_dmarc),
    ("all_auth_fail", check_all_auth_fail),
    ("executable_attachment", check_executable_attachment),
    ("ip_based_url", check_ip_based_url),
    ("domain_mismatch", _from_replyto_returnpath_mismatch),
    ("lookalike_domain", check_lookalike_domain),
    ("urgency_threat_combo", check_urgency_threat_combo),
    ("display_name_spoof", check_display_name_spoof),
    ("shortened_url", check_shortened_url),
    ("suspicious_tld", check_suspicious_tld),
    ("credential_harvest_path", check_credential_harvest_path),
    ("anchor_url_mismatch", check_anchor_url_mismatch),
    ("excessive_subdomains", lambda p: check_excessive_subdomains(p, threshold=3)),
    ("punycode_homoglyph", check_punycode_homoglyph),
    ("excessive_links", lambda p: check_excessive_links(p, threshold=10)),
    ("hidden_text", check_hidden_text),
    ("iframe_present", check_iframe_present),
    ("double_extension", check_double_extension),
    ("archive_with_executable", check_archive_with_executable),
    ("single_urgency", check_single_urgency),
    ("threat_keyword", check_threat_keyword),
    ("html_heavy", check_html_heavy),
    ("excessive_exclamation", lambda p: check_excessive_exclamation(p, threshold=3)),
    ("mismatched_greeting", check_mismatched_greeting),
    ("unusual_attachment_type", check_unusual_attachment_type),
    ("missing_from_header", check_missing_from_header),
    ("missing_reply_to", check_missing_reply_to),
    ("homoglyph_lookalike", check_homoglyph_lookalike),
    ("hidden_html_links_forms", check_hidden_html_links_forms),
    ("base64_obfuscated", check_base64_obfuscated),
    ("suspicious_attachment_type", check_suspicious_attachment_types),
    ("bec_executive_impersonation", check_bec_executive_impersonation),
    ("url_with_at_symbol", check_url_with_at_symbol),
]


# Indicators in one group describe the same problem, so only the heaviest counts.
_SCORE_GROUPS = [
    {"spf_missing", "dkim_missing", "dmarc_missing", "all_auth_fail"},
    {"lookalike_domain", "homoglyph_lookalike"},
    {"executable_attachment", "unusual_attachment_type", "suspicious_attachment_type"},
    {"urgency_threat_combo", "threat_keyword"},
]


def _score(hits: Dict[str, int]) -> int:
    remaining = dict(hits)
    total = 0
    for group in _SCORE_GROUPS:
        weights = [remaining.pop(i) for i in group if i in remaining]
        total += max(weights, default=0)
    total += sum(remaining.values())
    # either of these is a clear scam on its own: never rate it below High
    if "credential_lure" in hits or "payment_scam" in hits:
        total = max(total, 60)
    # a credential lure pointing at a look-alike domain is textbook phishing
    if "credential_lure" in hits and "deceptive_domain" in hits:
        total = max(total, 92)
    if "payment_link" in hits:
        total = max(total, 55)
    return min(total, 100)


def _risk_level(score: int) -> str:
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def analyze_email(file_path: Optional[str] = None, raw_text: Optional[str] = None) -> dict:
    """Full analysis of an email file or raw text.

    Returns:
        {
            "score": int (0-100),
            "risk_level": str,
            "indicators": [{"id", "name", "category", "weight", "description", "hit", "evidence"}],
            "parsed": dict,
            "summary": {...}
        }

    Raises ValueError if parsing fails (no silent dummy fallback).
    """
    parsed = parse_email_input(file_path=file_path, raw_text=raw_text)

    findings: List[dict] = []
    category_tally = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}

    for id_name, func in _CHECKS:
        hit, evidence = func(parsed)
        info = INDICATOR_REGISTRY[id_name]
        category = info["category"]
        weight = info["weight"]
        category_tally[category] += 1
        findings.append({
            "id": id_name,
            "name": info["name"],
            "category": category,
            "weight": weight,
            "description": info["description"],
            "hit": hit,
            "evidence": evidence,
        })

    total_score = _score({f["id"]: f["weight"] for f in findings if f["hit"]})

    hit_findings = [f for f in findings if f["hit"]]
    summary = {
        "critical": sum(1 for f in hit_findings if f["category"] == "Critical"),
        "high": sum(1 for f in hit_findings if f["category"] == "High"),
        "medium": sum(1 for f in hit_findings if f["category"] == "Medium"),
        "low": sum(1 for f in hit_findings if f["category"] == "Low"),
        "total_indicators": len(findings),
        "hit_count": len(hit_findings),
    }

    return {
        "score": total_score,
        "risk_level": _risk_level(total_score),
        "indicators": findings,
        "parsed": parsed,
        "summary": summary,
    }


if __name__ == "__main__":
    import sys
    import json
    if len(sys.argv) > 1:
        result = analyze_email(file_path=sys.argv[1])
        print(json.dumps(result, indent=2))
    else:
        print("Usage: python scorer.py <file_path>")

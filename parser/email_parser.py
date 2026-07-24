"""
parser/email_parser.py
-----------------------
Reads a raw .eml email file and extracts:
  - Key headers (From, Reply-To, Return-Path, Subject, Received chain)
  - URLs found in the email body (plain text + HTML)
  - Attachments (saved to disk + their SHA-256 hash computed)

We use Python's built-in "email" library — no need for a heavy external
dependency just to parse email structure.
"""

import email
import hashlib
import re
from email import policy
from pathlib import Path


# Regex used to find URLs inside plain text / HTML bodies.
# This intentionally catches http/https links; it's a good-enough net for
# phishing triage (we're not building a browser-grade URL parser).
URL_REGEX = re.compile(
    r"""(?xi)
    \b
    (?:https?://|www\.)          # scheme or "www."
    [a-z0-9\-._~%]+               # domain
    (?::\d+)?                     # optional port
    (?:/[^\s"'<>\)\]]*)?          # optional path/query, stopping at quotes/brackets/whitespace
    """
)


def _decode_header_safe(msg, header_name):
    """
    Email headers can be encoded weirdly (e.g. =?UTF-8?B?...?=).
    email.policy.default handles most of this automatically, but we
    wrap in try/except so a single malformed header never crashes the run.
    """
    try:
        value = msg.get(header_name, "")
        return str(value) if value else ""
    except Exception:
        return ""


def _extract_received_chain(msg):
    """
    The "Received" header chain shows every mail server the message
    passed through. Attackers often spoof the "From" field but the
    Received chain is much harder to fake — useful for spotting
    inconsistencies (e.g. "From: yourbank.com" but Received chain shows
    a random VPS IP).
    """
    return msg.get_all("Received", [])


def _extract_urls_from_text(text):
    """Find all URL-looking substrings in a block of text."""
    if not text:
        return []
    found = URL_REGEX.findall(text)
    # Deduplicate while preserving order
    seen = set()
    unique = []
    for url in found:
        if url not in seen:
            seen.add(url)
            unique.append(url)
    return unique


def _sha256_of_bytes(data: bytes) -> str:
    """Compute SHA-256 hash — the standard hash used to look up files on VirusTotal."""
    return hashlib.sha256(data).hexdigest()


def parse_email(eml_path: str, save_attachments_dir: str = None) -> dict:
    """
    Main entry point for this module.

    Args:
        eml_path: path to the .eml file on disk.
        save_attachments_dir: optional folder to dump extracted attachments into.

    Returns:
        A dictionary summarizing everything we pulled out of the email:
        {
            "headers": {...},
            "received_chain": [...],
            "urls": [...],
            "attachments": [ {"filename":.., "sha256":.., "saved_path":..}, ... ]
        }
    """
    eml_path = Path(eml_path)
    with open(eml_path, "rb") as f:
        # policy.default gives us modern, more forgiving header parsing
        msg = email.message_from_binary_file(f, policy=policy.default)

    headers = {
        "from": _decode_header_safe(msg, "From"),
        "reply_to": _decode_header_safe(msg, "Reply-To"),
        "return_path": _decode_header_safe(msg, "Return-Path"),
        "subject": _decode_header_safe(msg, "Subject"),
        "date": _decode_header_safe(msg, "Date"),
        "message_id": _decode_header_safe(msg, "Message-ID"),
    }

    received_chain = _extract_received_chain(msg)

    urls = []
    attachments = []

    # An email can be a single part (just text) or "multipart" (text + html +
    # attachments). walk() lets us iterate over every part regardless of structure.
    for part in msg.walk():
        content_disposition = str(part.get("Content-Disposition", ""))
        content_type = part.get_content_type()

        # --- Case 1: this part is body text we should scan for URLs ---
        if content_type in ("text/plain", "text/html") and "attachment" not in content_disposition:
            try:
                body = part.get_content()
            except Exception:
                body = ""
            urls.extend(_extract_urls_from_text(body))

        # --- Case 2: this part is an attachment we should hash/save ---
        filename = part.get_filename()
        if filename:
            try:
                payload = part.get_payload(decode=True)  # raw bytes of the file
            except Exception:
                payload = None

            if payload:
                file_hash = _sha256_of_bytes(payload)
                saved_path = None

                if save_attachments_dir:
                    out_dir = Path(save_attachments_dir)
                    out_dir.mkdir(parents=True, exist_ok=True)
                    # Prefix with hash to avoid filename collisions
                    saved_path = str(out_dir / f"{file_hash[:12]}_{filename}")
                    with open(saved_path, "wb") as out_f:
                        out_f.write(payload)

                attachments.append({
                    "filename": filename,
                    "sha256": file_hash,
                    "size_bytes": len(payload),
                    "saved_path": saved_path,
                })

    # Deduplicate URLs across all parts (plain text + HTML often repeat the same link)
    urls = list(dict.fromkeys(urls))

    return {
        "headers": headers,
        "received_chain": received_chain,
        "urls": urls,
        "attachments": attachments,
    }


# Allows running this file directly for a quick test:
#   python parser/email_parser.py samples/example.eml
if __name__ == "__main__":
    import sys
    import json

    if len(sys.argv) < 2:
        print("Usage: python email_parser.py <path_to_eml_file>")
        sys.exit(1)

    result = parse_email(sys.argv[1])
    print(json.dumps(result, indent=2, default=str))

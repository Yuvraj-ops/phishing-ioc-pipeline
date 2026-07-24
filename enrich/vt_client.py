"""
enrich/vt_client.py
--------------------
Thin wrapper around the VirusTotal v3 REST API.

We use it for two lookups:
  1. URL reputation  -> how many security vendors flag this URL as malicious
  2. File hash reputation -> same, but for attachment hashes

VirusTotal docs: https://docs.virustotal.com/reference/overview
Free tier limit: ~4 requests/minute, 500/day — we add a small delay to respect that.
"""

import base64
import time
import requests

from config import VT_API_KEY

BASE_URL = "https://www.virustotal.com/api/v3"


def _headers():
    return {"x-apikey": VT_API_KEY}


def _url_to_vt_id(url: str) -> str:
    """
    VirusTotal identifies URLs by a specific base64 encoding of the URL
    string (no padding '=' at the end). This matches their documented scheme.
    """
    return base64.urlsafe_b64encode(url.encode()).decode().strip("=")


def check_url(url: str) -> dict:
    """
    Look up a URL's reputation on VirusTotal.

    Returns a simplified dict:
        {
            "url": ...,
            "found": bool,
            "malicious_votes": int,
            "suspicious_votes": int,
            "harmless_votes": int,
            "verdict": "malicious" | "suspicious" | "clean" | "unknown"
        }
    """
    url_id = _url_to_vt_id(url)
    endpoint = f"{BASE_URL}/urls/{url_id}"

    try:
        response = requests.get(endpoint, headers=_headers(), timeout=15)
    except requests.RequestException as e:
        return {"url": url, "found": False, "error": str(e), "verdict": "unknown"}

    # A 404 means VirusTotal has never seen this URL before — not necessarily safe,
    # just unscanned. We could optionally submit it for scanning here (left as a
    # nice future upgrade — see README "Next Steps").
    if response.status_code == 404:
        return {"url": url, "found": False, "verdict": "unknown"}

    if response.status_code != 200:
        return {
            "url": url,
            "found": False,
            "error": f"HTTP {response.status_code}: {response.text[:200]}",
            "verdict": "unknown",
        }

    data = response.json()
    stats = data["data"]["attributes"]["last_analysis_stats"]

    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless = stats.get("harmless", 0)

    # Simple, transparent scoring logic — easy to explain in an interview:
    if malicious >= 1:
        verdict = "malicious"
    elif suspicious >= 1:
        verdict = "suspicious"
    else:
        verdict = "clean"

    return {
        "url": url,
        "found": True,
        "malicious_votes": malicious,
        "suspicious_votes": suspicious,
        "harmless_votes": harmless,
        "verdict": verdict,
    }


def check_file_hash(sha256: str) -> dict:
    """
    Look up a file (attachment) by its SHA-256 hash on VirusTotal.
    Same response shape as check_url() for consistency.
    """
    endpoint = f"{BASE_URL}/files/{sha256}"

    try:
        response = requests.get(endpoint, headers=_headers(), timeout=15)
    except requests.RequestException as e:
        return {"sha256": sha256, "found": False, "error": str(e), "verdict": "unknown"}

    if response.status_code == 404:
        return {"sha256": sha256, "found": False, "verdict": "unknown"}

    if response.status_code != 200:
        return {
            "sha256": sha256,
            "found": False,
            "error": f"HTTP {response.status_code}: {response.text[:200]}",
            "verdict": "unknown",
        }

    data = response.json()
    stats = data["data"]["attributes"]["last_analysis_stats"]

    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)

    if malicious >= 1:
        verdict = "malicious"
    elif suspicious >= 1:
        verdict = "suspicious"
    else:
        verdict = "clean"

    return {
        "sha256": sha256,
        "found": True,
        "malicious_votes": malicious,
        "suspicious_votes": suspicious,
        "verdict": verdict,
    }


def rate_limit_pause():
    """
    Free-tier VT allows ~4 requests/minute.
    Call this between requests in a loop to avoid getting temporarily blocked.
    """
    time.sleep(16)  # ~4 requests per minute = 1 every 15 seconds, +1s buffer

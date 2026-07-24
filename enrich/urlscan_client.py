"""
enrich/urlscan_client.py
-------------------------
Wrapper around the urlscan.io API.

Unlike VirusTotal (which just checks a database), urlscan.io actually visits
the URL in a sandboxed browser and records what happens — screenshots,
redirects, contacted domains, detected phishing kit signatures, etc.
This is great supporting evidence for a phishing verdict.

Docs: https://urlscan.io/docs/api/
"""

import time
import requests

from config import URLSCAN_API_KEY

SUBMIT_ENDPOINT = "https://urlscan.io/api/v1/scan/"
RESULT_ENDPOINT = "https://urlscan.io/api/v1/result/{uuid}/"


def submit_url(url: str, visibility: str = "unlisted") -> dict:
    """
    Submit a URL to be scanned.

    IMPORTANT: visibility="unlisted" keeps your scan out of the public feed —
    always use this for real phishing samples, since "public" scans are
    visible to anyone on urlscan.io.

    Returns a dict with a "uuid" you use to fetch results a few seconds later,
    or {"error": ...} if submission failed.
    """
    headers = {
        "API-Key": URLSCAN_API_KEY,
        "Content-Type": "application/json",
    }
    payload = {"url": url, "visibility": visibility}

    try:
        response = requests.post(SUBMIT_ENDPOINT, headers=headers, json=payload, timeout=15)
    except requests.RequestException as e:
        return {"error": str(e)}

    if response.status_code == 400:
        # Common cause: urlscan refuses malformed or already-known-bad-format URLs
        return {"error": f"Bad request: {response.text[:200]}"}

    if response.status_code != 200:
        return {"error": f"HTTP {response.status_code}: {response.text[:200]}"}

    data = response.json()
    return {"uuid": data.get("uuid"), "result_url": data.get("result")}


def get_scan_result(uuid: str, max_wait_seconds: int = 30) -> dict:
    """
    Poll urlscan.io for the finished scan result.
    Scans usually take 10-20 seconds to complete, so we poll every 5s.

    Returns a simplified dict:
        {
            "found": bool,
            "verdict_score": int,       # urlscan's own malicious score (0-100)
            "malicious": bool,
            "page_url": str,            # final URL after redirects
            "screenshot": str,          # link to screenshot image
            "report_url": str           # human-readable report link
        }
    """
    endpoint = RESULT_ENDPOINT.format(uuid=uuid)
    waited = 0
    interval = 5

    while waited <= max_wait_seconds:
        try:
            response = requests.get(endpoint, timeout=15)
        except requests.RequestException as e:
            return {"found": False, "error": str(e)}

        if response.status_code == 200:
            data = response.json()
            verdicts = data.get("verdicts", {}).get("overall", {})
            page = data.get("page", {})

            return {
                "found": True,
                "verdict_score": verdicts.get("score", 0),
                "malicious": verdicts.get("malicious", False),
                "page_url": page.get("url", ""),
                "screenshot": data.get("task", {}).get("screenshotURL", ""),
                "report_url": f"https://urlscan.io/result/{uuid}/",
            }

        # 404 means the scan isn't finished processing yet — wait and retry
        if response.status_code == 404:
            time.sleep(interval)
            waited += interval
            continue

        return {"found": False, "error": f"HTTP {response.status_code}: {response.text[:200]}"}

    return {"found": False, "error": "Timed out waiting for scan result"}


def scan_url_full(url: str) -> dict:
    """
    Convenience function: submit + wait + fetch result in one call.
    This is the function main.py will actually call.
    """
    submission = submit_url(url)
    if "error" in submission:
        return {"found": False, "error": submission["error"]}

    # Give urlscan a moment before the first poll
    time.sleep(10)
    return get_scan_result(submission["uuid"])

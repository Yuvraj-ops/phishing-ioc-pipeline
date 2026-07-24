"""
misp/misp_client.py
---------------------
Creates a MISP event and populates it with attributes (IOCs) from our
phishing analysis. This step is OPTIONAL — if you don't have a MISP
instance yet, main.py will simply skip it and still print/save your report.

We use PyMISP-style REST calls directly via `requests` (rather than the
PyMISP library) so you can see exactly what's happening under the hood.

MISP REST API docs: https://www.misp-project.org/openapi/
"""

import requests

from config import MISP_URL, MISP_API_KEY, MISP_VERIFY_SSL


def _headers():
    return {
        "Authorization": MISP_API_KEY,
        "Accept": "application/json",
        "Content-Type": "application/json",
    }


def is_configured() -> bool:
    """Check whether MISP credentials were actually provided in .env"""
    return bool(MISP_URL and MISP_API_KEY)


def create_event(subject: str, sender: str, summary: str) -> dict:
    """
    Creates a new MISP Event (a container that IOCs get attached to).

    Returns the created event's data (including its ID, which we need
    to attach attributes to it), or {"error": ...} on failure.
    """
    endpoint = f"{MISP_URL}/events/add"

    payload = {
        "Event": {
            "info": f"Phishing analysis: {subject or '(no subject)'} from {sender or 'unknown sender'}",
            "distribution": "0",   # 0 = "Your organisation only" — safest default
            "threat_level_id": "2",  # 1=High, 2=Medium, 3=Low, 4=Undefined
            "analysis": "0",       # 0 = Initial, 1 = Ongoing, 2 = Completed
            "published": False,    # Keep as draft until an analyst reviews it
        }
    }

    try:
        response = requests.post(
            endpoint, headers=_headers(), json=payload,
            verify=MISP_VERIFY_SSL, timeout=15
        )
    except requests.RequestException as e:
        return {"error": str(e)}

    if response.status_code not in (200, 201):
        return {"error": f"HTTP {response.status_code}: {response.text[:300]}"}

    return response.json()


def add_attribute(event_id: str, attr_type: str, value: str, comment: str = "") -> dict:
    """
    Attaches a single IOC (attribute) to an existing MISP event.

    attr_type examples: "url", "sha256", "ip-dst", "email-src", "domain"
    (These are MISP's standard attribute type names.)
    """
    endpoint = f"{MISP_URL}/attributes/add/{event_id}"

    payload = {
        "Attribute": {
            "type": attr_type,
            "value": value,
            "comment": comment,
            "to_ids": True,  # Marks this as usable for intrusion detection rules
        }
    }

    try:
        response = requests.post(
            endpoint, headers=_headers(), json=payload,
            verify=MISP_VERIFY_SSL, timeout=15
        )
    except requests.RequestException as e:
        return {"error": str(e)}

    if response.status_code not in (200, 201):
        return {"error": f"HTTP {response.status_code}: {response.text[:300]}"}

    return response.json()


def push_findings_to_misp(email_data: dict, enriched_urls: list, enriched_files: list) -> dict:
    """
    High-level convenience function main.py calls after analysis is done.

    Creates one MISP event for the whole email, then attaches:
      - the sender email as an "email-src" attribute
      - each URL as a "url" attribute (with its verdict in the comment)
      - each attachment hash as a "sha256" attribute (with its verdict)

    Returns a summary dict of what was created, or {"error": ...}.
    """
    if not is_configured():
        return {"error": "MISP not configured (missing MISP_URL / MISP_API_KEY in .env)"}

    headers = email_data.get("headers", {})
    event_result = create_event(
        subject=headers.get("subject", ""),
        sender=headers.get("from", ""),
        summary="Automated phishing triage pipeline finding",
    )

    if "error" in event_result:
        return event_result

    event_id = event_result["Event"]["id"]
    attached = []

    # Attach sender address
    if headers.get("from"):
        attached.append(add_attribute(event_id, "email-src", headers["from"], "Sender address from email"))

    # Attach each enriched URL
    for item in enriched_urls:
        comment = f"VT verdict: {item.get('verdict', 'unknown')}"
        attached.append(add_attribute(event_id, "url", item["url"], comment))

    # Attach each enriched attachment hash
    for item in enriched_files:
        comment = f"VT verdict: {item.get('verdict', 'unknown')}"
        attached.append(add_attribute(event_id, "sha256", item["sha256"], comment))

    return {
        "event_id": event_id,
        "attributes_created": len(attached),
        "misp_event_url": f"{MISP_URL}/events/view/{event_id}",
    }

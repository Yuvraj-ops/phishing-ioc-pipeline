"""
config.py
---------
Central place that loads API keys and settings from the .env file.

Why do this instead of pasting keys directly into scripts?
- Keeps secrets out of your code (and out of GitHub).
- One file to update if a key changes.
"""

import os
from dotenv import load_dotenv

# Loads variables from a file named ".env" in the project root into the
# environment, so os.getenv() below can see them.
load_dotenv()

# --- VirusTotal ---
VT_API_KEY = os.getenv("VT_API_KEY", "")

# --- urlscan.io ---
URLSCAN_API_KEY = os.getenv("URLSCAN_API_KEY", "")

# --- MISP ---
MISP_URL = os.getenv("MISP_URL", "")
MISP_API_KEY = os.getenv("MISP_API_KEY", "")
# "true"/"false" string from .env converted into a real Python boolean
MISP_VERIFY_SSL = os.getenv("MISP_VERIFY_SSL", "true").lower() == "true"


def check_keys_present():
    """
    Quick sanity check so the script fails with a clear message
    instead of a confusing API error later.
    Returns a list of missing/empty keys (empty list = all good).
    """
    missing = []
    if not VT_API_KEY:
        missing.append("VT_API_KEY")
    if not URLSCAN_API_KEY:
        missing.append("URLSCAN_API_KEY")
    return missing

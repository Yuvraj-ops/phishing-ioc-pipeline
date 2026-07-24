# Phishing Email Analysis & IOC Extraction Pipeline

Automated triage tool for suspicious `.eml` files. It parses email headers,
pulls out URLs and attachments, checks them against VirusTotal and
urlscan.io, prints a color-coded verdict, and can optionally push the
findings into MISP as a threat intelligence event.

## Why this project

Manually triaging a phishing report means: open the email, read headers,
copy each URL into VirusTotal by hand, check attachment hashes, decide if
it's real, then write it up. This tool automates that entire chain.

## Architecture

```
.eml file
   |
   v
[parser/email_parser.py]  --> headers, URLs, attachment hashes
   |
   v
[enrich/vt_client.py]      --> VirusTotal verdicts for URLs + files
[enrich/urlscan_client.py] --> (optional) live sandbox scan of URLs
   |
   v
[main.py]                  --> combines everything into one verdict,
                                prints report, saves JSON
   |
   v
[misp/misp_client.py]      --> (optional) creates MISP event + attributes (MISP Feature is Not Fully Tested...... but i left it for you.)
```

## Project structure

```
phishing-ioc-pipeline/
├── main.py                  # Run this — orchestrates the whole pipeline
├── config.py                 # Loads API keys from .env
├── requirements.txt
├── .env.example               # Copy to .env and fill in your keys
├── parser/
│   └── email_parser.py        # Extracts headers/URLs/attachments from .eml
├── enrich/
│   ├── vt_client.py            # VirusTotal API wrapper
│   └── urlscan_client.py       # urlscan.io API wrapper
├── misp/
│   └── misp_client.py          # MISP event/attribute creation
├── samples/
│   └── example.eml             # A fake phishing email for testing
└── output/                     # Generated JSON Output + extracted attachments land here
```

## Setup (VS Code, step by step)

1. **Clone/open the folder in VS Code**
   ```bash
   cd phishing-ioc-pipeline
   code .
   ```

2. **Create a virtual environment** (keeps dependencies isolated)
   ```bash
   python3 -m venv venv
   source venv/bin/activate      # On Windows: venv\Scripts\activate
   ```
   In VS Code, hit `Ctrl+Shift+P` → "Python: Select Interpreter" → choose the
   one inside `venv/`.

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Get your API keys**
   - VirusTotal: https://www.virustotal.com/gui/my-apikey (free account)
   - urlscan.io: https://urlscan.io/user/profile/ (free account)

5. **Set up your `.env` file**
   ```bash
   cp .env.example .env
   ```
   Open `.env` in VS Code and paste in your real keys.

6. **Run it on the included sample phishing email**
   ```bash
   python main.py samples/example.eml (it only test agains VT)
   python3 main.py samples/sample-102.eml --with-urlscan (it also runs URLScan.io results)
   ```

   You should see a colored terminal report, and a JSON file will appear in
   `output/`.

7. **Try it on a real email**
   Export any email as `.eml` (in Gmail: open the email → ⋮ menu → "Show
   original" → "Download Original"), drop it in `samples/`, and run:
   ```bash
   python main.py samples/your_email.eml
   ```

## MISP integration (optional, do this after step 7 works)

If you don't have MISP yet, the easiest way to get one for testing is the
official Docker image:
```bash
git clone https://github.com/MISP/misp-docker
cd misp-docker
cp template.env .env
docker compose up -d
```
Once running, generate an API key from your MISP user profile, add it to
`.env`, then run:
```bash
python main.py samples/example.eml --push-to-misp
```

## How the scoring works

Each URL/file gets a verdict from VirusTotal's community detections:
- **malicious** — at least 1 security vendor flagged it as malicious
- **suspicious** — at least 1 vendor flagged it as suspicious (but not malicious)
- **clean** — no vendors flagged it
- **unknown** — VirusTotal has never seen this IOC before

The email's overall verdict is the worst verdict among all its IOCs.

## Known limitations (good talking points for interviews)

- VirusTotal free tier is rate-limited (4 req/min) — fine for single-email
  triage, not for bulk processing. A paid key or caching layer would fix this.
- URL extraction uses regex, not a full HTML parser — sufficient for most
  phishing emails, but very obfuscated HTML could hide a URL from it.
- "First-seen" URLs (verdict: unknown) aren't automatically submitted for
  scanning — that's a natural next feature.

## Next steps / ideas to extend this project

- Add urlscan.io submission automatically for any URL VirusTotal doesn't recognize
- Add a `--batch` mode to process a whole folder of `.eml` files at once
- Add domain-age lookups (via WHOIS) — brand-new domains are a strong phishing signal
- Build a small Flask/FastAPI front-end so non-technical users can drag-and-drop an email
- Add SPF/DKIM/DMARC authentication result parsing from the headers



------------------- Yeah yeah yeah !!!!! I Vibe Coded it. So does everyone...... ---------- But the Use case is real. try it, you'll love it, maybe you can add something yourself. ------ Only Love---------


########## Yuvraj Niroula#############







"""
main.py
-------
Entry point for the Phishing Email Analysis & IOC Extraction Pipeline.

Usage:
    python main.py samples/example.eml
    python main.py samples/example.eml --with-urlscan
    python main.py samples/example.eml --with-urlscan --push-to-misp

What it does, step by step:
    1. Parse the .eml file (headers, URLs, attachments)
    2. Enrich each URL via VirusTotal
    3. If --with-urlscan is passed, also submit each URL to urlscan.io for a
       live sandboxed scan (slower, but gives redirect chains + screenshots)
    4. Enrich each attachment hash via VirusTotal
    5. Print a colored triage report to the terminal
    6. Save a JSON report to output/
    7. (Optional) Push findings to MISP as a new event
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from colorama import Fore, Style, init as colorama_init

from config import check_keys_present, URLSCAN_API_KEY
from parser.email_parser import parse_email
from enrich import vt_client
from enrich import urlscan_client
from misp import misp_client

colorama_init(autoreset=True)  # so colors don't bleed into the next terminal line


def _verdict_color(verdict: str) -> str:
    """Map a verdict string to a terminal color for readability."""
    return {
        "malicious": Fore.RED,
        "suspicious": Fore.YELLOW,
        "clean": Fore.GREEN,
    }.get(verdict, Fore.WHITE)


def analyze_email(eml_path: str, use_urlscan: bool = False) -> dict:
    """
    Runs the full pipeline on a single .eml file and returns the
    complete results as a dictionary (this is also what gets saved as JSON
    and optionally sent to MISP).
    """
    print(f"{Fore.CYAN}[*] Parsing email: {eml_path}{Style.RESET_ALL}")
    email_data = parse_email(eml_path, save_attachments_dir="output/attachments")

    print(f"{Fore.CYAN}[*] Found {len(email_data['urls'])} URL(s), "
          f"{len(email_data['attachments'])} attachment(s){Style.RESET_ALL}")

    enriched_urls = []
    for url in email_data["urls"]:
        print(f"{Fore.CYAN}    -> Checking VirusTotal for: {url}{Style.RESET_ALL}")
        vt_result = vt_client.check_url(url)

        # urlscan.io gives a *live* sandboxed look at the URL (redirects,
        # screenshot, contacted domains) rather than just a database lookup.
        # It's slower (~15-30s per URL) so it's opt-in via --with-urlscan.
        if use_urlscan:
            print(f"{Fore.CYAN}    -> Submitting to urlscan.io (this takes ~15-30s): {url}{Style.RESET_ALL}")
            urlscan_result = urlscan_client.scan_url_full(url)
            vt_result["urlscan"] = urlscan_result

            if urlscan_result.get("found"):
                score = urlscan_result.get("verdict_score", 0)
                print(f"{Fore.CYAN}       urlscan.io score: {score}/100 "
                      f"-> {urlscan_result.get('report_url')}{Style.RESET_ALL}")
            else:
                print(f"{Fore.YELLOW}       urlscan.io: {urlscan_result.get('error', 'no result')}{Style.RESET_ALL}")

        enriched_urls.append(vt_result)

    enriched_files = []
    for attachment in email_data["attachments"]:
        print(f"{Fore.CYAN}    -> Checking VirusTotal for file: {attachment['filename']}{Style.RESET_ALL}")
        vt_result = vt_client.check_file_hash(attachment["sha256"])
        # Keep the filename alongside the verdict for readability in the report
        vt_result["filename"] = attachment["filename"]
        enriched_files.append(vt_result)

    # Work out one overall verdict for the whole email:
    # if ANY IOC is malicious, the whole email is treated as malicious.
    all_verdicts = [r.get("verdict", "unknown") for r in enriched_urls + enriched_files]

    # If urlscan.io flagged any URL as malicious, that counts too, even if
    # VirusTotal itself came back "clean" or "unknown" for that same URL.
    urlscan_flagged_malicious = any(
        r.get("urlscan", {}).get("malicious") for r in enriched_urls
    )

    if "malicious" in all_verdicts or urlscan_flagged_malicious:
        overall_verdict = "malicious"
    elif "suspicious" in all_verdicts:
        overall_verdict = "suspicious"
    elif all_verdicts:
        overall_verdict = "clean"
    else:
        overall_verdict = "no_iocs_found"

    return {
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "source_file": str(eml_path),
        "headers": email_data["headers"],
        "urls": enriched_urls,
        "attachments": enriched_files,
        "overall_verdict": overall_verdict,
    }


def print_report(result: dict):
    """Pretty terminal summary — this is what makes the tool feel like a real SOC tool."""
    print("\n" + "=" * 60)
    print(f"{Style.BRIGHT}PHISHING TRIAGE REPORT{Style.RESET_ALL}")
    print("=" * 60)
    print(f"From:    {result['headers'].get('from')}")
    print(f"Subject: {result['headers'].get('subject')}")

    verdict = result["overall_verdict"]
    color = _verdict_color(verdict)
    print(f"\nOVERALL VERDICT: {color}{verdict.upper()}{Style.RESET_ALL}\n")

    if result["urls"]:
        print(f"{Style.BRIGHT}URLs found:{Style.RESET_ALL}")
        for u in result["urls"]:
            v = u.get("verdict", "unknown")
            color = _verdict_color(v)
            print(f"  {color}[{v.upper()}]{Style.RESET_ALL} {u['url']}")

            # If we ran urlscan.io on this URL, show its score/report link too
            urlscan_data = u.get("urlscan")
            if urlscan_data and urlscan_data.get("found"):
                us_color = Fore.RED if urlscan_data.get("malicious") else Fore.GREEN
                print(f"      urlscan.io: {us_color}score {urlscan_data.get('verdict_score', 0)}/100"
                      f"{Style.RESET_ALL} -> {urlscan_data.get('report_url')}")

    if result["attachments"]:
        print(f"\n{Style.BRIGHT}Attachments found:{Style.RESET_ALL}")
        for a in result["attachments"]:
            v = a.get("verdict", "unknown")
            color = _verdict_color(v)
            print(f"  {color}[{v.upper()}]{Style.RESET_ALL} {a['filename']} ({a['sha256'][:16]}...)")

    print("=" * 60 + "\n")


def save_report(result: dict, eml_path: str) -> str:
    """Save the full result as a JSON file in output/ for record-keeping."""
    out_dir = Path("output")
    out_dir.mkdir(exist_ok=True)
    filename = f"{Path(eml_path).stem}_report.json"
    out_path = out_dir / filename

    with open(out_path, "w") as f:
        json.dump(result, f, indent=2, default=str)

    return str(out_path)


def main():
    parser = argparse.ArgumentParser(description="Phishing Email Analysis & IOC Extraction Pipeline")
    parser.add_argument("eml_file", help="Path to the .eml file to analyze")
    parser.add_argument("--push-to-misp", action="store_true",
                         help="Also create a MISP event with the findings")
    parser.add_argument("--with-urlscan", action="store_true",
                         help="Also submit each URL to urlscan.io for a live sandbox scan "
                              "(slower: ~15-30s per URL, but gives screenshots + redirect chains)")
    args = parser.parse_args()

    # Fail fast with a clear message if API keys are missing, rather than
    # a confusing crash halfway through analysis.
    missing = check_keys_present()
    if missing:
        print(f"{Fore.RED}[!] Missing required API keys in .env: {', '.join(missing)}{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}[!] Copy .env.example to .env and fill in your keys.{Style.RESET_ALL}")
        sys.exit(1)

    use_urlscan = args.with_urlscan
    if use_urlscan and not URLSCAN_API_KEY:
        print(f"{Fore.YELLOW}[!] --with-urlscan was set, but URLSCAN_API_KEY is missing in .env. "
              f"Skipping urlscan.io checks.{Style.RESET_ALL}")
        use_urlscan = False

    result = analyze_email(args.eml_file, use_urlscan=use_urlscan)
    print_report(result)

    saved_path = save_report(result, args.eml_file)
    print(f"{Fore.CYAN}[*] Full JSON report saved to: {saved_path}{Style.RESET_ALL}")

    if args.push_to_misp:
        if not misp_client.is_configured():
            print(f"{Fore.YELLOW}[!] --push-to-misp was set, but MISP_URL/MISP_API_KEY "
                  f"are missing in .env. Skipping.{Style.RESET_ALL}")
        else:
            print(f"{Fore.CYAN}[*] Pushing findings to MISP...{Style.RESET_ALL}")
            misp_result = misp_client.push_findings_to_misp(
                email_data={"headers": result["headers"]},
                enriched_urls=result["urls"],
                enriched_files=result["attachments"],
            )
            if "error" in misp_result:
                print(f"{Fore.RED}[!] MISP push failed: {misp_result['error']}{Style.RESET_ALL}")
            else:
                print(f"{Fore.GREEN}[+] MISP event created: {misp_result['misp_event_url']}{Style.RESET_ALL}")


if __name__ == "__main__":
    main()

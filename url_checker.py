"""URL Safety Checker

Analyzes a URL's structure for common red flags (IP-address hosts, excessive
subdomains, suspicious characters, URL shorteners, punycode, etc.) and
optionally performs a live check (final redirect target, HTTPS/certificate
validity) to produce an overall safety rating.
"""
import argparse
import http.client
import ipaddress
import re
import socket
import ssl
import sys
import urllib.error
import urllib.request
from urllib.parse import urlparse

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "cutt.ly", "rebrand.ly",
}

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "account", "update", "secure", "banking",
    "confirm", "signin", "webscr", "password", "suspended",
]


def is_ip_host(host: str) -> bool:
    """True for IPv4, IPv6, and forms like 2130706433 or 0x7f000001 that browsers accept."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(re.fullmatch(r"(0x[0-9a-f]*|\d+)(\.(0x[0-9a-f]*|\d+)){0,3}\.?", host, re.IGNORECASE))


def analyze(url: str) -> tuple[int, list[str]]:
    issues = []
    score = 0  # higher = more suspicious

    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url

    parsed = urlparse(url)
    host = parsed.hostname or ""

    if parsed.scheme != "https":
        score += 2
        issues.append("Does not use HTTPS.")

    if is_ip_host(host):
        score += 3
        issues.append("Host is a raw IP address instead of a domain name.")

    if host.startswith("xn--") or ".xn--" in host:
        score += 3
        issues.append("Domain uses punycode — possible homograph/lookalike attack.")

    if host in SHORTENER_DOMAINS:
        score += 1
        issues.append("URL uses a link-shortening service, which hides the real destination.")

    subdomain_count = max(0, host.count(".") - 1)
    if subdomain_count >= 3:
        score += 2
        issues.append(f"Unusually deep subdomain nesting ({subdomain_count} levels).")

    if "@" in parsed.netloc:
        score += 3
        issues.append("Contains '@' — text before it may be a decoy; browsers ignore it when connecting.")

    if len(url) > 100:
        score += 1
        issues.append("Unusually long URL, which can be used to obscure the real destination.")

    if "-" in host and host.count("-") >= 3:
        score += 1
        issues.append("Domain contains many hyphens, a common phishing-domain pattern.")

    lowered = url.lower()
    hit_keywords = [k for k in SUSPICIOUS_KEYWORDS if k in lowered]
    if hit_keywords:
        score += 1
        issues.append(f"Contains sensitive keywords: {', '.join(hit_keywords)}")

    return score, issues


def live_check(url: str, timeout: float = 5.0) -> list[str]:
    notes = []
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url
    parsed = urlparse(url)

    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (url-safety-checker)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            final_url = resp.geturl()
            notes.append(f"Reachable — HTTP {resp.status}, final URL: {final_url}")
            if final_url != url and urlparse(final_url).hostname != parsed.hostname:
                notes.append(f"WARNING: redirects to a different domain ({urlparse(final_url).hostname}).")
    except urllib.error.HTTPError as e:
        notes.append(f"Reachable — HTTP {e.code}")
    except (OSError, ValueError, http.client.HTTPException) as e:
        notes.append(f"Could not connect: {e.reason if hasattr(e, 'reason') else e}")

    if parsed.scheme == "https" or parsed.scheme == "":
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((parsed.hostname, parsed.port or 443), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=parsed.hostname) as ssock:
                    cert = ssock.getpeercert()
                    notes.append(f"Valid TLS certificate issued to: {dict(x[0] for x in cert['subject'])}")
        except Exception as e:
            notes.append(f"TLS certificate check failed: {e}")

    return notes


def rating(score: int) -> str:
    if score == 0:
        return "Looks Safe"
    if score <= 2:
        return "Low Risk"
    if score <= 5:
        return "Suspicious"
    return "High Risk"


def main():
    parser = argparse.ArgumentParser(description="Heuristically check a URL for phishing/scam red flags.")
    parser.add_argument("url", help="URL to check")
    parser.add_argument("--live", action="store_true", help="Also perform a live reachability/redirect/TLS check")
    args = parser.parse_args()

    try:
        score, issues = analyze(args.url)
    except ValueError as e:
        print(f"Error: not a valid URL ({e})", file=sys.stderr)
        sys.exit(1)
    print(f"Rating: {rating(score)}  (risk score: {score})\n")

    if issues:
        print("Red flags:")
        for issue in issues:
            print(f"  - {issue}")
    else:
        print("No structural red flags found.")

    if args.live:
        print("\nLive check:")
        for note in live_check(args.url):
            print(f"  - {note}")


if __name__ == "__main__":
    main()

# URL Safety Checker

A CLI tool that analyzes a URL's structure for common phishing/scam red
flags — IP-address hosts, punycode lookalikes, URL shorteners, excessive
subdomains, `@` tricks, and sensitive keywords — and produces an overall
risk rating. Optionally performs a live check of reachability, redirect
target, and TLS certificate.

## Features
- Fast, offline structural analysis (no network call needed by default)
- Detects: non-HTTPS links, raw-IP hosts, punycode domains, URL shorteners,
  deep subdomain nesting, `@` obfuscation, long URLs, hyphen-heavy domains,
  sensitive keywords (login, verify, banking, etc.)
- `--live` mode checks actual reachability, cross-domain redirects, and TLS certificate validity
- Simple 4-tier rating: Looks Safe / Low Risk / Suspicious / High Risk

## Usage
```bash
python url_checker.py "http://192.168.1.1/login"
python url_checker.py "https://paypal-verify-account.secure-login.xyz" --live
```

## Example
```
$ python url_checker.py "http://bit.ly/free-prize-verify-account"
Rating: Suspicious  (risk score: 4)

Red flags:
  - Does not use HTTPS.
  - URL uses a link-shortening service, which hides the real destination.
  - Contains sensitive keywords: verify, account
```

## Requirements
Python 3.10+, standard library only.

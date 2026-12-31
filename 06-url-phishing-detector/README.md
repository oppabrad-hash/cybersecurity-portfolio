# 06 — URL Phishing Detector

An offline Python command-line tool that analyzes URLs for common phishing indicators and computes a heuristic risk score.

## What it does
- Parses and inspects a URL string without making any network requests
- Scores common phishing red flags:
  - Plain `http://` instead of `https://` (+1)
  - Raw IP address as host (+3)
  - `@` symbol in authority / netloc (+3)
  - URL length over 75 characters (+2)
  - More than 3 host labels / excessive subdomains (+2)
  - Suspicious TLDs such as `.xyz`, `.top`, `.tk`, `.zip`, `.click` (+2)
  - Punycode / homograph host containing `xn--` (+2)
  - Phishing keywords (`login`, `verify`, `account`, `secure`, `update`, `password`, etc.) (+2)
  - Non-standard port (+1)
  - Three or more hyphens in hostname (+1)
  - `//` inside path (+1)
- Outputs a numerical risk score, a risk level (`LOW`, `MEDIUM`, `HIGH`), and the list of triggered flags

## Requirements
- Python 3 standard library only (`ipaddress`, `re`, `urllib.parse`) — no external dependencies or `venv` needed.

## How to run

    python3 phishing_detector.py

## Example output: benign URL

    Enter URL to analyze: https://github.com/oppabrad-hash/cybersecurity-portfolio

    --- Analysis Result ---
    URL         : https://github.com/oppabrad-hash/cybersecurity-portfolio
    Risk Score  : 0
    Risk Level  : LOW

    No obvious phishing indicators detected.

## Example output: raw IP + HTTP + keyword

    Enter URL to analyze: http://192.168.1.10/login

    --- Analysis Result ---
    URL         : http://192.168.1.10/login
    Risk Score  : 6
    Risk Level  : HIGH

    Red Flags:
      - Uses plain HTTP instead of HTTPS
      - Host is a raw IP address
      - Suspicious keyword(s): login

## Example output: `@` authority trick + suspicious TLD

    Enter URL to analyze: https://google.com@secure-login.verify-account.xyz/update

    --- Analysis Result ---
    URL         : https://google.com@secure-login.verify-account.xyz/update
    Risk Score  : 7
    Risk Level  : HIGH

    Red Flags:
      - Contains '@' in authority (credential/redirect trick)
      - Suspicious TLD '.xyz'
      - Suspicious keyword(s): login, verify, account, secure, update

## Example output: punycode / homograph host

    Enter URL to analyze: https://xn--pypal-4ve.com/account/login

    --- Analysis Result ---
    URL         : https://xn--pypal-4ve.com/account/login
    Risk Score  : 5
    Risk Level  : HIGH

    Red Flags:
      - Punycode host (possible homograph attack)
      - Suspicious keyword(s): login, account
      - Many hyphens in hostname

## Security lessons learned
1. **`@` in URLs is deceptive:** `https://trusted.com@evil.com` actually navigates to `evil.com`; browsers treat everything before `@` as credentials/userinfo.
2. **Punycode (`xn--`) homographs:** Unicode lookalike domains can mimic legitimate brands (e.g., `paypal` vs `xn--pypal-...`).
3. **Raw IP + HTTP + login keywords:** Common in phishing kits and credential-harvesting pages before TLS is configured.
4. **Subdomain padding & long URLs:** Attackers bury the real domain at the end of long hostnames to fool visual inspection.
5. **Heuristics are only the first layer:** A `LOW` score does not guarantee safety, and a `MEDIUM` score does not prove malice. Combine with threat-intel feeds, domain age, certificate transparency, and link scanning.
6. **Offline analysis is safe:** Evaluating the URL string without fetching it avoids triggering tracking links, exploits, or alerting the attacker.

## Limitations
- Heuristic scoring can produce false positives (e.g., legitimate sites with `login` in path or `.xyz` domains) and false negatives (clean-looking URLs hosting phishing pages).
- Does not resolve DNS, check domain age, inspect TLS certificates, or fetch page content.
- Does not decode URL-encoded or double-encoded payloads.
- Does not check brand-similarity distance (e.g., typosquatting like `g00gle.com`).

## Ethical note
For educational purposes only. Analyze only URLs you own or have permission to inspect.

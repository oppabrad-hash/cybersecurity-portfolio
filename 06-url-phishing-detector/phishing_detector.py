"""
URL Phishing Detector (educational).
Offline heuristic analyzer that scores URLs for common phishing indicators.
Does not make network requests.
"""

import ipaddress
import re
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work",
    "click", "zip", "mov", "country", "stream", "download",
}

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "account", "secure", "update",
    "banking", "password", "wallet", "support", "confirm", "recover",
]


def analyze_url(url):
    """Analyze a URL and return (score, flags)."""
    score = 0
    flags = []

    url = url.strip()
    if not url:
        return 0, ["Empty URL"]

    # Ensure scheme exists so urlparse sees the host properly
    parsed_url = url if "://" in url else "http://" + url
    parsed = urlparse(parsed_url)

    scheme = parsed.scheme.lower()
    netloc = parsed.netloc
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    full_lower = (host + path).lower()

    # 1. HTTP vs HTTPS
    if scheme == "http":
        score += 1
        flags.append("Uses plain HTTP instead of HTTPS")

    # 2. @ symbol in netloc
    if "@" in netloc:
        score += 3
        flags.append("Contains '@' in authority (credential/redirect trick)")

    # 3. Host is a raw IP address
    if host:
        try:
            ipaddress.ip_address(host)
            score += 3
            flags.append("Host is a raw IP address")
        except ValueError:
            pass

    # 4. URL length
    if len(url) > 75:
        score += 2
        flags.append(f"URL is unusually long ({len(url)} chars)")

    # 5. Subdomain count
    if host and not re.fullmatch(r"[\d.]+", host):
        parts = [p for p in host.split(".") if p]
        if len(parts) > 3:
            score += 2
            flags.append(f"Excessive subdomains ({len(parts) - 2} subdomains)")

    # 6. Suspicious TLD
    if "." in host:
        tld = host.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            score += 2
            flags.append(f"Suspicious TLD '.{tld}'")

    # 7. Punycode / homograph
    if "xn--" in host:
        score += 2
        flags.append("Punycode host (possible homograph attack)")

    # 8. Suspicious keywords
    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in full_lower]
    if matched_keywords:
        score += 2
        flags.append("Suspicious keyword(s): " + ", ".join(matched_keywords))

    # 9. Non-standard port
    if parsed.port and parsed.port not in (80, 443):
        score += 1
        flags.append(f"Non-standard port ({parsed.port})")

    # 10. Excessive hyphens in host
    if host.count("-") >= 3:
        score += 1
        flags.append("Many hyphens in hostname")

    # 11. Double slash inside path
    if "//" in path:
        score += 1
        flags.append("Contains '//' in path (possible open redirect)")

    return score, flags


def risk_label(score):
    if score >= 4:
        return "HIGH"
    if score >= 2:
        return "MEDIUM"
    return "LOW"


def main():
    print("=== URL Phishing Detector (Offline Heuristic Analysis) ===")
    url = input("Enter URL to analyze: ").strip()

    score, flags = analyze_url(url)

    print("\n--- Analysis Result ---")
    print(f"URL         : {url}")
    print(f"Risk Score  : {score}")
    print(f"Risk Level  : {risk_label(score)}")

    if flags:
        print("\nRed Flags:")
        for flag in flags:
            print("  -", flag)
    else:
        print("\nNo obvious phishing indicators detected.")


if __name__ == "__main__":
    main()

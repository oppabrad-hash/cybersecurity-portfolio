"""
Log Analyzer Tool (educational).
Parses Combined Log Format (CLF) access logs, prints summary statistics,
and detects common attack/scanning indicators.
"""

import re
from collections import Counter, defaultdict
from urllib.parse import unquote

LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>.*?) (?P<proto>\S+)" '
    r'(?P<status>\d{3}) (?P<size>\d+|-) '
    r'"(?P<referrer>[^"]*)" "(?P<agent>[^"]*)"'
)

SQLI_PATTERN = re.compile(
    r"(\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|union\s+select|--|information_schema|sleep\s*\(|benchmark\s*\()",
    re.IGNORECASE,
)
XSS_PATTERN = re.compile(
    r"(<script\b|%3cscript|onerror\s*=|onload\s*=|javascript:|alert\s*\()",
    re.IGNORECASE,
)
TRAVERSAL_PATTERN = re.compile(
    r"(\.\./|\.\.\\|%2e%2e%2f|/etc/passwd|/etc/shadow)",
    re.IGNORECASE,
)
SENSITIVE_PATHS = {"/.env", "/admin", "/wp-login.php", "/config", "/backup"}
SUSPICIOUS_AGENTS = ("sqlmap", "nikto", "nmap", "curl", "python-requests", "wget")


def parse_log_line(line):
    """Return a dict of parsed fields, or None if the line doesn't match CLF."""
    m = LOG_PATTERN.match(line.strip())
    if not m:
        return None
    data = m.groupdict()
    data["status"] = int(data["status"])
    data["size"] = int(data["size"]) if data["size"] != "-" else 0
    data["decoded_path"] = unquote(data["path"])
    return data


def analyze_log(filepath):
    """Parse lines, compute statistics, and collect security findings."""
    total_lines = 0
    malformed = 0
    records = []

    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if not line.strip():
                continue
            total_lines += 1
            rec = parse_log_line(line)
            if rec is None:
                malformed += 1
            else:
                records.append(rec)

    ip_counts = Counter(r["ip"] for r in records)
    status_counts = Counter(r["status"] for r in records)
    path_counts = Counter(r["path"].split("?")[0] for r in records)

    findings = []
    failed_401_by_ip = defaultdict(int)

    for rec in records:
        ip = rec["ip"]
        decoded = rec["decoded_path"]
        agent = rec["agent"]
        path_only = rec["path"].split("?")[0].lower()

        if rec["status"] == 401:
            failed_401_by_ip[ip] += 1

        if SQLI_PATTERN.search(decoded):
            findings.append((ip, "SQL Injection pattern", rec["path"], rec["status"]))

        if XSS_PATTERN.search(rec["path"]) or XSS_PATTERN.search(decoded):
            findings.append((ip, "XSS pattern", rec["path"], rec["status"]))

        if TRAVERSAL_PATTERN.search(decoded):
            findings.append((ip, "Path Traversal attempt", rec["path"], rec["status"]))

        if path_only in SENSITIVE_PATHS and rec["status"] in (401, 403, 404):
            findings.append((ip, f"Sensitive path probe ({path_only})", rec["path"], rec["status"]))

        if any(bad in agent.lower() for bad in SUSPICIOUS_AGENTS):
            findings.append((ip, f"Suspicious User-Agent ({agent})", rec["path"], rec["status"]))

    brute_force_ips = {ip: cnt for ip, cnt in failed_401_by_ip.items() if cnt >= 5}

    return {
        "total_lines": total_lines,
        "malformed": malformed,
        "parsed": len(records),
        "unique_ips": len(ip_counts),
        "top_ips": ip_counts.most_common(5),
        "status_counts": status_counts.most_common(),
        "top_paths": path_counts.most_common(5),
        "findings": findings,
        "brute_force_ips": brute_force_ips,
    }


def main():
    filepath = input("Log file path [sample_access.log]: ").strip() or "sample_access.log"

    try:
        stats = analyze_log(filepath)
    except FileNotFoundError:
        print(f"Error: file '{filepath}' not found.")
        return

    print(f"\n=== Log Summary: {filepath} ===")
    print(f"Total lines     : {stats['total_lines']}")
    print(f"Parsed records  : {stats['parsed']}")
    print(f"Malformed lines : {stats['malformed']}")
    print(f"Unique IPs      : {stats['unique_ips']}")

    print("\n--- Status Codes ---")
    for code, count in stats["status_counts"]:
        print(f"  {code}: {count}")

    print("\n--- Top Source IPs ---")
    for ip, count in stats["top_ips"]:
        print(f"  {ip}: {count} request(s)")

    print("\n--- Security Findings ---")
    if stats["brute_force_ips"]:
        for ip, cnt in stats["brute_force_ips"].items():
            print(f"  [!] Brute-force suspect: {ip} ({cnt} failed 401 responses)")
    else:
        print("  No brute-force bursts detected (threshold: 5 failed 401s).")

    if stats["findings"]:
        seen = set()
        for ip, reason, path, status in stats["findings"]:
            key = (ip, reason, path, status)
            if key in seen:
                continue
            seen.add(key)
            print(f"  [!] {ip} | {reason} | path={path} | status={status}")
    else:
        print("  No injection/traversal/scanning patterns detected.")


if __name__ == "__main__":
    main()

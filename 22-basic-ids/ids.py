"""
Basic Intrusion Detection System (educational).
Parses JSONL security events, runs signature + behavioral rules
(port scan and connection flood in sliding time windows), and
suppresses duplicate alerts.
"""

import json
import re
from collections import defaultdict, deque
from urllib.parse import unquote

BLOCKLISTED_IPS = {"203.0.113.50"}

SIGNATURES = [
    (
        "HIGH",
        "SQL Injection attempt",
        re.compile(r"('\s*or\s*'?\d+'?\s*=\s*'?\d+|union\s+select|--|sleep\s*\()", re.IGNORECASE),
    ),
    (
        "HIGH",
        "XSS attempt",
        re.compile(r"(<script\b|onerror\s*=|javascript:|alert\s*\()", re.IGNORECASE),
    ),
    (
        "HIGH",
        "Path traversal attempt",
        re.compile(r"(\.\./|%2e%2e%2f|/etc/passwd|/etc/shadow)", re.IGNORECASE),
    ),
    (
        "MEDIUM",
        "Suspicious tool User-Agent",
        re.compile(r"(sqlmap|nikto|nmap|masscan|gobuster|dirbuster)", re.IGNORECASE),
    ),
]

# Behavioral thresholds
PORT_SCAN_DISTINCT_PORTS = 8
PORT_SCAN_WINDOW = 5.0      # seconds
FLOOD_COUNT = 15
FLOOD_WINDOW = 2.0          # seconds


def load_events(filepath):
    """Yield parsed JSON event dicts from a JSONL file."""
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def check_signatures(event):
    """Return list of (severity, rule_name, evidence) triggered by one event."""
    hits = []
    src_ip = event.get("src_ip", "unknown")
    raw_path = event.get("path", "")
    decoded_path = unquote(raw_path)
    ua = event.get("ua", "")

    if src_ip in BLOCKLISTED_IPS:
        hits.append(("MEDIUM", "Blocklisted source IP", ""))

    for severity, name, pattern in SIGNATURES:
        if pattern.search(decoded_path) or pattern.search(raw_path):
            hits.append((severity, name, f"path={raw_path}"))
        elif name == "Suspicious tool User-Agent" and pattern.search(ua):
            hits.append((severity, name, f"ua={ua}"))

    return hits


def analyze_events(events):
    """Run signature + sliding-window behavioral rules and deduplicate alerts."""
    sig_counts = defaultdict(int)       # (src_ip, severity, rule_name) -> count
    sig_evidence = {}                   # (src_ip, severity, rule_name) -> first evidence

    # Per-IP windows for behavioral analysis
    port_windows = defaultdict(lambda: deque())   # src_ip -> deque of (ts, dst_port)
    event_windows = defaultdict(lambda: deque())  # src_ip -> deque of ts

    port_scan_alerted = set()
    flood_alerted = set()
    behavioral_alerts = []

    for ev in events:
        ts = ev.get("ts", 0.0)
        src_ip = ev.get("src_ip", "unknown")
        dst_port = ev.get("dst_port")

        # 1) Signature rules (accumulate for suppression)
        for severity, rule_name, evidence in check_signatures(ev):
            key = (src_ip, severity, rule_name)
            sig_counts[key] += 1
            if key not in sig_evidence or evidence:
                sig_evidence[key] = evidence or sig_evidence.get(key, "")

        # 2) Port scan sliding window
        if dst_port is not None:
            pw = port_windows[src_ip]
            pw.append((ts, dst_port))
            while pw and ts - pw[0][0] > PORT_SCAN_WINDOW:
                pw.popleft()

            distinct_ports = {p for _, p in pw}
            if len(distinct_ports) >= PORT_SCAN_DISTINCT_PORTS and src_ip not in port_scan_alerted:
                port_scan_alerted.add(src_ip)
                behavioral_alerts.append((
                    "HIGH",
                    "Port Scan detected",
                    f"{src_ip} probed {len(distinct_ports)} distinct ports within {PORT_SCAN_WINDOW:.0f}s"
                ))

        # 3) Connection flood sliding window
        ew = event_windows[src_ip]
        ew.append(ts)
        while ew and ts - ew[0] > FLOOD_WINDOW:
            ew.popleft()

        if len(ew) >= FLOOD_COUNT and src_ip not in flood_alerted:
            flood_alerted.add(src_ip)
            behavioral_alerts.append((
                "MEDIUM",
                "Connection Flood detected",
                f"{src_ip} sent {len(ew)} events within {FLOOD_WINDOW:.0f}s"
            ))

    # Convert signature counts into deduplicated alerts
    signature_alerts = []
    for (src_ip, severity, rule_name), count in sig_counts.items():
        evidence = sig_evidence.get((src_ip, severity, rule_name), "")
        suffix = f" ({count} occurrences)" if count > 1 else ""
        detail = f"{src_ip} {evidence}{suffix}".strip()
        signature_alerts.append((severity, rule_name, detail))

    return behavioral_alerts + signature_alerts


def main():
    filepath = input("Event file path [sample_events.jsonl]: ").strip() or "sample_events.jsonl"

    try:
        events = list(load_events(filepath))
    except FileNotFoundError:
        print(f"Error: file '{filepath}' not found.")
        return

    alerts = analyze_events(events)

    severity_counts = defaultdict(int)
    for sev, _, _ in alerts:
        severity_counts[sev] += 1

    print(f"\n=== Basic IDS — {len(events)} events analyzed ===")
    print(
        f"Alerts: {len(alerts)} total "
        f"(HIGH={severity_counts['HIGH']}, MEDIUM={severity_counts['MEDIUM']}, LOW={severity_counts['LOW']})\n"
    )

    for severity, rule_name, detail in alerts:
        print(f"[{severity:6}] {rule_name:28} | {detail}")


if __name__ == "__main__":
    main()

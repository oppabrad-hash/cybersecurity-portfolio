"""
Alert Notification Simulator (educational).
Routes alerts by severity to simulated channels, suppresses duplicates
within a cooldown window, and writes an audit outbox (JSONL).
"""

import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

OUTBOX_FILE = "notifications_outbox.jsonl"
COOLDOWN_SECONDS = 60.0


def load_alerts(filepath):
    """Load JSONL alert records."""
    alerts = []
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                alerts.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    alerts.sort(key=lambda a: float(a.get("ts", 0)))
    return alerts


def route_channel(severity):
    """Map severity to simulated notification channel."""
    sev = severity.upper()
    if sev in ("CRITICAL", "HIGH"):
        return "PAGE_ONCALL"
    if sev == "MEDIUM":
        return "CREATE_TICKET"
    return "LOG_ONLY"


def fmt_ts(ts):
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%H:%M:%S UTC")


def dispatch_alerts(alerts, cooldown=COOLDOWN_SECONDS):
    """Route alerts, suppress repeats within cooldown, and return dispatched records."""
    last_sent = {}  # (src_ip, rule) -> last_ts
    dispatched = []
    suppressed = 0

    for alert in alerts:
        ts = float(alert.get("ts", 0))
        src_ip = str(alert.get("src_ip", "unknown"))
        rule = str(alert.get("rule", "Unknown Rule"))
        severity = str(alert.get("severity", "LOW")).upper()
        detail = str(alert.get("detail", ""))
        channel = route_channel(severity)

        key = (src_ip, rule)
        prev_ts = last_sent.get(key)

        if prev_ts is not None and (ts - prev_ts) < cooldown:
            suppressed += 1
            continue

        last_sent[key] = ts
        notification = {
            "ts": ts,
            "time_utc": fmt_ts(ts),
            "channel": channel,
            "severity": severity,
            "src_ip": src_ip,
            "rule": rule,
            "detail": detail,
        }
        dispatched.append(notification)

    return dispatched, suppressed


def write_outbox(dispatched, outbox_path=OUTBOX_FILE):
    """Append dispatched notifications to JSONL audit file."""
    with open(outbox_path, "w", encoding="utf-8") as f:
        for item in dispatched:
            f.write(json.dumps(item) + "\n")


def main():
    filepath = input("Alert file path [sample_alerts.jsonl]: ").strip() or "sample_alerts.jsonl"

    try:
        alerts = load_alerts(filepath)
    except FileNotFoundError:
        print(f"Error: file '{filepath}' not found.")
        return

    dispatched, suppressed = dispatch_alerts(alerts)
    write_outbox(dispatched)

    channel_counts = Counter(n["channel"] for n in dispatched)

    print(f"\n=== Alert Notification Simulator — {len(alerts)} alerts processed ===")
    print(f"Notifications sent : {len(dispatched)}")
    print(f"Suppressed (cooldown {COOLDOWN_SECONDS:.0f}s): {suppressed}")
    print("\n--- By Channel ---")
    for ch in ("PAGE_ONCALL", "CREATE_TICKET", "LOG_ONLY"):
        print(f"  {ch:14}: {channel_counts.get(ch, 0)}")

    print("\n--- Dispatched Notifications ---")
    for n in dispatched:
        print(
            f"  [{n['channel']:13}] {n['severity']:8} | {n['time_utc']} | "
            f"{n['src_ip']} | {n['rule']} — {n['detail']}"
        )

    print(f"\nAudit outbox written to: {OUTBOX_FILE}")


if __name__ == "__main__":
    main()

"""
Basic SIEM (educational).
Ingests JSONL alerts from multiple sources, normalizes fields, correlates
alerts per source IP over a time window, and escalates multi-rule activity
into prioritized incidents.
"""

import json
from collections import Counter, defaultdict
from datetime import datetime, timezone

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

CORRELATION_WINDOW = 60.0  # seconds
DISTINCT_RULES_FOR_CRITICAL = 3


def load_alerts(filepath):
    """Load and normalize JSONL alert records."""
    alerts = []
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            alerts.append(normalize_alert(rec))
    alerts.sort(key=lambda a: a["ts"])
    return alerts


def normalize_alert(rec):
    """Ensure required fields exist with consistent formatting."""
    sev = str(rec.get("severity", "LOW")).upper()
    if sev not in SEVERITY_RANK:
        sev = "LOW"
    return {
        "ts": float(rec.get("ts", 0.0)),
        "source": str(rec.get("source", "unknown")).lower(),
        "src_ip": str(rec.get("src_ip", "unknown")).strip(),
        "severity": sev,
        "rule": str(rec.get("rule", "Unknown Rule")).strip(),
        "detail": str(rec.get("detail", "")).strip(),
    }


def fmt_ts(ts):
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%H:%M:%S UTC")
    except Exception:
        return str(ts)


def correlate_alerts(alerts, window=CORRELATION_WINDOW):
    """
    Group alerts by src_ip within rolling time windows.
    Escalate to CRITICAL when an IP produces >= DISTINCT_RULES_FOR_CRITICAL
    distinct rule names inside the same window.
    """
    by_ip = defaultdict(list)
    for a in alerts:
        by_ip[a["src_ip"]].append(a)

    incidents = []

    for ip, ip_alerts in by_ip.items():
        ip_alerts.sort(key=lambda a: a["ts"])
        current = []

        for alert in ip_alerts:
            if not current:
                current = [alert]
                continue
            if alert["ts"] - current[0]["ts"] <= window:
                current.append(alert)
            else:
                incidents.extend(build_incidents(ip, current))
                current = [alert]

        if current:
            incidents.extend(build_incidents(ip, current))

    incidents.sort(key=lambda inc: (-SEVERITY_RANK[inc["severity"]], -inc["alert_count"]))
    return incidents


def build_incidents(ip, group):
    """Turn a time-window group of alerts for one IP into 1+ incidents."""
    if not group:
        return []

    rules = {a["rule"] for a in group}
    max_sev = max((a["severity"] for a in group), key=lambda s: SEVERITY_RANK[s])
    has_integrity = any(a["source"] == "integrity_checker" for a in group)

    if len(rules) >= DISTINCT_RULES_FOR_CRITICAL or (has_integrity and len(rules) >= 2):
        incident_sev = "CRITICAL"
        reason = f"{len(rules)} distinct rules correlated (incl. integrity/host evidence)" if has_integrity else f"{len(rules)} distinct rules correlated"
    else:
        incident_sev = max_sev
        reason = f"Single/limited-rule activity ({len(rules)} rule)"

    return [{
        "src_ip": ip,
        "severity": incident_sev,
        "reason": reason,
        "alert_count": len(group),
        "rules": sorted(rules),
        "first_ts": group[0]["ts"],
        "last_ts": group[-1]["ts"],
        "alerts": group,
    }]


def print_dashboard(alerts, incidents):
    sev_counts = Counter(a["severity"] for a in alerts)
    source_counts = Counter(a["source"] for a in alerts)
    ip_counts = Counter(a["src_ip"] for a in alerts)

    print(f"\n=== SIEM Dashboard — {len(alerts)} alerts ingested ===")
    print("\n--- Alerts by Severity ---")
    for sev in SEVERITY_ORDER:
        print(f"  {sev:8}: {sev_counts.get(sev, 0)}")

    print("\n--- Alerts by Source ---")
    for src, cnt in source_counts.most_common():
        print(f"  {src:18}: {cnt}")

    print("\n--- Top Source IPs ---")
    for ip, cnt in ip_counts.most_common(5):
        print(f"  {ip:16}: {cnt} alert(s)")

    print(f"\n=== Correlated Incidents ({len(incidents)}) ===")
    for idx, inc in enumerate(incidents, start=1):
        print(
            f"\nIncident #{idx} [{inc['severity']}] {inc['src_ip']} — "
            f"{inc['alert_count']} alerts | {fmt_ts(inc['first_ts'])} -> {fmt_ts(inc['last_ts'])}"
        )
        print(f"  Reason : {inc['reason']}")
        print(f"  Rules  : {', '.join(inc['rules'])}")
        print("  Timeline:")
        for a in inc["alerts"]:
            print(
                f"    {fmt_ts(a['ts'])} | {a['severity']:6} | {a['source']:17} | "
                f"{a['rule']} — {a['detail']}"
            )


def main():
    filepath = input("Alert feed path [sample_alerts.jsonl]: ").strip() or "sample_alerts.jsonl"

    try:
        alerts = load_alerts(filepath)
    except FileNotFoundError:
        print(f"Error: file '{filepath}' not found.")
        return

    incidents = correlate_alerts(alerts)
    print_dashboard(alerts, incidents)


if __name__ == "__main__":
    main()

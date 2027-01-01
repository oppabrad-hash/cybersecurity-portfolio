"""
Incident Response Playbook Tool (educational).
Ingests correlated incidents, maps them to NIST SP 800-61-style playbooks,
prints console triage steps, and generates a Markdown case report.
"""

import json
from collections import Counter
from datetime import datetime, timezone

REPORT_FILE = "case_report.md"

PLAYBOOKS = {
    "Web Attack": {
        "match_keywords": ["sql injection", "xss", "path traversal", "brute-force"],
        "Identification": [
            "Confirm attack payloads in web access logs (URL-decoded).",
            "Correlate source IP across WAF, IDS, and auth failure logs.",
        ],
        "Containment": [
            "Block offending source IP at firewall/WAF.",
            "Temporarily lock targeted user accounts and invalidate sessions.",
        ],
        "Eradication": [
            "Patch/verify parameterized queries and HTML output encoding.",
            "Rotate exposed credentials if compromise is suspected.",
        ],
        "Recovery": [
            "Restore normal traffic and monitor for repeat attempts.",
            "Validate web app logs and integrity after remediation.",
        ],
        "Lessons Learned": [
            "Review WAF rules and input validation coverage.",
            "Ensure CSP, HttpOnly cookies, and least privilege are enforced.",
        ],
    },
    "Recon / DoS": {
        "match_keywords": ["port scan", "connection flood", "blocklisted", "suspicious tool"],
        "Identification": [
            "Verify scan/flood timeframe and targeted ports/services.",
            "Check whether any vulnerable service was reachable during the scan.",
        ],
        "Containment": [
            "Rate-limit or drop packets from the source IP at the edge firewall.",
            "Enable temporary geo/ASN block if attack persists.",
        ],
        "Eradication": [
            "Close unnecessary exposed ports and disable legacy protocols (e.g., Telnet).",
            "Ensure IDS thresholds and blocklists are updated.",
        ],
        "Recovery": [
            "Confirm service availability and normal latency.",
            "Monitor for re-scanning from related source IPs.",
        ],
        "Lessons Learned": [
            "Tune IDS sliding-window thresholds to reduce false positives.",
            "Maintain updated threat-intel blocklists.",
        ],
    },
    "Host / File Integrity": {
        "match_keywords": ["file modified", "file added", "file deleted"],
        "Identification": [
            "Identify modified/added files and compare against trusted SHA-256 baseline.",
            "Check which user/process had write access to the affected path.",
        ],
        "Containment": [
            "Isolate the affected host from the network if backdoor files exist.",
            "Revoke credentials/keys stored on or used by the host.",
        ],
        "Eradication": [
            "Remove unauthorized files and restore modified files from clean backups.",
            "Patch the vector that allowed unauthorized file creation.",
        ],
        "Recovery": [
            "Re-baseline file hashes after cleanup and monitor for new changes.",
            "Verify host service health and audit logs.",
        ],
        "Lessons Learned": [
            "Store baseline hashes off-host or sign them to prevent baseline tampering.",
            "Apply least-privilege filesystem permissions and host monitoring.",
        ],
    },
}

PHASES = ["Identification", "Containment", "Eradication", "Recovery", "Lessons Learned"]


def fmt_ts(ts):
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def load_incidents(filepath):
    incidents = []
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                incidents.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return incidents


def select_playbook(incident):
    """Pick the best-matching playbook based on incident rules."""
    rules_text = " ".join(incident.get("rules", [])).lower()
    for name, pb in PLAYBOOKS.items():
        if any(kw in rules_text for kw in pb["match_keywords"]):
            return name, pb
    return "Generic IR", {
        "Identification": ["Review alerts and logs."],
        "Containment": ["Contain affected systems."],
        "Eradication": ["Remove root cause."],
        "Recovery": ["Restore normal operations."],
        "Lessons Learned": ["Document findings and improve detection."],
    }


def print_console(incidents):
    print(f"\n=== Incident Response Playbook — {len(incidents)} incident(s) loaded ===")
    for inc in incidents:
        inc_id = inc.get("incident_id", "INC-???")
        sev = inc.get("severity", "UNKNOWN")
        src = inc.get("src_ip", "unknown")
        rules = inc.get("rules", [])
        pb_name, pb = select_playbook(inc)

        print(f"\n--- {inc_id} [{sev}] src_ip={src} ---")
        print(f"Time Window : {fmt_ts(inc.get('first_ts', 0))} -> {fmt_ts(inc.get('last_ts', 0))}")
        print(f"Rules       : {', '.join(rules)}")
        print(f"Playbook    : {pb_name}")

        for phase in PHASES:
            print(f"  [{phase}]")
            for step in pb[phase]:
                print(f"    - {step}")


def generate_markdown_report(incidents, output_path=REPORT_FILE):
    """Write a structured Markdown incident case report."""
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    sev_counts = Counter(str(i.get("severity", "UNKNOWN")).upper() for i in incidents)

    lines = [
        "# Incident Response Case Report",
        "",
        f"- **Generated:** {now_str}",
        f"- **Total Incidents:** {len(incidents)}",
        f"- **Severity Breakdown:** "
        + ", ".join(f"{k}={v}" for k, v in sorted(sev_counts.items())),
        "",
        "---",
        "",
    ]

    for inc in incidents:
        inc_id = inc.get("incident_id", "INC-???")
        sev = inc.get("severity", "UNKNOWN")
        src = inc.get("src_ip", "unknown")
        rules = inc.get("rules", [])
        details = inc.get("details", [])
        pb_name, pb = select_playbook(inc)

        lines.extend([
            f"## {inc_id} — [{sev}] Source IP `{src}`",
            "",
            f"- **Time Window:** {fmt_ts(inc.get('first_ts', 0))} → {fmt_ts(inc.get('last_ts', 0))}",
            f"- **Alert Count:** {inc.get('alert_count', len(rules))}",
            f"- **Correlation Reason:** {inc.get('reason', 'n/a')}",
            f"- **Matched Playbook:** `{pb_name}`",
            "",
            "### Triggered Rules",
        ])

        for r in rules:
            lines.append(f"- `{r}`")

        if details:
            lines.extend(["", "### Evidence / Details"])
            for d in details:
                lines.append(f"- {d}")

        lines.extend(["", "### Response Checklist", ""])
        for phase in PHASES:
            lines.append(f"#### {phase}")
            for step in pb[phase]:
                lines.append(f"- [ ] {step}")
            lines.append("")

        lines.append("---")
        lines.append("")

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    return output_path


def main():
    filepath = input("Incidents file [sample_incidents.jsonl]: ").strip() or "sample_incidents.jsonl"

    try:
        incidents = load_incidents(filepath)
    except FileNotFoundError:
        print(f"Error: file '{filepath}' not found.")
        return

    print_console(incidents)
    report_path = generate_markdown_report(incidents)
    print(f"\nMarkdown case report written to: {report_path}")


if __name__ == "__main__":
    main()

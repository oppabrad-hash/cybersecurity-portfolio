# 37 — Basic SIEM (Alert Correlation & Triage)

A lightweight Python SIEM tool that ingests alerts from multiple security sources (IDS, log analyzer, file integrity checker), normalizes them, correlates alerts per source IP within a time window, and escalates multi-rule activity into prioritized incidents.

## What it does
- Loads JSON Lines alert feeds (`sample_alerts.jsonl`)
- Normalizes fields: timestamp, source, source IP, severity, rule name, and detail
- Displays a dashboard summary:
  - Alerts by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`)
  - Alerts by ingestion source (`ids`, `log_analyzer`, `integrity_checker`)
  - Top source IPs by alert count
- Correlates alerts per `src_ip` within a 60-second rolling window:
  - Escalates to `CRITICAL` when an IP triggers >= 3 distinct rules in the window
  - Escalates to `CRITICAL` when integrity/host alerts combine with >= 2 distinct rules
  - Preserves lower severity for single-rule or isolated bursts
- Sorts incidents by severity and alert count, and prints a chronological timeline for each incident
- Uses only the Python standard library (`json`, `collections`, `datetime`)

## How to run

    python3 siem.py

Press Enter to accept `sample_alerts.jsonl`.

## Example output

    === SIEM Dashboard — 11 alerts ingested ===

    --- Alerts by Severity ---
      CRITICAL: 0
      HIGH    : 6
      MEDIUM  : 4
      LOW     : 1

    --- Alerts by Source ---
      ids               : 7
      log_analyzer      : 2
      integrity_checker : 2

    --- Top Source IPs ---
      203.0.113.99    : 4 alert(s)
      203.0.113.50    : 3 alert(s)
      10.0.0.15       : 3 alert(s)
      198.51.100.22   : 1 alert(s)

    === Correlated Incidents (4) ===

    Incident #1 [CRITICAL] 203.0.113.99 — 4 alerts | 10:00:03 UTC -> 10:00:04 UTC
      Reason : 4 distinct rules correlated
      Rules  : Brute-force suspect, Path traversal attempt, SQL Injection attempt, XSS attempt
      Timeline:
        10:00:03 UTC | HIGH   | ids               | SQL Injection attempt — path=/login?user=admin'%20OR%20'1'='1
        10:00:03 UTC | HIGH   | ids               | XSS attempt — path=/search?q=%3Cscript%3Ealert(1)%3C/script%3E
        10:00:04 UTC | HIGH   | ids               | Path traversal attempt — path=/../../etc/passwd
        10:00:04 UTC | MEDIUM | log_analyzer      | Brute-force suspect — 5 failed 401 responses

    Incident #3 [CRITICAL] 10.0.0.15 — 3 alerts | 10:00:20 UTC -> 10:00:30 UTC
      Reason : 3 distinct rules correlated (incl. integrity/host evidence)
      Rules  : File Added, File Modified, Normal request
      Timeline:
        10:00:20 UTC | HIGH   | integrity_checker | File Modified — config.txt hash changed
        10:00:25 UTC | HIGH   | integrity_checker | File Added — backdoor.txt created
        10:00:30 UTC | LOW    | log_analyzer      | Normal request — GET /contact 200

## Security lessons learned
1. **Alert correlation reduces noise:** Isolated medium alerts (e.g., nmap UA) become a `CRITICAL` incident when combined with port scanning and a blocklisted IP.
2. **Time-window grouping:** Grouping by `src_ip` inside a bounded rolling window isolates multi-stage attacks while avoiding unrelated long-term associations.
3. **Cross-source correlation:** Combining network/IDS alerts with host file-integrity alerts (`integrity_checker`) catches both perimeter and endpoint compromise.
4. **Avoid over-escalation:** Single-rule activity (like a connection flood alone) stays at `MEDIUM`, keeping the triage queue prioritized.
5. **Timeline reconstruction:** Presenting alerts chronologically helps analysts understand attack progression and response order.

## Limitations
- Offline batch ingestion of JSONL files; no live syslog/webhook streaming or persistent database.
- Simple fixed thresholds (`60s` window, `3` distinct rules) rather than adaptive baselining.
- IP-only correlation; does not correlate across usernames, hostnames, or session tokens.
- Timestamps are assumed to be Unix epoch floats in UTC.

## Ethical note
For educational and defensive SOC/SIEM learning only. Process only security logs from systems you own or are authorized to monitor.

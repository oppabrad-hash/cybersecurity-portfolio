# 41 — Security Alerting & Notification Simulator

A Python CLI tool that routes security alerts by severity to simulated notification channels, suppresses duplicate alerts within a cooldown window, and writes an audit outbox in JSON Lines format.

## What it does
- Loads JSONL alert feeds (`sample_alerts.jsonl`)
- Routes alerts by severity:
  - `CRITICAL` / `HIGH` → `PAGE_ONCALL`
  - `MEDIUM` → `CREATE_TICKET`
  - `LOW` → `LOG_ONLY`
- Deduplicates repeated alerts for the same `(src_ip, rule)` within a configurable cooldown window (`60s` default)
- Prints channel summary and dispatched notification list
- Writes dispatched notifications to `notifications_outbox.jsonl` (excluded from Git via `.gitignore`)
- Uses only the Python standard library (`json`, `collections`, `datetime`)

## How to run

    python3 notifier.py

Press Enter to accept `sample_alerts.jsonl`.

## Example output

    === Alert Notification Simulator — 8 alerts processed ===
    Notifications sent : 6
    Suppressed (cooldown 60s): 2

    --- By Channel ---
      PAGE_ONCALL   : 3
      CREATE_TICKET : 2
      LOG_ONLY      : 1

    --- Dispatched Notifications ---
      [PAGE_ONCALL  ] CRITICAL | 10:00:01 UTC | 203.0.113.99 | SQL Injection attempt — path=/login?user=admin' OR '1'='1
      [PAGE_ONCALL  ] HIGH     | 10:00:02 UTC | 203.0.113.99 | XSS attempt — path=/search?q=<script>alert(1)</script>
      [CREATE_TICKET] MEDIUM   | 10:00:20 UTC | 203.0.113.50 | Port Scan detected — probed 8 distinct ports
      [CREATE_TICKET] MEDIUM   | 10:00:25 UTC | 198.51.100.22 | Connection Flood detected — 15 events within 2s
      [PAGE_ONCALL  ] HIGH     | 10:00:30 UTC | 10.0.0.15 | File Modified — config.txt hash changed
      [LOG_ONLY     ] LOW      | 10:00:35 UTC | 10.0.0.15 | Normal request — GET /contact 200

    Audit outbox written to: notifications_outbox.jsonl

## Example audit outbox entry

    {"ts": 1767261601.0, "time_utc": "10:00:01 UTC", "channel": "PAGE_ONCALL", "severity": "CRITICAL", "src_ip": "203.0.113.99", "rule": "SQL Injection attempt", "detail": "path=/login?user=admin' OR '1'='1"}

## Security lessons learned
1. **Severity-based routing reduces noise:** Critical and high alerts should page on-call immediately, while medium/low alerts go to tickets or logs.
2. **Cooldown suppression fights alert fatigue:** Repeated identical rules from one IP inside 60 seconds are collapsed so responders aren't flooded.
3. **Deduplication keys matter:** Keying by `(src_ip, rule)` suppresses repeated hits without hiding a different attack rule from the same IP.
4. **Audit outbox:** Every dispatched notification is persisted as JSONL for later correlation, compliance, or replay.
5. **Safe simulation:** In production, channels integrate with email, Slack, PagerDuty, or SIEM webhooks with authentication and retry backoff.

## Limitations
- Simulated notification channels only (console + local JSONL); does not send real emails, webhooks, or SMS.
- Fixed cooldown window (`60s`) and simple `(src_ip, rule)` suppression key.
- No retry/backoff, escalation policies, or acknowledgment workflow.
- Assumes alerts arrive in chronological order.

## Ethical note
For educational and defensive SOC alerting practice only. Use only with alert data from systems you own or are authorized to monitor.

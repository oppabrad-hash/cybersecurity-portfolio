# 22 — Basic IDS (Intrusion Detection System)

A Python CLI IDS that analyzes JSONL security events using signature rules and sliding-window behavioral detection (port scans and connection floods), with alert deduplication.

## What it does
- Reads security events in JSON Lines (`sample_events.jsonl`)
- **Signature rules:**
  - SQL Injection (`OR '1'='1'`, `UNION SELECT`, SQL comments, `sleep()`)
  - XSS (`<script>`, `onerror=`, `javascript:`, `alert()`)
  - Path traversal (`../`, `%2e%2e%2f`, `/etc/passwd`)
  - Suspicious tool User-Agents (`sqlmap`, `nikto`, `nmap`, `masscan`, `gobuster`, `dirbuster`)
  - Blocklisted source IPs
- **Behavioral sliding-window rules:**
  - **Port Scan:** same `src_ip` targeting >= 8 distinct destination ports within 5 seconds
  - **Connection Flood:** same `src_ip` generating >= 15 events within 2 seconds
- **Alert suppression:** collapses repeated signature hits per `(src_ip, severity, rule)` into a single alert with occurrence count, and fires behavioral alerts once per source IP burst
- Outputs severity summary (`HIGH`, `MEDIUM`, `LOW`) and structured alert lines
- Uses only the Python standard library (`json`, `re`, `collections`, `urllib.parse`)

## How to run

    python3 ids.py

Press Enter to accept `sample_events.jsonl`.

## Example output

    === Basic IDS — 31 events analyzed ===
    Alerts: 8 total (HIGH=4, MEDIUM=4, LOW=0)

    [HIGH  ] Port Scan detected           | 203.0.113.50 probed 8 distinct ports within 5s
    [MEDIUM] Connection Flood detected    | 198.51.100.22 sent 15 events within 2s
    [MEDIUM] Blocklisted source IP        | 203.0.113.50  (9 occurrences)
    [MEDIUM] Suspicious tool User-Agent   | 203.0.113.50 ua=nmap/7.94 (9 occurrences)
    [HIGH  ] SQL Injection attempt        | 203.0.113.99 path=/login?user=admin'%20OR%20'1'='1
    [MEDIUM] Suspicious tool User-Agent   | 203.0.113.99 ua=sqlmap/1.7
    [HIGH  ] XSS attempt                  | 203.0.113.99 path=/search?q=%3Cscript%3Ealert(1)%3C/script%3E
    [HIGH  ] Path traversal attempt       | 203.0.113.99 path=/../../etc/passwd

## Security lessons learned
1. **Signature vs behavioral detection:** Signature rules catch known payloads (SQLi, XSS), while sliding-window rules catch attacker behavior (port scans, floods) even when payloads look clean.
2. **URL decoding before inspection:** `unquote()` turns `%3Cscript%3E` into `<script>` so encoded payloads do not evade detection.
3. **Time-window state:** Using `deque` windows with timestamp pruning (`ts - oldest > window`) avoids alerting on slow, benign traffic spread over hours.
4. **Alert suppression / deduplication:** A single scan produces dozens of events; aggregating repeated hits prevents alert fatigue in real SOC environments.
5. **Per-IP state isolation:** Behavioral windows are tracked independently per source IP so unrelated users do not combine into false positives.
6. **Severity prioritization:** Separating `HIGH` (active exploitation) from `MEDIUM` (recon/scanners) helps analysts triage alerts first.

## Limitations
- Single-pass offline analysis of JSONL files; no live packet/network capture integration.
- Fixed thresholds and static blocklists; production IDS uses baseline learning and threat-intel feeds.
- Does not correlate across multiple source IPs (e.g., distributed brute-force).
- Stateful windows assume roughly ordered timestamps in the input stream.

## Ethical note
For educational and defensive monitoring purposes only. Analyze only event logs from systems you own or are authorized to monitor.

# 15 — Log Analyzer Tool

A Python CLI tool that parses Combined Log Format (CLF) web access logs, computes summary statistics, and detects common attack and scanning indicators.

## What it does
- Parses standard Combined Log Format lines (IP, timestamp, method, path, status, size, referrer, User-Agent)
- Computes summary statistics:
  - Total / parsed / malformed lines
  - Unique source IPs
  - HTTP status code distribution
  - Top source IPs and requested paths
- Decodes percent-encoded URLs (`urllib.parse.unquote`) before pattern inspection
- Detects security findings:
  - **Brute-force bursts:** >= 5 `401` responses from the same IP
  - **SQL Injection patterns:** tautologies (`OR '1'='1'`), `UNION SELECT`, SQL comments, `sleep()`, `sqlmap` payloads
  - **XSS patterns:** `<script`, `%3cscript`, `onerror=`, `javascript:`, `alert(`
  - **Path traversal:** `../`, `..%2f`, `/etc/passwd`, `/etc/shadow`
  - **Sensitive path probes:** `/.env`, `/admin`, `/wp-login.php`, `/config`, `/backup`
  - **Suspicious User-Agents:** `sqlmap`, `nikto`, `nmap`, `curl`, `python-requests`, `wget`
- Uses only the Python standard library (`re`, `collections`, `urllib.parse`)

## How to run

    python3 log_analyzer.py

Press Enter at the prompt to use the included `sample_access.log`.

## Example output

    === Log Summary: sample_access.log ===
    Total lines     : 15
    Parsed records  : 15
    Malformed lines : 0
    Unique IPs      : 3

    --- Status Codes ---
      200: 5
      401: 5
      403: 2
      404: 2
      500: 1

    --- Top Source IPs ---
      203.0.113.50: 7 request(s)
      10.0.0.15: 4 request(s)
      198.51.100.22: 4 request(s)

    --- Security Findings ---
      [!] Brute-force suspect: 203.0.113.50 (5 failed 401 responses)
      [!] 203.0.113.50 | Suspicious User-Agent (python-requests/2.31) | path=/login | status=401
      [!] 203.0.113.50 | SQL Injection pattern | path=/login?user=admin'%20OR%20'1'='1 | status=500
      [!] 203.0.113.50 | Suspicious User-Agent (sqlmap/1.7) | path=/login?user=admin'%20OR%20'1'='1 | status=500
      [!] 203.0.113.50 | XSS pattern | path=/search?q=%3Cscript%3Ealert(1)%3C/script%3E | status=200
      [!] 198.51.100.22 | Path Traversal attempt | path=/../../etc/passwd | status=403
      [!] 198.51.100.22 | Sensitive path probe (/.env) | path=/.env | status=404
      [!] 198.51.100.22 | Sensitive path probe (/admin) | path=/admin | status=403
      [!] 198.51.100.22 | Sensitive path probe (/wp-login.php) | path=/wp-login.php | status=404

## Security lessons learned
1. **URL-decode before matching:** Attackers encode payloads (`%3Cscript%3E`, `%27`) to bypass naive filters; decoding reveals the real input.
2. **Brute-force detection needs thresholds:** Counting `401` responses per IP in a time window distinguishes normal user typos from credential stuffing.
3. **Correlate multiple signals:** The same IP (`203.0.113.50`) showed 5 failed logins, a `sqlmap` User-Agent, SQLi, and XSS — correlating signals raises confidence.
4. **Sensitive file probing:** Requests to `/.env`, `/wp-login.php`, and `/admin` yielding `403`/`404` reveal automated vulnerability scanning.
5. **User-Agent is spoofable:** UA strings are easy to forge, so treat them as weak indicators, not proof.
6. **Log parsing defense:** Malformed lines must be counted and skipped safely so crafted log entries cannot crash the parser.

## Limitations
- No time-window grouping for brute-force counts yet (counts across entire file).
- Regex rules are heuristic and can generate false positives/negatives.
- Supports Common/Combined Log Format only (not JSON or syslog natively).
- In-memory processing; very large logs should stream or use indexing/SIEM tooling.

## Ethical note
For educational and defensive log analysis only. Only analyze logs from systems you own or have authorization to monitor.

# 42 — Incident Response Playbook & Case Report Generator

A Python CLI tool that ingests correlated security incidents, maps them to NIST SP 800-61-style response playbooks, prints console triage steps, and generates a structured Markdown incident case report.

## What it does
- Loads correlated incidents from JSON Lines (`sample_incidents.jsonl`)
- Matches each incident to a response playbook based on triggered rules:
  - **Web Attack:** SQLi, XSS, path traversal, brute-force
  - **Recon / DoS:** port scan, connection flood, blocklisted IP, suspicious tool User-Agent
  - **Host / File Integrity:** file modified/added/deleted
- Prints per-incident triage steps across five IR phases:
  - `Identification`, `Containment`, `Eradication`, `Recovery`, `Lessons Learned`
- Generates `case_report.md` with:
  - Summary metadata (generation timestamp, total incidents, severity breakdown)
  - Incident timelines, triggered rules, and evidence details
  - Interactive Markdown checklists (`- [ ]`) for each IR phase
- Uses only the Python standard library (`json`, `collections`, `datetime`)

## How to run

    python3 playbook.py

Press Enter to accept `sample_incidents.jsonl`.

## Example output (console)

    === Incident Response Playbook — 4 incident(s) loaded ===

    --- INC-001 [CRITICAL] src_ip=203.0.113.99 ---
    Time Window : 2026-01-01 10:00:03 UTC -> 2026-01-01 10:00:04 UTC
    Rules       : SQL Injection attempt, XSS attempt, Path traversal attempt, Brute-force suspect
    Playbook    : Web Attack
      [Identification]
        - Confirm attack payloads in web access logs (URL-decoded).
        - Correlate source IP across WAF, IDS, and auth failure logs.
      [Containment]
        - Block offending source IP at firewall/WAF.
        ...

    Markdown case report written to: case_report.md

## Example generated report (`case_report.md`)

    # Incident Response Case Report

    - **Generated:** 2027-01-01 12:19:22 UTC
    - **Total Incidents:** 4
    - **Severity Breakdown:** CRITICAL=3, MEDIUM=1

    ## INC-001 — [CRITICAL] Source IP `203.0.113.99`

    - **Time Window:** 2026-01-01 10:00:03 UTC → 2026-01-01 10:00:04 UTC
    - **Alert Count:** 4
    - **Correlation Reason:** 4 distinct rules correlated
    - **Matched Playbook:** `Web Attack`

    ### Triggered Rules
    - `SQL Injection attempt`
    - `XSS attempt`
    - `Path traversal attempt`
    - `Brute-force suspect`

    ### Response Checklist

    #### Identification
    - [ ] Confirm attack payloads in web access logs (URL-decoded).
    - [ ] Correlate source IP across WAF, IDS, and auth failure logs.

## Security lessons learned
1. **Standardized IR phases:** Structuring response around NIST SP 800-61 phases ensures containment happens before eradication and recovery.
2. **Playbook-driven triage:** Matching correlated rules (e.g., SQLi + brute force) to a Web Attack playbook gives responders immediate, actionable steps.
3. **Evidence preservation:** Capturing timelines, rules, and decoded payloads in `case_report.md` supports post-incident review and auditability.
4. **Checklist discipline:** Explicit `- [ ]` tasks prevent skipped containment steps like session invalidation or credential rotation.
5. **Host vs perimeter distinction:** File-integrity incidents trigger host isolation and re-baselining rather than only firewall blocking.

## Limitations
- Keyword-based playbook matching; real IR platforms use explicit severity/rule tags and SOAR automation.
- Playbooks are static text templates; no ticketing system integration or live status tracking.
- Generated `case_report.md` is excluded from Git via `.gitignore` so local incident data is not accidentally published.

## Ethical note
For educational and defensive incident-response practice only. Use only with incident data from systems you own or are authorized to investigate.

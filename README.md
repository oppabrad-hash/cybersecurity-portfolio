<div align="center">

# 🛡️ Cybersecurity Portfolio

**Bradley Ongori** · [`@oppabrad-hash`](https://github.com/oppabrad-hash)

Hands-on security projects built from cryptography fundamentals to network reconnaissance, web security, and defensive tooling.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python](https://img.shields.io/badge/Python-3.x-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Status](https://img.shields.io/badge/Status-Active-success.svg)](#projects)
[![Focus](https://img.shields.io/badge/Focus-Cybersecurity%20%7C%20Defensive%20Ops-black)](#projects)

</div>

---

## About This Repository

This repository serves two purposes:

1. **Personal Cybersecurity Portfolio** — practical Python tools demonstrating cryptography, password storage, network reconnaissance, web security, and defensive monitoring.
2. **Beginner-Friendly Learning Resource** — standalone projects with documentation covering usage, security lessons, limitations, and ethical guidelines.

Each project folder contains its own `README.md` with setup instructions, example output, and security concepts.

---

## Projects

### Phase 1 — Basics (Cryptography & Authentication)

| # | Project | Concepts Demonstrated | Status | Code |
|:--|:--------|:----------------------|:------:|:----:|
| **01** | [Password Strength Checker](./01-password-strength-checker/) | Entropy heuristics, common-password blocklist, `getpass` | Complete | [View](./01-password-strength-checker/password_checker.py) |
| **03** | [Caesar Cipher Tool](./03-caesar-cipher-tool/) | Classical substitution, brute force, small keyspace | Complete | [View](./03-caesar-cipher-tool/caesar_cipher.py) |
| **04** | [File Encryption Tool](./04-file-encryption-tool/) | PBKDF2-HMAC-SHA256 KDF, Fernet authenticated encryption, `venv` | Complete | [View](./04-file-encryption-tool/file_encryptor.py) |
| **07** | [Login System with Hashing](./07-login-system-with-hashing/) | Per-user salting, 100k-iteration PBKDF2, constant-time comparison | Complete | [View](./07-login-system-with-hashing/login_system.py) |
| **10** | [Hash Generator Tool](./10-hash-generator-tool/) | SHA-256 / MD5 / SHA-1 comparison, avalanche effect, chunked file hashing | Complete | [View](./10-hash-generator-tool/hash_generator.py) |

### Phase 2 — Networking (Reconnaissance & Protocols)

| # | Project | Concepts Demonstrated | Status | Code |
|:--|:--------|:----------------------|:------:|:----:|
| **05** | [Simple Port Scanner](./05-simple-port-scanner/) | TCP connect scan, socket timeouts, `ThreadPoolExecutor` concurrency | Complete | [View](./05-simple-port-scanner/port_scanner.py) |
| **08** | [IP Info Finder](./08-ip-info-finder/) | IPv4/IPv6 classification, forward DNS, reverse PTR lookups | Complete | [View](./08-ip-info-finder/ip_info_finder.py) |
| **09** | [Network Packet Sniffer](./09-network-packet-sniffer/) | Raw `AF_PACKET` sockets, Ethernet/IPv4/TCP/UDP header parsing | Complete | [View](./09-network-packet-sniffer/packet_sniffer.py) |
| **16** | [Firewall Rule Simulator](./16-firewall-rule-simulator/) | First-match evaluation, default-deny, shadowed-rule auditing | Complete | [View](./16-firewall-rule-simulator/firewall_simulator.py) |
| **21** | [Network Scanner Tool](./21-network-scanner-tool/) | CIDR expansion, TCP host discovery, safety caps, concurrency | Complete | [View](./21-network-scanner-tool/network_scanner.py) |
| **28** | [DNS Lookup Tool](./28-dns-lookup-tool/) | A / AAAA / MX / TXT / NS / CNAME / SOA queries (`dnspython`) | Complete | [View](./28-dns-lookup-tool/dns_lookup.py) |

### Phase 3 — Web Security (OWASP Basics)

| # | Project | Concepts Demonstrated | Status | Code |
|:--|:--------|:----------------------|:------:|:----:|
| **06** | [URL Phishing Detector](./06-url-phishing-detector/) | Offline URL heuristics, `@` trick, punycode, suspicious TLDs/keywords | Complete | [View](./06-url-phishing-detector/phishing_detector.py) |
| **11** | [Secure File Upload System](./11-secure-file-upload/) | Extension allowlist, `secure_filename`, random names, size cap, path containment | Complete | [View](./11-secure-file-upload/app.py) |
| **12** | [SQL Injection Demo App](./12-sql-injection-demo/) | Vulnerable f-string SQL vs parameterized queries (Flask + SQLite) | Complete | [View](./12-sql-injection-demo/app.py) |
| **13** | [XSS Attack Demo](./13-xss-attack-demo/) | Raw HTML injection vs `html.escape` output encoding + CSP header | Complete | [View](./13-xss-attack-demo/app.py) |
| **18** | [URL Scanner Tool](./18-url-scanner-tool/) | URL component breakdown, percent-encoding, redirect chain, security headers | Complete | [View](./18-url-scanner-tool/url_scanner.py) |
| **26** | [Session Hijacking Demo](./26-session-hijacking-demo/) | Predictable vs random session IDs, `HttpOnly`/`SameSite`, expiry, rotation, logout | Complete | [View](./26-session-hijacking-demo/app.py) |

### Phase 4 — Detection & Monitoring

| # | Project | Concepts Demonstrated | Status | Code |
|:--|:--------|:----------------------|:------:|:----:|
| **15** | [Log Analyzer Tool](./15-log-analyzer-tool/) | CLF log parsing, URL decoding, brute-force, SQLi/XSS/traversal detection | Complete | [View](./15-log-analyzer-tool/log_analyzer.py) |
| **19** | [File Integrity Checker](./19-file-integrity-checker/) | SHA-256 baselines, modified/added/deleted detection, chunked hashing | Complete | [View](./19-file-integrity-checker/integrity_checker.py) |
| **22** | [Basic IDS](./22-basic-ids/) | Signature rules, sliding-window port scan & flood detection, alert deduplication | Complete | [View](./22-basic-ids/ids.py) |
| **37** | [Basic SIEM](./37-basic-siem/) | Multi-source alert ingestion, time-window correlation, incident escalation & timeline | Complete | [View](./37-basic-siem/siem.py) |
| **41** | [Alert Notification Simulator](./41-alert-notification-simulator/) | Severity routing, cooldown suppression, JSONL audit outbox | Complete | [View](./41-alert-notification-simulator/notifier.py) |
| **42** | [Incident Response Playbook](./42-incident-response-playbook/) | Playbook mapping, NIST-style phases, Markdown case report generator | Complete | [View](./42-incident-response-playbook/playbook.py) |

---

## Project Roadmap

| Phase | Focus | Status |
|:------|:------|:-------|
| **Phase 1** | Basics: Hashing, Encryption, Password Storage | Complete |
| **Phase 2** | Networking: Ports, IP/DNS, Scanning, Packets, Firewalls | Complete |
| **Phase 3** | Web Security: OWASP Top 10 (Offense & Defense) | Complete |
| **Phase 4** | Detection: Logs, File Integrity, IDS/SIEM, IR Playbooks | Complete |
| **Phase 5** | Advanced: Combined Tools & Simulations | Planned |

---

<details>
<summary><strong>For Learners — How to use this repository</strong></summary>

<br>

If you are learning cybersecurity and want hands-on practice:

1. Clone the repository:

       git clone git@github.com:oppabrad-hash/cybersecurity-portfolio.git

2. Pick a project from the tables above and open its folder.
3. Read that project's `README.md` first.
4. Run the tool locally and inspect the code.
5. Rebuild it from scratch in your own repository and write your own README documenting what you learned.

</details>

<details>
<summary><strong>Security, Ethics & Disclaimer</strong></summary>

<br>

- All tools are for **educational purposes and authorized testing only**.
- Only run network scanners, packet sniffers, reconnaissance tools, or vulnerable web demos against `localhost` (`127.0.0.1`) or systems you own or have explicit written permission to test.
- Do not commit credentials, private keys, or sensitive test data. Local secret stores, databases, baselines, outboxes, case reports, and virtual environments (`.venv/`, `users.json`, `users.db`, `uploads/`, `baseline.json`, `notifications_outbox.jsonl`, `case_report.md`, `*.enc`) are excluded via `.gitignore`.

</details>

---

<div align="center">

**License:** [MIT](./LICENSE) · Copyright (c) 2026 Bradley Ongori

</div>

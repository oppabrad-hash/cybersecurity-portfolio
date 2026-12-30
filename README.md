<div align="center">

# 🛡️ Cybersecurity Portfolio

**Bradley Ongori** · [`@oppabrad-hash`](https://github.com/oppabrad-hash)

Hands-on security projects built from cryptography fundamentals to network reconnaissance and defensive tooling.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python](https://img.shields.io/badge/Python-3.x-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Status](https://img.shields.io/badge/Status-Active-success.svg)](#projects)
[![Focus](https://img.shields.io/badge/Focus-Cybersecurity%20%7C%20Defensive%20Ops-black)](#projects)

</div>

---

## 🎯 About This Repository

This repository is both:

1. **My personal cybersecurity portfolio** — practical tools demonstrating authentication, cryptography, networking, and defensive concepts.
2. **A beginner-friendly learning path** — each project contains its own `README.md` explaining what it does, how to run it, example output, security lessons learned, limitations, and ethical notes.

---

## 🚀 Projects

### Phase 1 — Basics (Cryptography & Authentication)

| # | Project | Focus | Status |
|:--|:--------|:------|:------:|
| **01** | [Password Strength Checker](./01-password-strength-checker/) | Entropy, common-password blocking, `getpass` | ✅ |
| **03** | [Caesar Cipher Tool](./03-caesar-cipher-tool/) | Classical crypto, brute force, tiny keyspace | ✅ |
| **04** | [File Encryption Tool](./04-file-encryption-tool/) | PBKDF2 KDF, Fernet authenticated encryption, `venv` | ✅ |
| **07** | [Login System with Hashing](./07-login-system-with-hashing/) | Salted PBKDF2, constant-time compare, JSON store | ✅ |
| **10** | [Hash Generator Tool](./10-hash-generator-tool/) | SHA-256, MD5/SHA-1 comparison, avalanche effect | ✅ |

### Phase 2 — Networking (Reconnaissance & Protocols)

| # | Project | Focus | Status |
|:--|:--------|:------|:------:|
| **05** | [Simple Port Scanner](./05-simple-port-scanner/) | TCP connect scan, thread concurrency, timeouts | ✅ |
| **08** | [IP Info Finder](./08-ip-info-finder/) | IPv4/IPv6 classification, forward & reverse DNS | ✅ |
| **28** | DNS Lookup Tool | A/AAAA/MX/TXT/NS record queries (`dnspython`) | 🔄 Next |

### Phase 3 — Web Security (OWASP Basics)
*Planned: SQL Injection demo, XSS demo, URL/Phishing detection, file upload validation.*

### Phase 4 — Detection & Monitoring
*Planned: Log analyzer, file integrity checker, IDS/SIEM concepts.*

### Phase 5 — Advanced
*Planned: Combined security tooling and lab simulations.*

---

<details>
<summary><strong>📚 For Learners — How to use this repo</strong></summary>

<br>

If you are learning cybersecurity and want practical projects:

1. Clone the repository:

       git clone git@github.com:oppabrad-hash/cybersecurity-portfolio.git

2. Pick a project from the tables above and open its folder.
3. Read that project's `README.md` first.
4. Run the tool locally and study the code.
5. Rebuild it from scratch in your own repo, then write your own README explaining what you learned.

### Recommended learning order
- **Basics:** hashing, encryption, password storage (`01`, `03`, `04`, `07`, `10`)
- **Networking:** ports, IP addresses, DNS (`05`, `08`, `28`)
- **Web:** OWASP fundamentals
- **Detection:** logs, integrity, SIEM/IDS
- **Advanced:** combine tools into larger simulations

</details>

<details>
<summary><strong>⚠️ Ethics & Safety Disclaimer</strong></summary>

<br>

- All tools are for **educational purposes and authorized testing only**.
- Only run network scanners or recon tools against **localhost (`127.0.0.1`)** or systems you own or have explicit written permission to test.
- Never use these tools against third-party systems without authorization.
- Do not commit real credentials or `.env` secrets (credential stores are ignored via `.gitignore`).

</details>

---

<div align="center">

**License:** [MIT](./LICENSE) © 2026 Bradley Ongori

</div>

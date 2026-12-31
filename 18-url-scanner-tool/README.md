# 18 — URL Scanner Tool

A Python CLI tool that performs offline URL structure breakdown and active redirect-chain / HTTP security header inspection.

## What it does
- **Mode 1 — Offline URL structure breakdown (no network requests):**
  - Parses scheme, explicit vs implicit scheme, userinfo (`user:pass@host`), hostname, TLD (or `(IP address)` for raw IPs), port, and path segments
  - Decodes and displays query parameters (`parse_qs`)
  - Detects percent-encoded tokens (`%2F`, `%3F`, `%3D`, etc.) and shows a decoded URL preview
  - Extracts URL fragments (`#...`)
- **Mode 2 — Active redirect & header scan:**
  - Follows HTTP redirects manually (up to 5 hops) to display the full redirect chain
  - Checks presence of key security headers:
    - `Content-Security-Policy`
    - `Strict-Transport-Security`
    - `X-Content-Type-Options`
    - `X-Frame-Options`
    - `Referrer-Policy`
    - `Permissions-Policy`
  - Reports the `Server` response header

## Requirements
- Python 3 standard library only (`urllib.parse`, `urllib.request`, `ipaddress`, `re`) — no external packages or `venv` needed.

## How to run

    python3 url_scanner.py

## Example output: Mode 1 (Offline structure breakdown)

    Choose (1/2/3): 1
    Enter URL to inspect: http://admin:secret@127.0.0.1:8080/login?next=%2Fdashboard%3Fid%3D1

    --- URL Structure ---
    Original URL        : http://admin:secret@127.0.0.1:8080/login?next=%2Fdashboard%3Fid%3D1
    Scheme              : http (explicit: True)
    Userinfo (user@host): admin:secret
    Hostname            : 127.0.0.1
    TLD                 : (IP address)
    Port                : 8080 (non-default: True)
    Path                : /login
    Path segments       : 1 -> ['login']
    Fragment (#)        : (none)
    Query parameters    : 1
      - next = ['/dashboard?id=1']
    Percent-encoded     : 3 token(s) -> ['%2F', '%3F', '%3D']
    Decoded preview     : http://admin:secret@127.0.0.1:8080/login?next=/dashboard?id=1

## Example output: Mode 2 (Active redirect & security headers)

    Choose (1/2/3): 2
    Enter URL for active scan: http://127.0.0.1:8081/old

    --- Active Scan: Redirect Chain ---
      [1] 302 http://127.0.0.1:8081/old -> /new
      [2] 200 http://127.0.0.1:8081/new

    Final Status : 200

    --- Security Headers ---
    Present:
      [+] X-Content-Type-Options: nosniff
      [+] X-Frame-Options: DENY
    Missing:
      [-] Content-Security-Policy
      [-] Strict-Transport-Security
      [-] Referrer-Policy
      [-] Permissions-Policy

    Server Header: BaseHTTP/0.6 Python/3.14.4

## Security lessons learned
1. **Userinfo in URLs (`user:pass@host`):** Browsers treat text before `@` as credentials, which attackers use to disguise the real destination host.
2. **Percent-encoding & double-decoding:** Encoded tokens (`%2F`, `%3F`, `%3D`) can hide path traversal (`..%2F`) or injected query params. Always decode and inspect carefully.
3. **Redirect chains:** Open redirects and multi-hop chains can bypass naive allowlists; manual hop-by-hop tracing exposes each destination.
4. **Security headers provide defense in depth:** Missing `Content-Security-Policy`, `Strict-Transport-Security` (HSTS), `X-Frame-Options`, and `X-Content-Type-Options` leaves users exposed to XSS, MITM downgrade, clickjacking, and MIME sniffing.
5. **Information disclosure via `Server` header:** Banner information helps attackers fingerprint server software and versions.
6. **Bounded active probing:** Enforcing `MAX_REDIRECTS` and a socket timeout prevents infinite redirect loops and hangs during scanning.

## Limitations
- Active scan performs GET requests only; does not inspect POST endpoints or TLS certificate details.
- Follows up to 5 redirects; does not detect JavaScript/meta-refresh redirects.
- Active mode with `user:pass@host` URLs is not supported by `urllib`; use Mode 1 for structural analysis of such URLs.
- Does not check HSTS preload status or parse CSP directives in depth.

## Ethical note
For educational use only. In Mode 2, only scan `127.0.0.1` or targets you own or have explicit written permission to test.

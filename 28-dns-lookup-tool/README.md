# 28 — DNS Lookup Tool

A Python command-line tool that queries DNS records (`A`, `AAAA`, `MX`, `TXT`, `NS`, `CNAME`, `SOA`) for a domain using `dnspython`.

## What it does
- Queries one specific record type or all supported types at once
- Supports `A`, `AAAA`, `MX`, `TXT`, `NS`, `CNAME`, and `SOA` records
- Handles missing records (`NoAnswer`), non-existent domains (`NXDOMAIN`), timeouts, and nameserver errors gracefully
- Useful for reconnaissance, mail/SPF inspection, and verifying domain infrastructure

## Setup

This project uses `dnspython` inside a local virtual environment:

    python3 -m venv .venv
    source .venv/bin/activate
    pip install dnspython

## How to run

    python3 dns_lookup.py

## Example output (`github.com`, `TXT`)

    Enter a domain to inspect (e.g. github.com): github.com

    Record types: A, AAAA, MX, TXT, NS, CNAME, SOA
    Choose record type (or 'all'): txt

    DNS Lookup for: github.com
    ----------------------------------------

    [TXT]
      - "v=spf1 ip4:192.30.252.0/22 ... ~all"
      - "MS=ms44452932"
      ...

## Example output (`google.com`, `all`)

    [A]
      - 142.251.47.238

    [AAAA]
      (no records found)

    [MX]
      - 10 smtp.google.com.

    [TXT]
      - "v=spf1 include:_spf.google.com ~all"
      ...

    [NS]
      - ns1.google.com.
      - ns2.google.com.
      - ns3.google.com.
      - ns4.google.com.

## Example output (invalid domain)

    Enter a domain to inspect (e.g. github.com): nonexistent-domain-xyz-999.com
    Error: domain 'nonexistent-domain-xyz-999.com' does not exist (NXDOMAIN).

## Security lessons learned
1. **Reconnaissance surface:** `TXT` records often reveal SPF policies, mail providers, and third-party service verifications (Google, Apple, Stripe, Atlassian, etc.).
2. **Mail infrastructure:** `MX` records expose mail gateways and providers; `NS` records reveal DNS hosting (e.g., Route 53, NS1, Google Cloud DNS).
3. **SPF and email security:** `v=spf1` TXT records define which IPs may send mail for a domain. Weak or missing SPF (along with DMARC/DKIM) makes spoofing easier.
4. **Authoritative vs recursive resolvers:** Queries go through the system's configured recursive resolver, which may cache results or return `NoAnswer` for certain types such as `SOA`.
5. **Graceful error handling:** Distinguishing `NXDOMAIN`, `NoAnswer`, `NoNameservers`, and `Timeout` prevents crashes and makes recon output readable.

## Limitations
- Uses the system's default DNS resolver; no option to specify a custom resolver (e.g., `8.8.8.8`) yet.
- Does not query `DMARC` (`_dmarc.<domain>` TXT) or `DKIM` selectors automatically.
- Does not perform zone transfers (`AXFR`) or DNSSEC validation inspection.
- No JSON/CSV export.

## Ethical note
For educational use only. Only query domains you own or have permission to inspect.

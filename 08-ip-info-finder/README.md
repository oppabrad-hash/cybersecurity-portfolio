# 08 — IP Info Finder

A Python command-line tool that validates/classifies IP addresses and performs forward and reverse DNS lookups.

## What it does
- Accepts either an IP address (IPv4/IPv6) or a hostname
- Validates and classifies IPs using Python's `ipaddress` module:
  - IPv4 vs IPv6
  - Private (RFC 1918) vs Global/Public
  - Loopback, Link-local, Multicast, Reserved
- Performs forward DNS resolution for hostnames (`socket.getaddrinfo`)
- Performs reverse DNS (PTR) lookups for IP addresses (`socket.gethostbyaddr`)
- Handles invalid IPs, unresolvable hostnames, and missing PTR records without crashing

## How to run

    python3 ip_info_finder.py

## Example output: public IP

    Enter an IP address or hostname: 8.8.8.8

    IP Analysis:
      Address       : 8.8.8.8
      IP Version    : IPv4
      Private       : False
      Global/Public : True
      Loopback      : False
      Link-local    : False
      Multicast     : False
      Reserved      : False
      Reverse DNS   : no PTR record found

## Example output: hostname resolution

    Enter an IP address or hostname: github.com

    Resolving hostname: github.com
    Resolved addresses:
      - 20.87.245.0

    IP Analysis:
      Address       : 20.87.245.0
      IP Version    : IPv4
      Private       : False
      Global/Public : True
      Loopback      : False
      Link-local    : False
      Multicast     : False
      Reserved      : False
      Reverse DNS   : no PTR record found

## Example output: invalid host

    Enter an IP address or hostname: this-host-does-not-exist-12345.invalid
    Error: could not resolve hostname 'this-host-does-not-exist-12345.invalid'.

## Security lessons learned
1. **Address classification matters:** Distinguishing private, loopback, link-local, multicast, and public IPs is essential for firewall rules, SSRF protection, and log analysis.
2. **Forward vs reverse DNS:** Forward DNS maps names → IPs (`A`/`AAAA`), while reverse DNS maps IPs → names (`PTR`). Not every IP has a PTR record.
3. **Never trust DNS blindly:** An attacker can control PTR records or use hostnames to impersonate trusted services; always validate resolved IPs.
4. **Input validation:** Parsing with `ipaddress.ip_address()` avoids naive string/regex bugs and handles IPv6 correctly.
5. **Graceful failure:** Reconnaissance tools should handle timeouts, missing records, and NXDOMAIN cleanly.

## Limitations
- Does not query external GeoIP/ASN/WHOIS databases (offline and standard-library only).
- Shows only the first resolved IP's classification when given a multi-record hostname.
- Reverse lookup depends on the network's DNS resolver; missing PTR records are common.
- No caching or bulk input from a file.

## Ethical note
For educational use only. Only resolve or inspect hosts you own or have permission to query.

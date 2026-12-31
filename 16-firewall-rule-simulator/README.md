# 16 — Firewall Rule Simulator

A Python command-line tool that simulates first-match firewall rule evaluation and audits a ruleset for shadowed (unreachable) rules.

## What it does
- Loads an ordered firewall ruleset from `rules.json` (with a default-deny policy)
- Evaluates simulated packets based on:
  - Action (`ALLOW` / `DENY`)
  - Source IP or CIDR (`any` supported)
  - Destination IP or CIDR (`any` supported)
  - Protocol (`TCP`, `UDP`, `ICMP`, or `any`)
  - Destination port (single port, list of ports, or `any`)
- Implements **first-match evaluation**: the first matching rule determines the decision
- Applies **default policy (`DENY`)** when no rule matches
- Audits the ruleset to detect **shadowed rules** — later rules completely covered by an earlier rule that can never trigger
- Lists the loaded ruleset with indices for easy review

## How to run

    python3 firewall_simulator.py

## Example output: packet evaluation

    Choose (1/2/3/4): 1
    Source IP: 192.168.1.10
    Destination IP: 10.0.0.5
    Protocol (TCP/UDP/ICMP): TCP
    Destination port: 23

    --- Decision ---
    Action: DENY
    Reason: Matched Rule #4: Block Telnet everywhere

## Example output: shadowed rule audit

    Choose (1/2/3/4): 2

    --- Audit Results ---
      [!] Rule #6 ('Redundant block LAN telnet') is SHADOWED by Rule #4 ('Block Telnet everywhere') and will never match.

## Example output: listing rules

    Choose (1/2/3/4): 3

    Default policy: DENY
      #1: ALLOW | src=127.0.0.0/8 dst=127.0.0.0/8 | proto=any port=any | Allow loopback traffic
      #2: ALLOW | src=192.168.1.0/24 dst=any | proto=TCP port=22 | Allow LAN SSH
      #3: ALLOW | src=any dst=10.0.0.5 | proto=TCP port=[80, 443] | Allow web HTTP/HTTPS
      #4: DENY  | src=any dst=any | proto=TCP port=23 | Block Telnet everywhere
      #5: DENY  | src=0.0.0.0/0 dst=any | proto=ICMP port=any | Block ICMP from public internet
      #6: DENY  | src=192.168.1.0/24 dst=any | proto=TCP port=23 | Redundant block LAN telnet

## Security & firewall lessons learned
1. **First-match ordering:** Firewall rules are evaluated top-down; placing a broad rule above a specific rule hides the specific rule.
2. **Default-deny posture:** If no rule matches, deny traffic by default. This is a core security baseline.
3. **Shadowing / unreachable rules:** An audit must catch rules that can never match because an earlier rule is a superset. Shadowed rules create a false sense of security and maintenance confusion.
4. **CIDR containment:** Checking whether rule A covers rule B requires verifying protocol supersets, IP CIDR supernet relationships, and port set inclusion (`supernet_of`, `issubset`).
5. **Least privilege:** Only allow required traffic (e.g., SSH from LAN, HTTP/HTTPS to a specific host) and explicitly deny legacy insecure protocols like Telnet (port 23).
6. **Input validation:** Invalid IP strings or non-integer ports are caught cleanly before evaluation.

## Limitations
- IPv4 only; does not parse IPv6 CIDR ranges or interface names.
- Does not model stateful firewall behavior (established/related connections, connection tracking).
- Does not support NAT, source port rules, or ICMP type/code filtering.
- Audit checks pairwise full coverage only; partial overlaps or conflicting rules are not flagged.

## Ethical note
For educational purposes only. This simulator does not modify system firewall rules (`iptables`/`nftables`/`ufw`); it only models rule logic locally.

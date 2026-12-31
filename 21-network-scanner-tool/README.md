# 21 — Network Scanner Tool

A Python command-line host discovery tool that scans a single IP or CIDR subnet using concurrent TCP port probes.

## What it does
- Accepts a single IPv4 address or CIDR subnet (e.g., `127.0.0.1/30` or `192.0.2.0/29`)
- Expands the target with Python's `ipaddress` module
- Probes 12 common TCP ports per host (`21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3389, 8080`)
- Marks a host **ALIVE** if any probe port accepts a connection
- Uses `ThreadPoolExecutor` (64 workers) to scan multiple hosts concurrently
- Enforces a safety cap (`MAX_HOSTS = 256`) to prevent accidental large-range scans
- Uses only the Python standard library (no root privileges required)

## How to run

    python3 network_scanner.py

## Example output: localhost subnet

    Target IP or CIDR (e.g. 127.0.0.1 or 127.0.0.0/30): 127.0.0.1/30

    Scanning 2 host(s) in 127.0.0.1/30 concurrently ...
    [+] 127.0.0.1 is ALIVE  (ports: 21, 22)
    [+] 127.0.0.2 is ALIVE  (ports: 21, 22)

    Scan complete in 0.00s. 2 live host(s) found.

## Example output: unreachable range

    Target IP or CIDR (e.g. 127.0.0.1 or 127.0.0.0/30): 192.0.2.0/29

    Scanning 6 host(s) in 192.0.2.0/29 concurrently ...

    Scan complete in 6.02s. 0 live host(s) found.
    No live hosts detected.

## Example output: safety cap

    Target IP or CIDR (e.g. 127.0.0.1 or 127.0.0.0/30): 10.0.0.0/16
    Error: Target range has 65534 hosts; limit is 256.

## Security & networking lessons learned
1. **TCP connect discovery:** Probing common ports avoids relying on ICMP (`ping`), which is often blocked by firewalls or requires privileges.
2. **IPv4 CIDR expansion:** `ipaddress.ip_network(..., strict=False)` handles host bits and subnet sizing cleanly.
3. **Loopback range behavior:** On Linux, the entire `127.0.0.0/8` range routes to localhost, which is why both `127.0.0.1` and `127.0.0.2` appeared alive.
4. **Concurrency model:** Hosts are scanned in parallel, while ports per host are sequential. With a 0.5s timeout across 12 ports, an unreachable host bounds total scan time to ~6s.
5. **Safety limits:** Enforcing a maximum host count prevents accidental scans of huge networks (e.g., `/16`).
6. **Authorization required:** Never scan networks you do not own or have written permission to test.

## Limitations
- Only supports IPv4.
- Ports per host are checked sequentially; parallelizing both hosts and ports would be faster on slow/filtered targets.
- No ARP/ICMP discovery, OS fingerprinting, or service/version detection.
- A live host with none of the 12 probe ports open will be reported as down (false negative).

## Ethical note
For educational use only. Only scan `127.0.0.1` or private networks/devices you own or have explicit permission to test.

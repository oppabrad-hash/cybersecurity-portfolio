# 05 — Simple Port Scanner

A Python command-line TCP port scanner that checks a target host and port range using concurrent threads.

## What it does
- Checks whether TCP ports are open on a specified host
- Supports scanning a single port or a full range (1–65535)
- Uses `concurrent.futures.ThreadPoolExecutor` to scan up to 200 ports concurrently
- Configures short socket timeouts (`0.5s`) to avoid hanging on filtered ports
- Reports open ports and total elapsed scan time
- Handles invalid ports, unresolvable hostnames, and `Ctrl+C` interruptions

## How to run

    python3 port_scanner.py

## Example output (localhost)

    Target host (use 127.0.0.1 for localhost): 127.0.0.1
    Start port (1-65535): 1
    End port (1-65535): 10000

    Scanning 127.0.0.1 ports 1-10000 concurrently ...
    [+] Port 22 is OPEN
    [+] Port 21 is OPEN
    [+] Port 8080 is OPEN

    Done. 3 open port(s) found in 4.70 seconds.
    Open ports: 21, 22, 8080

## How it works
- Creates an IPv4 TCP socket (`socket.AF_INET`, `socket.SOCK_STREAM`)
- Calls `connect_ex((host, port))`; a return value of `0` means the connection succeeded (open)
- Wraps the socket in a context manager so file descriptors are always closed
- Uses a thread pool so many sockets can wait on network responses at the same time

## Security lessons learned
1. **TCP handshake discovery:** A port is open if the TCP three-way handshake completes (SYN → SYN-ACK → ACK).
2. **Closed vs filtered:** A refused connection returns quickly (RST); a filtered port silently drops packets and hits the timeout.
3. **Timeouts are required:** Without `settimeout()`, a scanner can hang indefinitely on filtered ports.
4. **Concurrency vs I/O wait:** On localhost, closed ports return instantly, so thread overhead can make small scans look slower. Against real networks with timeouts, concurrency reduces scan time from minutes to seconds.
5. **Scanning ethics and legality:** Port scanning systems you do not own or have written authorization to test may violate laws or acceptable-use policies. This tool was tested only against `127.0.0.1`.

## Limitations
- TCP connect scan only; does not perform SYN/stealth scans (raw sockets, root required) or UDP scans.
- No service/version detection or OS fingerprinting.
- No logging/export (JSON/CSV) or IP range target support.
- Not stealthy: connect scans complete full TCP handshakes and show up clearly in target logs.

## Ethical note
For educational use only. Only scan localhost or systems you explicitly own or have written permission to test.

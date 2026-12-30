"""
Simple Port Scanner (educational).
Checks TCP port status on localhost or an explicitly authorized target.
Supports concurrent scanning for speed.
"""

import socket
import time
from concurrent.futures import ThreadPoolExecutor


def is_port_open(host, port, timeout=0.5):
    """Return True if a TCP connection to host:port succeeds."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        return result == 0


def check_and_report(args):
    """Worker: check one port and return it if open."""
    host, port, timeout = args
    if is_port_open(host, port, timeout):
        print(f"[+] Port {port} is OPEN", flush=True)
        return port
    return None


def scan_range_concurrent(host, start_port, end_port, max_workers=200, timeout=0.5):
    """Scan a port range using a thread pool."""
    ports = range(start_port, end_port + 1)
    tasks = ((host, port, timeout) for port in ports)
    open_ports = []

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        for result in executor.map(check_and_report, tasks):
            if result is not None:
                open_ports.append(result)

    return sorted(open_ports)


def main():
    host = input("Target host (use 127.0.0.1 for localhost): ").strip()

    try:
        start_port = int(input("Start port (1-65535): ").strip())
        end_port = int(input("End port (1-65535): ").strip())
    except ValueError:
        print("Ports must be integers.")
        return

    if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535):
        print("Ports must be between 1 and 65535.")
        return

    if start_port > end_port:
        print("Start port must be <= end port.")
        return

    print(f"\nScanning {host} ports {start_port}-{end_port} concurrently ...")
    start_time = time.perf_counter()

    try:
        open_ports = scan_range_concurrent(host, start_port, end_port)
    except socket.gaierror:
        print("Error: could not resolve host.")
        return
    except KeyboardInterrupt:
        print("\nScan interrupted by user.")
        return

    elapsed = time.perf_counter() - start_time
    print(f"\nDone. {len(open_ports)} open port(s) found in {elapsed:.2f} seconds.")
    if open_ports:
        print("Open ports:", ", ".join(str(p) for p in open_ports))
    else:
        print("No open ports found in this range.")


if __name__ == "__main__":
    main()

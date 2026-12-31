"""
Network Scanner Tool (educational).
Discovers live hosts in a single IP or CIDR subnet using concurrent TCP probes.
"""

import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3389, 8080]
MAX_HOSTS = 256


def probe_port(host, port, timeout=0.5):
    """Return True if a TCP connection to host:port succeeds."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0


def check_host(host, ports=COMMON_PORTS, timeout=0.5):
    """Probe common ports on a host. Return list of open ports found."""
    open_ports = []
    for port in ports:
        if probe_port(host, port, timeout):
            open_ports.append(port)
    return open_ports


def scan_host_worker(host):
    """Worker for thread pool: return (host, open_ports) if alive, else None."""
    ports = check_host(str(host))
    if ports:
        print(f"[+] {host} is ALIVE  (ports: {', '.join(str(p) for p in ports)})", flush=True)
        return (str(host), ports)
    return None


def parse_targets(target):
    """Expand a single IP or CIDR network into a list of IPv4 hosts."""
    net = ipaddress.ip_network(target, strict=False)
    if net.version != 4:
        raise ValueError("Only IPv4 targets are supported in this version.")
    hosts = list(net.hosts()) if net.num_addresses > 1 else [net.network_address]
    if len(hosts) > MAX_HOSTS:
        raise ValueError(f"Target range has {len(hosts)} hosts; limit is {MAX_HOSTS}.")
    return hosts


def main():
    target = input("Target IP or CIDR (e.g. 127.0.0.1 or 127.0.0.0/30): ").strip()
    if not target:
        print("Target cannot be empty.")
        return

    try:
        hosts = parse_targets(target)
    except ValueError as err:
        print("Error:", err)
        return

    print(f"\nScanning {len(hosts)} host(s) in {target} concurrently ...")
    start = time.perf_counter()

    alive = []
    with ThreadPoolExecutor(max_workers=64) as executor:
        for result in executor.map(scan_host_worker, hosts):
            if result is not None:
                alive.append(result)

    elapsed = time.perf_counter() - start
    print(f"\nScan complete in {elapsed:.2f}s. {len(alive)} live host(s) found.")
    if not alive:
        print("No live hosts detected.")


if __name__ == "__main__":
    main()

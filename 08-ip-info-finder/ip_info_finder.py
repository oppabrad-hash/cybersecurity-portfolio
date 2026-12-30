"""
IP Info Finder (educational).
Validates/classifies IPs and performs forward/reverse DNS lookups.
"""

import ipaddress
import socket


def analyze_ip(ip_str):
    """Return a dictionary of properties for an IP address."""
    ip = ipaddress.ip_address(ip_str)
    return {
        "ip": str(ip),
        "version": ip.version,
        "is_private": ip.is_private,
        "is_global": ip.is_global,
        "is_loopback": ip.is_loopback,
        "is_link_local": ip.is_link_local,
        "is_multicast": ip.is_multicast,
        "is_reserved": ip.is_reserved,
    }


def print_ip_info(info):
    print("\nIP Analysis:")
    print("  Address       :", info["ip"])
    print("  IP Version    :", f"IPv{info['version']}")
    print("  Private       :", info["is_private"])
    print("  Global/Public :", info["is_global"])
    print("  Loopback      :", info["is_loopback"])
    print("  Link-local    :", info["is_link_local"])
    print("  Multicast     :", info["is_multicast"])
    print("  Reserved      :", info["is_reserved"])


def reverse_lookup(ip_str):
    """Perform a reverse DNS lookup (PTR) for an IP."""
    try:
        hostname, aliases, _ = socket.gethostbyaddr(ip_str)
        print("  Reverse DNS   :", hostname)
        if aliases:
            print("  Aliases       :", ", ".join(aliases))
    except (socket.herror, socket.gaierror):
        print("  Reverse DNS   : no PTR record found")


def forward_lookup(hostname):
    """Resolve a hostname into unique IPv4/IPv6 addresses."""
    try:
        results = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        print(f"Error: could not resolve hostname '{hostname}'.")
        return []

    ips = []
    for family, _, _, _, sockaddr in results:
        ip = sockaddr[0]
        if ip not in ips:
            ips.append(ip)
    return ips


def main():
    raw = input("Enter an IP address or hostname: ").strip()

    # First check if the input is an IP address
    try:
        info = analyze_ip(raw)
    except ValueError:
        info = None

    if info is not None:
        print_ip_info(info)
        reverse_lookup(info["ip"])
        return

    # Otherwise treat it as a hostname and resolve it
    print(f"\nResolving hostname: {raw}")
    ips = forward_lookup(raw)
    if not ips:
        return

    print("Resolved addresses:")
    for ip in ips:
        print("  -", ip)

    # Classify the first resolved IP as a sample
    try:
        sample_info = analyze_ip(ips[0])
        print_ip_info(sample_info)
        reverse_lookup(sample_info["ip"])
    except ValueError:
        pass


if __name__ == "__main__":
    main()

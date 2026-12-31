"""
DNS Lookup Tool (educational).
Queries A, AAAA, MX, TXT, NS, CNAME, and SOA DNS records for a domain.
"""

import dns.resolver
import dns.exception

ALL_TYPES = ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA"]


def query_records(domain, record_type, timeout=5.0):
    """Return a list of record strings, [] if no answer, or None on NXDOMAIN."""
    try:
        answers = dns.resolver.resolve(domain, record_type, lifetime=timeout)
        return [str(rdata) for rdata in answers]
    except dns.resolver.NXDOMAIN:
        return None
    except dns.resolver.NoAnswer:
        return []
    except dns.resolver.NoNameservers:
        return ["Error: no nameservers responded"]
    except dns.exception.Timeout:
        return ["Error: DNS query timed out"]
    except Exception as exc:
        return [f"Error: {exc}"]


def print_records(domain, record_types, timeout=5.0):
    """Query and print one or more record types for a domain."""
    for rtype in record_types:
        results = query_records(domain, rtype, timeout)

        if results is None:
            print(f"\nError: domain '{domain}' does not exist (NXDOMAIN).")
            return False

        print(f"\n[{rtype}]")
        if not results:
            print("  (no records found)")
        else:
            for item in results:
                print("  -", item)
    return True


def main():
    domain = input("Enter a domain to inspect (e.g. github.com): ").strip().lower()
    if not domain:
        print("Domain cannot be empty.")
        return

    print("\nRecord types:", ", ".join(ALL_TYPES))
    choice = input("Choose record type (or 'all'): ").strip().upper()

    if choice in ("", "ALL"):
        record_types = ALL_TYPES
    elif choice in ALL_TYPES:
        record_types = [choice]
    else:
        print(f"Error: unsupported record type '{choice}'.")
        return

    print(f"\nDNS Lookup for: {domain}")
    print("-" * 40)
    print_records(domain, record_types)


if __name__ == "__main__":
    main()

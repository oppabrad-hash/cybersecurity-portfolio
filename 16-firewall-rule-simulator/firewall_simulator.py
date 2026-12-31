"""
Firewall Rule Simulator (educational).
Loads rules from rules.json, evaluates simulated packets (first-match),
and audits the ruleset for shadowed (unreachable) rules.
"""

import ipaddress
import json
import os

RULES_FILE = "rules.json"
ANY_NET = ipaddress.ip_network("0.0.0.0/0")


def load_ruleset(path=RULES_FILE):
    """Load ruleset JSON. Create a default file if missing."""
    if not os.path.isfile(path):
        print(f"Error: {path} not found.")
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def ip_matches(ip_str, rule_net):
    """Return True if ip_str is within rule_net, or rule_net == 'any'."""
    if rule_net == "any":
        return True
    return ipaddress.ip_address(ip_str) in ipaddress.ip_network(rule_net, strict=False)


def port_matches(port, rule_port):
    """Return True if port matches rule_port (int, list, or 'any')."""
    if rule_port == "any":
        return True
    if port is None:
        return False
    if isinstance(rule_port, list):
        return port in rule_port
    return port == rule_port


def evaluate_packet(rules, default_policy, src_ip, dst_ip, proto, port):
    """Evaluate a simulated packet against ordered rules. Return (action, reason)."""
    proto = proto.upper()

    for idx, rule in enumerate(rules, start=1):
        if rule["proto"] != "any" and rule["proto"].upper() != proto:
            continue
        if not ip_matches(src_ip, rule["src"]):
            continue
        if not ip_matches(dst_ip, rule["dst"]):
            continue
        if not port_matches(port, rule["port"]):
            continue
        return rule["action"], f"Matched Rule #{idx}: {rule['name']}"

    return default_policy, f"No rule matched -> default policy ({default_policy})"


# --- Shadowing audit helpers ---
def net_of(val):
    if val == "any":
        return ANY_NET
    return ipaddress.ip_network(val, strict=False)


def ports_of(val):
    if val == "any":
        return None  # None means all ports
    if isinstance(val, list):
        return set(val)
    return {val}


def rule_covers(earlier, later):
    """Return True if 'earlier' matches every packet that 'later' matches."""
    # Protocol
    if earlier["proto"] != "any":
        if later["proto"] == "any":
            return False
        if earlier["proto"].upper() != later["proto"].upper():
            return False

    # Source & Dest CIDR
    if not net_of(earlier["src"]).supernet_of(net_of(later["src"])):
        return False
    if not net_of(earlier["dst"]).supernet_of(net_of(later["dst"])):
        return False

    # Ports
    ep = ports_of(earlier["port"])
    lp = ports_of(later["port"])
    if ep is not None:
        if lp is None:
            return False
        if not lp.issubset(ep):
            return False

    return True


def audit_rules(rules):
    """Find rules that are shadowed by an earlier rule."""
    issues = []
    for i, later in enumerate(rules):
        for j in range(i):
            earlier = rules[j]
            if rule_covers(earlier, later):
                issues.append(
                    f"Rule #{i + 1} ('{later['name']}') is SHADOWED by "
                    f"Rule #{j + 1} ('{earlier['name']}') and will never match."
                )
                break
    return issues


def list_rules(rules, default_policy):
    print(f"\nDefault policy: {default_policy}")
    for idx, r in enumerate(rules, start=1):
        print(
            f"  #{idx}: {r['action']:5} | src={r['src']} dst={r['dst']} "
            f"| proto={r['proto']} port={r['port']} | {r['name']}"
        )


def main():
    data = load_ruleset()
    if data is None:
        return

    rules = data["rules"]
    default_policy = data.get("default_policy", "DENY")

    while True:
        print("\n=== Firewall Rule Simulator ===")
        print("1. Test a packet")
        print("2. Audit ruleset (find shadowed rules)")
        print("3. List rules")
        print("4. Quit")
        choice = input("Choose (1/2/3/4): ").strip()

        if choice == "4":
            print("Goodbye.")
            break

        if choice == "3":
            list_rules(rules, default_policy)
            continue

        if choice == "2":
            issues = audit_rules(rules)
            print("\n--- Audit Results ---")
            if not issues:
                print("No shadowed rules detected.")
            else:
                for msg in issues:
                    print("  [!]", msg)
            continue

        if choice == "1":
            src_ip = input("Source IP: ").strip()
            dst_ip = input("Destination IP: ").strip()
            proto = input("Protocol (TCP/UDP/ICMP): ").strip().upper()

            port = None
            if proto in ("TCP", "UDP"):
                try:
                    port = int(input("Destination port: ").strip())
                except ValueError:
                    print("Error: port must be an integer for TCP/UDP.")
                    continue

            try:
                action, reason = evaluate_packet(
                    rules, default_policy, src_ip, dst_ip, proto, port
                )
            except ValueError as err:
                print("Error: invalid IP address ->", err)
                continue

            print("\n--- Decision ---")
            print("Action:", action)
            print("Reason:", reason)
            continue

        print("Invalid choice.")


if __name__ == "__main__":
    main()

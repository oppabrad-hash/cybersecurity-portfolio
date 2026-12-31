"""
Network Packet Sniffer (educational).
Captures and parses raw Ethernet/IPv4/TCP/UDP packets on the loopback interface (lo).
"""

import socket
import struct

INTERFACE = "lo"

PROTO_NAMES = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}

TCP_FLAGS = {
    0x01: "FIN",
    0x02: "SYN",
    0x04: "RST",
    0x08: "PSH",
    0x10: "ACK",
    0x20: "URG",
}


def format_mac(raw_bytes):
    """Format 6 bytes as a colon-separated MAC address."""
    return ":".join(f"{b:02x}" for b in raw_bytes)


def parse_ethernet(frame):
    """Return (src_mac, dst_mac, ethertype) from a 14-byte Ethernet header."""
    dst_mac_raw, src_mac_raw, ethertype = struct.unpack("!6s6sH", frame[:14])
    return format_mac(src_mac_raw), format_mac(dst_mac_raw), ethertype


def parse_ipv4(packet):
    """Parse basic IPv4 header fields; return dict."""
    ihl = (packet[0] & 0x0F) * 4
    ttl = packet[8]
    proto = packet[9]
    src_ip = socket.inet_ntoa(packet[12:16])
    dst_ip = socket.inet_ntoa(packet[16:20])
    payload = packet[ihl:]
    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "ttl": ttl,
        "proto": proto,
        "payload": payload,
    }


def parse_tcp_flags(flag_byte):
    """Return a string like 'SYN,ACK' from the TCP flags byte."""
    names = [name for bit, name in TCP_FLAGS.items() if flag_byte & bit]
    return ",".join(names) if names else "-"


def parse_ports(proto, payload):
    """Return (src_port, dst_port, extra_info) for TCP/UDP, or (None, None, '')."""
    if proto == 6 and len(payload) >= 14:  # TCP
        src_port, dst_port = struct.unpack("!HH", payload[:4])
        flags = parse_tcp_flags(payload[13])
        return src_port, dst_port, f"flags={flags}"
    if proto == 17 and len(payload) >= 4:  # UDP
        src_port, dst_port = struct.unpack("!HH", payload[:4])
        return src_port, dst_port, "udp"
    return None, None, ""


def main():
    max_packets = 5
    print(f"Listening on {INTERFACE} for {max_packets} IPv4 packets...")

    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003)) as sock:
        sock.bind((INTERFACE, 0))
        captured = 0

        while captured < max_packets:
            frame, addr = sock.recvfrom(65535)
            if len(frame) < 34:
                continue

            src_mac, dst_mac, ethertype = parse_ethernet(frame)
            if ethertype != 0x0800:
                continue

            ip_info = parse_ipv4(frame[14:])
            proto = ip_info["proto"]
            proto_name = PROTO_NAMES.get(proto, f"Proto {proto}")

            src_port, dst_port, extra = parse_ports(proto, ip_info["payload"])

            if src_port is not None:
                port_info = f"{src_port} -> {dst_port} ({extra})"
            else:
                port_info = "-"

            print(
                f"[{captured + 1}] {ip_info['src_ip']} -> {ip_info['dst_ip']} "
                f"| {proto_name:5} | {port_info} | TTL={ip_info['ttl']} | {len(frame)} bytes",
                flush=True,
            )
            captured += 1


if __name__ == "__main__":
    main()

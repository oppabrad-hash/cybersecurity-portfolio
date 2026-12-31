# 09 — Network Packet Sniffer (Basic)

A Python raw-socket packet sniffer that captures and parses Ethernet, IPv4, TCP, and UDP headers on the loopback interface (`lo`).

## What it does
- Opens a raw link-layer socket (`socket.AF_PACKET`, `socket.SOCK_RAW`) bound to `lo`
- Captures 5 IPv4 frames and exits
- Parses:
  - Ethernet header (source/destination MAC, EtherType)
  - IPv4 header (source/destination IP, TTL, protocol, IHL)
  - TCP header (source/destination ports, TCP flags: SYN, ACK, FIN, RST, PSH, URG)
  - UDP header (source/destination ports)
- Uses only the Python standard library (`socket` + `struct`)

## Requirements

Raw packet capture on Linux requires root privileges:

    sudo python3 packet_sniffer.py

To generate safe local loopback traffic while capturing, start a temporary local HTTP server in one terminal:

    python3 -m http.server 8080 --bind 127.0.0.1 &

Then trigger requests from a second terminal:

    for i in 1 2 3 4 5 6; do curl -s http://127.0.0.1:8080 > /dev/null; done

Stop the temporary server afterward:

    pkill -f "http.server 8080"

## Example output

    Listening on lo for 5 IPv4 packets...
    [1] 127.0.0.1 -> 127.0.0.1 | TCP   | 47570 -> 8080 (flags=SYN) | TTL=64 | 74 bytes
    [2] 127.0.0.1 -> 127.0.0.1 | TCP   | 47570 -> 8080 (flags=SYN) | TTL=64 | 74 bytes
    [3] 127.0.0.1 -> 127.0.0.1 | TCP   | 8080 -> 47570 (flags=SYN,ACK) | TTL=64 | 74 bytes
    [4] 127.0.0.1 -> 127.0.0.1 | TCP   | 8080 -> 47570 (flags=SYN,ACK) | TTL=64 | 74 bytes
    [5] 127.0.0.1 -> 127.0.0.1 | TCP   | 47570 -> 8080 (flags=ACK) | TTL=64 | 66 bytes

## How the packet parsing works
1. **Ethernet header (14 bytes):** 6-byte destination MAC, 6-byte source MAC, 2-byte EtherType (`0x0800` = IPv4).
2. **IPv4 header (20+ bytes):** First byte low nibble (`ihl * 4`) gives header length; byte 8 is TTL; byte 9 is protocol (`6` = TCP, `17` = UDP, `1` = ICMP); bytes 12–15 and 16–19 are source and destination IPv4 addresses.
3. **TCP header:** First 4 bytes are `src_port` and `dst_port` (`!HH`); byte 13 holds the 6 flag bits.
4. **Loopback behavior:** On Linux `lo`, `AF_PACKET` captures both the outgoing TX and incoming RX copy of each packet, which is why frames appear in pairs.

## Security lessons learned
1. **TCP 3-way handshake visibility:** Capturing `SYN`, `SYN,ACK`, and `ACK` clearly shows how TCP establishes connections.
2. **Header parsing fundamentals:** Protocol headers are fixed-offset binary structures; understanding IHL and flag bitmasks is foundational for IDS/firewall and packet analysis tools.
3. **Privileges and least access:** Raw sockets need root (`CAP_NET_RAW`), which is why packet capture is restricted on production systems.
4. **Encryption matters:** Capturing plaintext HTTP on a network reveals unencrypted headers and payloads; TLS prevents passive sniffers from reading content.
5. **Legal/ethical boundary:** Sniffing traffic on networks you do not own or administer violates privacy and computer-misuse laws. This project only captures self-generated loopback traffic.

## Limitations
- IPv4 only; does not parse IPv6, ARP, VLAN tags, or ICMP payload details.
- Does not print payload contents or reassemble TCP streams.
- Stops after 5 packets; no BPF filter or interface selection CLI flag yet.
- Requires `sudo` on Linux.

## Ethical note
For educational use only. Only capture traffic on your own machine (`lo`) or networks you own and have explicit authorization to monitor.

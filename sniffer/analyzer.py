"""
analyzer.py
-----------
Turns raw Scapy packet objects into clean, structured, JSON-serialisable
dictionaries, and provides small helper utilities used across the CLI
and the web dashboard.

This module intentionally contains NO capture logic (see capture.py) so
that it can be unit tested with synthetic Scapy packets without needing
raw socket / root privileges.
"""

from __future__ import annotations

import datetime
from typing import Any, Dict, Optional

try:
    from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP, Ether, Raw
except ImportError:  # pragma: no cover - handled gracefully at runtime
    IP = IPv6 = TCP = UDP = ICMP = ARP = Ether = Raw = None


# Well-known ports we like to label in the UI for readability.
COMMON_PORTS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    123: "NTP", 143: "IMAP", 161: "SNMP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5353: "mDNS", 8080: "HTTP-ALT",
}

MAX_PAYLOAD_PREVIEW_BYTES = 120


def _port_label(port: Optional[int]) -> str:
    if port is None:
        return ""
    name = COMMON_PORTS.get(port)
    return f"{port} ({name})" if name else str(port)


def _safe_payload_preview(raw_bytes: bytes) -> Dict[str, str]:
    """Return a truncated hex + printable-ASCII preview of a payload."""
    trimmed = raw_bytes[:MAX_PAYLOAD_PREVIEW_BYTES]
    hex_preview = trimmed.hex(" ")
    ascii_preview = "".join(
        chr(b) if 32 <= b < 127 else "." for b in trimmed
    )
    truncated = len(raw_bytes) > MAX_PAYLOAD_PREVIEW_BYTES
    return {
        "hex": hex_preview + (" ..." if truncated else ""),
        "ascii": ascii_preview + ("..." if truncated else ""),
        "length": len(raw_bytes),
    }


def parse_packet(packet: Any, packet_id: int) -> Dict[str, Any]:
    """
    Convert a Scapy packet into a structured dictionary describing:
      - timing / identification
      - link layer (Ethernet / ARP)
      - network layer (IPv4 / IPv6)
      - transport layer (TCP / UDP / ICMP) including ports and flags
      - a safe, size-limited payload preview (hex + ascii)

    The function never raises on malformed / partial packets; unknown
    fields are simply omitted so the caller always gets a usable dict.
    """
    info: Dict[str, Any] = {
        "id": packet_id,
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "length": len(packet),
        "summary": packet.summary() if hasattr(packet, "summary") else str(packet),
        "src_mac": None,
        "dst_mac": None,
        "src_ip": None,
        "dst_ip": None,
        "protocol": "OTHER",
        "src_port": None,
        "dst_port": None,
        "src_port_label": "",
        "dst_port_label": "",
        "tcp_flags": None,
        "ttl": None,
        "icmp_type": None,
        "arp_op": None,
        "payload": None,
    }

    # ---- Link layer ---------------------------------------------------
    if Ether is not None and packet.haslayer(Ether):
        eth = packet[Ether]
        info["src_mac"] = eth.src
        info["dst_mac"] = eth.dst

    # ---- ARP ------------------------------------------------------------
    if ARP is not None and packet.haslayer(ARP):
        arp = packet[ARP]
        info["protocol"] = "ARP"
        info["src_ip"] = arp.psrc
        info["dst_ip"] = arp.pdst
        info["arp_op"] = "request" if arp.op == 1 else "reply"

    # ---- IPv4 / IPv6 ------------------------------------------------------
    elif IP is not None and packet.haslayer(IP):
        ip = packet[IP]
        info["src_ip"] = ip.src
        info["dst_ip"] = ip.dst
        info["ttl"] = ip.ttl
        info["protocol"] = "IP"
    elif IPv6 is not None and packet.haslayer(IPv6):
        ip6 = packet[IPv6]
        info["src_ip"] = ip6.src
        info["dst_ip"] = ip6.dst
        info["ttl"] = ip6.hlim
        info["protocol"] = "IPv6"

    # ---- Transport layer ----------------------------------------------
    if TCP is not None and packet.haslayer(TCP):
        tcp = packet[TCP]
        info["protocol"] = "TCP"
        info["src_port"] = int(tcp.sport)
        info["dst_port"] = int(tcp.dport)
        info["src_port_label"] = _port_label(info["src_port"])
        info["dst_port_label"] = _port_label(info["dst_port"])
        info["tcp_flags"] = str(tcp.flags)
    elif UDP is not None and packet.haslayer(UDP):
        udp = packet[UDP]
        info["protocol"] = "UDP"
        info["src_port"] = int(udp.sport)
        info["dst_port"] = int(udp.dport)
        info["src_port_label"] = _port_label(info["src_port"])
        info["dst_port_label"] = _port_label(info["dst_port"])
    elif ICMP is not None and packet.haslayer(ICMP):
        icmp = packet[ICMP]
        info["protocol"] = "ICMP"
        info["icmp_type"] = int(icmp.type)

    # ---- Payload --------------------------------------------------------
    if Raw is not None and packet.haslayer(Raw):
        try:
            raw_bytes = bytes(packet[Raw].load)
            info["payload"] = _safe_payload_preview(raw_bytes)
        except Exception:
            info["payload"] = None

    return info


def protocol_color(protocol: str) -> str:
    """Small helper the CLI/web layer use for consistent color-coding."""
    return {
        "TCP": "cyan",
        "UDP": "yellow",
        "ICMP": "magenta",
        "ARP": "green",
        "IP": "white",
        "IPv6": "blue",
    }.get(protocol, "white")

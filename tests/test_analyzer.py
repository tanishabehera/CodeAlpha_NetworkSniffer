"""
Unit tests for sniffer/analyzer.py.

These build synthetic Scapy packets in memory (no root / live network
access required) and check that parse_packet() extracts the expected
fields. Run with:

    python -m pytest tests/ -v
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scapy.all import Ether, IP, TCP, UDP, ICMP, ARP, Raw

from sniffer.analyzer import parse_packet


def test_tcp_packet_fields():
    pkt = (
        Ether(src="aa:bb:cc:dd:ee:ff", dst="11:22:33:44:55:66")
        / IP(src="192.168.1.10", dst="93.184.216.34", ttl=64)
        / TCP(sport=51000, dport=443, flags="S")
    )
    info = parse_packet(pkt, 1)

    assert info["protocol"] == "TCP"
    assert info["src_ip"] == "192.168.1.10"
    assert info["dst_ip"] == "93.184.216.34"
    assert info["src_port"] == 51000
    assert info["dst_port"] == 443
    assert info["dst_port_label"] == "443 (HTTPS)"
    assert info["ttl"] == 64
    assert "S" in info["tcp_flags"]


def test_udp_packet_fields():
    pkt = IP(src="10.0.0.5", dst="10.0.0.1") / UDP(sport=53211, dport=53)
    info = parse_packet(pkt, 2)

    assert info["protocol"] == "UDP"
    assert info["dst_port"] == 53
    assert info["dst_port_label"] == "53 (DNS)"


def test_icmp_packet_fields():
    pkt = IP(src="10.0.0.5", dst="8.8.8.8") / ICMP(type=8)
    info = parse_packet(pkt, 3)

    assert info["protocol"] == "ICMP"
    assert info["icmp_type"] == 8


def test_arp_packet_fields():
    pkt = Ether() / ARP(psrc="192.168.1.2", pdst="192.168.1.1", op=1)
    info = parse_packet(pkt, 4)

    assert info["protocol"] == "ARP"
    assert info["arp_op"] == "request"


def test_payload_preview_is_size_limited():
    big_payload = b"A" * 500
    pkt = IP() / TCP() / Raw(load=big_payload)
    info = parse_packet(pkt, 5)

    assert info["payload"] is not None
    assert info["payload"]["length"] == 500
    assert "..." in info["payload"]["ascii"]


def test_packet_id_is_preserved():
    pkt = IP() / TCP()
    info = parse_packet(pkt, 42)
    assert info["id"] == 42

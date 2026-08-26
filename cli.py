#!/usr/bin/env python3
"""
cli.py
------
Command-line interface for the Basic Network Sniffer.

Usage examples
--------------
  sudo python3 cli.py                          # capture on default iface
  sudo python3 cli.py -i eth0                   # capture on a specific iface
  sudo python3 cli.py -f "tcp port 80"          # BPF filter (HTTP only)
  sudo python3 cli.py -p TCP UDP                # only show TCP/UDP
  sudo python3 cli.py --list-interfaces         # list available interfaces
  sudo python3 cli.py -c 100 -o capture.json    # capture 100 packets, save

Press Ctrl+C to stop an in-progress capture.
"""

import argparse
import json
import signal
import sys
import time

from sniffer.capture import NetworkSniffer
from sniffer.utils import warn_if_unprivileged, human_bytes

try:
    from colorama import Fore, Style, init as colorama_init

    colorama_init(autoreset=True)
    COLOR = {
        "TCP": Fore.CYAN,
        "UDP": Fore.YELLOW,
        "ICMP": Fore.MAGENTA,
        "ARP": Fore.GREEN,
        "IP": Fore.WHITE,
        "IPv6": Fore.BLUE,
        "OTHER": Fore.WHITE,
    }
    RESET = Style.RESET_ALL
    BOLD = Style.BRIGHT
except ImportError:  # colorama optional; degrade gracefully
    COLOR = {}
    RESET = BOLD = ""


def format_line(info: dict) -> str:
    color = COLOR.get(info["protocol"], "")
    proto = f"{color}{info['protocol']:<5}{RESET}"

    src = info.get("src_ip") or info.get("src_mac") or "-"
    dst = info.get("dst_ip") or info.get("dst_mac") or "-"

    if info.get("src_port"):
        src += f":{info['src_port']}"
    if info.get("dst_port"):
        dst += f":{info['dst_port']}"

    flags = f" flags={info['tcp_flags']}" if info.get("tcp_flags") else ""
    ttl = f" ttl={info['ttl']}" if info.get("ttl") is not None else ""

    line = (
        f"[{info['id']:>5}] {info['timestamp']} {proto} "
        f"{src:<22} -> {dst:<22} len={info['length']:<5}{ttl}{flags}"
    )
    return line


def print_payload_preview(info: dict, width: int = 16) -> None:
    payload = info.get("payload")
    if not payload:
        return
    print(f"          payload ({payload['length']} bytes): "
          f"{payload['ascii']}")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="cli.py",
        description="Basic Network Sniffer - CodeAlpha Cybersecurity Task 1",
    )
    parser.add_argument("-i", "--iface", default=None,
                         help="Network interface to sniff on (default: scapy's choice)")
    parser.add_argument("-f", "--bpf-filter", default=None,
                         help='BPF filter string, e.g. "tcp port 443"')
    parser.add_argument("-p", "--protocols", nargs="*", default=None,
                         choices=["TCP", "UDP", "ICMP", "ARP", "IP", "IPv6"],
                         help="Only display these protocols")
    parser.add_argument("-c", "--count", type=int, default=0,
                         help="Stop automatically after N packets (0 = unlimited)")
    parser.add_argument("-o", "--output", default=None,
                         help="Write captured packets as JSON to this file on exit")
    parser.add_argument("--payload", action="store_true",
                         help="Show a printable payload preview for each packet")
    parser.add_argument("--list-interfaces", action="store_true",
                         help="List available network interfaces and exit")
    parser.add_argument("--quiet", action="store_true",
                         help="Suppress per-packet lines, print stats only")
    args = parser.parse_args()

    if args.list_interfaces:
        for iface in NetworkSniffer.list_interfaces():
            print(iface)
        return

    warn_if_unprivileged()

    captured = 0

    def on_packet(info: dict) -> None:
        nonlocal captured
        captured += 1
        if not args.quiet:
            print(format_line(info))
            if args.payload:
                print_payload_preview(info)
        if args.count and captured >= args.count:
            sniffer.stop()

    sniffer = NetworkSniffer(
        iface=args.iface,
        bpf_filter=args.bpf_filter,
        protocols=args.protocols,
        on_packet=on_packet,
    )

    def handle_sigint(_sig, _frame):
        print(f"\n{BOLD}Stopping capture...{RESET}")
        sniffer.stop()

    signal.signal(signal.SIGINT, handle_sigint)

    print(f"{BOLD}Basic Network Sniffer{RESET} - starting capture "
          f"(iface={args.iface or 'auto'}, filter={args.bpf_filter or 'none'})")
    print("Press Ctrl+C to stop.\n")

    sniffer.start()
    try:
        while sniffer.running:
            time.sleep(0.2)
    except KeyboardInterrupt:
        sniffer.stop()

    stats = sniffer.stats.snapshot()
    print(f"\n{BOLD}--- Capture Summary ---{RESET}")
    print(f"Total packets : {stats['total_packets']}")
    print(f"Total data    : {human_bytes(stats['total_bytes'])}")
    print(f"Duration      : {stats['elapsed_seconds']}s")
    print("By protocol   :")
    for proto, count in sorted(stats["protocol_counts"].items(),
                                key=lambda kv: -kv[1]):
        print(f"  {proto:<6} {count}")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(sniffer.get_packets(), f, indent=2)
        print(f"\nSaved {len(sniffer.get_packets())} packets to {args.output}")


if __name__ == "__main__":
    try:
        main()
    except PermissionError:
        print(
            "\n[X] Permission denied. Packet capture requires root/sudo "
            "(Linux/macOS) or an Administrator prompt with Npcap installed "
            "(Windows).",
            file=sys.stderr,
        )
        sys.exit(1)

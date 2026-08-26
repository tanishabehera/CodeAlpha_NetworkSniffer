# PacketScope — Basic Network Sniffer

A Python packet capture and analysis tool built for the **CodeAlpha Cyber
Security Internship — Task 1**. It captures live network traffic and
displays source/destination IPs, ports, protocols, TTL, TCP flags, and a
safe payload preview — through both a **command-line interface** and a
**web dashboard**.

> ⚠️ **Educational / authorized use only.** Only capture traffic on
> networks and devices you own or have explicit permission to monitor.
> Packet sniffing on networks you don't control may be illegal in your
> jurisdiction. See [Legal & Ethical Use](#legal--ethical-use) below.

---

## ✨ Features

- 🔍 Live packet capture using **Scapy** (falls back gracefully if
  Scapy/libpcap isn't available)
- 🌐 Parses **Ethernet, ARP, IPv4, IPv6, TCP, UDP, and ICMP** layers
- 🔢 Displays source/destination **IP, MAC, and port** (with well-known
  port names like `443 (HTTPS)`, `53 (DNS)`, etc.)
- 🚩 Shows **TCP flags**, **TTL**, and **ICMP type**
- 📦 Safe, size-limited **payload preview** (hex + printable ASCII)
- 🧰 Optional **BPF filters** (e.g. `tcp port 443`) and protocol
  allow-lists (TCP / UDP / ICMP / ARP)
- 📊 Running capture statistics (packet count, bytes, duration, per
  protocol breakdown)
- 🖥️ Two interfaces:
  - **CLI** (`cli.py`) — colorized terminal output, JSON export
  - **Web dashboard** (`app.py`) — live-updating browser UI with a
    packet inspector panel
- ✅ Unit tests for the packet-parsing logic (no root required to test)

---

## 📁 Project Structure

```
network-sniffer/
├── app.py                  # Flask web dashboard (backend)
├── cli.py                  # Command-line sniffer
├── requirements.txt
├── README.md
├── LICENSE
├── sniffer/
│   ├── __init__.py
│   ├── capture.py          # Core capture engine (start/stop, threading, stats)
│   ├── analyzer.py         # Packet -> structured dict parsing
│   └── utils.py            # Privilege checks, byte formatting
├── templates/
│   └── index.html          # Dashboard markup
├── static/
│   ├── css/style.css       # Dashboard styling
│   └── js/main.js          # Dashboard client logic (polling, rendering)
├── tests/
│   └── test_analyzer.py    # Unit tests using synthetic packets
└── docs/
    └── ARCHITECTURE.md
```

---

## 🚀 Getting Started

### 1. Prerequisites

- Python 3.9+
- `libpcap` (Linux/macOS) or [Npcap](https://npcap.com/) (Windows), which
  Scapy uses under the hood to capture packets
- Administrator / root privileges (packet capture requires raw sockets,
  same as `tcpdump` or Wireshark)

**Linux (Debian/Ubuntu):**
```bash
sudo apt-get install -y libpcap-dev
```

**macOS:** libpcap ships with the OS; no extra install needed.

**Windows:** install [Npcap](https://npcap.com/#download) (check
"Install Npcap in WinPcap API-compatible mode" during setup).

### 2. Clone & install

```bash
git clone https://github.com/<your-username>/CodeAlpha_BasicNetworkSniffer.git
cd CodeAlpha_BasicNetworkSniffer
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 3. Run it

**Command-line interface:**
```bash
sudo python3 cli.py                     # capture on the default interface
sudo python3 cli.py --list-interfaces    # see available interfaces
sudo python3 cli.py -i eth0 -f "tcp port 80" --payload
sudo python3 cli.py -c 200 -o capture.json   # capture 200 packets, save to JSON
```

**Web dashboard:**
```bash
sudo python3 app.py
```
Then open **http://127.0.0.1:5000** in your browser. Choose an
interface, optional BPF filter, and protocols, then click **Start
capture**. Click any row in the packet log to inspect its full detail
and payload preview.

> On Windows, run your terminal "as Administrator" instead of using `sudo`.

---

## 🖱️ CLI Reference

```
usage: cli.py [-h] [-i IFACE] [-f BPF_FILTER] [-p [{TCP,UDP,ICMP,ARP,IP,IPv6} ...]]
              [-c COUNT] [-o OUTPUT] [--payload] [--list-interfaces] [--quiet]

  -i, --iface            Network interface to sniff on
  -f, --bpf-filter       BPF filter string, e.g. "tcp port 443"
  -p, --protocols        Only display these protocols
  -c, --count            Stop automatically after N packets
  -o, --output           Save captured packets as JSON on exit
  --payload              Show a printable payload preview per packet
  --list-interfaces      List available network interfaces and exit
  --quiet                Suppress per-packet lines, print stats only
```

---

## 🧪 Running Tests

The parsing logic is tested with synthetic in-memory packets, so tests
run without root or a live network:

```bash
pip install pytest
python -m pytest tests/ -v
```

---

## 🏗️ How It Works

1. **`sniffer/capture.py`** wraps `scapy.sniff()` in a background
   thread so capture can be started/stopped on demand from either the
   CLI or the Flask app, and tracks running statistics.
2. Every captured packet is passed to **`sniffer/analyzer.py`**, which
   walks the Ethernet → ARP/IP/IPv6 → TCP/UDP/ICMP layers and returns a
   clean, JSON-serialisable dictionary — never raising on malformed or
   partial packets.
3. The **CLI** (`cli.py`) prints each parsed packet as a colorized
   terminal line and prints a summary on exit.
4. The **web dashboard** (`app.py`) exposes a small REST API
   (`/api/start`, `/api/stop`, `/api/packets`, `/api/status`) that the
   frontend polls once per second to render the live log table, stats
   panel, and packet inspector.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for more detail.

---

## ⚖️ Legal & Ethical Use

Packet sniffing tools like this one are widely used for **network
diagnostics, security research, and education** — but capturing traffic
on a network or device without authorization is illegal in many
jurisdictions (e.g., under the U.S. Computer Fraud and Abuse Act, UK
Computer Misuse Act, and similar laws elsewhere). Only use this tool on:

- Networks you own (e.g., your home lab or personal VM),
- Networks/devices you have **explicit written permission** to test, or
- Isolated lab/sandbox environments built for learning.

This project captures traffic **locally only** — it does not transmit
captured data anywhere, and the payload preview is truncated to reduce
accidental exposure of sensitive data on screen.

---

## 📌 About This Project

Built for the **CodeAlpha Cyber Security Internship**, Task 1: *Basic
Network Sniffer*. Part of a series of internship deliverables — see
[codealpha.tech](https://www.codealpha.tech) for program details.

## 📄 License

MIT — see [LICENSE](LICENSE).

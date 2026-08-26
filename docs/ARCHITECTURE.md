# Architecture

## Overview

PacketScope separates **capture**, **parsing**, and **presentation**
into distinct layers so the same core engine powers both the CLI and
the web dashboard.

```
                     ┌─────────────────────┐
                     │   scapy.sniff()      │   (libpcap / Npcap)
                     └──────────┬───────────┘
                                │ raw packets
                                ▼
                     ┌─────────────────────┐
                     │ sniffer/capture.py   │  NetworkSniffer
                     │  - background thread │
                     │  - start/stop/clear  │
                     │  - stats tracking    │
                     └──────────┬───────────┘
                                │ per-packet callback
                                ▼
                     ┌─────────────────────┐
                     │ sniffer/analyzer.py  │  parse_packet()
                     │  - Ethernet / ARP    │
                     │  - IPv4 / IPv6       │
                     │  - TCP / UDP / ICMP  │
                     │  - payload preview   │
                     └──────────┬───────────┘
                                │ structured dict
                 ┌──────────────┴───────────────┐
                 ▼                               ▼
        ┌─────────────────┐            ┌─────────────────────┐
        │     cli.py        │            │       app.py          │
        │ colorized stdout   │            │  Flask REST API       │
        │ JSON export         │            │  /api/start /stop     │
        └─────────────────┘            │  /api/packets /status │
                                          └──────────┬───────────┘
                                                     │ polling (1s)
                                                     ▼
                                          ┌─────────────────────┐
                                          │ static/js/main.js    │
                                          │ templates/index.html │
                                          │ live dashboard UI    │
                                          └─────────────────────┘
```

## Why polling instead of WebSockets?

The dashboard uses simple HTTP polling (`GET /api/packets?since=<id>`)
every second rather than WebSockets. This keeps the dependency surface
small (just Flask — no `flask-socketio` / eventlet requirement), makes
the app trivial to deploy behind any WSGI server, and is more than
fast enough for a human-readable packet log. The `since` parameter
means each poll only transfers packets the client hasn't seen yet.

## Threading model

`NetworkSniffer.start()` spawns a single daemon thread running
`scapy.sniff(..., stop_filter=...)`. `stop()` sets a `threading.Event`
that the `stop_filter` checks on every packet, so the sniff loop exits
promptly. All shared state (`_packets`, `SnifferStats`) is guarded by
a `threading.Lock` since the Flask app's request threads read it
concurrently with the capture thread's writes.

## Safety choices

- **Payload previews are truncated** (120 bytes) and rendered as both
  hex and filtered-printable-ASCII, to avoid dumping large amounts of
  potentially sensitive raw data to the screen or JSON export.
- **No captured data leaves the machine** — the Flask app binds to
  `127.0.0.1` by default and there is no outbound network call in the
  codebase.
- **Privilege checks** (`sniffer/utils.py`) warn the user up front
  instead of failing with a confusing low-level `PermissionError`.

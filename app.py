#!/usr/bin/env python3
"""
app.py
------
Flask web dashboard for the Basic Network Sniffer.

Provides a browser-based UI to start/stop live capture, apply filters,
and inspect packets (source/destination IP, protocol, ports, TTL,
TCP flags, and a safe payload preview) in real time via polling.

Run with elevated privileges, e.g.:
    sudo python3 app.py
Then open http://127.0.0.1:5000 in your browser.
"""

from __future__ import annotations

from flask import Flask, jsonify, render_template, request

from sniffer.capture import NetworkSniffer
from sniffer.utils import human_bytes, is_privileged

app = Flask(__name__)

# A single shared sniffer instance for the app's lifetime. Re-created
# whenever the user starts a capture with new filter settings.
_sniffer: NetworkSniffer | None = None


def get_sniffer() -> NetworkSniffer:
    global _sniffer
    if _sniffer is None:
        _sniffer = NetworkSniffer()
    return _sniffer


@app.route("/")
def index():
    return render_template(
        "index.html",
        interfaces=NetworkSniffer.list_interfaces(),
        privileged=is_privileged(),
    )


@app.route("/api/interfaces")
def api_interfaces():
    return jsonify({"interfaces": NetworkSniffer.list_interfaces()})


@app.route("/api/status")
def api_status():
    s = get_sniffer()
    stats = s.stats.snapshot()
    stats["total_bytes_human"] = human_bytes(stats["total_bytes"])
    return jsonify({
        "running": s.running,
        "privileged": is_privileged(),
        "stats": stats,
    })


@app.route("/api/start", methods=["POST"])
def api_start():
    global _sniffer

    payload = request.get_json(silent=True) or {}
    iface = payload.get("iface") or None
    bpf_filter = payload.get("filter") or None
    protocols = payload.get("protocols") or None

    if _sniffer is not None and _sniffer.running:
        return jsonify({"ok": False, "error": "Capture already running."}), 400

    _sniffer = NetworkSniffer(
        iface=iface,
        bpf_filter=bpf_filter,
        protocols=protocols,
    )
    try:
        _sniffer.start()
    except Exception as exc:  # e.g. permission error, bad iface
        return jsonify({"ok": False, "error": str(exc)}), 500

    return jsonify({"ok": True})


@app.route("/api/stop", methods=["POST"])
def api_stop():
    s = get_sniffer()
    s.stop()
    return jsonify({"ok": True})


@app.route("/api/clear", methods=["POST"])
def api_clear():
    s = get_sniffer()
    s.clear()
    return jsonify({"ok": True})


@app.route("/api/packets")
def api_packets():
    """
    Polling endpoint. Supports ?since=<packet_id> to fetch only new
    packets, and ?limit=<n> to cap the response size.
    """
    s = get_sniffer()
    since = request.args.get("since", type=int, default=0)
    limit = request.args.get("limit", type=int, default=200)

    packets = [p for p in s.get_packets() if p["id"] > since]
    if limit:
        packets = packets[-limit:]

    return jsonify({"packets": packets, "count": len(packets)})


if __name__ == "__main__":
    if not is_privileged():
        print(
            "\n[!] WARNING: Not running with elevated privileges.\n"
            "    Live capture typically needs root/sudo (Linux/macOS) or "
            "an Administrator shell with Npcap (Windows).\n"
        )
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)

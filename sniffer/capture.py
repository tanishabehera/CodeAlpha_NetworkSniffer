"""
capture.py
----------
Core capture engine. Wraps Scapy's sniff() in a small class that:

  * Runs capture in a background thread so it can be started/stopped
    from a CLI or a web server without blocking.
  * Applies an optional BPF filter (e.g. "tcp port 80") and/or a
    protocol allow-list (TCP/UDP/ICMP/ARP).
  * Feeds every captured packet through analyzer.parse_packet() and
    hands the resulting dict to a user-supplied callback.
  * Tracks simple running statistics (per protocol / total bytes).

Requires elevated privileges (root / Administrator) and libpcap
(Npcap on Windows) to actually capture live traffic, same as any
packet sniffer such as tcpdump or Wireshark.
"""

from __future__ import annotations

import threading
import time
from collections import Counter
from typing import Callable, Dict, List, Optional

from .analyzer import parse_packet

try:
    from scapy.all import sniff, get_if_list, conf
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "Scapy is required for packet capture. Install it with "
        "'pip install -r requirements.txt' and run this program with "
        "administrator/root privileges."
    ) from exc


PacketCallback = Callable[[Dict], None]


class SnifferStats:
    """Thread-safe running statistics for a capture session."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.total_packets = 0
        self.total_bytes = 0
        self.protocol_counts: Counter = Counter()
        self.start_time: Optional[float] = None

    def record(self, packet_info: Dict) -> None:
        with self._lock:
            self.total_packets += 1
            self.total_bytes += packet_info.get("length", 0)
            self.protocol_counts[packet_info.get("protocol", "OTHER")] += 1

    def snapshot(self) -> Dict:
        with self._lock:
            elapsed = (time.time() - self.start_time) if self.start_time else 0
            return {
                "total_packets": self.total_packets,
                "total_bytes": self.total_bytes,
                "protocol_counts": dict(self.protocol_counts),
                "elapsed_seconds": round(elapsed, 1),
            }

    def reset(self) -> None:
        with self._lock:
            self.total_packets = 0
            self.total_bytes = 0
            self.protocol_counts.clear()
            self.start_time = time.time()


class NetworkSniffer:
    """
    High level, start/stop-able packet sniffer.

    Example
    -------
    >>> def on_packet(info):
    ...     print(info["summary"])
    >>> s = NetworkSniffer(iface=None, bpf_filter="tcp", on_packet=on_packet)
    >>> s.start()
    >>> time.sleep(10)
    >>> s.stop()
    """

    def __init__(
        self,
        iface: Optional[str] = None,
        bpf_filter: Optional[str] = None,
        protocols: Optional[List[str]] = None,
        on_packet: Optional[PacketCallback] = None,
        store_last_n: int = 500,
    ) -> None:
        self.iface = iface
        self.bpf_filter = bpf_filter or None
        self.protocols = {p.upper() for p in protocols} if protocols else None
        self.on_packet = on_packet
        self.store_last_n = store_last_n

        self.stats = SnifferStats()
        self._packets: List[Dict] = []
        self._packet_id = 0
        self._lock = threading.Lock()

        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._running = False

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    @staticmethod
    def list_interfaces() -> List[str]:
        """Return the list of network interfaces Scapy can see."""
        try:
            return get_if_list()
        except Exception:
            return []

    @property
    def running(self) -> bool:
        return self._running

    def start(self) -> None:
        if self._running:
            return
        self._stop_event.clear()
        self.stats.reset()
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._running = False
        # scapy's sniff() checks stop_filter frequently; join briefly.
        if self._thread is not None:
            self._thread.join(timeout=2)

    def get_packets(self, limit: Optional[int] = None) -> List[Dict]:
        with self._lock:
            data = list(self._packets)
        if limit:
            return data[-limit:]
        return data

    def clear(self) -> None:
        with self._lock:
            self._packets.clear()
            self._packet_id = 0
        self.stats.reset()

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------
    def _handle_packet(self, packet) -> None:
        self._packet_id += 1
        info = parse_packet(packet, self._packet_id)

        if self.protocols and info["protocol"] not in self.protocols:
            return

        self.stats.record(info)

        with self._lock:
            self._packets.append(info)
            if len(self._packets) > self.store_last_n:
                self._packets.pop(0)

        if self.on_packet:
            try:
                self.on_packet(info)
            except Exception:
                # Never let a callback error kill the capture thread.
                pass

    def _should_stop(self, _packet) -> bool:
        return self._stop_event.is_set()

    def _run(self) -> None:
        sniff(
            iface=self.iface,
            filter=self.bpf_filter,
            prn=self._handle_packet,
            stop_filter=self._should_stop,
            store=False,
        )

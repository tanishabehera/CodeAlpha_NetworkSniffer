"""
utils.py
--------
Small shared helpers used by both the CLI and the web app.
"""

import os
import sys


def is_privileged() -> bool:
    """
    Best-effort check for the elevated privileges packet capture needs.
    Raw sockets / libpcap require root on Linux/macOS and Administrator
    (with Npcap) on Windows.
    """
    if os.name == "nt":
        try:
            import ctypes

            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def human_bytes(n: int) -> str:
    """Format a byte count as a human-readable string (KB/MB/GB)."""
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0:
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} {unit}"
        size /= 1024.0
    return f"{size:.1f} PB"


def warn_if_unprivileged() -> None:
    if not is_privileged():
        sys.stderr.write(
            "\n[!] WARNING: This program is not running with elevated "
            "privileges.\n"
            "    Live packet capture typically requires root/sudo (Linux, "
            "macOS)\n"
            "    or Administrator + Npcap (Windows). Capture may fail to "
            "start.\n\n"
        )

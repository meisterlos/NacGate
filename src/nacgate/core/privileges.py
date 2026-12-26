from __future__ import annotations

import os


def has_raw_capture() -> bool:
    """Raw packet capture (scapy) requires root or CAP_NET_RAW."""
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid and geteuid() == 0)


def privilege_hint() -> str:
    return "For raw packet capture: sudo ./nacgate-linux-x64"

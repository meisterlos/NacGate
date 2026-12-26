from __future__ import annotations

from enum import Enum


class ScanProfile(str, Enum):
    """Passive: listen and local state only. Standard: plus HTTP/TLS/ping/gateway."""

    PASSIVE = "passive"
    STANDARD = "standard"

    @property
    def label(self) -> str:
        return "Passive (listen only)" if self is ScanProfile.PASSIVE else "Standard (listen + probe)"

    @property
    def allows_active(self) -> bool:
        return self is ScanProfile.STANDARD


def parse_profile(value: str | ScanProfile | None) -> ScanProfile:
    if isinstance(value, ScanProfile):
        return value
    raw = (value or "standard").strip().lower()
    if raw in ("passive", "p"):
        return ScanProfile.PASSIVE
    return ScanProfile.STANDARD

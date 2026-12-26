from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class VendorHit:
    name: str
    confidence: str  # high | medium | low
    reason: str


SIGNATURES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "Cisco ISE",
        "high",
        (
            "guestaccess",
            "sponsorportal",
            "ciscoise",
            "/guestportal",
            "ise/portal",
            "idc/guest",
            "ciscocp",
            "identity services engine",
        ),
    ),
    (
        "Aruba ClearPass",
        "high",
        ("clearpass", "arubanetworks", "guestmanager", "/guest/", "cppm", "aruba-nac"),
    ),
    (
        "Forescout",
        "high",
        ("forescout", "counteract", "cam.forescout", "fs-agent"),
    ),
    (
        "PacketFence",
        "high",
        ("packetfence", "/captive-portal", "pf::", "packetfence.org"),
    ),
    (
        "FortiNAC",
        "high",
        ("fortinac", "bradford networks", "fortiguest"),
    ),
    (
        "Portnox",
        "medium",
        ("portnox",),
    ),
    (
        "Microsoft NPS",
        "medium",
        ("microsoft nps", "ias radius", "nps-"),
    ),
    (
        "Cisco (generic)",
        "low",
        ("cisco", "catalyst", "ios-xe"),
    ),
)


def match_text(*blobs: str | None) -> list[VendorHit]:
    combined = " ".join(b for b in blobs if b).lower()
    if not combined.strip():
        return []
    hits: list[VendorHit] = []
    seen: set[str] = set()
    for name, conf, needles in SIGNATURES:
        for n in needles:
            if n in combined:
                if name not in seen:
                    hits.append(VendorHit(name=name, confidence=conf, reason=f"match: {n}"))
                    seen.add(name)
                break
    return hits


def prefer_specific(hits: list[VendorHit]) -> list[VendorHit]:
    """Drop generic Cisco when Cisco ISE is also present."""
    names = {h.name for h in hits}
    if "Cisco ISE" in names:
        hits = [h for h in hits if h.name != "Cisco (generic)"]
    return hits
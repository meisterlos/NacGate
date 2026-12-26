from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from nacgate.core.privileges import has_raw_capture, privilege_hint

ProgressCallback = Callable[[str, float], None]
LogCallback = Callable[[str], None]

# NAC-related L2/L3 control and discovery protocols — one BPF, one session.
CAPTURE_BPF = (
    "ether proto 0x888e or ether proto 0x88cc or "
    "ether dst 01:00:0c:cc:cc:cc or ether dst 01:80:c2:00:00:00 or "
    "icmp6 or vlan or "
    "udp port 67 or udp port 68 or udp port 546 or udp port 547 or "
    "udp port 5353 or udp port 5355 or udp port 137"
)

DEFAULT_CAPTURE_SEC = 20


@dataclass
class CaptureSession:
    interface: str
    packets: list[Any] = field(default_factory=list)
    pcap_path: Path | None = None
    duration_sec: float = 0.0
    error: str | None = None
    skipped_reason: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.skipped_reason is None

    def ether_dst(self, mac: str) -> list[Any]:
        mac = mac.lower()
        out = []
        for pkt in self.packets:
            try:
                dst = str(pkt.getlayer("Ether").dst).lower()
            except (AttributeError, TypeError):
                continue
            if dst == mac:
                out.append(pkt)
        return out

    def ether_type(self, etype: int) -> list[Any]:
        out = []
        for pkt in self.packets:
            try:
                if int(pkt.getlayer("Ether").type) == etype:
                    out.append(pkt)
            except (AttributeError, TypeError, ValueError):
                continue
        return out

    def has_layer(self, name: str) -> list[Any]:
        return [p for p in self.packets if p.haslayer(name)]

    def udp_ports(self, *ports: int) -> list[Any]:
        wanted = set(ports)
        out = []
        for pkt in self.packets:
            if not pkt.haslayer("UDP"):
                continue
            udp = pkt.getlayer("UDP")
            try:
                if int(udp.dport) in wanted or int(udp.sport) in wanted:
                    out.append(pkt)
            except (TypeError, ValueError, AttributeError):
                continue
        return out


def get_capture(ctx) -> CaptureSession | None:
    cap = ctx.metadata.get("capture")
    return cap if isinstance(cap, CaptureSession) else None


def run_capture(
    interface: str,
    duration_sec: int,
    pcap_path: Path,
    log: LogCallback,
    progress: ProgressCallback | None = None,
) -> CaptureSession:
    if not has_raw_capture():
        log(privilege_hint() + " — shared capture skipped.")
        return CaptureSession(interface=interface, skipped_reason=privilege_hint())

    try:
        from scapy.all import sniff, wrpcap  # type: ignore
    except ImportError:
        return CaptureSession(interface=interface, skipped_reason="Scapy is not installed")

    packets: list[Any] = []
    chunk = 5
    remaining = max(1, int(duration_sec))
    elapsed = 0
    log(f"Shared capture: {interface}, {remaining} s, BPF NAC protocols")

    try:
        while remaining > 0:
            this = min(chunk, remaining)
            if progress:
                frac = elapsed / max(1, duration_sec)
                progress(f"Packet capture ({elapsed}/{duration_sec} s)...", min(0.38, frac * 0.4))
            batch = sniff(iface=interface, filter=CAPTURE_BPF, store=True, timeout=this)
            packets.extend(list(batch or []))
            elapsed += this
            remaining -= this
            log(f"  +{len(batch or [])} packets (total {len(packets)}, {elapsed}s)")
    except Exception as exc:  # noqa: BLE001
        log(f"Capture error: {exc}")
        return CaptureSession(interface=interface, packets=packets, error=str(exc), duration_sec=float(elapsed))

    written: Path | None = None
    try:
        pcap_path.parent.mkdir(parents=True, exist_ok=True)
        wrpcap(str(pcap_path), packets)
        written = pcap_path
        if packets:
            log(f"Pcap evidence: {pcap_path} ({len(packets)} packets)")
        else:
            log("Capture timed out; no NAC protocol packets.")
            log(f"Pcap (empty): {pcap_path}")
    except OSError as exc:
        log(f"Could not write pcap: {exc}")
        if not packets:
            log("Capture timed out; no NAC protocol packets.")

    return CaptureSession(
        interface=interface,
        packets=packets,
        pcap_path=written,
        duration_sec=float(elapsed),
    )
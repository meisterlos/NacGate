from __future__ import annotations

import re
import socket
from dataclasses import dataclass

import psutil


@dataclass
class NetworkInterface:
    name: str
    friendly_name: str
    mac: str | None
    is_up: bool
    speed_mbps: int | None
    addresses: list[str]
    is_ethernet: bool


def _is_ethernet_name(name: str) -> bool:
    combined = name.lower()
    if "loopback" in combined or combined.startswith("lo"):
        return False
    wifi_markers = ("wlan", "wifi", "wi-fi", "wireless", "wlp", "ath", "awdl")
    if any(m in combined for m in wifi_markers):
        return False
    eth_markers = ("eth", "en", "lan", "em", "eno", "ens", "enp", "usb")
    return any(m in combined for m in eth_markers)


def list_ethernet_interfaces() -> list[NetworkInterface]:
    """Ethernet candidate interfaces (Kali Linux)."""
    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    result: list[NetworkInterface] = []

    for name, st in stats.items():
        if not _is_ethernet_name(name):
            continue

        mac: str | None = None
        ip_list: list[str] = []
        for addr in addrs.get(name, []):
            if addr.family == psutil.AF_LINK or (
                hasattr(socket, "AF_PACKET") and addr.family == socket.AF_PACKET
            ):
                mac = addr.address if addr.address and addr.address != "00:00:00:00:00:00" else mac
            elif addr.family == socket.AF_INET:
                ip_list.append(addr.address)

        result.append(
            NetworkInterface(
                name=name,
                friendly_name=name,
                mac=mac,
                is_up=st.isup,
                speed_mbps=st.speed if st.speed > 0 else None,
                addresses=ip_list,
                is_ethernet=True,
            )
        )

    result.sort(key=lambda i: (not i.is_up, i.name))
    return result


def get_mac_for_interface(name: str) -> str | None:
    for nic in list_ethernet_interfaces():
        if nic.name == name:
            return nic.mac
    addrs = psutil.net_if_addrs().get(name, [])
    for addr in addrs:
        if addr.family == psutil.AF_LINK:
            return addr.address
    return None


def normalize_mac(mac: str) -> str:
    mac = mac.replace("-", ":").lower()
    return ":".join(f"{int(p, 16):02x}" for p in re.split(r"[:.]", mac) if p)
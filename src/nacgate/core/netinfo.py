from __future__ import annotations

import re
import socket
import subprocess
from pathlib import Path
from typing import Any

import psutil


def ipv4_addrs(iface: str) -> list[str]:
    out: list[str] = []
    for addr in psutil.net_if_addrs().get(iface, []):
        if addr.family == socket.AF_INET and addr.address:
            out.append(addr.address)
    return out


def ipv6_addrs(iface: str) -> list[str]:
    out: list[str] = []
    for addr in psutil.net_if_addrs().get(iface, []):
        if addr.family == socket.AF_INET6 and addr.address:
            out.append(addr.address.split("%")[0])
    return out


def default_gateway_ipv4() -> str | None:
    try:
        with open("/proc/net/route", encoding="utf-8", errors="ignore") as fh:
            next(fh, None)
            for line in fh:
                fields = line.split()
                if len(fields) < 4:
                    continue
                dest, gw, flags = fields[1], fields[2], fields[3]
                if dest == "00000000" and int(flags, 16) & 0x2:
                    return _ipv4_from_le_hex(gw)
    except (OSError, ValueError, StopIteration):
        pass
    try:
        r = subprocess.run(
            ["ip", "-4", "route", "show", "default"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        m = re.search(r"via\s+(\d+\.\d+\.\d+\.\d+)", r.stdout or "")
        if m:
            return m.group(1)
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def dns_servers() -> list[str]:
    servers: list[str] = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                if line.startswith("nameserver"):
                    parts = line.split()
                    if len(parts) >= 2:
                        servers.append(parts[1])
    except OSError:
        pass
    return servers


def search_domain() -> str | None:
    try:
        with open("/etc/resolv.conf", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                if line.startswith("search") or line.startswith("domain"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return parts[1]
    except OSError:
        pass
    try:
        fqdn = socket.getfqdn()
        if "." in fqdn:
            return fqdn.split(".", 1)[-1]
    except OSError:
        pass
    return None


def dhcp_hints(iface: str) -> dict[str, Any]:
    hints: dict[str, Any] = {}
    paths = [
        f"/var/lib/dhcp/dhclient.{iface}.leases",
        "/var/lib/dhcp/dhclient.leases",
        "/var/lib/dhcpcd/dhcpcd.leases",
    ]
    nm = Path("/var/lib/NetworkManager")
    if nm.is_dir():
        paths.extend(str(p) for p in nm.glob("*.lease"))
        paths.extend(str(p) for p in nm.glob("internal-*.lease"))
    for path in paths:
        try:
            content = Path(path).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for opt in ("vendor-class-identifier", "dhcp-server-identifier", "domain-name"):
            m = re.search(rf"option {opt} (.+);", content)
            if m:
                hints[opt] = m.group(1).strip('"')
        m = re.search(r"SERVER_ADDRESS=([0-9.]+)", content)
        if m:
            hints.setdefault("dhcp-server-identifier", m.group(1))
        if hints:
            break
    return hints


def _ipv4_from_le_hex(h: str) -> str:
    n = int(h, 16)
    return f"{n & 0xff}.{(n >> 8) & 0xff}.{(n >> 16) & 0xff}.{(n >> 24) & 0xff}"

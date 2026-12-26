from __future__ import annotations

from nacgate.core.models import Finding, ModuleResult, ScanContext, Severity
from nacgate.core.netinfo import (
    default_gateway_ipv4,
    dhcp_hints,
    dns_servers,
    ipv4_addrs,
    search_domain,
)
from nacgate.scanners.base import ScannerModule

VENDOR_OIDS: dict[str, str] = {
    "Cisco": "cisco",
    "Aruba": "aruba",
    "Juniper": "juniper",
    "Forescout": "forescout",
    "PacketFence": "packetfence",
    "Infoblox": "infoblox",
    "Microsoft": "microsoft",
    "Palette": "ise",
}


class DhcpDnsScanner(ScannerModule):
    module_id = "dhcp_dns"
    module_name = "DHCP / DNS and identity hints"

    def run(self, ctx: ScanContext, log) -> ModuleResult:
        findings: list[Finding] = []
        logs: list[str] = []
        iface = ctx.interface

        gw = default_gateway_ipv4()
        gws: list[str] = [gw] if gw else []
        ip_info = ipv4_addrs(iface)
        log(f"IPv4: {ip_info or 'none'}, default gateway: {gws or 'none'}")
        logs.append(f"ipv4={ip_info}, gw={gws}")

        if not ip_info:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="No IPv4 address obtained",
                    description="DHCP failed or L3 is restricted before NAC registration/captive portal.",
                    severity=Severity.MEDIUM,
                    recommendation="DHCP may be blocked until 802.1X or captive portal completes.",
                )
            )
            ctx.metadata["dhcp_limited"] = True
        else:
            ctx.metadata["dhcp_limited"] = False

        lease_hints = dhcp_hints(iface)
        if lease_hints:
            logs.append(f"lease_hints={lease_hints}")
            for key, val in lease_hints.items():
                vendor = self._guess_vendor(str(val))
                if vendor:
                    ctx.metadata.setdefault("nac_vendors", []).append(vendor)
                    findings.append(
                        Finding(
                            module=self.module_name,
                            title=f"Vendor hint from DHCP/lease: {vendor}",
                            description="May be an enterprise NAC or network infrastructure component.",
                            severity=Severity.INFO,
                            evidence=f"{key}={val}",
                        )
                    )

        nameservers = dns_servers()
        if nameservers:
            log(f"DNS servers: {', '.join(nameservers)}")
            internal = [d for d in nameservers if self._is_private(d)]
            if not internal and ip_info:
                findings.append(
                    Finding(
                        module=self.module_name,
                        title="External or guest DNS only",
                        description="May be a guest VLAN or a NAC segment before DNS filtering.",
                        severity=Severity.LOW,
                        evidence=", ".join(nameservers),
                    )
                )

        domain = search_domain()
        if domain:
            ctx.metadata["search_domain"] = domain
            log(f"Search domain: {domain}")
            if "guest" in domain.lower() or "portal" in domain.lower():
                findings.append(
                    Finding(
                        module=self.module_name,
                        title="Guest/portal-oriented DNS domain",
                        description="You may be on a NAC guest network or registration portal segment.",
                        severity=Severity.INFO,
                        evidence=domain,
                    )
                )

        return ModuleResult(
            module_id=self.module_id,
            module_name=self.module_name,
            status="success",
            duration_ms=0,
            findings=findings,
            logs=logs,
        )

    @staticmethod
    def _is_private(ip: str) -> bool:
        parts = ip.split(".")
        if len(parts) != 4:
            return False
        a, b = int(parts[0]), int(parts[1])
        return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)

    def _guess_vendor(self, text: str) -> str | None:
        low = text.lower()
        for name, token in VENDOR_OIDS.items():
            if token in low or name.lower() in low:
                return name
        if "ise" in low or "cisco-nac" in low:
            return "Cisco ISE"
        return None
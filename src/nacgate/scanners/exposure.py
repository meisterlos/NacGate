from __future__ import annotations

import socket

from nacgate.core.models import Finding, ModuleResult, ScanContext, Severity
from nacgate.core.netinfo import default_gateway_ipv4
from nacgate.scanners.base import ScannerModule

# Default gateway only, short timeout — not a scan; NAC segment leakage check.
ENTERPRISE_PORTS = (
    (22, "SSH"),
    (53, "DNS"),
    (88, "Kerberos"),
    (135, "RPC"),
    (139, "NetBIOS"),
    (389, "LDAP"),
    (443, "HTTPS"),
    (445, "SMB"),
    (636, "LDAPS"),
    (3389, "RDP"),
    (8080, "HTTP-alt"),
    (8443, "HTTPS-alt / portal"),
)


class ExposureScanner(ScannerModule):
    module_id = "exposure"
    module_name = "Gateway service leakage"
    requires_active = True

    def run(self, ctx: ScanContext, log) -> ModuleResult:
        findings: list[Finding] = []
        logs: list[str] = []

        gw = default_gateway_ipv4()
        if not gw:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="No default gateway",
                    description="No L3; service leakage test was not run.",
                    severity=Severity.INFO,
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
        log(f"Enterprise ports on gateway {gw} (TCP connect, 0.6s)...")
        open_ports: list[str] = []
        for port, name in ENTERPRISE_PORTS:
            if self._tcp_open(gw, port, 0.6):
                open_ports.append(f"{port}/{name}")
                logs.append(f"open {gw}:{port} ({name})")

        ctx.metadata["gateway"] = gw
        ctx.metadata["gateway_open"] = open_ports
        log("Open: " + (", ".join(open_ports) if open_ports else "none"))

        sensitive = [p for p in open_ports if any(x in p for x in ("SMB", "LDAP", "RDP", "Kerberos", "RPC", "SSH"))]
        if sensitive:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="Internal services visible from registration/access VLAN",
                    description=(
                        "AD/SMB/RDP reachable from a NAC quarantine or guest segment "
                        "is a policy gap and lateral-movement surface."
                    ),
                    severity=Severity.HIGH,
                    evidence=f"{gw} → " + ", ".join(sensitive),
                    recommendation="Quarantine ACL: DHCP/DNS/NAC portal/CRL only; deny AD and management planes.",
                )
            )
        elif open_ports:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="Limited services on the gateway",
                    description="Only web/DNS-like ports are open — may be a portal or management UI.",
                    severity=Severity.LOW,
                    evidence=f"{gw} → " + ", ".join(open_ports),
                )
            )
        else:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="Known enterprise ports closed on the gateway",
                    description="Short TCP probe got no AD/SMB/RDP response — segmentation may be healthy.",
                    severity=Severity.INFO,
                    evidence=gw,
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
    def _tcp_open(host: str, port: int, timeout: float) -> bool:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((host, port))
            return True
        except OSError:
            return False
        finally:
            sock.close()
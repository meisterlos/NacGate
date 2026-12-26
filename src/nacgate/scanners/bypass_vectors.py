from __future__ import annotations

import subprocess

from nacgate.core.interfaces import get_mac_for_interface, normalize_mac
from nacgate.core.models import Finding, ModuleResult, ScanContext, Severity
from nacgate.core.privileges import has_raw_capture
from nacgate.scanners.base import ScannerModule


class BypassVectorsScanner(ScannerModule):
    module_id = "bypass_vectors"
    module_name = "Bypass and policy gaps"

    def run(self, ctx: ScanContext, log) -> ModuleResult:
        findings: list[Finding] = []
        logs: list[str] = []
        eap_active = ctx.metadata.get("802.1x_active") is True
        portal = ctx.metadata.get("captive_portal") is True
        dhcp_ok = ctx.metadata.get("dhcp_limited") is False

        if not eap_active and dhcp_ok:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="Full L3 access without 802.1X",
                    description="MAC Authentication Bypass (MAB) or NAC-disabled scenario; unauthorized access via MAC spoofing.",
                    severity=Severity.HIGH,
                    recommendation="Require port-based 802.1X; use sticky MAC and anomaly detection for MAB.",
                    references=["IEEE 802.1X", "Cisco ISE MAB Hardening"],
                )
            )
            log("Critical: L3 present, no EAPOL.")

        if not eap_active and portal:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="Portal-based NAC — post-auth segmentation",
                    description="Assess portal bypass via DNS/HTTP tunnels or shared credentials.",
                    severity=Severity.MEDIUM,
                    recommendation="Posture checks, CoA (Change of Authorization), and a guest isolation VLAN.",
                )
            )

        mac = ctx.mac_address or get_mac_for_interface(ctx.interface)
        if mac:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="MAC identity visible",
                    description=f"Current MAC: {normalize_mac(mac)}. Spoofing tests (authorized pentest) are recommended in MAB-only environments.",
                    severity=Severity.LOW if eap_active else Severity.MEDIUM,
                    evidence=mac,
                )
            )

        if has_raw_capture():
            promisc = self._promisc_state(ctx.interface)
            if promisc:
                logs.append(f"promisc={promisc}")
                findings.append(
                    Finding(
                        module=self.module_name,
                        title="Promiscuous mode observation",
                        description="The interface may be promiscuous; relevant to traffic listening in some NAC bypass scenarios.",
                        severity=Severity.INFO,
                        evidence=promisc,
                    )
                )

        findings.append(
            Finding(
                module=self.module_name,
                title="Recommended enterprise controls",
                description="Minimum control set for distributed NAC.",
                severity=Severity.INFO,
                recommendation=(
                    "802.1X + EAP-TLS or EAP-TEAP; dynamic VLAN; external policy (ISE/Forescout); "
                    "DHCP snooping + DAI + IP Source Guard; guest isolation; continuous posture and CoA."
                ),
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
    def _promisc_state(iface: str) -> str | None:
        try:
            out = subprocess.run(
                ["ip", "link", "show", iface],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if "PROMISC" in out.stdout:
                return out.stdout.strip().split("\n")[0]
        except (OSError, subprocess.SubprocessError):
            pass
        return None
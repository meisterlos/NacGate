from __future__ import annotations

import psutil

from nacgate.core.interfaces import get_mac_for_interface, list_ethernet_interfaces
from nacgate.core.models import Finding, ModuleResult, ScanContext, Severity
from nacgate.scanners.base import ScannerModule


class LinkLayerScanner(ScannerModule):
    module_id = "link_layer"
    module_name = "Link and L2 profile"

    def run(self, ctx: ScanContext, log) -> ModuleResult:
        findings: list[Finding] = []
        logs: list[str] = []
        stats = psutil.net_if_stats().get(ctx.interface)
        mac = get_mac_for_interface(ctx.interface)
        ctx.mac_address = mac

        if not stats:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="Interface not found",
                    description="The selected interface is not visible on this system.",
                    severity=Severity.HIGH,
                    recommendation="Select the correct Ethernet interface or check the driver.",
                )
            )
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.module_name,
                status="error",
                duration_ms=0,
                findings=findings,
                logs=logs,
            )

        ctx.link_up = stats.isup
        log(f"Link: {'UP' if stats.isup else 'DOWN'}, MAC: {mac or 'unknown'}")
        logs.append(f"isup={stats.isup}, speed={stats.speed}, mac={mac}")

        if not stats.isup:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="No cable link or interface is down",
                    description="A NAC assessment cannot be completed without a physical link.",
                    severity=Severity.MEDIUM,
                    evidence=f"Interface {ctx.interface} is DOWN.",
                    recommendation="Plug in the Ethernet cable and bring the interface up.",
                )
            )

        if mac:
            locally_administered = int(mac.replace(":", "").replace("-", "")[1], 16) & 2
            if locally_administered:
                findings.append(
                    Finding(
                        module=self.module_name,
                        title="Locally administered (LAA) MAC address",
                        description="MAC spoofing or a virtual interface may be in use; MAC-based NAC policies are affected.",
                        severity=Severity.INFO,
                        evidence=mac,
                    )
                )

        dup_macs: dict[str, list[str]] = {}
        for nic in list_ethernet_interfaces():
            if nic.mac:
                dup_macs.setdefault(nic.mac.lower(), []).append(nic.name)
        if mac and len(dup_macs.get(mac.lower(), [])) > 1:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="Same MAC on multiple interfaces",
                    description="Bridging or virtualization can break NAC visibility.",
                    severity=Severity.LOW,
                    evidence=str(dup_macs.get(mac.lower())),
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

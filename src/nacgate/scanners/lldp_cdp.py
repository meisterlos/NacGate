from __future__ import annotations

from nacgate.core.capture import get_capture
from nacgate.core.models import Finding, ModuleResult, ScanContext, Severity
from nacgate.core.privileges import privilege_hint
from nacgate.scanners.base import ScannerModule

LLDP_ETYPE = 0x88CC
CDP_DST_MAC = "01:00:0c:cc:cc:cc"


class LldpCdpScanner(ScannerModule):
    module_id = "lldp_cdp"
    module_name = "LLDP / CDP neighbor discovery"

    def run(self, ctx: ScanContext, log) -> ModuleResult:
        findings: list[Finding] = []
        logs: list[str] = []
        cap = get_capture(ctx)

        if cap is None or cap.skipped_reason:
            reason = (cap.skipped_reason if cap else None) or privilege_hint()
            findings.append(
                Finding(
                    module=self.module_name,
                    title="LLDP/CDP analysis skipped",
                    description=reason,
                    severity=Severity.INFO,
                )
            )
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.module_name,
                status="skipped",
                duration_ms=0,
                findings=findings,
                logs=logs,
            )

        neighbors: list[str] = []
        for pkt in cap.ether_type(LLDP_ETYPE):
            neighbors.append("LLDP:frame")
        for pkt in cap.ether_dst(CDP_DST_MAC):
            neighbors.append("CDP:Cisco neighbor")

        if neighbors:
            uniq = sorted(set(neighbors))
            log(f"Neighbors: {uniq}")
            ctx.metadata["switch_fingerprint"] = uniq
            if any("CDP" in n for n in uniq):
                ctx.metadata.setdefault("nac_vendors", []).append("Cisco")
            findings.append(
                Finding(
                    module=self.module_name,
                    title="Switch neighbor information leak",
                    description="LLDP/CDP is advertised on the port; network mapping is easier.",
                    severity=Severity.LOW,
                    evidence="; ".join(uniq[:5]),
                    recommendation="Disable LLDP/CDP transmit/receive on access ports or restrict it by policy.",
                )
            )
        else:
            log("No LLDP/CDP observed (may be good practice).")
            findings.append(
                Finding(
                    module=self.module_name,
                    title="No LLDP/CDP advertisement",
                    description="Neighbor protocols are off on the access port — positive for defense.",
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
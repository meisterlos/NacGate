from __future__ import annotations

from nacgate.core.capture import get_capture
from nacgate.core.models import Finding, ModuleResult, ScanContext, Severity
from nacgate.core.privileges import privilege_hint
from nacgate.scanners.base import ScannerModule


class NameServicesScanner(ScannerModule):
    module_id = "name_services"
    module_name = "LLMNR / mDNS / NetBIOS"

    def run(self, ctx: ScanContext, log) -> ModuleResult:
        findings: list[Finding] = []
        logs: list[str] = []
        cap = get_capture(ctx)

        if cap is None or cap.skipped_reason:
            reason = (cap.skipped_reason if cap else None) or privilege_hint()
            findings.append(
                Finding(
                    module=self.module_name,
                    title="Name-resolution analysis skipped",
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

        hits = {
            "mdns": len(cap.udp_ports(5353)),
            "llmnr": len(cap.udp_ports(5355)),
            "nbns": len(cap.udp_ports(137)),
        }
        logs.append(str(hits))
        log(f"Packet counts: {hits}")
        ctx.metadata["name_services"] = hits

        if hits["llmnr"] or hits["nbns"]:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="LLMNR / NetBIOS broadcasts",
                    description="Name poisoning can harvest credentials; also a risk on quarantine VLANs.",
                    severity=Severity.HIGH,
                    evidence=f"LLMNR={hits['llmnr']}, NBNS={hits['nbns']}",
                    recommendation="Disable LLMNR and NetBIOS via GPO; require SMB signing.",
                )
            )
        if hits["mdns"]:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="mDNS (Bonjour) broadcast",
                    description="Device and service discovery; privacy leak on guest segments.",
                    severity=Severity.LOW,
                    evidence=f"mDNS packets={hits['mdns']}",
                    recommendation="Use mDNS flooding control / gateway proxy on access ports.",
                )
            )
        if not any(hits.values()):
            findings.append(
                Finding(
                    module=self.module_name,
                    title="No local name broadcasts seen",
                    description="No LLMNR/mDNS/NBNS in the shared capture.",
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
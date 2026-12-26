from __future__ import annotations

from nacgate.core.capture import get_capture
from nacgate.core.models import Finding, ModuleResult, ScanContext, Severity
from nacgate.core.privileges import privilege_hint
from nacgate.scanners.base import ScannerModule

STP_DST = "01:80:c2:00:00:00"
DTP_DST = "01:00:0c:cc:cc:cc"


class VlanStpScanner(ScannerModule):
    module_id = "vlan_stp"
    module_name = "VLAN / STP / DTP"

    def run(self, ctx: ScanContext, log) -> ModuleResult:
        findings: list[Finding] = []
        logs: list[str] = []
        cap = get_capture(ctx)

        if cap is None or cap.skipped_reason:
            reason = (cap.skipped_reason if cap else None) or privilege_hint()
            findings.append(
                Finding(
                    module=self.module_name,
                    title="L2 control-protocol analysis skipped",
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

        stats = {"stp": 0, "dot1q": 0, "vlans": set(), "dtp": 0}
        for pkt in cap.packets:
            dst = ""
            etype = 0
            try:
                eth = pkt.getlayer("Ether")
                dst = str(eth.dst or "").lower()
                etype = int(eth.type)
            except (AttributeError, TypeError, ValueError):
                pass
            if dst == STP_DST:
                stats["stp"] += 1
            if dst == DTP_DST and etype != 0x88CC:
                stats["dtp"] += 1
            if pkt.haslayer("Dot1Q"):
                stats["dot1q"] += 1
                try:
                    stats["vlans"].add(int(pkt.getlayer("Dot1Q").vlan))
                except (TypeError, ValueError, AttributeError):
                    pass

        vlans = sorted(stats["vlans"])
        logs.append(f"stp={stats['stp']} dot1q={stats['dot1q']} vlans={vlans} dtp={stats['dtp']}")
        log(logs[-1])
        ctx.metadata["stp_seen"] = stats["stp"] > 0
        ctx.metadata["vlans_seen"] = vlans

        if stats["stp"]:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="STP BPDU visible",
                    description="Spanning-tree leak on an access port; topology discovery surface.",
                    severity=Severity.MEDIUM,
                    evidence=f"{stats['stp']} BPDU",
                    recommendation="BPDU Guard + Root Guard + PortFast on access ports.",
                )
            )
        if vlans:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="802.1Q VLAN tag leakage",
                    description="Trunk or VLAN-hopping candidate; multiple VLAN IDs were seen.",
                    severity=Severity.HIGH,
                    evidence="VLAN ID: " + ", ".join(str(v) for v in vlans),
                    recommendation="Access port: switchport mode access; unused native VLAN; disable DTP.",
                )
            )
            ctx.metadata.setdefault("nac_indicators", []).append("802.1Q")
        if stats["dtp"] and not vlans:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="Cisco DTP / control MAC traffic",
                    description="Dynamic Trunking Protocol may still be enabled — VLAN hopping risk.",
                    severity=Severity.MEDIUM,
                    evidence=f"dst 01:00:0c:cc:cc:cc packets={stats['dtp']}",
                    recommendation="switchport nonegotiate; disable DTP.",
                )
            )
        if not stats["stp"] and not vlans:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="No STP/VLAN leakage",
                    description="No BPDU or tagged frames in the shared capture — access-port hardening may be healthy.",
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
from __future__ import annotations

from nacgate.core.capture import get_capture
from nacgate.core.models import Finding, ModuleResult, ScanContext, Severity
from nacgate.core.privileges import privilege_hint
from nacgate.core.netinfo import ipv6_addrs
from nacgate.scanners.base import ScannerModule


class IPv6Scanner(ScannerModule):
    module_id = "ipv6"
    module_name = "IPv6 / RA (NAC bypass vector)"

    def run(self, ctx: ScanContext, log) -> ModuleResult:
        findings: list[Finding] = []
        logs: list[str] = []
        iface = ctx.interface

        ipv6 = ipv6_addrs(iface)
        log(f"IPv6 addresses: {ipv6 or 'none'}")
        logs.append(f"ipv6={ipv6}")
        ctx.metadata["ipv6_addrs"] = ipv6

        global_unicast = [a for a in ipv6 if not a.lower().startswith("fe80") and a != "::1"]
        link_local = [a for a in ipv6 if a.lower().startswith("fe80")]

        if global_unicast:
            ctx.metadata["ipv6_global"] = True
            findings.append(
                Finding(
                    module=self.module_name,
                    title="IPv6 global address present",
                    description=(
                        "Many NAC deployments enforce IPv4/802.1X only; SLAAC or DHCPv6 can "
                        "allow out-of-policy access over IPv6 (dual-stack bypass)."
                    ),
                    severity=Severity.HIGH if ctx.metadata.get("802.1x_active") is not True else Severity.MEDIUM,
                    evidence=", ".join(global_unicast),
                    recommendation="Enable IPv6 RA Guard and DHCPv6 Guard on the access VLAN; add IPv6 posture and ACLs in ISE/NAC.",
                )
            )
        elif link_local:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="IPv6 link-local only",
                    description="No global IPv6; listen for RA to confirm dual-stack risk.",
                    severity=Severity.INFO,
                    evidence=", ".join(link_local),
                )
            )
        else:
            findings.append(
                Finding(
                    module=self.module_name,
                    title="No IPv6 address",
                    description="No IPv6 on the interface — IPv6 may be disabled (positive) or no RA has been received yet.",
                    severity=Severity.INFO,
                )
            )

        ra_seen = self._sniff_ra(ctx, log, logs)
        if ra_seen:
            ctx.metadata.setdefault("nac_indicators", []).append("IPv6 RA")
            findings.append(
                Finding(
                    module=self.module_name,
                    title="IPv6 Router Advertisement broadcast",
                    description="SLAAC can assign an address; if NAC is IPv4-only this vector bypasses policy.",
                    severity=Severity.HIGH,
                    evidence=ra_seen,
                    recommendation="Enable IPv6 RA Guard and hop-limit checks on the switch; disable unnecessary IPv6.",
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

    def _sniff_ra(self, ctx: ScanContext, log, logs: list[str]) -> str | None:
        cap = get_capture(ctx)
        if cap is None or cap.skipped_reason:
            log((cap.skipped_reason if cap else privilege_hint()) + " — RA analysis skipped.")
            return None
        seen: list[str] = []
        for pkt in cap.has_layer("ICMPv6ND_RA"):
            src = "?"
            if pkt.haslayer("IPv6"):
                try:
                    src = str(pkt.getlayer("IPv6").src)
                except AttributeError:
                    pass
            seen.append(src)
        if seen:
            uniq = sorted(set(seen))
            log(f"RA sources: {uniq}")
            return "RA src=" + ", ".join(uniq)
        log("No RA observed.")
        return None
from __future__ import annotations

from nacgate.core.capture import get_capture
from nacgate.core.models import Finding, ModuleResult, ScanContext, Severity
from nacgate.core.privileges import privilege_hint
from nacgate.scanners.base import ScannerModule

EAP_NAMES = {
    1: "Identity",
    4: "MD5",
    13: "TLS",
    17: "LEAP",
    21: "TTLS",
    25: "PEAP",
    26: "MSCHAPv2",
    43: "FAST",
    55: "TEAP",
}


class Eapol8021xScanner(ScannerModule):
    module_id = "eapol_8021x"
    module_name = "802.1X / EAPOL detection"

    def run(self, ctx: ScanContext, log) -> ModuleResult:
        findings: list[Finding] = []
        logs: list[str] = []
        cap = get_capture(ctx)

        if cap is None or cap.skipped_reason:
            reason = (cap.skipped_reason if cap else None) or privilege_hint()
            log(f"EAPOL analysis skipped: {reason}")
            findings.append(
                Finding(
                    module=self.module_name,
                    title="EAPOL scan limited",
                    description="802.1X detection requires the shared capture.",
                    severity=Severity.INFO,
                    recommendation=reason,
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

        if cap.error:
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.module_name,
                status="error",
                duration_ms=0,
                findings=[],
                logs=logs,
                error=cap.error,
            )

        packets = cap.ether_type(0x888E) or cap.has_layer("EAPOL")
        log(f"EAPOL in shared pcap: {len(packets)} / {len(cap.packets)} packets")

        if packets:
            ctx.metadata["802.1x_active"] = True
            ctx.metadata.setdefault("nac_indicators", []).append("802.1X/EAPOL")
            types_seen: set[int] = set()
            eap_types: set[int] = set()
            for pkt in packets:
                if pkt.haslayer("EAPOL"):
                    try:
                        types_seen.add(int(pkt.getlayer("EAPOL").type))
                    except (AttributeError, TypeError, ValueError):
                        pass
                if pkt.haslayer("EAP"):
                    try:
                        eap_types.add(int(pkt.getlayer("EAP").type))
                    except (AttributeError, TypeError, ValueError):
                        pass
            named = [EAP_NAMES.get(t, str(t)) for t in sorted(eap_types)]
            ctx.metadata["eap_methods"] = named
            logs.append(f"eapol_count={len(packets)}, types={types_seen}, eap={named}")
            log(f"EAP methods: {named or '—'}")

            findings.append(
                Finding(
                    module=self.module_name,
                    title="802.1X (EAPOL) active",
                    description="Port-level authentication (NAC) indicator on the switch.",
                    severity=Severity.INFO,
                    evidence=f"{len(packets)} EAPOL, EAPOL type={types_seen}, EAP={named or '—'}",
                    recommendation="Use EAP-TLS or EAP-TEAP; keep MAB as fallback only.",
                )
            )
            if 4 in eap_types or 17 in eap_types:
                findings.append(
                    Finding(
                        module=self.module_name,
                        title="Weak EAP method (MD5 / LEAP)",
                        description="Legacy EAP types are breakable and are not suitable for enterprise NAC.",
                        severity=Severity.HIGH,
                        evidence=", ".join(named),
                        recommendation="Disable EAP-MD5 and LEAP; allow TLS-based methods only.",
                    )
                )
            if 25 in eap_types and 13 not in eap_types:
                findings.append(
                    Finding(
                        module=self.module_name,
                        title="EAP-PEAP (server certificate is critical)",
                        description="PEAP relies on user passwords; disabling certificate validation enables credential theft.",
                        severity=Severity.MEDIUM,
                        recommendation="Pin the server certificate on clients; prefer EAP-TLS where possible.",
                    )
                )
            if 1 in types_seen:
                findings.append(
                    Finding(
                        module=self.module_name,
                        title="EAPOL-Start observed",
                        description="An authentication session was started by the supplicant or the switch.",
                        severity=Severity.INFO,
                    )
                )
        else:
            ctx.metadata["802.1x_active"] = False
            ctx.metadata["eap_methods"] = []
            log("No EAPOL traffic observed.")
            if ctx.link_up:
                findings.append(
                    Finding(
                        module=self.module_name,
                        title="No 802.1X traffic detected",
                        description="The port may be MAB-only, captive portal, or NAC may be disabled.",
                        severity=Severity.MEDIUM,
                        evidence=f"shared capture {int(cap.duration_sec)} s, no 0x888e",
                        recommendation="Require 802.1X for enterprise access; assess MAB spoofing risk.",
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
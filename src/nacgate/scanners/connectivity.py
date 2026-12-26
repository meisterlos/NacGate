from __future__ import annotations

import subprocess

from nacgate.core.models import Finding, ModuleResult, ScanContext, Severity
from nacgate.core.netinfo import default_gateway_ipv4
from nacgate.scanners.base import ScannerModule

PING_TARGETS = ("8.8.8.8", "1.1.1.1")


class ConnectivityScanner(ScannerModule):
    module_id = "connectivity"
    module_name = "Segmentation and access test"
    requires_active = True

    def run(self, ctx: ScanContext, log) -> ModuleResult:
        findings: list[Finding] = []
        logs: list[str] = []

        for target in PING_TARGETS:
            ok, detail = self._ping(target)
            log(f"Ping {target}: {'OK' if ok else 'FAIL'} {detail}")
            logs.append(f"ping {target}={ok} {detail}")

        gw_reachable = False
        gw_ip = default_gateway_ipv4()
        if gw_ip:
            ok, _ = self._ping(gw_ip)
            gw_reachable = ok
            log(f"Default gateway {gw_ip}: {'reachable' if ok else 'unreachable'}")
            if ok and ctx.metadata.get("802.1x_active") is False:
                findings.append(
                    Finding(
                        module=self.module_name,
                        title="Gateway reachable without 802.1X",
                        description="Router access before registration or with a weak policy.",
                        severity=Severity.MEDIUM,
                        evidence=gw_ip,
                    )
                )

        external_ok = any(self._ping(t)[0] for t in PING_TARGETS)
        if external_ok:
            ctx.metadata["internet_reachable"] = True
            if ctx.metadata.get("captive_portal"):
                findings.append(
                    Finding(
                        module=self.module_name,
                        title="Internet access plus portal indicator",
                        description="May be guest internet or a loose post-registration policy.",
                        severity=Severity.LOW,
                    )
                )
        else:
            ctx.metadata["internet_reachable"] = False
            if ctx.metadata.get("dhcp_limited") is False:
                findings.append(
                    Finding(
                        module=self.module_name,
                        title="Internal network present, no external access",
                        description="Quarantine or registration VLAN — a positive segmentation signal.",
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

    def _ping(self, host: str) -> tuple[bool, str]:
        try:
            r = subprocess.run(
                ["ping", "-c", "1", "-W", "2", host],
                capture_output=True,
                text=True,
                timeout=5,
            )
            return r.returncode == 0, (r.stdout or "")[:200]
        except (OSError, subprocess.SubprocessError) as exc:
            return False, str(exc)
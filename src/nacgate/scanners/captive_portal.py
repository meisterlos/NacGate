from __future__ import annotations

import socket
from urllib.parse import urlparse

import requests

from nacgate.core.models import Finding, ModuleResult, ScanContext, Severity
from nacgate.scanners.base import ScannerModule

PROBE_URLS = (
    "http://connectivitycheck.gstatic.com/generate_204",
    "http://www.msftconnecttest.com/connecttest.txt",
    "http://captive.apple.com/hotspot-detect.html",
    "http://neverssl.com/",
)


class CaptivePortalScanner(ScannerModule):
    module_id = "captive_portal"
    module_name = "Captive portal / registration network"
    requires_active = True

    def run(self, ctx: ScanContext, log) -> ModuleResult:
        findings: list[Finding] = []
        logs: list[str] = []
        session = requests.Session()
        session.headers.update(
            {
                "User-Agent": "NACGate/0.3 Enterprise Assessment (authorized use only)",
            }
        )

        redirect_hosts: set[str] = set()
        for url in PROBE_URLS:
            try:
                resp = session.get(url, allow_redirects=True, timeout=8)
                final = resp.url
                logs.append(f"{url} -> {resp.status_code} final={final}")
                host = urlparse(final).netloc
                if host and host != urlparse(url).netloc:
                    redirect_hosts.add(host)
                ctx.metadata.setdefault("portal_bodies", []).append((resp.text or "")[:4000])
                ctx.metadata.setdefault("portal_urls", []).append(final)
            except requests.RequestException as exc:
                logs.append(f"{url} failed: {exc}")

        if redirect_hosts:
            log(f"Redirect detected: {', '.join(redirect_hosts)}")
            ctx.metadata["captive_portal"] = True
            ctx.metadata["portal_hosts"] = sorted(redirect_hosts)
            ctx.metadata.setdefault("nac_indicators", []).append("Captive Portal")
            findings.append(
                Finding(
                    module=self.module_name,
                    title="Captive portal or registration redirect",
                    description="HTTP probes were redirected to a different authentication/registration server.",
                    severity=Severity.MEDIUM,
                    evidence=", ".join(sorted(redirect_hosts)),
                    recommendation="Require portal TLS, HSTS, and identity-provider integration; disable plaintext HTTP portals.",
                )
            )
        else:
            ctx.metadata["captive_portal"] = False
            log("No standard captive-portal redirect observed.")

        # DNS hijack check for probe domain
        try:
            ip = socket.gethostbyname("neverssl.com")
            if self._is_private(ip):
                findings.append(
                    Finding(
                        module=self.module_name,
                        title="DNS reply is a private IP (walled garden)",
                        description="Pre-registration restriction via NAC walled garden or DNS redirect.",
                        severity=Severity.INFO,
                        evidence=f"neverssl.com -> {ip}",
                    )
                )
                ctx.metadata.setdefault("nac_indicators", []).append("Walled Garden DNS")
        except OSError:
            pass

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
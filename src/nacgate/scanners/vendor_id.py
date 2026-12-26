from __future__ import annotations

import socket
import ssl
import subprocess

import requests

try:
    import urllib3

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except Exception:
    pass

from nacgate.core.capture import get_capture
from nacgate.core.fingerprints import match_text, prefer_specific
from nacgate.core.models import Finding, ModuleResult, ScanContext, Severity
from nacgate.core.profiles import ScanProfile, parse_profile
from nacgate.scanners.base import ScannerModule


class VendorIdScanner(ScannerModule):
    module_id = "vendor_id"
    module_name = "NAC vendor and portal TLS"

    def run(self, ctx: ScanContext, log) -> ModuleResult:
        findings: list[Finding] = []
        logs: list[str] = []
        blobs: list[str] = []
        profile = parse_profile(ctx.metadata.get("profile"))

        cap = get_capture(ctx)
        if cap and cap.packets:
            blobs.append(self._dhcp_blob(cap.packets))
            blobs.append(self._lldp_blob(cap.packets))

        for v in ctx.metadata.get("nac_vendors") or []:
            blobs.append(str(v))
        for host in ctx.metadata.get("portal_hosts") or []:
            blobs.append(str(host))
        for body in ctx.metadata.get("portal_bodies") or []:
            blobs.append(str(body))
        for url in ctx.metadata.get("portal_urls") or []:
            blobs.append(str(url))
        if ctx.metadata.get("search_domain"):
            blobs.append(str(ctx.metadata["search_domain"]))

        tls_notes: list[str] = []
        if profile is ScanProfile.STANDARD:
            hosts = list(dict.fromkeys(ctx.metadata.get("portal_hosts") or []))
            for host in hosts[:4]:
                host_only = host.split(":")[0].split("/")[0]
                if not host_only:
                    continue
                info = self._tls_inspect(host_only, log, logs)
                if info:
                    blobs.append(info.get("subject", ""))
                    blobs.append(info.get("issuer", ""))
                    blobs.append(info.get("san", ""))
                    tls_notes.append(
                        f"{host_only}: subject={info.get('subject') or '—'} "
                        f"issuer={info.get('issuer') or '—'} hsts={info.get('hsts')}"
                    )
                    if info.get("self_signed"):
                        findings.append(
                            Finding(
                                module=self.module_name,
                                title="Portal certificate is untrusted / self-signed",
                                description="Weak TLS on the registration portal increases phishing and MITM risk.",
                                severity=Severity.MEDIUM,
                                evidence=info.get("issuer") or host_only,
                                recommendation="Use a certificate signed by the enterprise CA, plus HSTS and HSTS preload.",
                            )
                        )
                    if info.get("hsts") is False:
                        findings.append(
                            Finding(
                                module=self.module_name,
                                title="No HSTS on the portal",
                                description="The HTTPS portal can be downgraded to HTTP or left open to SSL-strip.",
                                severity=Severity.LOW,
                                evidence=host_only,
                                recommendation="Require the Strict-Transport-Security header.",
                            )
                        )

        hits = prefer_specific(match_text(*blobs))
        ctx.metadata["vendor_hits"] = [{"name": h.name, "confidence": h.confidence, "reason": h.reason} for h in hits]
        for h in hits:
            ctx.metadata.setdefault("nac_vendors", []).append(h.name)
            ctx.metadata.setdefault("nac_indicators", []).append(h.name)
            log(f"{h.name} ({h.confidence}): {h.reason}")
            findings.append(
                Finding(
                    module=self.module_name,
                    title=f"Possible NAC / infrastructure: {h.name}",
                    description="Matched fingerprint (DHCP, LLDP/CDP, portal URL, TLS identity).",
                    severity=Severity.INFO if h.confidence != "high" else Severity.LOW,
                    evidence=f"{h.confidence} — {h.reason}",
                    recommendation=self._vendor_advice(h.name),
                )
            )

        if tls_notes:
            logs.extend(tls_notes)
            ctx.metadata["tls_notes"] = tls_notes

        if not hits:
            log("No clear vendor signature.")
            findings.append(
                Finding(
                    module=self.module_name,
                    title="Vendor fingerprint unclear",
                    description="No clear ISE/ClearPass/Forescout/PacketFence/FortiNAC signature; NAC may be off if 802.1X or a portal is also missing.",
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

    def _dhcp_blob(self, packets) -> str:
        parts: list[str] = []
        for pkt in packets:
            if not pkt.haslayer("DHCP"):
                continue
            try:
                opts = pkt.getlayer("DHCP").options or []
            except AttributeError:
                continue
            for opt in opts:
                if isinstance(opt, tuple) and len(opt) >= 2:
                    parts.append(str(opt[0]))
                    parts.append(str(opt[1]))
        return " ".join(parts)

    def _lldp_blob(self, packets) -> str:
        chunks: list[str] = []
        for pkt in packets:
            raw = bytes(pkt.original) if hasattr(pkt, "original") and pkt.original else bytes(pkt)
            try:
                chunks.append(raw.decode("utf-8", errors="ignore"))
            except Exception:  # noqa: BLE001
                continue
        return " ".join(chunks)[:8000]

    def _tls_inspect(self, host: str, log, logs: list[str]) -> dict[str, object] | None:
        try:
            ip = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)[0][4][0]
        except OSError as exc:
            logs.append(f"TLS resolve failed {host}: {exc}")
            return None

        info: dict[str, object] = {"host": host, "ip": ip, "hsts": None, "self_signed": False}
        try:
            try:
                pem = ssl.get_server_certificate((host, 443), timeout=6)
            except TypeError:
                pem = ssl.get_server_certificate((host, 443))
            parsed = self._openssl_meta(pem)
            info.update(parsed)
            if parsed.get("subject") and parsed.get("issuer") and parsed["subject"] == parsed["issuer"]:
                info["self_signed"] = True
        except Exception as exc:  # noqa: BLE001
            logs.append(f"Certificate not obtained {host}: {exc}")

        try:
            resp = requests.get(
                f"https://{host}/",
                timeout=6,
                allow_redirects=True,
                verify=False,
                headers={"User-Agent": "NACGate/0.3 authorized-assessment"},
            )
            info["hsts"] = "strict-transport-security" in {k.lower() for k in resp.headers}
            info["server"] = resp.headers.get("Server", "")
            logs.append(f"HTTPS {host} {resp.status_code} server={info.get('server')}")
        except requests.RequestException as exc:
            logs.append(f"HTTPS {host}: {exc}")
            info["hsts"] = False

        log(f"TLS {host}: {info.get('subject') or '—'}")
        return info

    @staticmethod
    def _openssl_meta(pem: str) -> dict[str, str]:
        out: dict[str, str] = {}
        try:
            r = subprocess.run(
                ["openssl", "x509", "-noout", "-subject", "-issuer", "-ext", "subjectAltName"],
                input=pem,
                capture_output=True,
                text=True,
                timeout=5,
            )
            text = (r.stdout or "") + (r.stderr or "")
            for line in text.splitlines():
                low = line.lower()
                if low.startswith("subject="):
                    out["subject"] = line.split("=", 1)[-1].strip()
                elif low.startswith("issuer="):
                    out["issuer"] = line.split("=", 1)[-1].strip()
                elif "dns:" in low:
                    out["san"] = line.strip()
        except (OSError, subprocess.SubprocessError):
            pass
        return out

    @staticmethod
    def _vendor_advice(name: str) -> str:
        table = {
            "Cisco ISE": "Disable low-impact mode; 802.1X + dACL/SGT; keep the MAB exception list tight; IPv6 policy.",
            "Aruba ClearPass": "Quarantine VLAN via enforcement profile; HTTPS captive; review role mapping.",
            "Forescout": "Posture + continuous assessment; verify IPv6 and guest isolation policies.",
            "PacketFence": "Registration/isolation VLAN ACL; portal TLS; VoIP/MAB detail.",
            "FortiNAC": "Separate NAC VLANs with firewall policy; keep RDP/SMB closed from quarantine.",
        }
        return table.get(name, "Require 802.1X, dynamic VLAN, quarantine ACL, and IPv6 Guard.")
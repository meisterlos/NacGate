from __future__ import annotations

import platform
import socket
from datetime import datetime, timezone
from typing import Callable

from nacgate.core.capture import DEFAULT_CAPTURE_SEC, run_capture
from nacgate.core.controls import apply_control_mapping
from nacgate.core.interfaces import get_mac_for_interface, list_ethernet_interfaces
from nacgate.core.maturity import compute_maturity
from nacgate.core.models import ModuleResult, ScanContext, ScanReport, Severity
from nacgate.core.profiles import ScanProfile, parse_profile
from nacgate.core.report_paths import ScanBundle, create_scan_bundle
from nacgate.scanners.base import ScannerModule
from nacgate.scanners.bypass_vectors import BypassVectorsScanner
from nacgate.scanners.captive_portal import CaptivePortalScanner
from nacgate.scanners.connectivity import ConnectivityScanner
from nacgate.scanners.dhcp_dns import DhcpDnsScanner
from nacgate.scanners.eapol_8021x import Eapol8021xScanner
from nacgate.scanners.exposure import ExposureScanner
from nacgate.scanners.ipv6 import IPv6Scanner
from nacgate.scanners.lldp_cdp import LldpCdpScanner
from nacgate.scanners.link_layer import LinkLayerScanner
from nacgate.scanners.name_services import NameServicesScanner
from nacgate.scanners.vendor_id import VendorIdScanner
from nacgate.scanners.vlan_stp import VlanStpScanner

ProgressCallback = Callable[[str, float], None]
LogCallback = Callable[[str], None]

BASELINE_HARDENING = [
    "Require 802.1X (EAP-TLS or EAP-TEAP); MAB only for printers/IoT with sticky MAC + anomaly detection.",
    "Dynamic VLAN / SGT; deny-by-default ACL for guest and quarantine.",
    "DHCP snooping + Dynamic ARP Inspection + IP Source Guard.",
    "IPv6 RA Guard and DHCPv6 Guard; disable unnecessary dual-stack.",
    "Access port: mode access, nonegotiate, BPDU Guard, PortFast.",
    "Disable LLMNR/NetBIOS; require SMB signing.",
    "Captive portal HTTPS-only; HSTS; identity-provider integration.",
    "Posture (agent/agentless) + CoA; continuous reassessment.",
]


def default_modules() -> list[ScannerModule]:
    return [
        LinkLayerScanner(),
        DhcpDnsScanner(),
        Eapol8021xScanner(),
        LldpCdpScanner(),
        IPv6Scanner(),
        VlanStpScanner(),
        NameServicesScanner(),
        CaptivePortalScanner(),
        VendorIdScanner(),
        ConnectivityScanner(),
        ExposureScanner(),
        BypassVectorsScanner(),
    ]


def run_assessment(
    interface: str,
    log: LogCallback,
    progress: ProgressCallback | None = None,
    modules: list[ScannerModule] | None = None,
    profile: str | ScanProfile | None = None,
    capture_sec: int = DEFAULT_CAPTURE_SEC,
    bundle: ScanBundle | None = None,
) -> ScanReport:
    profile_e = parse_profile(profile)
    hostname = socket.gethostname()
    ctx = ScanContext(
        interface=interface,
        hostname=hostname,
        platform=f"{platform.system()} {platform.release()}",
        mac_address=get_mac_for_interface(interface),
    )
    ctx.metadata["profile"] = profile_e.value
    bundle = bundle or create_scan_bundle(interface)
    ctx.metadata["output_dir"] = str(bundle.folder)
    log(f"Profile: {profile_e.label}")
    log(f"Output folder: {bundle.folder}")

    if progress:
        progress("Shared packet capture...", 0.02)
    cap = run_capture(interface, capture_sec, bundle.pcap, log, progress)
    ctx.metadata["capture"] = cap
    ctx.metadata["pcap_path"] = str(cap.pcap_path) if cap.pcap_path else None
    ctx.metadata["capture_count"] = len(cap.packets)
    ctx.metadata["scan_bundle"] = bundle

    mods = modules or default_modules()
    results: list[ModuleResult] = []
    total = max(1, len(mods))
    for idx, mod in enumerate(mods):
        if getattr(mod, "requires_active", False) and not profile_e.allows_active:
            log(f"--- {mod.module_name} (passive profile, skipped) ---")
            results.append(
                ModuleResult(
                    module_id=mod.module_id,
                    module_name=mod.module_name,
                    status="skipped",
                    duration_ms=0,
                    logs=["Passive profile: no HTTP/ping/TCP probes."],
                )
            )
            continue
        if progress:
            progress(f"{mod.module_name} running...", 0.42 + 0.55 * (idx / total))
        log(f"--- {mod.module_name} ---")

        def mod_log(msg: str, _m=mod):
            log(f"  [{_m.module_id}] {msg}")

        mr = mod._wrap_run(ctx, mod_log)
        results.append(mr)
        for line in mr.logs:
            log(f"  {line}")
        if mr.error:
            log(f"  ERROR: {mr.error}")

    if progress:
        progress("Generating report...", 1.0)

    # Keep CaptureSession / bundle out of the HTML report metadata
    ctx.metadata.pop("capture", None)
    ctx.metadata.pop("scan_bundle", None)

    indicators = list(dict.fromkeys(ctx.metadata.get("nac_indicators", [])))
    nac_detected = bool(
        indicators
        or ctx.metadata.get("802.1x_active")
        or ctx.metadata.get("captive_portal")
        or ctx.metadata.get("vendor_hits")
        or ctx.metadata.get("nac_vendors")
    )
    for mr in results:
        apply_control_mapping(mr.findings)

    risk = _compute_risk_score(results)
    label = _risk_label(risk)
    m_level, m_name, m_desc, m_notes = compute_maturity(ctx)
    finished = datetime.now(timezone.utc)
    duration = max(0.0, (finished - ctx.started_at).total_seconds())
    summary = _executive_summary(ctx, indicators, nac_detected, risk, label, profile_e, m_level, m_name, m_desc)

    return ScanReport(
        context=ctx,
        finished_at=finished,
        module_results=results,
        executive_summary=summary,
        risk_score=risk,
        risk_label=label,
        nac_detected=nac_detected,
        nac_indicators=indicators,
        duration_sec=duration,
        hardening=_hardening(results),
        profile=profile_e.value,
        pcap_path=ctx.metadata.get("pcap_path"),
        output_dir=str(bundle.folder),
        maturity_level=m_level,
        maturity_name=m_name,
        maturity_notes=m_notes,
    )


def _compute_risk_score(module_results) -> int:
    weights = {
        Severity.CRITICAL: 25,
        Severity.HIGH: 18,
        Severity.MEDIUM: 10,
        Severity.LOW: 4,
        Severity.INFO: 0,
    }
    score = 0
    for mr in module_results:
        for f in mr.findings:
            score += weights.get(f.severity, 0)
    return min(100, score)


def _risk_label(score: int) -> str:
    if score >= 70:
        return "Critical"
    if score >= 45:
        return "High"
    if score >= 25:
        return "Medium"
    if score >= 10:
        return "Low"
    return "Info"


def _executive_summary(
    ctx: ScanContext,
    indicators: list[str],
    nac: bool,
    risk: int,
    label: str,
    profile: ScanProfile,
    maturity_level: int,
    maturity_name: str,
    maturity_desc: str,
) -> str:
    nic = next((n for n in list_ethernet_interfaces() if n.name == ctx.interface), None)
    link = "up" if ctx.link_up else "down"
    nac_txt = "detected" if nac else "no clear indicator"
    ind = ", ".join(indicators) if indicators else "—"
    eap = ctx.metadata.get("802.1x_active")
    eap_txt = "active" if eap is True else "not seen" if eap is False else "not measured"
    methods = ctx.metadata.get("eap_methods") or []
    method_txt = ", ".join(methods) if methods else "—"
    vendors = []
    for h in ctx.metadata.get("vendor_hits") or []:
        vendors.append(h.get("name", ""))
    vendor_txt = ", ".join(v for v in vendors if v) or "unknown"
    pcap = ctx.metadata.get("pcap_path") or "none"
    return (
        f"{ctx.interface} ({nic.friendly_name if nic else ctx.interface}) · profile {profile.label}. "
        f"Link {link}; 802.1X {eap_txt} (EAP: {method_txt}). "
        f"Likely infrastructure: {vendor_txt}. NAC: {nac_txt}. Indicators: {ind}. "
        f"NAC maturity {maturity_level}/4 ({maturity_name}): {maturity_desc} "
        f"Risk {risk}/100 ({label}). Evidence pcap: {pcap}."
    )


def _hardening(module_results) -> list[str]:
    seen: list[str] = []
    for mr in module_results:
        for f in mr.findings:
            rec = (f.recommendation or "").strip()
            if rec and rec not in seen and f.severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM):
                seen.append(rec)
    for item in BASELINE_HARDENING:
        if item not in seen:
            seen.append(item)
    return seen[:14]
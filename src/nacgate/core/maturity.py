from __future__ import annotations

from nacgate.core.models import ScanContext

LEVELS = {
    0: ("Closed", "No 802.1X; full L3 access over the cable. NAC is effectively off."),
    1: ("Portal", "Registration/captive portal present; no port-based 802.1X."),
    2: ("Weak 802.1X / MAB", "802.1X with weak EAP or MAC Authentication Bypass (MAB)."),
    3: ("Enterprise 802.1X", "Port-based identity with EAP-TLS or EAP-TEAP."),
    4: ("Mature", "Strong 802.1X plus no IPv6/L2 leakage and quarantine isolation."),
}


def compute_maturity(ctx: ScanContext) -> tuple[int, str, str, list[str]]:
    eap = ctx.metadata.get("802.1x_active")
    methods = [m.upper() for m in (ctx.metadata.get("eap_methods") or [])]
    portal = ctx.metadata.get("captive_portal") is True
    dhcp_ok = ctx.metadata.get("dhcp_limited") is False
    ra = "IPv6 RA" in (ctx.metadata.get("nac_indicators") or [])
    vlans = bool(ctx.metadata.get("vlans_seen"))
    names = ctx.metadata.get("name_services") or {}
    llmnr = bool(names.get("llmnr") or names.get("nbns"))
    gw_open = ctx.metadata.get("gateway_open") or []
    sensitive = any(x in str(gw_open) for x in ("SMB", "LDAP", "RDP", "Kerberos", "RPC"))
    strong_eap = any(x in methods for x in ("TLS", "TEAP"))
    weak_eap = any(x in methods for x in ("MD5", "LEAP"))

    notes: list[str] = []
    level = 0

    if eap is True and strong_eap and not weak_eap:
        level = 3
        notes.append("Strong EAP (TLS/TEAP) observed.")
        isolated = not ra and not vlans and not llmnr and not sensitive
        if isolated:
            level = 4
            notes.append("No IPv6 RA / VLAN leak / LLMNR / internal services — mature segmentation.")
        else:
            if ra:
                notes.append("IPv6 RA is open — blocks level 4.")
            if vlans:
                notes.append("802.1Q leakage — blocks level 4.")
            if llmnr:
                notes.append("LLMNR/NBNS — blocks level 4.")
            if sensitive:
                notes.append("Internal services reachable from quarantine — blocks level 4.")
    elif eap is True:
        level = 2
        notes.append("802.1X present but EAP is weak or not TLS-based.")
        if weak_eap:
            notes.append("MD5/LEAP detected.")
    elif portal:
        level = 1
        notes.append("Captive/registration portal; no port-based 802.1X.")
    elif dhcp_ok and eap is False:
        level = 0
        notes.append("No 802.1X, IPv4 obtained — full L3 over the cable.")
    else:
        level = 0
        notes.append("Weak NAC indicators or limited measurement (privileges/pcap).")

    name, desc = LEVELS[level]
    return level, name, desc, notes

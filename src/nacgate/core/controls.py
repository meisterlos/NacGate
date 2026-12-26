from __future__ import annotations

from nacgate.core.models import Finding

# (keyword in title or module) -> MITRE / CIS / NIST
_RULES: tuple[tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]], ...] = (
    (
        ("802.1x", "eapol", "eap-"),
        ("T1550", "T1078"),
        ("CIS 6", "CIS 12"),
        ("IA-3", "AC-17"),
    ),
    (
        ("mab", "mac identity", "l3 access"),
        ("T1550", "T1200"),
        ("CIS 12", "CIS 13"),
        ("IA-3", "SC-7"),
    ),
    (
        ("captive", "portal"),
        ("T1557", "T1539"),
        ("CIS 12"),
        ("SC-8", "IA-8"),
    ),
    (
        ("ipv6", "router advertisement", "ra "),
        ("T1599", "T1046"),
        ("CIS 12"),
        ("SC-7", "SC-8"),
    ),
    (
        ("vlan", "stp", "dtp", "802.1q"),
        ("T1200", "T1590"),
        ("CIS 12"),
        ("SC-7", "AC-4"),
    ),
    (
        ("llmnr", "netbios", "mdns"),
        ("T1557.001", "T1040"),
        ("CIS 4", "CIS 13"),
        ("SC-8", "SI-4"),
    ),
    (
        ("smb", "ldap", "rdp", "kerberos", "service leak"),
        ("T1021", "T1135"),
        ("CIS 4", "CIS 12"),
        ("SC-7", "AC-4"),
    ),
    (
        ("lldp", "cdp"),
        ("T1590", "T1040"),
        ("CIS 12"),
        ("SC-7"),
    ),
    (
        ("hsts", "self-signed", "tls", "certificate"),
        ("T1557", "T1600"),
        ("CIS 3", "CIS 12"),
        ("SC-8", "SC-17"),
    ),
)


def apply_control_mapping(findings: list[Finding]) -> None:
    for f in findings:
        blob = f"{f.module} {f.title} {f.description}".lower()
        mitre: list[str] = []
        cis: list[str] = []
        nist: list[str] = []
        for keys, m, c, n in _RULES:
            if any(k in blob for k in keys):
                mitre.extend(m)
                cis.extend(c)
                nist.extend(n)
        f.mitre = list(dict.fromkeys(mitre))
        f.cis = list(dict.fromkeys(cis))
        f.nist = list(dict.fromkeys(nist))
# NacGate

**Enterprise Network Access Control (NAC) assessment for Kali Linux.**

NacGate sits on an Ethernet port and tells you, in plain language, whether 802.1X, MAB, a captive portal, or nothing at all is protecting that drop. It writes a dark HTML report, JSON, and a pcap of the shared capture — next to the binary, not under `/root`.

> **Authorized testing only.** Run NacGate only on networks you own or have written permission to assess. Unauthorized use is illegal.

[![Platform](https://img.shields.io/badge/platform-Kali%20Linux-blue)](#requirements)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Release](https://img.shields.io/badge/release-v0.5.0-red)](../../releases)

---

## Why NacGate

Corporate NAC is often “on paper” and off on the cable: open DHCP, no EAPOL, a guest portal with no HSTS, IPv6 RA that walks around IPv4 802.1X, or a quarantine VLAN that still speaks SMB.

NacGate is a **terminal assessment tool**, not an exploit pack. It listens, fingerprints, and probes only what the selected profile allows. It does **not** ship attack recipes, credential dumping, or 802.1X bypass how-tos.

| You get | You do not get |
| --- | --- |
| Passive + standard profiles | A Windows GUI |
| Shared BPF capture → always a pcap (even empty) | History / “diff vs last scan” in the TTY |
| Maturity 0–4 mapped to MITRE / CIS / NIST | Cross-compiled Windows EXE |
| Dark HTML report (BloodShare-style branding) | Reports dumped in `/root` |

---

## Quick start

Kali Linux, x86_64, root (raw sockets):

```bash
# 1. Download nacgate-linux-x64 from Releases
chmod +x nacgate-linux-x64
sudo ./nacgate-linux-x64
```

The wizard asks two things:

1. **Which Ethernet interface** (`eth0`, `enp0s3`, …)
2. **Scan profile**
   - **Standard** (recommended) — listen + portal / TLS / ping / gateway ports
   - **Passive** — listen and local state only; no HTTP, ping, or TCP probes

Then:

```text
report/<iface>_<YYYYMMDD_HHMMSS>/
  nacgate_<iface>_<stamp>.html
  nacgate_<iface>_<stamp>.json
  nacgate_<iface>_<stamp>.pcap
```

Non-interactive:

```bash
sudo ./nacgate-linux-x64 -i eth0 --profile standard
sudo ./nacgate-linux-x64 -i eth0 --profile passive --seconds 30
sudo ./nacgate-linux-x64 --yes          # first Ethernet + standard
```

---

## Requirements

| Item | Detail |
| --- | --- |
| OS | **Kali Linux only** (`/etc/os-release` must contain `kali`) |
| Arch | x86_64 |
| Privileges | `sudo` / root — `CAP_NET_RAW` for EAPOL, LLDP/CDP, RA, VLAN/STP |
| Python (source) | 3.10+ (Kali currently ships 3.14) |
| Capture | libpcap (Kali default) |

The frozen binary **does not need pip or a venv**. Source installs use system packages (`install.sh`).

---

## What it measures

One shared capture (default **20 s**, BPF limited to NAC-relevant L2/L3) is reused by every listener. Modules:

| Module | Looks for |
| --- | --- |
| Link and L2 profile | Cable up/down, MAC, LAA addresses |
| DHCP / DNS and identity hints | Lease, vendor class, guest DNS / search domain |
| 802.1X / EAPOL | EAPOL frames, EAP method (MD5/LEAP vs PEAP vs TLS/TEAP) |
| LLDP / CDP neighbor discovery | Switch hostname, port, management IP leaks |
| IPv6 / RA | Dual-stack bypass around IPv4-only NAC |
| VLAN / STP / DTP | BPDU, 802.1Q tags, DTP |
| LLMNR / mDNS / NetBIOS | Name-resolution broadcasts on the access VLAN |
| Captive portal / registration | HTTP redirects, walled-garden DNS |
| NAC vendor and portal TLS | ISE, ClearPass, Forescout, PacketFence, FortiNAC, Portnox, NPS; cert / HSTS |
| Segmentation and access | Gateway / internet reachability without 802.1X |
| Gateway service leakage | Short TCP connect to AD/SMB/RDP/DNS/HTTPS on the default gateway |
| Bypass and policy gaps | MAB-style L3, MAC visibility, control recommendations |

**NAC maturity (0–4)**

| Level | Name | Meaning |
| --- | --- | --- |
| 0 | Closed | No 802.1X; full L3 over the cable |
| 1 | Portal | Captive / registration portal only |
| 2 | Weak 802.1X / MAB | 802.1X with weak EAP or MAB |
| 3 | Enterprise 802.1X | EAP-TLS or EAP-TEAP |
| 4 | Mature | Strong EAP plus no IPv6/L2/name-service leakage |

Risk is 0–100 from finding severity. Each finding is tagged with **MITRE ATT&CK**, **CIS Controls**, and **NIST** identifiers when the title/module matches.

---

## HTML report

The report is English, dark navy/red, and includes:

- Risk, maturity, NAC present/weak, 802.1X/EAP, priority findings, gateway
- Finding donut + executive summary
- Module table, evidence, recommendations
- Hardening roadmap
- Embedded logo (no extra files to copy)

Open the `.html` next to the matching `.pcap` in Wireshark when you need packet-level proof.

---

## Command line

```text
sudo ./nacgate-linux-x64 [-i IFACE] [--profile {passive,standard}]
                         [-o HTML] [--seconds N] [--yes]
```

| Flag | Meaning |
| --- | --- |
| `-i`, `--interface` | Ethernet NIC; prompted if omitted |
| `--profile` | `passive` or `standard`; prompted if omitted |
| `-o`, `--output` | Override HTML path (JSON written beside it) |
| `--seconds` | Shared capture duration (default `20`) |
| `--yes` | No TTY questions: first Ethernet + standard |

Reports still land under `report/` unless `-o` is set. Environment `NACGATE_HOME` pins the project root when you wrap the source tree.

---

## Build from source (Kali)

```bash
git clone https://github.com/meisterlos/NacGate.git
cd NacGate
chmod +x nacgate build_linux.sh install.sh

# Run from the tree (no venv)
sudo ./nacgate

# Optional: system wrapper in /usr/local/bin
sudo ./install.sh

# Rebuild the single file (~35 MB)
sudo apt install python3-pyinstaller   # or: pip install --break-system-packages pyinstaller
./build_linux.sh
sudo ./nacgate-linux-x64
```

Python dependencies (source only): `psutil`, `scapy`, `jinja2`, `requests`, `dnspython`.

---

## Project layout

```text
NacGate/
  nacgate                 # source launcher (sets NACGATE_HOME + PYTHONPATH)
  nacgate.spec            # PyInstaller onefile spec
  build_linux.sh          # produces nacgate-linux-x64
  install.sh              # Kali system install (no venv)
  src/nacgate/
    cli.py / main.py      # terminal wizard
    core/                 # capture, maturity, interfaces, Kali lock
    scanners/             # one module per assessment area
    reports/              # HTML + JSON writers
    templates/report.html
    assets/logo.png
```

Not in git (on purpose): `report/` (your scans), `build/` / `dist/` (PyInstaller), `test_report.html` (local leftover), and `nacgate-linux-x64` (download it from **Releases**).

---

## Safety and scope

- Kali-only: the process exits on any other OS.
- BPF is restricted to EAPOL, LLDP/CDP, STP, VLAN, DHCPv4/v6, mDNS/LLMNR/NBNS, ICMPv6 — not a full dump of the LAN.
- Standard profile uses short TCP connects to the **default gateway only**, not a subnet sweep.
- Do not point this at a production campus without a rules of engagement.

---

## License

[MIT](LICENSE)

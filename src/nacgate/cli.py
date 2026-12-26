from __future__ import annotations

import sys
from pathlib import Path

from nacgate.core.interfaces import list_ethernet_interfaces
from nacgate.core.orchestrator import run_assessment
from nacgate.core.privileges import has_raw_capture, privilege_hint
from nacgate.core.report_paths import create_scan_bundle
from nacgate.reports.history import append_history
from nacgate.reports.html_report import write_report_html
from nacgate.reports.json_report import write_report_json


def _ask_int(prompt: str, lo: int, hi: int, default: int | None = None) -> int:
    suffix = f" [{default}]" if default is not None else ""
    while True:
        try:
            raw = input(f"{prompt}{suffix}: ").strip()
        except EOFError:
            if default is not None:
                return default
            raise SystemExit("No input.") from None
        if raw == "" and default is not None:
            return default
        if raw.isdigit():
            n = int(raw)
            if lo <= n <= hi:
                return n
        print(f"  Enter a number between {lo} and {hi}.")


def interactive_scan(capture_sec: int = 20, output: str | None = None) -> int:
    print()
    print("  NACGate — Enterprise NAC assessment (Kali / terminal)")
    print("  Authorized testing only. Do not use on networks without permission.")
    print()
    if not has_raw_capture():
        print(f"  ! {privilege_hint()}")
        print()

    nics = list_ethernet_interfaces()
    if not nics:
        print("No Ethernet interface found.", file=sys.stderr)
        return 1

    print("Which Ethernet interface do you want to test?\n")
    for i, nic in enumerate(nics, 1):
        st = "UP" if nic.is_up else "DOWN"
        ip = nic.addresses[0] if nic.addresses else "no IP"
        mac = nic.mac or "no MAC"
        print(f"  [{i}] {nic.name:12}  {st:4}  {mac}  {ip}")
    print()
    idx = _ask_int("Choice", 1, len(nics), default=1)
    iface = nics[idx - 1].name

    print()
    print("Scan profile?\n")
    print("  [1] Standard  — listen + portal/TLS/ping/gateway (recommended)")
    print("  [2] Passive   — listen only, no active probes")
    print()
    p = _ask_int("Choice", 1, 2, default=1)
    profile = "standard" if p == 1 else "passive"

    print()
    print(f"→ Interface: {iface}")
    print(f"→ Profile: {'Standard' if profile == 'standard' else 'Passive'}")
    print(f"→ Capture: {capture_sec} s")
    print()
    try:
        input("Press Enter to start the scan (Ctrl+C to cancel)...")
    except EOFError:
        pass
    except KeyboardInterrupt:
        print("\nCancelled.")
        return 130

    print()
    return execute_scan(iface, profile, capture_sec, output)


def execute_scan(iface: str, profile: str, capture_sec: int, output: str | None) -> int:
    bundle = create_scan_bundle(iface)

    def log(msg: str) -> None:
        print(msg, flush=True)

    report = run_assessment(iface, log=log, profile=profile, capture_sec=capture_sec, bundle=bundle)

    html_path = Path(output) if output else bundle.html
    json_path = html_path.with_suffix(".json") if output else bundle.json_path
    if output:
        html_path.parent.mkdir(parents=True, exist_ok=True)

    write_report_html(report, html_path)
    write_report_json(report, json_path)
    append_history(report, html_path, json_path)

    print()
    print("=" * 56)
    print(f"  Folder   : {report.output_dir or bundle.folder}")
    print(f"  Risk     : {report.risk_score}/100 ({report.risk_label})")
    print(f"  Maturity : {report.maturity_level}/4  {report.maturity_name}")
    print(f"  NAC      : {'yes' if report.nac_detected else 'weak/unclear'}")
    if report.maturity_notes:
        for n in report.maturity_notes:
            print(f"           · {n}")
    print()
    print(f"  HTML     : {html_path.resolve()}")
    print(f"  JSON     : {json_path.resolve()}")
    pcap = report.pcap_path or str(bundle.pcap)
    print(f"  Pcap     : {pcap}")
    print("=" * 56)
    return 0

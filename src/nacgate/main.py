from __future__ import annotations

import argparse
import sys


def main() -> int:
    from nacgate.core.platform_kali import ensure_kali

    ensure_kali()

    parser = argparse.ArgumentParser(
        description="NACGate — Kali Linux NAC assessment (terminal)",
    )
    parser.add_argument("-i", "--interface", help="Ethernet interface (prompted if omitted)")
    parser.add_argument(
        "--profile",
        choices=["passive", "standard"],
        help="passive | standard (prompted if omitted)",
    )
    parser.add_argument("-o", "--output", help="HTML report path")
    parser.add_argument("--seconds", type=int, default=20, help="Shared capture duration (seconds)")
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Non-interactive: first Ethernet + standard profile",
    )
    args = parser.parse_args()

    from nacgate.cli import execute_scan, interactive_scan

    if args.interface or args.yes:
        from nacgate.core.interfaces import list_ethernet_interfaces

        iface = args.interface
        if not iface:
            nics = list_ethernet_interfaces()
            if not nics:
                print("No Ethernet interface found.", file=sys.stderr)
                return 1
            iface = nics[0].name
        profile = args.profile or "standard"
        return execute_scan(iface, profile, args.seconds, args.output)

    if not sys.stdin.isatty():
        print(
            "No interactive terminal. Example: sudo ./nacgate-linux-x64 -i eth0 --profile standard",
            file=sys.stderr,
        )
        return 2

    return interactive_scan(capture_sec=args.seconds, output=args.output)


if __name__ == "__main__":
    raise SystemExit(main())

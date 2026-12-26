from __future__ import annotations

import sys
from pathlib import Path


def ensure_kali() -> None:
    """NACGate is supported on Kali Linux only."""
    if sys.platform == "win32" or not sys.platform.startswith("linux"):
        print("NACGate runs on Kali Linux only.", file=sys.stderr)
        sys.exit(1)
    release = Path("/etc/os-release")
    if not release.is_file():
        print("NACGate: /etc/os-release not found. This product is for Kali Linux.", file=sys.stderr)
        sys.exit(1)
    text = release.read_text(encoding="utf-8", errors="ignore").lower()
    if "kali" not in text:
        print(
            "NACGate runs on Kali Linux only. "
            "The detected OS is not Kali.",
            file=sys.stderr,
        )
        sys.exit(1)


def ensure_supported() -> None:
    ensure_kali()


def is_kali() -> bool:
    release = Path("/etc/os-release")
    if not release.is_file():
        return False
    text = release.read_text(encoding="utf-8", errors="ignore").lower()
    return "kali" in text

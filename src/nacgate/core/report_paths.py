from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from nacgate.core.runtime import executable_dir


def _is_root_home(path: Path) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        return False
    return resolved == Path("/root") or str(resolved).startswith("/root/")


def _usable(path: Path) -> Path | None:
    try:
        resolved = path.expanduser().resolve()
    except OSError:
        return None
    if _is_root_home(resolved):
        return None
    if resolved.is_dir() and os.access(resolved, os.W_OK):
        return resolved
    return None


def project_directory() -> Path:
    """Project root (next to the binary / NACGATE_HOME / CWD). Never /root."""
    exe = executable_dir()
    if exe:
        found = _usable(exe)
        if found:
            return found

    env = os.environ.get("NACGATE_HOME")
    if env:
        found = _usable(Path(env))
        if found:
            return found

    pwd = os.environ.get("PWD")
    if pwd:
        found = _usable(Path(pwd))
        if found:
            return found

    found = _usable(Path.cwd())
    if found:
        return found

    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user not in ("root",):
        home = Path("/home") / sudo_user
        for cand in (home / "NACGate", home):
            found = _usable(cand)
            if found:
                return found

    here = Path(__file__).resolve()
    if here.parts[-4:] == ("src", "nacgate", "core", "report_paths.py"):
        project = here.parents[3]
        found = _usable(project)
        if found:
            return found

    cwd = Path.cwd().resolve()
    if not _is_root_home(cwd) and os.access(cwd, os.W_OK):
        return cwd

    if sudo_user and sudo_user not in ("root",):
        return Path("/home") / sudo_user / "NACGate"

    return cwd


def reports_root() -> Path:
    """report/ directory — all scans go under this folder."""
    root = project_directory() / "report"
    root.mkdir(parents=True, exist_ok=True)
    return root


def report_directory() -> Path:
    """Backward-compatible alias: scan root (report/)."""
    return reports_root()


def _safe_iface(interface: str) -> str:
    return "".join(c if c.isalnum() or c in "._-" else "_" for c in interface)


@dataclass
class ScanBundle:
    stamp: str
    folder: Path
    html: Path
    json_path: Path
    pcap: Path


def create_scan_bundle(interface: str) -> ScanBundle:
    """html, json, pcap paths under report/<iface>_<stamp>/ (same timestamp)."""
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe = _safe_iface(interface)
    folder = reports_root() / f"{safe}_{stamp}"
    folder.mkdir(parents=True, exist_ok=True)
    base = f"nacgate_{safe}_{stamp}"
    return ScanBundle(
        stamp=stamp,
        folder=folder,
        html=folder / f"{base}.html",
        json_path=folder / f"{base}.json",
        pcap=folder / f"{base}.pcap",
    )


def default_report_filename(interface: str) -> str:
    safe = _safe_iface(interface)
    return f"nacgate_{safe}_{datetime.now():%Y%m%d_%H%M%S}.html"


def default_report_path(interface: str) -> Path:
    return create_scan_bundle(interface).html
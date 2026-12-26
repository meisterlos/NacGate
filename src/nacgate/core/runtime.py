from __future__ import annotations

import sys
from pathlib import Path


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False) and getattr(sys, "_MEIPASS", None))


def meipass() -> Path | None:
    if is_frozen():
        return Path(sys._MEIPASS)  # type: ignore[attr-defined]
    return None


def executable_dir() -> Path | None:
    """Directory of the onefile binary (reports are written here)."""
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return None

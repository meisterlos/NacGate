from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from nacgate.core.report_paths import project_directory, reports_root
from nacgate.core.models import ScanReport


def history_path() -> Path:
    return reports_root() / "nacgate_history.jsonl"


def append_history(report: ScanReport, html_path: Path, json_path: Path) -> None:
    rec = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "interface": report.context.interface,
        "profile": report.profile,
        "risk_score": report.risk_score,
        "maturity_level": report.maturity_level,
        "maturity_name": report.maturity_name,
        "nac_detected": report.nac_detected,
        "folder": report.output_dir,
        "html": str(html_path),
        "json": str(json_path),
        "pcap": report.pcap_path,
    }
    path = history_path()
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def load_history(limit: int = 30) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for path in (project_directory() / "nacgate_history.jsonl", history_path()):
        if not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line in seen:
                continue
            seen.add(line)
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows[-limit:]


def previous_for_interface(interface: str) -> dict[str, Any] | None:
    rows = [r for r in load_history() if r.get("interface") == interface]
    return rows[-1] if rows else None
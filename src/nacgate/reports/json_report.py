from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from nacgate.core.models import ScanReport


def report_to_dict(report: ScanReport) -> dict[str, Any]:
    ctx = report.context
    return {
        "version": _version(),
        "profile": report.profile,
        "risk_score": report.risk_score,
        "risk_label": report.risk_label,
        "maturity_level": report.maturity_level,
        "maturity_name": report.maturity_name,
        "maturity_notes": report.maturity_notes,
        "nac_detected": report.nac_detected,
        "nac_indicators": report.nac_indicators,
        "duration_sec": report.duration_sec,
        "pcap_path": report.pcap_path,
        "output_dir": report.output_dir,
        "executive_summary": report.executive_summary,
        "hardening": report.hardening,
        "started_at": _iso(ctx.started_at),
        "finished_at": _iso(report.finished_at),
        "context": {
            "interface": ctx.interface,
            "hostname": ctx.hostname,
            "platform": ctx.platform,
            "mac_address": ctx.mac_address,
            "link_up": ctx.link_up,
            "metadata": _json_safe(ctx.metadata),
        },
        "modules": [
            {
                "id": mr.module_id,
                "name": mr.module_name,
                "status": mr.status,
                "duration_ms": mr.duration_ms,
                "error": mr.error,
                "findings": [f.to_dict() for f in mr.findings],
            }
            for mr in report.module_results
        ],
        "findings": [f.to_dict() for f in report.all_findings()],
    }


def write_report_json(report: ScanReport, path: str | Path) -> Path:
    path = Path(path)
    path.write_text(json.dumps(report_to_dict(report), ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def _iso(dt: datetime) -> str:
    return dt.isoformat()


def _json_safe(obj: Any) -> Any:
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {str(k): _json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_json_safe(x) for x in obj]
    return str(obj)


def _version() -> str:
    try:
        from nacgate import __version__

        return __version__
    except ImportError:
        return "0.4.0"
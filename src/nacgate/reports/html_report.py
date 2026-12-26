from __future__ import annotations

import base64
import importlib.resources
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from nacgate.core.models import ScanReport, Severity
from nacgate.core.runtime import meipass


def _templates_dir() -> Path:
    bundle = meipass()
    if bundle:
        for cand in (bundle / "nacgate" / "templates", bundle / "templates"):
            if (cand / "report.html").is_file():
                return cand
    try:
        ref = importlib.resources.files("nacgate") / "templates"
        with importlib.resources.as_file(ref) as path:
            return Path(path)
    except (TypeError, FileNotFoundError, ModuleNotFoundError):
        return Path(__file__).resolve().parent.parent / "templates"


def _logo_data_uri() -> str:
    candidates = []
    bundle = meipass()
    if bundle:
        candidates.append(bundle / "nacgate" / "assets" / "logo.png")
        candidates.append(bundle / "assets" / "logo.png")
    try:
        ref = importlib.resources.files("nacgate") / "assets" / "logo.png"
        with importlib.resources.as_file(ref) as path:
            candidates.append(Path(path))
    except (TypeError, FileNotFoundError, ModuleNotFoundError, OSError):
        pass
    candidates.append(Path(__file__).resolve().parent.parent / "assets" / "logo.png")
    for path in candidates:
        try:
            if path.is_file():
                encoded = base64.b64encode(path.read_bytes()).decode("ascii")
                return f"data:image/png;base64,{encoded}"
        except OSError:
            continue
    return ""


def render_report_html(report: ScanReport) -> str:
    tpl_dir = _templates_dir()
    env = Environment(
        loader=FileSystemLoader(str(tpl_dir)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = env.get_template("report.html")
    findings = report.all_findings()
    counts = {s.value: 0 for s in Severity}
    for f in findings:
        counts[f.severity.value] += 1

    total = max(1, sum(counts.values()))
    pct = {k: round(v * 100 / total, 1) for k, v in counts.items()}
    vendors = list(dict.fromkeys(report.context.metadata.get("nac_vendors", [])))
    meta = report.context.metadata
    donut = _donut_dash(counts)

    return template.render(
        report=report,
        findings=findings,
        severity_counts=counts,
        severity_pct=pct,
        vendors=vendors,
        version=_package_version(),
        duration=f"{report.duration_sec:.1f}",
        gateway=meta.get("gateway"),
        ipv6=meta.get("ipv6_addrs") or [],
        vlans=meta.get("vlans_seen") or [],
        donut=donut,
        actionable=[f for f in findings if f.severity.value in ("critical", "high", "medium")],
        vendor_hits=meta.get("vendor_hits") or [],
        eap_methods=meta.get("eap_methods") or [],
        pcap_path=report.pcap_path,
        profile=report.profile,
        capture_count=meta.get("capture_count") or 0,
        logo_uri=_logo_data_uri(),
    )


def _donut_dash(counts: dict[str, int]) -> dict[str, float]:
    order = ("critical", "high", "medium", "low", "info")
    total = sum(counts.get(k, 0) for k in order) or 1
    circ = 100.0
    offset = 0.0
    parts: dict[str, float] = {}
    offsets: dict[str, float] = {}
    for k in order:
        length = counts.get(k, 0) / total * circ
        parts[k] = length
        offsets[k] = offset
        offset += length
    return {"len": parts, "off": offsets}


def _package_version() -> str:
    try:
        from nacgate import __version__

        return __version__
    except ImportError:
        return "0.5.0"


def write_report_html(report: ScanReport, path: str | Path) -> Path:
    path = Path(path)
    path.write_text(render_report_html(report), encoding="utf-8")
    return path
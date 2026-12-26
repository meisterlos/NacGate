from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Finding:
    module: str
    title: str
    description: str
    severity: Severity
    evidence: str = ""
    recommendation: str = ""
    cwe: str | None = None
    references: list[str] = field(default_factory=list)
    mitre: list[str] = field(default_factory=list)
    cis: list[str] = field(default_factory=list)
    nist: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
            "cwe": self.cwe,
            "references": self.references,
            "mitre": self.mitre,
            "cis": self.cis,
            "nist": self.nist,
        }


@dataclass
class ScanContext:
    interface: str
    hostname: str
    platform: str
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    mac_address: str | None = None
    link_up: bool | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ModuleResult:
    module_id: str
    module_name: str
    status: str  # success | skipped | error
    duration_ms: int
    findings: list[Finding] = field(default_factory=list)
    logs: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass
class ScanReport:
    context: ScanContext
    finished_at: datetime
    module_results: list[ModuleResult]
    executive_summary: str
    risk_score: int  # 0-100, higher = worse exposure
    risk_label: str
    nac_detected: bool
    nac_indicators: list[str]
    duration_sec: float = 0.0
    hardening: list[str] = field(default_factory=list)
    profile: str = "standard"
    pcap_path: str | None = None
    output_dir: str | None = None
    maturity_level: int = 0
    maturity_name: str = "Closed"
    maturity_notes: list[str] = field(default_factory=list)

    def all_findings(self) -> list[Finding]:
        out: list[Finding] = []
        for mr in self.module_results:
            out.extend(mr.findings)
        return sorted(out, key=lambda f: _severity_order(f.severity))


def _severity_order(sev: Severity) -> int:
    return {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }[sev]
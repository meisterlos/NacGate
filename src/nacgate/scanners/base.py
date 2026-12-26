from __future__ import annotations

import time
from abc import ABC, abstractmethod
from typing import Callable

from nacgate.core.models import Finding, ModuleResult, ScanContext

LogCallback = Callable[[str], None]


class ScannerModule(ABC):
    module_id: str
    module_name: str
    requires_active: bool = False

    @abstractmethod
    def run(self, ctx: ScanContext, log: LogCallback) -> ModuleResult:
        ...

    def _wrap_run(self, ctx: ScanContext, log: LogCallback) -> ModuleResult:
        start = time.perf_counter()
        try:
            result = self.run(ctx, log)
            result.duration_ms = int((time.perf_counter() - start) * 1000)
            return result
        except Exception as exc:  # noqa: BLE001 — module boundary
            return ModuleResult(
                module_id=self.module_id,
                module_name=self.module_name,
                status="error",
                duration_ms=int((time.perf_counter() - start) * 1000),
                findings=[],
                logs=[],
                error=str(exc),
            )


def finding(
    module: str,
    title: str,
    description: str,
    severity: str,
    evidence: str = "",
    recommendation: str = "",
) -> Finding:
    from nacgate.core.models import Severity

    return Finding(
        module=module,
        title=title,
        description=description,
        severity=Severity(severity),
        evidence=evidence,
        recommendation=recommendation,
    )
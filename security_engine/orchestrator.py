"""Deterministic scan engine orchestrator running adapters in disposable workspaces."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from security_engine.adapters import (
    GitleaksAdapter,
    OsvScannerAdapter,
    OwaspZapAdapter,
    SemgrepAdapter,
    TrivyAdapter,
)
from security_engine.models import ScannerExecutionResult, ScannerJob
from security_engine.workspace import DisposableWorkspace

STATIC_SCANNERS: tuple[str, ...] = ("semgrep", "gitleaks", "trivy", "osv-scanner")
DYNAMIC_SCANNERS: tuple[str, ...] = ("owasp-zap",)


class ScanEngine:
    """Runs requested deterministic scanner adapters with cancellation and cleanup."""

    def __init__(
        self,
        *,
        semgrep: SemgrepAdapter | None = None,
        gitleaks: GitleaksAdapter | None = None,
        trivy: TrivyAdapter | None = None,
        osv_scanner: OsvScannerAdapter | None = None,
        owasp_zap: OwaspZapAdapter | None = None,
    ) -> None:
        self._semgrep = semgrep or SemgrepAdapter()
        self._gitleaks = gitleaks or GitleaksAdapter()
        self._trivy = trivy or TrivyAdapter()
        self._osv_scanner = osv_scanner or OsvScannerAdapter()
        self._owasp_zap = owasp_zap or OwaspZapAdapter()

    def run_job(
        self,
        job: ScannerJob,
        *,
        source_origin: Path | None = None,
        is_cancelled: Callable[[], bool] | None = None,
        on_progress: Callable[[int, ScannerExecutionResult], None] | None = None,
    ) -> list[ScannerExecutionResult]:
        results: list[ScannerExecutionResult] = []
        total = max(1, len(job.scanners))

        needs_workspace = any(name in STATIC_SCANNERS for name in job.scanners)
        if needs_workspace:
            if source_origin is None or not source_origin.exists():
                for idx, name in enumerate(job.scanners, start=1):
                    if name in STATIC_SCANNERS:
                        res = ScannerExecutionResult(
                            scanner_name=name,
                            status="failed",
                            duration_ms=0,
                            error_message="Source workspace directory does not exist.",
                        )
                        results.append(res)
                        if on_progress:
                            on_progress(int((idx / total) * 100), res)
                return results

            with DisposableWorkspace() as workspace:
                staged_dir = workspace.stage_source_tree(source_origin, read_only=True)
                assert workspace.output_dir is not None
                for idx, name in enumerate(job.scanners, start=1):
                    if is_cancelled and is_cancelled():
                        res = ScannerExecutionResult(
                            scanner_name=name,
                            status="cancelled",
                            duration_ms=0,
                            error_message="Scan cancelled before scanner execution.",
                        )
                        results.append(res)
                        break
                    res = self._execute_single(name, job, staged_dir, workspace.output_dir)
                    results.append(res)
                    if on_progress:
                        on_progress(int((idx / total) * 100), res)
            return results

        for idx, name in enumerate(job.scanners, start=1):
            if is_cancelled and is_cancelled():
                res = ScannerExecutionResult(
                    scanner_name=name,
                    status="cancelled",
                    duration_ms=0,
                    error_message="Scan cancelled before scanner execution.",
                )
                results.append(res)
                break
            res = self._execute_single(name, job, None, None)
            results.append(res)
            if on_progress:
                on_progress(int((idx / total) * 100), res)
        return results

    def _execute_single(
        self,
        name: str,
        job: ScannerJob,
        source_dir: Path | None,
        output_dir: Path | None,
    ) -> ScannerExecutionResult:
        if name == "semgrep" and source_dir is not None:
            return self._semgrep.scan(job, source_dir)
        if name == "gitleaks" and source_dir is not None and output_dir is not None:
            return self._gitleaks.scan(job, source_dir, output_dir)
        if name == "trivy" and source_dir is not None:
            return self._trivy.scan(job, source_dir)
        if name == "osv-scanner" and source_dir is not None:
            return self._osv_scanner.scan(job, source_dir)
        if name == "owasp-zap":
            return self._owasp_zap.scan(job)
        return ScannerExecutionResult(
            scanner_name=name,
            status="failed",
            duration_ms=0,
            error_message=f"Unsupported scanner '{name}'.",
        )

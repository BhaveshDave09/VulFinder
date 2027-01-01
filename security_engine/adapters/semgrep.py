"""Semgrep SAST adapter with strict argv execution and unified normalization."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from security_engine.models import (
    ScannerExecutionResult,
    ScannerJob,
    UnifiedFinding,
    digest_raw_output,
)
from security_engine.workspace import (
    SafeSubprocessRunner,
    SubprocessRunner,
    build_sanitized_env,
)
from shared.enums import Severity

_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)

_SEVERITY_MAP: dict[str, Severity] = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
}


def _extract_cwe(metadata: dict[str, Any]) -> str | None:
    raw = metadata.get("cwe")
    if isinstance(raw, list) and raw:
        match = _CWE_RE.search(str(raw[0]))
        return match.group(0).upper() if match else None
    if isinstance(raw, str):
        match = _CWE_RE.search(raw)
        return match.group(0).upper() if match else None
    return None


def _rel_path(raw_path: str, workspace_root: Path) -> str:
    try:
        return Path(raw_path).resolve().relative_to(workspace_root.resolve()).as_posix()
    except Exception:
        return raw_path.replace("\\", "/")


class SemgrepAdapter:
    """Executes Semgrep against a restricted read-only source directory."""

    scanner_name = "semgrep"

    def __init__(
        self,
        *,
        executable: str = "semgrep",
        runner: SubprocessRunner | None = None,
    ) -> None:
        self._executable = executable
        self._runner = runner or SafeSubprocessRunner()

    def _detect_version(self, cwd: Path, env: dict[str, str]) -> str:
        res = self._runner.run(
            [self._executable, "--version"], cwd=cwd, timeout_seconds=10, env=env
        )
        if res.not_found or res.timed_out or res.exit_code != 0:
            return "unknown"
        return res.stdout.decode("utf-8", errors="ignore").strip().splitlines()[0][:64] or "unknown"

    def scan(self, job: ScannerJob, source_dir: Path) -> ScannerExecutionResult:
        env = build_sanitized_env({"SEMGREP_SEND_METRICS": "off"})
        version = self._detect_version(source_dir, env)
        argv = [
            self._executable,
            "scan",
            "--json",
            "--quiet",
            "--no-git-ignore",
            "--metrics",
            "off",
            "--timeout",
            str(max(5, min(job.timeout_seconds, 120))),
            "--config",
            "p/default",
            str(source_dir),
        ]
        result = self._runner.run(
            argv, cwd=source_dir, timeout_seconds=job.timeout_seconds, env=env
        )

        if result.not_found:
            return ScannerExecutionResult(
                scanner_name=self.scanner_name,
                scanner_version=version,
                status="tool_not_installed",
                duration_ms=result.duration_ms,
                exit_code=result.exit_code,
                error_message="Semgrep executable is not installed on this worker.",
            )
        if result.timed_out:
            return ScannerExecutionResult(
                scanner_name=self.scanner_name,
                scanner_version=version,
                status="timed_out",
                duration_ms=result.duration_ms,
                exit_code=result.exit_code,
                error_message=f"Semgrep timed out after {job.timeout_seconds}s.",
            )

        sha, size, excerpt = digest_raw_output(result.stdout)
        # Semgrep exits 0 (no findings/ok) or 1 (findings found when error flag set).
        if result.exit_code not in {0, 1}:
            return ScannerExecutionResult(
                scanner_name=self.scanner_name,
                scanner_version=version,
                status="failed",
                duration_ms=result.duration_ms,
                exit_code=result.exit_code,
                raw_output_sha256=sha,
                raw_output_size_bytes=size,
                raw_output_excerpt=excerpt,
                error_message=result.stderr.decode("utf-8", errors="replace")[:500]
                or "Semgrep failed.",
            )

        try:
            payload = json.loads(result.stdout.decode("utf-8"))
        except json.JSONDecodeError as exc:
            return ScannerExecutionResult(
                scanner_name=self.scanner_name,
                scanner_version=version,
                status="failed",
                duration_ms=result.duration_ms,
                exit_code=result.exit_code,
                raw_output_sha256=sha,
                raw_output_size_bytes=size,
                raw_output_excerpt=excerpt,
                error_message=f"Invalid Semgrep JSON output: {exc}",
            )

        if isinstance(payload.get("version"), str) and payload["version"]:
            version = payload["version"][:64]

        findings: list[UnifiedFinding] = []
        for item in payload.get("results", []):
            extra = item.get("extra") or {}
            metadata = extra.get("metadata") or {}
            check_id = str(item.get("check_id", "semgrep.rule"))
            start = item.get("start") or {}
            sev_raw = str(extra.get("severity", "WARNING")).upper()
            conf_raw = str(metadata.get("confidence", "MEDIUM")).upper()
            confidence = {"HIGH": 0.9, "MEDIUM": 0.7, "LOW": 0.45}.get(conf_raw, 0.7)
            cwe = _extract_cwe(metadata)
            categories = metadata.get("category")
            category = str(categories) if categories else "sast"
            message = str(extra.get("message", check_id)).strip()

            findings.append(
                UnifiedFinding(
                    organization_id=job.organization_id,
                    project_id=job.project_id,
                    scan_id=job.scan_id,
                    scanner_name=self.scanner_name,
                    scanner_version=version,
                    rule_id=check_id,
                    title=message[:255] or check_id,
                    category=category[:120],
                    cwe_ref=cwe,
                    severity=_SEVERITY_MAP.get(sev_raw, Severity.MEDIUM),
                    confidence=confidence,
                    affected_file=_rel_path(str(item.get("path", "")), source_dir),
                    line_number=int(start["line"]) if start.get("line") else None,
                    evidence={
                        "match_lines": str(extra.get("lines", ""))[:500],
                        "raw_output_sha256": sha,
                    },
                    remediation_ref=str(metadata.get("references", [None])[0])
                    if isinstance(metadata.get("references"), list) and metadata.get("references")
                    else None,
                )
            )

        return ScannerExecutionResult(
            scanner_name=self.scanner_name,
            scanner_version=version,
            status="completed",
            duration_ms=result.duration_ms,
            exit_code=result.exit_code,
            findings=findings,
            raw_output_sha256=sha,
            raw_output_size_bytes=size,
            raw_output_excerpt=excerpt,
        )

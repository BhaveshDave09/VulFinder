"""Gitleaks secret detection adapter with redacted evidence handling."""

from __future__ import annotations

import json
from pathlib import Path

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


def _redact_secret(raw: str) -> str:
    if len(raw) <= 6:
        return "***"
    return f"{raw[:2]}***{raw[-2:]}"


class GitleaksAdapter:
    """Executes Gitleaks in no-git mode against a restricted source directory."""

    scanner_name = "gitleaks"

    def __init__(
        self,
        *,
        executable: str = "gitleaks",
        runner: SubprocessRunner | None = None,
    ) -> None:
        self._executable = executable
        self._runner = runner or SafeSubprocessRunner()

    def _detect_version(self, cwd: Path, env: dict[str, str]) -> str:
        res = self._runner.run([self._executable, "version"], cwd=cwd, timeout_seconds=10, env=env)
        if res.not_found or res.timed_out or res.exit_code != 0:
            return "unknown"
        return res.stdout.decode("utf-8", errors="ignore").strip().splitlines()[0][:64] or "unknown"

    def scan(
        self,
        job: ScannerJob,
        source_dir: Path,
        output_dir: Path,
    ) -> ScannerExecutionResult:
        env = build_sanitized_env()
        version = self._detect_version(source_dir, env)
        report_path = output_dir / "gitleaks-report.json"

        argv = [
            self._executable,
            "detect",
            "--no-git",
            "--redact",
            "--source",
            str(source_dir),
            "--report-format",
            "json",
            "--report-path",
            str(report_path),
            "--exit-code",
            "1",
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
                error_message="Gitleaks executable is not installed on this worker.",
            )
        if result.timed_out:
            return ScannerExecutionResult(
                scanner_name=self.scanner_name,
                scanner_version=version,
                status="timed_out",
                duration_ms=result.duration_ms,
                exit_code=result.exit_code,
                error_message=f"Gitleaks timed out after {job.timeout_seconds}s.",
            )

        raw_bytes = report_path.read_bytes() if report_path.is_file() else result.stdout
        sha, size, excerpt = digest_raw_output(raw_bytes)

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
                or "Gitleaks failed.",
            )

        if not raw_bytes.strip():
            return ScannerExecutionResult(
                scanner_name=self.scanner_name,
                scanner_version=version,
                status="completed",
                duration_ms=result.duration_ms,
                exit_code=result.exit_code,
                raw_output_sha256=sha,
                raw_output_size_bytes=size,
                raw_output_excerpt=excerpt,
            )

        try:
            payload = json.loads(raw_bytes.decode("utf-8"))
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
                error_message=f"Invalid Gitleaks JSON output: {exc}",
            )

        findings: list[UnifiedFinding] = []
        for item in payload if isinstance(payload, list) else []:
            rule_id = str(item.get("RuleID", "secret-detected"))
            description = str(item.get("Description", f"Exposed secret ({rule_id})"))
            secret_val = str(item.get("Secret", ""))
            file_path = str(item.get("File", "")).replace("\\", "/")
            findings.append(
                UnifiedFinding(
                    organization_id=job.organization_id,
                    project_id=job.project_id,
                    scan_id=job.scan_id,
                    scanner_name=self.scanner_name,
                    scanner_version=version,
                    rule_id=rule_id,
                    title=description[:255],
                    category="exposed_secret",
                    cwe_ref="CWE-798",
                    severity=Severity.HIGH,
                    confidence=0.85,
                    affected_file=file_path or None,
                    line_number=int(item["StartLine"]) if item.get("StartLine") else None,
                    evidence={
                        "rule_id": rule_id,
                        "redacted_secret": _redact_secret(secret_val) if secret_val else "REDACTED",
                        "raw_output_sha256": sha,
                    },
                    remediation_ref="Rotate and revoke the exposed credential immediately.",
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

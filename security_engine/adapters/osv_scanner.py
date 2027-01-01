"""OSV-Scanner open-source dependency vulnerability adapter."""

from __future__ import annotations

import contextlib
import json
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


def _severity_from_cvss(score: float | None) -> Severity:
    if score is None:
        return Severity.MEDIUM
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def _extract_osv_cvss(vuln: dict[str, Any]) -> float | None:
    db_spec = vuln.get("database_specific") or {}
    if isinstance(db_spec.get("cvss_score"), (int, float)):
        return float(db_spec["cvss_score"])
    return None


class OsvScannerAdapter:
    """Executes OSV-Scanner recursively on a restricted workspace."""

    scanner_name = "osv-scanner"

    def __init__(
        self,
        *,
        executable: str = "osv-scanner",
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
        lines = res.stdout.decode("utf-8", errors="ignore").strip().splitlines()
        return lines[0][:64] if lines else "unknown"

    def scan(self, job: ScannerJob, source_dir: Path) -> ScannerExecutionResult:
        env = build_sanitized_env()
        version = self._detect_version(source_dir, env)
        argv = [
            self._executable,
            "scan",
            "--format",
            "json",
            "-r",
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
                error_message="OSV-Scanner executable is not installed on this worker.",
            )
        if result.timed_out:
            return ScannerExecutionResult(
                scanner_name=self.scanner_name,
                scanner_version=version,
                status="timed_out",
                duration_ms=result.duration_ms,
                exit_code=result.exit_code,
                error_message=f"OSV-Scanner timed out after {job.timeout_seconds}s.",
            )

        sha, size, excerpt = digest_raw_output(result.stdout)
        # OSV-Scanner returns 0 (clean), 1 (vulnerabilities found), 128 (no package files).
        if result.exit_code not in {0, 1, 128}:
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
                or "OSV-Scanner failed.",
            )

        if result.exit_code == 128 or not result.stdout.strip():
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
                error_message=f"Invalid OSV-Scanner JSON output: {exc}",
            )

        findings: list[UnifiedFinding] = []
        for entry in payload.get("results", []) or []:
            source = entry.get("source") or {}
            source_path = str(source.get("path", "")).replace("\\", "/")
            with contextlib.suppress(Exception):
                source_path = (
                    Path(source_path).resolve().relative_to(source_dir.resolve()).as_posix()
                )
            for pkg_entry in entry.get("packages", []) or []:
                pkg = pkg_entry.get("package") or {}
                pkg_name = str(pkg.get("name", "dependency"))
                pkg_version = str(pkg.get("version", ""))
                for vuln in pkg_entry.get("vulnerabilities", []) or []:
                    vuln_id = str(vuln.get("id", ""))
                    aliases = [str(a) for a in vuln.get("aliases", []) or []]
                    cve = next(
                        (a for a in [vuln_id, *aliases] if a.startswith("CVE-")),
                        None,
                    )
                    cvss = _extract_osv_cvss(vuln)
                    summary = str(vuln.get("summary") or f"{vuln_id} affecting {pkg_name}")
                    findings.append(
                        UnifiedFinding(
                            organization_id=job.organization_id,
                            project_id=job.project_id,
                            scan_id=job.scan_id,
                            scanner_name=self.scanner_name,
                            scanner_version=version,
                            rule_id=vuln_id or None,
                            title=summary[:255],
                            category="dependency_vulnerability",
                            cve_ref=cve,
                            severity=_severity_from_cvss(cvss),
                            cvss_score=cvss,
                            confidence=0.9,
                            affected_file=source_path or None,
                            evidence={
                                "package": pkg_name,
                                "installed_version": pkg_version,
                                "aliases": aliases,
                                "raw_output_sha256": sha,
                            },
                            remediation_ref=f"https://osv.dev/vulnerability/{vuln_id}"
                            if vuln_id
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

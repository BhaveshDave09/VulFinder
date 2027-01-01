"""Trivy dependency and misconfiguration scanner adapter."""

from __future__ import annotations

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

_SEVERITY_MAP: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.INFO,
}


def _extract_cvss(vuln: dict[str, Any]) -> float | None:
    cvss = vuln.get("CVSS")
    if isinstance(cvss, dict):
        for source in cvss.values():
            if isinstance(source, dict) and source.get("V3Score") is not None:
                try:
                    return float(source["V3Score"])
                except (TypeError, ValueError):
                    continue
    return None


class TrivyAdapter:
    """Executes Trivy filesystem scan for vulnerabilities and IaC misconfigurations."""

    scanner_name = "trivy"

    def __init__(
        self,
        *,
        executable: str = "trivy",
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
        first = res.stdout.decode("utf-8", errors="ignore").strip().splitlines()
        return first[0][:64] if first else "unknown"

    def scan(self, job: ScannerJob, source_dir: Path) -> ScannerExecutionResult:
        env = build_sanitized_env({"TRIVY_NO_PROGRESS": "true"})
        version = self._detect_version(source_dir, env)
        argv = [
            self._executable,
            "fs",
            "--format",
            "json",
            "--quiet",
            "--scanners",
            "vuln,misconfig",
            "--exit-code",
            "0",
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
                error_message="Trivy executable is not installed on this worker.",
            )
        if result.timed_out:
            return ScannerExecutionResult(
                scanner_name=self.scanner_name,
                scanner_version=version,
                status="timed_out",
                duration_ms=result.duration_ms,
                exit_code=result.exit_code,
                error_message=f"Trivy timed out after {job.timeout_seconds}s.",
            )

        sha, size, excerpt = digest_raw_output(result.stdout)
        if result.exit_code != 0:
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
                or "Trivy failed.",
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
                error_message=f"Invalid Trivy JSON output: {exc}",
            )

        findings: list[UnifiedFinding] = []
        for target_result in payload.get("Results", []) or []:
            target_file = str(target_result.get("Target", "")).replace("\\", "/")

            for vuln in target_result.get("Vulnerabilities", []) or []:
                vuln_id = str(vuln.get("VulnerabilityID", ""))
                pkg = str(vuln.get("PkgName", "dependency"))
                installed = str(vuln.get("InstalledVersion", ""))
                fixed = vuln.get("FixedVersion")
                cwe_list = vuln.get("CweIDs") or []
                title = str(vuln.get("Title") or f"{vuln_id} in {pkg}")
                findings.append(
                    UnifiedFinding(
                        organization_id=job.organization_id,
                        project_id=job.project_id,
                        scan_id=job.scan_id,
                        scanner_name=self.scanner_name,
                        scanner_version=version,
                        rule_id=vuln_id or None,
                        title=title[:255],
                        category="dependency_vulnerability",
                        cwe_ref=str(cwe_list[0]) if cwe_list else None,
                        cve_ref=vuln_id if vuln_id.startswith("CVE-") else None,
                        severity=_SEVERITY_MAP.get(
                            str(vuln.get("Severity", "MEDIUM")).upper(),
                            Severity.MEDIUM,
                        ),
                        cvss_score=_extract_cvss(vuln),
                        confidence=0.9,
                        affected_file=target_file or None,
                        evidence={
                            "package": pkg,
                            "installed_version": installed,
                            "fixed_version": fixed,
                            "raw_output_sha256": sha,
                        },
                        remediation_ref=f"Upgrade {pkg} to {fixed}."
                        if fixed
                        else vuln.get("PrimaryURL"),
                    )
                )

            for misconfig in target_result.get("Misconfigurations", []) or []:
                mis_id = str(misconfig.get("ID", "misconfig"))
                cause = misconfig.get("CauseMetadata") or {}
                findings.append(
                    UnifiedFinding(
                        organization_id=job.organization_id,
                        project_id=job.project_id,
                        scan_id=job.scan_id,
                        scanner_name=self.scanner_name,
                        scanner_version=version,
                        rule_id=mis_id,
                        title=str(misconfig.get("Title", mis_id))[:255],
                        category="misconfiguration",
                        severity=_SEVERITY_MAP.get(
                            str(misconfig.get("Severity", "MEDIUM")).upper(),
                            Severity.MEDIUM,
                        ),
                        confidence=0.85,
                        affected_file=target_file or None,
                        line_number=int(cause["StartLine"]) if cause.get("StartLine") else None,
                        evidence={
                            "message": str(misconfig.get("Message", ""))[:500],
                            "raw_output_sha256": sha,
                        },
                        remediation_ref=str(misconfig.get("Resolution") or "") or None,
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

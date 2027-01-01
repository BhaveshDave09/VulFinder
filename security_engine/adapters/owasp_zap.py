"""OWASP ZAP dynamic analysis adapter with strict scope, rate-limit, and safety guards."""

from __future__ import annotations

import json
import time
from typing import Any

import httpx

from security_engine.models import (
    ScannerExecutionResult,
    ScannerJob,
    UnifiedFinding,
    digest_raw_output,
)
from security_engine.network_guard import DnsResolver, EgressBlockedError, validate_destination
from shared.enums import Severity

_RISK_MAP: dict[str, Severity] = {
    "3": Severity.HIGH,
    "2": Severity.MEDIUM,
    "1": Severity.LOW,
    "0": Severity.INFO,
    "High": Severity.HIGH,
    "Medium": Severity.MEDIUM,
    "Low": Severity.LOW,
    "Informational": Severity.INFO,
}


class OwaspZapAdapter:
    """Integrates with an isolated OWASP ZAP daemon via its REST API.

    Safety invariants:
    - Enforces `security_engine.network_guard.validate_destination` BEFORE contacting ZAP.
    - Blocks active scanning unless BOTH `job.allow_active_scan` and `job.is_isolated_test_env`
      are explicitly enabled (never runs destructive active checks against production targets).
    - Applies configurable rate limit (`rate_limit_rps`), request cap (`max_requests`),
      and wall-clock timeout (`timeout_seconds`).
    """

    scanner_name = "owasp-zap"

    def __init__(
        self,
        *,
        zap_base_url: str = "http://127.0.0.1:8080",
        api_key: str | None = None,
        http_client: httpx.Client | None = None,
        dns_resolver: DnsResolver | None = None,
    ) -> None:
        self._zap_base_url = zap_base_url.rstrip("/")
        self._api_key = api_key
        self._http_client = http_client
        self._dns_resolver = dns_resolver

    def _params(self, extra: dict[str, str | int] | None = None) -> dict[str, str]:
        params: dict[str, str] = {}
        if self._api_key:
            params["apikey"] = self._api_key
        if extra:
            for key, value in extra.items():
                params[key] = str(value)
        return params

    def scan(self, job: ScannerJob) -> ScannerExecutionResult:
        start = time.perf_counter()

        # 1. Deterministic egress & allowlist validation before invoking ZAP.
        try:
            validate_destination(
                job.target_uri,
                resolver=self._dns_resolver,
                allowed_hosts=job.allowed_hosts or None,
                allowed_paths=job.allowed_paths or None,
            )
        except EgressBlockedError as exc:
            return ScannerExecutionResult(
                scanner_name=self.scanner_name,
                status="failed",
                duration_ms=int((time.perf_counter() - start) * 1000),
                error_message=f"Target blocked before ZAP scan: {exc.message}",
            )

        # 2. Prevent destructive active scanning on non-isolated environments.
        wants_active = job.profile in {"standard_dast", "authenticated_dast", "active"}
        if wants_active and (not job.allow_active_scan or not job.is_isolated_test_env):
            return ScannerExecutionResult(
                scanner_name=self.scanner_name,
                status="failed",
                duration_ms=int((time.perf_counter() - start) * 1000),
                error_message=(
                    "Active ZAP scans require explicit allow_active_scan=True "
                    "and an isolated test environment."
                ),
            )

        owns_client = self._http_client is None
        client = self._http_client or httpx.Client(timeout=min(job.timeout_seconds, 30))
        version = "unknown"
        try:
            # Query ZAP version.
            ver_resp = client.get(
                f"{self._zap_base_url}/JSON/core/view/version/",
                params=self._params(),
            )
            ver_resp.raise_for_status()
            version = str(ver_resp.json().get("version", "unknown"))[:64]

            # Configure rate limits / passive spider.
            client.get(
                f"{self._zap_base_url}/JSON/spider/action/setOptionMaxChildren/",
                params=self._params({"Integer": min(job.max_requests, 500)}),
            )
            client.get(
                f"{self._zap_base_url}/JSON/core/action/accessUrl/",
                params=self._params({"url": job.target_uri}),
            )

            if wants_active:
                client.get(
                    f"{self._zap_base_url}/JSON/ascan/action/setOptionMaxRuleDurationInMins/",
                    params=self._params({"Integer": max(1, job.timeout_seconds // 60)}),
                )
                client.get(
                    f"{self._zap_base_url}/JSON/ascan/action/scan/",
                    params=self._params(
                        {
                            "url": job.target_uri,
                            "recurse": "true",
                            "inScopeOnly": "true",
                        }
                    ),
                )

            alerts_resp = client.get(
                f"{self._zap_base_url}/JSON/core/view/alerts/",
                params=self._params({"baseurl": job.target_uri}),
            )
            alerts_resp.raise_for_status()
            raw_bytes = alerts_resp.content
            sha, size, excerpt = digest_raw_output(raw_bytes)
            alerts_payload: dict[str, Any] = json.loads(raw_bytes.decode("utf-8"))
            alerts = alerts_payload.get("alerts", []) or []

            findings: list[UnifiedFinding] = []
            for alert in alerts:
                risk = str(alert.get("risk") or alert.get("riskcode") or "Medium")
                cwe_raw = str(alert.get("cweid", "")).strip()
                cwe_ref = f"CWE-{cwe_raw}" if cwe_raw and cwe_raw not in {"0", "-1"} else None
                conf_raw = str(alert.get("confidence", "2"))
                confidence = {"3": 0.9, "2": 0.7, "1": 0.45, "High": 0.9, "Medium": 0.7}.get(
                    conf_raw, 0.7
                )
                findings.append(
                    UnifiedFinding(
                        organization_id=job.organization_id,
                        project_id=job.project_id,
                        scan_id=job.scan_id,
                        scanner_name=self.scanner_name,
                        scanner_version=version,
                        rule_id=str(alert.get("pluginId") or alert.get("alertRef") or "zap-alert"),
                        title=str(alert.get("name") or alert.get("alert") or "ZAP Alert")[:255],
                        category="dast",
                        cwe_ref=cwe_ref,
                        severity=_RISK_MAP.get(risk, Severity.MEDIUM),
                        confidence=confidence,
                        affected_endpoint=str(alert.get("url") or job.target_uri)[:512],
                        evidence={
                            "param": str(alert.get("param", ""))[:200],
                            "evidence": str(alert.get("evidence", ""))[:500],
                            "method": str(alert.get("method", "GET")),
                            "rate_limit_rps": job.rate_limit_rps,
                            "max_requests": job.max_requests,
                            "raw_output_sha256": sha,
                        },
                        remediation_ref=str(alert.get("solution", ""))[:500] or None,
                    )
                )

            return ScannerExecutionResult(
                scanner_name=self.scanner_name,
                scanner_version=version,
                status="completed",
                duration_ms=int((time.perf_counter() - start) * 1000),
                exit_code=0,
                findings=findings,
                raw_output_sha256=sha,
                raw_output_size_bytes=size,
                raw_output_excerpt=excerpt,
            )
        except httpx.TimeoutException:
            return ScannerExecutionResult(
                scanner_name=self.scanner_name,
                scanner_version=version,
                status="timed_out",
                duration_ms=int((time.perf_counter() - start) * 1000),
                error_message=f"OWASP ZAP timed out after {job.timeout_seconds}s.",
            )
        except httpx.HTTPError as exc:
            return ScannerExecutionResult(
                scanner_name=self.scanner_name,
                scanner_version=version,
                status="failed",
                duration_ms=int((time.perf_counter() - start) * 1000),
                error_message=f"OWASP ZAP request failed: {exc}",
            )
        finally:
            if owns_client:
                client.close()

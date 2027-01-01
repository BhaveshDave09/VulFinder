"""Idempotent scan job execution service invoked by background workers."""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from backend.app.auth.audit import record_audit_event
from backend.app.database.models import Scan, Target
from backend.app.targets.verification import authorize_dynamic_scan
from security_engine.correlation import persist_and_correlate_findings
from security_engine.models import ScannerExecutionResult, ScannerJob, UnifiedFinding
from security_engine.network_guard import DnsResolver
from security_engine.orchestrator import DYNAMIC_SCANNERS, ScanEngine
from shared.enums import ScanPolicy, ScanStatus


def _parse_scan_config(scan: Scan) -> dict[str, Any]:
    if not scan.error_summary:
        return {}
    try:
        parsed = json.loads(scan.error_summary)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {"raw_error": scan.error_summary}


def _store_scan_meta(scan: Scan, meta: dict[str, Any]) -> None:
    scan.error_summary = json.dumps(meta, default=str)


def execute_scan_job(
    db: Session,
    *,
    scan_id: uuid.UUID,
    engine: ScanEngine,
    source_origin: Path | None = None,
    dns_resolver: DnsResolver | None = None,
    is_cancelled: Callable[[], bool] | None = None,
) -> Scan:
    """Execute a queued scan idempotently with authorization re-check and correlation."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise ValueError(f"Scan '{scan_id}' not found.")

    # Idempotency guard: never re-run already terminal scans.
    if scan.status in {
        ScanStatus.COMPLETED.value,
        ScanStatus.CANCELLED.value,
    }:
        return scan

    if is_cancelled and is_cancelled():
        scan.status = ScanStatus.CANCELLED.value
        scan.completed_at = datetime.now(UTC)
        db.commit()
        return scan

    target = db.get(Target, scan.target_id)
    if target is None or target.organization_id != scan.organization_id:
        scan.status = ScanStatus.FAILED.value
        scan.completed_at = datetime.now(UTC)
        _store_scan_meta(scan, {"error": "Target not found or tenant mismatch.", "progress": 0})
        db.commit()
        return scan

    meta = _parse_scan_config(scan)
    scanners: list[str] = list(meta.get("scanners") or [])
    profile_raw = str(meta.get("profile", ScanPolicy.PASSIVE_ONLY.value))

    # Defense-in-depth: re-verify dynamic scan authorization inside worker right before running.
    if any(name in DYNAMIC_SCANNERS for name in scanners):
        try:
            policy = ScanPolicy(profile_raw)
        except ValueError:
            policy = ScanPolicy.PASSIVE_ONLY
        decision = authorize_dynamic_scan(
            target=target,
            requested_url=target.uri,
            requested_profile=policy,
            dns_resolver=dns_resolver,
        )
        if not decision.authorized:
            scan.status = ScanStatus.FAILED.value
            scan.completed_at = datetime.now(UTC)
            meta["progress"] = 0
            meta["error"] = decision.message
            meta["reason_code"] = decision.reason_code
            _store_scan_meta(scan, meta)
            record_audit_event(
                db,
                action="scan.authorization_denied",
                resource_type="scan",
                resource_id=scan.id,
                organization_id=scan.organization_id,
                metadata={"reason_code": decision.reason_code},
            )
            db.commit()
            return scan

    target_meta = dict(target.metadata_json or {})
    job = ScannerJob(
        scan_id=scan.id,
        organization_id=scan.organization_id,
        project_id=scan.project_id,
        target_id=target.id,
        target_uri=target.uri,
        target_type=target.target_type,
        scanners=scanners,
        profile=profile_raw,
        timeout_seconds=int(meta.get("timeout_seconds", 300)),
        max_requests=int(meta.get("max_requests", 200)),
        rate_limit_rps=int(meta.get("rate_limit_rps", 5)),
        allowed_hosts=list(target_meta.get("allowed_hosts") or []),
        allowed_paths=list(target_meta.get("allowed_paths") or ["/"]),
        allow_active_scan=bool(meta.get("allow_active_scan", False)),
        is_isolated_test_env=bool(meta.get("is_isolated_test_env", False)),
    )

    scan.status = ScanStatus.RUNNING.value
    scan.started_at = datetime.now(UTC)
    meta["progress"] = 5
    _store_scan_meta(scan, meta)
    db.commit()

    def on_progress(percent: int, _res: ScannerExecutionResult) -> None:
        meta["progress"] = percent
        _store_scan_meta(scan, meta)
        db.commit()

    results = engine.run_job(
        job,
        source_origin=source_origin,
        is_cancelled=is_cancelled,
        on_progress=on_progress,
    )

    all_findings: list[UnifiedFinding] = []
    serialized_results: list[dict[str, Any]] = []
    any_cancelled = False
    any_completed = False
    any_failed = False

    for res in results:
        if res.status == "cancelled":
            any_cancelled = True
        elif res.status == "completed":
            any_completed = True
            all_findings.extend(res.findings)
        else:
            any_failed = True
        serialized_results.append(
            {
                "scanner_name": res.scanner_name,
                "scanner_version": res.scanner_version,
                "status": res.status,
                "duration_ms": res.duration_ms,
                "exit_code": res.exit_code,
                "finding_count": len(res.findings),
                "raw_output_sha256": res.raw_output_sha256,
                "raw_output_size_bytes": res.raw_output_size_bytes,
                "error_message": res.error_message,
            }
        )

    correlation = persist_and_correlate_findings(db, target=target, findings=all_findings)
    meta["progress"] = 100
    meta["scanner_results"] = serialized_results
    meta["correlation_summary"] = {
        "inserted": correlation.inserted,
        "deduplicated": correlation.deduplicated,
        "reopened": correlation.reopened,
        "suppressed_false_positives": correlation.suppressed_false_positives,
        "correlation_groups": correlation.correlation_groups,
    }
    _store_scan_meta(scan, meta)

    if any_cancelled:
        scan.status = ScanStatus.CANCELLED.value
    elif any_failed and not any_completed:
        scan.status = ScanStatus.FAILED.value
    else:
        scan.status = ScanStatus.COMPLETED.value

    scan.completed_at = datetime.now(UTC)
    record_audit_event(
        db,
        action=f"scan.{scan.status}",
        resource_type="scan",
        resource_id=scan.id,
        organization_id=scan.organization_id,
        metadata={
            "inserted": correlation.inserted,
            "deduplicated": correlation.deduplicated,
            "reopened": correlation.reopened,
        },
    )
    db.commit()
    return scan

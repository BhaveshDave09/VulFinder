"""Deterministic finding fingerprinting, deduplication, correlation, and history tracking.

Invariants:
- Never merges unrelated findings solely because their titles look similar.
- Preserves original `first_detected_at` across deduplicated sightings.
- Reopens previously `verified_remediation` findings if detected again.
- Preserves explicit human `dismissed` (false-positive) decisions.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.auth.audit import record_audit_event
from backend.app.database.models import Finding, Target
from security_engine.models import UnifiedFinding
from shared.enums import FindingProvenance, FindingStatus


def _normalize_location(finding: UnifiedFinding) -> str:
    if finding.affected_file:
        return finding.affected_file.strip().replace("\\", "/").lower()
    if finding.affected_endpoint:
        return finding.affected_endpoint.strip().lower()
    return ""


def compute_finding_fingerprint(finding: UnifiedFinding) -> str:
    """Compute a strict structural fingerprint scoped to one scanner + rule + location."""
    parts = [
        finding.scanner_name.strip().lower(),
        (finding.rule_id or finding.category).strip().lower(),
        _normalize_location(finding),
        str(finding.line_number or 0),
        (finding.cve_ref or finding.cwe_ref or "").strip().upper(),
    ]
    raw = "|".join(parts).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def compute_correlation_key(finding: UnifiedFinding) -> str | None:
    """Compute cross-scanner correlation key when structural anchor AND CVE/CWE exist.

    Returns None when lacking a concrete anchor or vulnerability identifier so
    unrelated findings are never falsely correlated by title similarity.
    """
    location = _normalize_location(finding)
    vuln_id = (finding.cve_ref or finding.cwe_ref or "").strip().upper()
    if not location or not vuln_id:
        return None
    raw = f"{location}|{vuln_id}".encode()
    return hashlib.sha256(raw).hexdigest()[:32]


@dataclass
class CorrelationSummary:
    inserted: int = 0
    deduplicated: int = 0
    reopened: int = 0
    suppressed_false_positives: int = 0
    correlation_groups: int = 0


def persist_and_correlate_findings(
    db: Session,
    *,
    target: Target,
    findings: list[UnifiedFinding],
) -> CorrelationSummary:
    """Persist normalized findings with deduplication, correlation, and history."""
    summary = CorrelationSummary()
    groups: set[str] = set()
    now_iso = datetime.now(UTC).isoformat()

    for item in findings:
        fingerprint = compute_finding_fingerprint(item)
        correlation_key = compute_correlation_key(item)
        if correlation_key:
            groups.add(correlation_key)

        existing = db.scalar(
            select(Finding).where(
                Finding.organization_id == item.organization_id,
                Finding.project_id == item.project_id,
                Finding.fingerprint == fingerprint,
            )
        )

        if existing is not None:
            evidence = dict(existing.evidence_json or {})
            history = list(evidence.get("history") or [])
            seen_count = int(evidence.get("seen_count", 1)) + 1
            evidence["seen_count"] = seen_count
            evidence["last_seen_scan_id"] = str(item.scan_id)
            evidence["last_seen_at"] = now_iso
            if correlation_key:
                evidence["correlation_group_id"] = correlation_key

            if existing.status == FindingStatus.VERIFIED_REMEDIATION.value:
                existing.status = FindingStatus.UNVERIFIED_SCAN_RESULT.value
                reopened_count = int(evidence.get("reopened_count", 0)) + 1
                evidence["reopened_count"] = reopened_count
                history.append(
                    {
                        "event": "reopened",
                        "scan_id": str(item.scan_id),
                        "at": now_iso,
                    }
                )
                summary.reopened += 1
                record_audit_event(
                    db,
                    action="finding.reopened",
                    resource_type="finding",
                    resource_id=existing.id,
                    organization_id=item.organization_id,
                    metadata={"scan_id": str(item.scan_id), "fingerprint": fingerprint},
                )
            elif existing.status == FindingStatus.DISMISSED.value:
                history.append(
                    {
                        "event": "seen_while_dismissed",
                        "scan_id": str(item.scan_id),
                        "at": now_iso,
                    }
                )
                summary.suppressed_false_positives += 1
            else:
                history.append(
                    {
                        "event": "deduplicated",
                        "scan_id": str(item.scan_id),
                        "at": now_iso,
                    }
                )
                summary.deduplicated += 1

            evidence["history"] = history[-50:]
            existing.evidence_json = evidence
            continue

        evidence_payload = dict(item.evidence)
        evidence_payload.update(
            {
                "category": item.category,
                "cwe_ref": item.cwe_ref,
                "cve_ref": item.cve_ref,
                "cvss_score": item.cvss_score,
                "confidence": item.confidence,
                "affected_endpoint": item.affected_endpoint,
                "remediation_ref": item.remediation_ref,
                "correlation_group_id": correlation_key,
                "first_seen_scan_id": str(item.scan_id),
                "last_seen_scan_id": str(item.scan_id),
                "first_detected_at": item.first_detected_at.isoformat(),
                "last_seen_at": now_iso,
                "seen_count": 1,
                "reopened_count": 0,
                "history": [
                    {
                        "event": "detected",
                        "scan_id": str(item.scan_id),
                        "at": now_iso,
                    }
                ],
            }
        )

        record = Finding(
            id=item.finding_id,
            organization_id=item.organization_id,
            project_id=item.project_id,
            target_id=target.id,
            scan_id=item.scan_id,
            title=item.title,
            description=item.remediation_ref,
            severity=item.severity.value,
            provenance=FindingProvenance.DETERMINISTIC_SCAN.value,
            status=FindingStatus.UNVERIFIED_SCAN_RESULT.value,
            fingerprint=fingerprint,
            tool_name=item.scanner_name,
            tool_version=item.scanner_version,
            rule_id=item.rule_id,
            file_path=item.affected_file or item.affected_endpoint,
            line_start=item.line_number,
            evidence_json=evidence_payload,
        )
        db.add(record)
        summary.inserted += 1

    summary.correlation_groups = len(groups)
    return summary

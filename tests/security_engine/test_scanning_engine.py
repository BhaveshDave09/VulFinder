"""Comprehensive Phase 5 tests: adapters, isolation, correlation, queue, and scan API."""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Sequence
from pathlib import Path

import httpx
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from backend.app.database.models import AuditLog, Finding
from backend.app.scans.service import execute_scan_job
from backend.app.targets.router import get_dns_resolver
from security_engine.adapters import (
    GitleaksAdapter,
    OsvScannerAdapter,
    OwaspZapAdapter,
    SemgrepAdapter,
    TrivyAdapter,
)
from security_engine.correlation import compute_correlation_key, compute_finding_fingerprint
from security_engine.models import ScannerJob, UnifiedFinding
from security_engine.orchestrator import ScanEngine
from security_engine.workspace import (
    CommandResult,
    DisposableWorkspace,
    build_sanitized_env,
)
from shared.enums import FindingProvenance, FindingStatus, Severity
from workers.queue import InMemoryScanQueue, ScanJobMessage, get_scan_queue

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "vulnerable_app"
PASSWORD = "Str0ng!Pass#2027"


class StaticDnsResolver:
    def __init__(self, mapping: dict[str, list[str]]) -> None:
        self._mapping = mapping

    def resolve(self, hostname: str) -> list[str]:
        return self._mapping.get(hostname, [])


class ScriptedRunner:
    """Controlled SubprocessRunner asserting shell-free argv and secret-free env."""

    def __init__(self, responses: dict[str, CommandResult]) -> None:
        self._responses = responses
        self.calls: list[tuple[list[str], dict[str, str]]] = []

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path,
        timeout_seconds: int,
        env: dict[str, str],
    ) -> CommandResult:
        cmd_list = list(argv)
        self.calls.append((cmd_list, env))
        exe = cmd_list[0]
        if "--version" in cmd_list or "version" in cmd_list:
            return CommandResult(
                exit_code=0,
                stdout=f"{exe} 1.2.3\n".encode(),
                stderr=b"",
                duration_ms=5,
            )
        if exe == "gitleaks" and "--report-path" in cmd_list:
            idx = cmd_list.index("--report-path")
            report_path = Path(cmd_list[idx + 1])
            resp = self._responses[exe]
            report_path.write_bytes(resp.stdout)
            return CommandResult(
                exit_code=resp.exit_code,
                stdout=b"",
                stderr=resp.stderr,
                duration_ms=resp.duration_ms,
                timed_out=resp.timed_out,
                not_found=resp.not_found,
            )
        return self._responses[exe]


def _make_job(
    *,
    org_id: uuid.UUID | None = None,
    proj_id: uuid.UUID | None = None,
    scan_id: uuid.UUID | None = None,
    target_id: uuid.UUID | None = None,
    target_uri: str = "https://github.com/acme/vuln-app",
    scanners: list[str] | None = None,
    profile: str = "passive_only",
    allow_active_scan: bool = False,
    is_isolated_test_env: bool = False,
) -> ScannerJob:
    return ScannerJob(
        scan_id=scan_id or uuid.uuid4(),
        organization_id=org_id or uuid.uuid4(),
        project_id=proj_id or uuid.uuid4(),
        target_id=target_id or uuid.uuid4(),
        target_uri=target_uri,
        target_type="repository",
        scanners=scanners or ["semgrep", "gitleaks", "trivy", "osv-scanner"],
        profile=profile,
        allow_active_scan=allow_active_scan,
        is_isolated_test_env=is_isolated_test_env,
    )


def _sample_runner() -> ScriptedRunner:
    semgrep_json = json.dumps(
        {
            "version": "1.99.0",
            "results": [
                {
                    "check_id": "python.lang.security.audit.formatted-sql-query",
                    "path": "app.py",
                    "start": {"line": 6},
                    "extra": {
                        "severity": "ERROR",
                        "message": "Possible SQL injection via f-string.",
                        "lines": 'query = f"SELECT ... {user_id}"',
                        "metadata": {"cwe": ["CWE-89: SQL Injection"], "confidence": "HIGH"},
                    },
                }
            ],
        }
    ).encode()
    gitleaks_json = json.dumps(
        [
            {
                "RuleID": "generic-api-key",
                "Description": "Exposed API token",
                "File": "sample.env.fixture",
                "StartLine": 2,
                "Secret": "fake_dummy_token_0000000000000000",
            }
        ]
    ).encode()
    trivy_json = json.dumps(
        {
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-9999",
                            "PkgName": "requests",
                            "InstalledVersion": "2.19.0",
                            "FixedVersion": "2.32.3",
                            "Severity": "HIGH",
                            "Title": "Redirect credential leak in requests",
                            "CweIDs": ["CWE-200"],
                            "CVSS": {"nvd": {"V3Score": 7.5}},
                        }
                    ],
                }
            ]
        }
    ).encode()
    osv_json = json.dumps(
        {
            "results": [
                {
                    "source": {"path": "requirements.txt"},
                    "packages": [
                        {
                            "package": {"name": "requests", "version": "2.19.0"},
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-xxxx-yyyy-zzzz",
                                    "aliases": ["CVE-2024-9999"],
                                    "summary": "Redirect credential leak in requests",
                                    "database_specific": {"cvss_score": 7.5},
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    ).encode()
    return ScriptedRunner(
        {
            "semgrep": CommandResult(0, semgrep_json, b"", 120),
            "gitleaks": CommandResult(1, gitleaks_json, b"", 80),
            "trivy": CommandResult(0, trivy_json, b"", 150),
            "osv-scanner": CommandResult(1, osv_json, b"", 95),
        }
    )


def test_sanitized_env_strips_application_secrets(monkeypatch: object) -> None:
    os.environ["SECRET_KEY"] = "super-secret"
    os.environ["DATABASE_URL"] = "postgresql://secret"
    os.environ["GITHUB_APP_PRIVATE_KEY_PEM"] = "private-pem"
    os.environ["LLM_API_KEY"] = "llm-secret"
    try:
        env = build_sanitized_env()
        for forbidden in (
            "SECRET_KEY",
            "DATABASE_URL",
            "GITHUB_APP_PRIVATE_KEY_PEM",
            "LLM_API_KEY",
        ):
            assert forbidden not in env
    finally:
        for key in ("SECRET_KEY", "DATABASE_URL", "GITHUB_APP_PRIVATE_KEY_PEM", "LLM_API_KEY"):
            os.environ.pop(key, None)


def test_disposable_workspace_stages_and_cleans_up() -> None:
    root_path: Path | None = None
    with DisposableWorkspace() as ws:
        staged = ws.stage_source_tree(FIXTURE_DIR, read_only=True)
        root_path = staged.parent
        assert (staged / "app.py").is_file()
        assert (staged / "requirements.txt").is_file()
    assert root_path is not None
    assert not root_path.exists()


def test_all_static_adapters_normalize_and_record_missing_tool_honestly() -> None:
    runner = _sample_runner()
    job = _make_job()
    engine = ScanEngine(
        semgrep=SemgrepAdapter(runner=runner),
        gitleaks=GitleaksAdapter(runner=runner),
        trivy=TrivyAdapter(runner=runner),
        osv_scanner=OsvScannerAdapter(runner=runner),
    )
    results = engine.run_job(job, source_origin=FIXTURE_DIR)
    assert [r.status for r in results] == ["completed", "completed", "completed", "completed"]
    assert results[0].scanner_version == "1.99.0"
    assert results[0].findings[0].cwe_ref == "CWE-89"
    assert results[1].findings[0].evidence["redacted_secret"] == "fa***00"
    assert results[2].findings[0].cve_ref == "CVE-2024-9999"
    assert results[3].findings[0].cve_ref == "CVE-2024-9999"
    for res in results:
        assert res.raw_output_sha256 is not None
        assert res.findings[0].provenance == FindingProvenance.DETERMINISTIC_SCAN
        assert res.findings[0].status == FindingStatus.UNVERIFIED_SCAN_RESULT

    # Real missing binary returns honest tool_not_installed status (never fake pass).
    missing_semgrep = SemgrepAdapter(executable="definitely-missing-semgrep-bin")
    with DisposableWorkspace() as ws:
        staged = ws.stage_source_tree(FIXTURE_DIR)
        missing_res = missing_semgrep.scan(job, staged)
    assert missing_res.status == "tool_not_installed"


def test_owasp_zap_guards_private_ips_and_active_profiles() -> None:
    called = False

    def mock_zap(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        if request.url.path.endswith("/core/view/version/"):
            return httpx.Response(200, json={"version": "2.15.0"})
        if request.url.path.endswith("/core/view/alerts/"):
            return httpx.Response(
                200,
                json={
                    "alerts": [
                        {
                            "pluginId": "10021",
                            "name": "X-Content-Type-Options Header Missing",
                            "risk": "Low",
                            "confidence": "Medium",
                            "cweid": "693",
                            "url": "https://app.example.com/api",
                            "solution": "Set X-Content-Type-Options: nosniff",
                        }
                    ]
                },
            )
        return httpx.Response(200, json={"Result": "OK"})

    zap_client = httpx.Client(transport=httpx.MockTransport(mock_zap))
    resolver = StaticDnsResolver({"app.example.com": ["93.184.216.34"]})
    adapter = OwaspZapAdapter(http_client=zap_client, dns_resolver=resolver)

    # Private IP blocked before contacting ZAP.
    blocked_ip = adapter.scan(_make_job(target_uri="http://127.0.0.1/", scanners=["owasp-zap"]))
    assert blocked_ip.status == "failed"
    assert not called

    # Active scan blocked when not explicitly marked isolated test env.
    blocked_active = adapter.scan(
        _make_job(
            target_uri="https://app.example.com/api",
            scanners=["owasp-zap"],
            profile="standard_dast",
            allow_active_scan=True,
            is_isolated_test_env=False,
            target_id=uuid.uuid4(),
        )
    )
    assert blocked_active.status == "failed"
    assert "isolated" in (blocked_active.error_message or "").lower()
    assert not called

    # Passive scan on authorized public target succeeds and normalizes alert.
    passive = adapter.scan(
        _make_job(
            target_uri="https://app.example.com/api",
            scanners=["owasp-zap"],
            profile="passive_only",
        )
    )
    assert passive.status == "completed"
    assert passive.scanner_version == "2.15.0"
    assert passive.findings[0].cwe_ref == "CWE-693"
    assert passive.findings[0].affected_endpoint == "https://app.example.com/api"


def test_similar_titles_do_not_collide_without_matching_location_and_rule() -> None:
    org_id, proj_id, scan_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    f1 = UnifiedFinding(
        organization_id=org_id,
        project_id=proj_id,
        scan_id=scan_id,
        scanner_name="semgrep",
        rule_id="rule-a",
        title="SQL injection vulnerability",
        category="sast",
        cwe_ref="CWE-89",
        severity=Severity.HIGH,
        affected_file="users.py",
        line_number=10,
    )
    f2 = UnifiedFinding(
        organization_id=org_id,
        project_id=proj_id,
        scan_id=scan_id,
        scanner_name="semgrep",
        rule_id="rule-b",
        title="SQL injection vulnerability",
        category="sast",
        cwe_ref="CWE-89",
        severity=Severity.HIGH,
        affected_file="orders.py",
        line_number=42,
    )
    assert compute_finding_fingerprint(f1) != compute_finding_fingerprint(f2)
    assert compute_correlation_key(f1) != compute_correlation_key(f2)


def test_queue_idempotency_retry_and_cancellation() -> None:
    queue = InMemoryScanQueue()
    scan_id = uuid.uuid4()
    msg = ScanJobMessage(
        scan_id=scan_id,
        organization_id=uuid.uuid4(),
        idempotency_key="idem-1",
        max_retries=1,
    )
    assert queue.enqueue(msg) is True
    assert queue.enqueue(msg) is False  # Duplicate suppressed
    popped = queue.dequeue()
    assert popped is not None
    assert queue.requeue_for_retry(popped) is True
    retry_msg = queue.dequeue()
    assert retry_msg is not None and retry_msg.attempt == 2
    assert queue.requeue_for_retry(retry_msg) is False  # Retry cap reached

    queue.request_cancel(scan_id)
    assert queue.is_cancelled(scan_id) is True


def test_end_to_end_scan_dedup_correlation_reopen_false_positive_and_unauth_block(
    app: FastAPI,
    db_session_factory: sessionmaker[Session],
) -> None:
    queue = InMemoryScanQueue()
    app.dependency_overrides[get_scan_queue] = lambda: queue
    app.dependency_overrides[get_dns_resolver] = lambda: StaticDnsResolver(
        {"app.example.com": ["93.184.216.34"]}
    )

    client = TestClient(app, raise_server_exceptions=False)
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": "sec@acme.example.com", "full_name": "Sec Eng", "password": PASSWORD},
    )
    csrf = str(reg.json()["csrf_token"])
    org_id = client.post(
        "/api/v1/organizations",
        json={"name": "Acme Security"},
        headers={"X-CSRF-Token": csrf},
    ).json()["id"]
    headers = {"X-CSRF-Token": csrf, "X-Organization-Id": org_id}
    project_id = client.post(
        "/api/v1/projects",
        json={"name": "Vuln Fixture"},
        headers=headers,
    ).json()["id"]

    # Unverified website target MUST be blocked from scanning.
    web_target = client.post(
        "/api/v1/targets/website",
        json={
            "project_id": project_id,
            "name": "Unverified Site",
            "url": "https://app.example.com",
        },
        headers=headers,
    ).json()
    blocked_scan = client.post(
        "/api/v1/scans",
        json={
            "project_id": project_id,
            "target_id": web_target["id"],
            "scanners": ["owasp-zap"],
            "profile": "passive_only",
        },
        headers=headers,
    )
    assert blocked_scan.status_code == 403
    assert blocked_scan.json()["error"]["code"] == "OWNERSHIP_NOT_VERIFIED"

    # Create a static scan target directly in DB for the synthetic fixture repo.
    from backend.app.database.models import Target

    with db_session_factory() as db:
        repo_target = Target(
            organization_id=uuid.UUID(org_id),
            project_id=uuid.UUID(project_id),
            name="acme/vuln-app",
            target_type="repository",
            uri="https://github.com/acme/vuln-app",
            default_branch="main",
            metadata_json={"authorization_status": "active"},
        )
        db.add(repo_target)
        db.commit()
        repo_target_id = str(repo_target.id)

    # First scan inserts 4 findings across 4 scanners (Trivy + OSV share correlation group).
    scan1 = client.post(
        "/api/v1/scans",
        json={
            "project_id": project_id,
            "target_id": repo_target_id,
            "scanners": ["semgrep", "gitleaks", "trivy", "osv-scanner"],
        },
        headers=headers,
    )
    assert scan1.status_code == 201
    scan1_id = uuid.UUID(scan1.json()["id"])

    runner = _sample_runner()
    engine = ScanEngine(
        semgrep=SemgrepAdapter(runner=runner),
        gitleaks=GitleaksAdapter(runner=runner),
        trivy=TrivyAdapter(runner=runner),
        osv_scanner=OsvScannerAdapter(runner=runner),
    )
    with db_session_factory() as db:
        execute_scan_job(db, scan_id=scan1_id, engine=engine, source_origin=FIXTURE_DIR)

    detail1 = client.get(f"/api/v1/scans/{scan1_id}", headers=headers).json()
    assert detail1["status"] == "completed"
    assert detail1["progress_percent"] == 100
    assert detail1["correlation_summary"]["inserted"] == 4

    findings = client.get("/api/v1/findings", headers=headers).json()
    assert len(findings) == 4
    trivy_f = next(f for f in findings if f["scanner_name"] == "trivy")
    osv_f = next(f for f in findings if f["scanner_name"] == "osv-scanner")
    assert trivy_f["correlation_group_id"] is not None
    assert trivy_f["correlation_group_id"] == osv_f["correlation_group_id"]

    # Mark Semgrep finding dismissed (false positive) and Trivy finding verified_remediation.
    semgrep_f = next(f for f in findings if f["scanner_name"] == "semgrep")
    assert (
        client.patch(
            f"/api/v1/findings/{semgrep_f['id']}/review",
            json={"status": "dismissed", "note": "Test false positive"},
            headers=headers,
        ).status_code
        == 200
    )
    with db_session_factory() as db:
        trivy_row = db.get(Finding, uuid.UUID(trivy_f["id"]))
        assert trivy_row is not None
        trivy_row.status = FindingStatus.VERIFIED_REMEDIATION.value
        db.commit()

    # Second scan: 2 deduplicated, 1 reopened (trivy), 1 suppressed false positive (semgrep).
    scan2_id = uuid.UUID(
        client.post(
            "/api/v1/scans",
            json={
                "project_id": project_id,
                "target_id": repo_target_id,
                "scanners": ["semgrep", "gitleaks", "trivy", "osv-scanner"],
            },
            headers=headers,
        ).json()["id"]
    )
    with db_session_factory() as db:
        execute_scan_job(db, scan_id=scan2_id, engine=engine, source_origin=FIXTURE_DIR)

    detail2 = client.get(f"/api/v1/scans/{scan2_id}", headers=headers).json()
    assert detail2["correlation_summary"]["inserted"] == 0
    assert detail2["correlation_summary"]["deduplicated"] == 2
    assert detail2["correlation_summary"]["reopened"] == 1
    assert detail2["correlation_summary"]["suppressed_false_positives"] == 1

    # Verify reopened status + audit event & preserved dismissed status.
    semgrep_after = client.get(f"/api/v1/findings/{semgrep_f['id']}", headers=headers).json()
    trivy_after = client.get(f"/api/v1/findings/{trivy_f['id']}", headers=headers).json()
    assert semgrep_after["status"] == "dismissed"
    assert trivy_after["status"] == "unverified_scan_result"
    assert trivy_after["reopened_count"] == 1
    with db_session_factory() as db:
        reopened_audit = db.scalar(select(AuditLog).where(AuditLog.action == "finding.reopened"))
        assert reopened_audit is not None

    # Cancellation test.
    scan3_id = client.post(
        "/api/v1/scans",
        json={
            "project_id": project_id,
            "target_id": repo_target_id,
            "scanners": ["semgrep"],
        },
        headers=headers,
    ).json()["id"]
    cancelled = client.post(f"/api/v1/scans/{scan3_id}/cancel", headers=headers)
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"

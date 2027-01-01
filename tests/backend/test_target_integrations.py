"""Controlled integration tests for GitHub App and live website targets."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.app.common.settings import Settings, get_settings
from backend.app.integrations.github_client import (
    GITHUB_MINIMAL_PERMISSIONS,
    GitHubAppClient,
    get_github_client,
)
from backend.app.targets.router import (
    get_dns_resolver,
    get_http_verifier_client,
    get_txt_resolver,
)

PASSWORD = "Str0ng!Pass#2027"
WEBHOOK_SECRET = "test_webhook_secret_value_123"


def _generate_test_rsa_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def _sign_webhook(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


class StaticDnsResolver:
    def __init__(self, mapping: dict[str, list[str]]) -> None:
        self._mapping = mapping

    def resolve(self, hostname: str) -> list[str]:
        return self._mapping.get(hostname, [])


class StaticTxtResolver:
    def __init__(self, records: dict[str, list[str]]) -> None:
        self._records = records

    def resolve_txt(self, fqdn: str) -> list[str]:
        return self._records.get(fqdn, [])


def _bootstrap_org_owner(
    app: FastAPI,
    email: str = "owner@acme.example.com",
    org_name: str = "Acme",
) -> tuple[TestClient, str, str, str]:
    client = TestClient(app, raise_server_exceptions=False)
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": "Owner User", "password": PASSWORD},
    )
    assert reg.status_code == 201, reg.text
    csrf = str(reg.json()["csrf_token"])
    org = client.post(
        "/api/v1/organizations",
        json={"name": org_name},
        headers={"X-CSRF-Token": csrf},
    )
    assert org.status_code == 201, org.text
    org_id = str(org.json()["id"])
    project = client.post(
        "/api/v1/projects",
        json={"name": "Primary App"},
        headers={"X-CSRF-Token": csrf, "X-Organization-Id": org_id},
    )
    assert project.status_code == 201, project.text
    return client, csrf, org_id, str(project.json()["id"])


def test_github_app_minimal_permissions_repo_select_webhook_and_revocation(app: FastAPI) -> None:
    pem = _generate_test_rsa_pem()
    cfg = Settings(
        environment="test",
        log_level="WARNING",
        github_app_id="123456",
        github_app_slug="vulfinder-test",
        github_app_private_key_pem=pem,
        github_webhook_secret=WEBHOOK_SECRET,
        cookie_secure=False,
    )
    app.dependency_overrides[get_settings] = lambda: cfg

    # Verify minimal read-only permissions (no write permissions).
    assert all(level == "read" for level in GITHUB_MINIMAL_PERMISSIONS.values())

    def mock_github(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/app/installations/999001/access_tokens":
            body = json.loads(request.content.decode("utf-8"))
            assert body["permissions"] == GITHUB_MINIMAL_PERMISSIONS
            return httpx.Response(201, json={"token": "ghs_SUPER_SECRET_INSTALL_TOKEN"})
        if request.url.path == "/installation/repositories":
            assert request.headers["Authorization"] == "Bearer ghs_SUPER_SECRET_INSTALL_TOKEN"
            return httpx.Response(
                200,
                json={
                    "repositories": [
                        {
                            "id": 42,
                            "name": "web-app",
                            "full_name": "acme/web-app",
                            "owner": {"login": "acme"},
                            "html_url": "https://github.com/acme/web-app",
                            "clone_url": "https://github.com/acme/web-app.git",
                            "private": True,
                            "default_branch": "main",
                        }
                    ]
                },
            )
        if request.url.path == "/repos/acme/web-app":
            return httpx.Response(
                200,
                json={
                    "id": 42,
                    "name": "web-app",
                    "full_name": "acme/web-app",
                    "owner": {"login": "acme"},
                    "html_url": "https://github.com/acme/web-app",
                    "clone_url": "https://github.com/acme/web-app.git",
                    "private": True,
                    "default_branch": "main",
                },
            )
        if request.url.path == "/repos/acme/web-app/branches":
            return httpx.Response(200, json=[{"name": "main"}, {"name": "develop"}])
        if request.url.path == "/repos/acme/web-app/commits":
            return httpx.Response(
                200,
                json=[{"sha": "abc123def456", "commit": {"message": "Initial commit\nDetails"}}],
            )
        return httpx.Response(404)

    gh_http = httpx.Client(transport=httpx.MockTransport(mock_github))
    app.dependency_overrides[get_github_client] = lambda: GitHubAppClient(cfg, http_client=gh_http)

    client, csrf, org_id, project_id = _bootstrap_org_owner(app)
    headers = {"X-CSRF-Token": csrf, "X-Organization-Id": org_id}

    # 1. Install URL with HMAC-signed state.
    install = client.get("/api/v1/integrations/github/install-url", headers=headers)
    assert install.status_code == 200
    assert install.json()["configured"] is True
    assert all(v == "read" for v in install.json()["minimal_permissions"].values())
    state = install.json()["state"]

    # Tampered state rejected.
    bad_cb = client.post(
        "/api/v1/integrations/github/callback",
        json={"installation_id": "999001", "state": f"{state[:-2]}xx"},
        headers=headers,
    )
    assert bad_cb.status_code == 400

    # Valid callback binds installation to organization.
    cb = client.post(
        "/api/v1/integrations/github/callback",
        json={"installation_id": "999001", "state": state, "display_name": "Acme GitHub"},
        headers=headers,
    )
    assert cb.status_code == 201, cb.text
    integration_id = cb.json()["id"]
    assert "ghs_SUPER_SECRET_INSTALL_TOKEN" not in cb.text
    assert "BEGIN PRIVATE KEY" not in cb.text

    # 2. List repositories & verify installation token is never leaked.
    repos = client.get(f"/api/v1/integrations/{integration_id}/repositories", headers=headers)
    assert repos.status_code == 200
    assert "ghs_SUPER_SECRET_INSTALL_TOKEN" not in repos.text
    assert repos.json()[0]["full_name"] == "acme/web-app"

    # 3. Select repository -> registers Target with default branch & commit SHA.
    selected = client.post(
        f"/api/v1/integrations/{integration_id}/repositories/select",
        json={"project_id": project_id, "repository_full_names": ["acme/web-app"]},
        headers=headers,
    )
    assert selected.status_code == 201, selected.text
    target_id = selected.json()[0]["target_id"]
    assert selected.json()[0]["default_branch"] == "main"
    assert selected.json()[0]["latest_commit_sha"] == "abc123def456"

    # 4. Register webhook metadata.
    wh_reg = client.post(
        f"/api/v1/integrations/{integration_id}/webhooks/register",
        headers=headers,
    )
    assert wh_reg.status_code == 200
    assert wh_reg.json()["webhook_registered"] is True

    # 5. Webhook rejects invalid/missing signature.
    push_bytes = json.dumps(
        {
            "installation": {"id": 999001},
            "repository": {"html_url": "https://github.com/acme/web-app"},
            "after": "newsha999",
        }
    ).encode("utf-8")
    assert (
        client.post(
            "/api/v1/integrations/github/webhook",
            content=push_bytes,
            headers={"X-GitHub-Event": "push", "X-Hub-Signature-256": "sha256=deadbeef"},
        ).status_code
        == 401
    )

    # Valid push webhook updates latest_commit_sha on target.
    push_resp = client.post(
        "/api/v1/integrations/github/webhook",
        content=push_bytes,
        headers={
            "X-GitHub-Event": "push",
            "X-Hub-Signature-256": _sign_webhook(push_bytes, WEBHOOK_SECRET),
        },
    )
    assert push_resp.status_code == 200
    target_after = client.get(f"/api/v1/targets/{target_id}", headers=headers).json()
    assert target_after["metadata_summary"]["latest_commit_sha"] == "newsha999"

    # 6. Installation deleted webhook revokes installation and blocks repo access.
    del_bytes = json.dumps({"action": "deleted", "installation": {"id": 999001}}).encode("utf-8")
    del_resp = client.post(
        "/api/v1/integrations/github/webhook",
        content=del_bytes,
        headers={
            "X-GitHub-Event": "installation",
            "X-Hub-Signature-256": _sign_webhook(del_bytes, WEBHOOK_SECRET),
        },
    )
    assert del_resp.status_code == 200

    blocked_repos = client.get(
        f"/api/v1/integrations/{integration_id}/repositories",
        headers=headers,
    )
    assert blocked_repos.status_code == 403
    assert blocked_repos.json()["error"]["code"] == "INSTALLATION_REVOKED"

    blocked_refresh = client.post(f"/api/v1/targets/{target_id}/refresh", headers=headers)
    assert blocked_refresh.status_code == 403
    assert blocked_refresh.json()["error"]["code"] == "INSTALLATION_REVOKED"


def test_website_target_dns_verification_scope_policy_expiration_and_revocation(
    app: FastAPI,
) -> None:
    dns_resolver = StaticDnsResolver({"app.example.com": ["93.184.216.34"]})
    txt_records: dict[str, list[str]] = {}
    app.dependency_overrides[get_dns_resolver] = lambda: dns_resolver
    app.dependency_overrides[get_txt_resolver] = lambda: StaticTxtResolver(txt_records)

    client, csrf, org_id, project_id = _bootstrap_org_owner(app)
    headers = {"X-CSRF-Token": csrf, "X-Organization-Id": org_id}

    # Private/loopback IP rejected immediately during registration.
    blocked_reg = client.post(
        "/api/v1/targets/website",
        json={
            "project_id": project_id,
            "name": "Local Metadata",
            "url": "http://169.254.169.254/latest/meta-data/",
        },
        headers=headers,
    )
    assert blocked_reg.status_code == 400
    assert blocked_reg.json()["error"]["code"] == "PRIVATE_IP_BLOCKED"

    # Register valid public domain.
    reg = client.post(
        "/api/v1/targets/website",
        json={
            "project_id": project_id,
            "name": "Public App",
            "url": "https://app.example.com",
            "verification_method": "dns_txt",
            "allowed_hosts": ["app.example.com"],
            "allowed_paths": ["/api"],
            "scan_policy": "passive_only",
        },
        headers=headers,
    )
    assert reg.status_code == 201, reg.text
    target = reg.json()
    target_id = target["id"]
    instructions = target["verification_instructions"]
    assert instructions["host"] == "_vulfinder-verification.app.example.com"

    # Unverified domain blocked by mandatory pre-scan gate.
    unverified_gate = client.post(
        f"/api/v1/targets/{target_id}/authorize-scan",
        json={
            "requested_url": "https://app.example.com/api/v1",
            "requested_profile": "passive_only",
        },
        headers=headers,
    )
    assert unverified_gate.status_code == 200
    assert unverified_gate.json()["authorized"] is False
    assert unverified_gate.json()["reason_code"] == "OWNERSHIP_NOT_VERIFIED"

    # DNS TXT verification fails before record exists.
    assert (
        client.post(f"/api/v1/targets/{target_id}/verify", headers=headers).json()["verified"]
        is False
    )

    # Add expected DNS TXT record -> verification succeeds.
    txt_records[instructions["host"]] = [instructions["value"]]
    verify_ok = client.post(f"/api/v1/targets/{target_id}/verify", headers=headers)
    assert verify_ok.status_code == 200
    assert verify_ok.json()["verified"] is True

    # In-scope + allowed profile authorized.
    ok_gate = client.post(
        f"/api/v1/targets/{target_id}/authorize-scan",
        json={
            "requested_url": "https://app.example.com/api/v1",
            "requested_profile": "passive_only",
        },
        headers=headers,
    )
    assert ok_gate.json()["authorized"] is True
    assert ok_gate.json()["resolved_ips"] == ["93.184.216.34"]

    # Out-of-scope host blocked.
    bad_host = client.post(
        f"/api/v1/targets/{target_id}/authorize-scan",
        json={
            "requested_url": "https://evil.example.net/api/v1",
            "requested_profile": "passive_only",
        },
        headers=headers,
    )
    assert bad_host.json()["authorized"] is False
    assert bad_host.json()["reason_code"] == "OUT_OF_SCOPE"

    # Out-of-scope path blocked.
    bad_path = client.post(
        f"/api/v1/targets/{target_id}/authorize-scan",
        json={
            "requested_url": "https://app.example.com/admin",
            "requested_profile": "passive_only",
        },
        headers=headers,
    )
    assert bad_path.json()["authorized"] is False
    assert bad_path.json()["reason_code"] == "OUT_OF_SCOPE"

    # Exceeding scan policy blocked.
    bad_profile = client.post(
        f"/api/v1/targets/{target_id}/authorize-scan",
        json={
            "requested_url": "https://app.example.com/api/v1",
            "requested_profile": "standard_dast",
        },
        headers=headers,
    )
    assert bad_profile.json()["authorized"] is False
    assert bad_profile.json()["reason_code"] == "SCAN_PROFILE_NOT_AUTHORIZED"

    # Expired authorization blocked.
    expired_dt = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    client.patch(
        f"/api/v1/targets/{target_id}/scope",
        json={"authorized_until": expired_dt},
        headers=headers,
    )
    expired_gate = client.post(
        f"/api/v1/targets/{target_id}/authorize-scan",
        json={
            "requested_url": "https://app.example.com/api/v1",
            "requested_profile": "passive_only",
        },
        headers=headers,
    )
    assert expired_gate.json()["authorized"] is False
    assert expired_gate.json()["reason_code"] == "AUTHORIZATION_EXPIRED"

    # Revoke authorization -> permanently blocked.
    client.post(f"/api/v1/targets/{target_id}/revoke", headers=headers)
    revoked_gate = client.post(
        f"/api/v1/targets/{target_id}/authorize-scan",
        json={
            "requested_url": "https://app.example.com/api/v1",
            "requested_profile": "passive_only",
        },
        headers=headers,
    )
    assert revoked_gate.json()["authorized"] is False
    assert revoked_gate.json()["reason_code"] == "AUTHORIZATION_REVOKED"


def test_website_http_file_verification_blocks_private_redirect(app: FastAPI) -> None:
    dns_resolver = StaticDnsResolver({"httpcheck.example.com": ["93.184.216.34"]})
    app.dependency_overrides[get_dns_resolver] = lambda: dns_resolver

    client, csrf, org_id, project_id = _bootstrap_org_owner(app)
    headers = {"X-CSRF-Token": csrf, "X-Organization-Id": org_id}

    reg = client.post(
        "/api/v1/targets/website",
        json={
            "project_id": project_id,
            "name": "HTTP Verified Site",
            "url": "https://httpcheck.example.com",
            "verification_method": "http_file",
        },
        headers=headers,
    )
    assert reg.status_code == 201
    target_id = reg.json()["id"]
    expected_body = reg.json()["verification_instructions"]["body"]

    # Redirect to private IP must fail verification safely.
    def bad_redirect(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://127.0.0.1/secret"})

    app.dependency_overrides[get_http_verifier_client] = lambda: httpx.Client(
        transport=httpx.MockTransport(bad_redirect)
    )
    fail_verify = client.post(f"/api/v1/targets/{target_id}/verify", headers=headers)
    assert fail_verify.json()["verified"] is False
    assert "blocked" in fail_verify.json()["detail"].lower()

    # Exact token body succeeds.
    def ok_file(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/.well-known/vulfinder-verification.txt"
        return httpx.Response(200, text=expected_body)

    app.dependency_overrides[get_http_verifier_client] = lambda: httpx.Client(
        transport=httpx.MockTransport(ok_file)
    )
    ok_verify = client.post(f"/api/v1/targets/{target_id}/verify", headers=headers)
    assert ok_verify.json()["verified"] is True

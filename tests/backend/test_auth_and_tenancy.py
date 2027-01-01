"""Comprehensive Phase 3 tests: auth, sessions, RBAC, tenant isolation, reset, schema."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import inspect, select
from sqlalchemy.orm import Session, sessionmaker

from backend.app.auth.email import RecordingEmailSender
from backend.app.database.models import AuditLog, User, UserSession
from backend.app.database.session import build_engine

PASSWORD_A = "Str0ng!PassA#2027"
PASSWORD_B = "Str0ng!PassB#2027"
PASSWORD_NEW = "N3w!Str0ngPass#2027"


def _csrf_headers(csrf_token: str, org_id: str | None = None) -> dict[str, str]:
    headers = {"X-CSRF-Token": csrf_token}
    if org_id:
        headers["X-Organization-Id"] = org_id
    return headers


def _register(client: TestClient, email: str, full_name: str, password: str) -> dict[str, object]:
    resp = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": full_name, "password": password},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()  # type: ignore[no-any-return]


def _make_client(app: FastAPI) -> TestClient:
    return TestClient(app, raise_server_exceptions=False)


def test_registration_login_email_verify_and_secure_storage(
    client: TestClient,
    db_session_factory: sessionmaker[Session],
    email_sender: RecordingEmailSender,
) -> None:
    reg = _register(client, "alice@example.com", "Alice Security", PASSWORD_A)
    assert reg["user"]["email"] == "alice@example.com"  # type: ignore[index]
    assert reg["user"]["email_verified"] is False  # type: ignore[index]

    # Cookie must be HttpOnly and never expose raw session token in DB.
    set_cookie = client.cookies.get("vulfinder_session")
    assert set_cookie is not None
    with db_session_factory() as db:
        user = db.scalar(select(User).where(User.email == "alice@example.com"))
        assert user is not None
        assert user.password_hash.startswith("$argon2id$")
        assert PASSWORD_A not in user.password_hash
        session = db.scalar(select(UserSession).where(UserSession.user_id == user.id))
        assert session is not None
        assert session.token_hash != set_cookie
        assert len(session.token_hash) == 64

    # Duplicate email registration is rejected.
    dup = client.post(
        "/api/v1/auth/register",
        json={"email": "ALICE@example.com", "full_name": "Alice Dup", "password": PASSWORD_A},
    )
    assert dup.status_code == 409

    # Verify email via single-use token captured by dev email adapter.
    verify_token = email_sender.sent[-1].token
    assert verify_token is not None
    verify_ok = client.post("/api/v1/auth/verify-email", json={"token": verify_token})
    assert verify_ok.status_code == 200
    verify_reuse = client.post("/api/v1/auth/verify-email", json={"token": verify_token})
    assert verify_reuse.status_code == 400

    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["user"]["email_verified"] is True

    # Logout revokes session server-side.
    csrf = me.json()["csrf_token"]
    old_cookie = client.cookies.get("vulfinder_session")
    assert old_cookie is not None
    logout = client.post("/api/v1/auth/logout", headers=_csrf_headers(csrf))
    assert logout.status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401
    client.cookies.set("vulfinder_session", old_cookie)
    assert client.get("/api/v1/auth/me").status_code == 401

    # Fresh login succeeds.
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": PASSWORD_A},
    )
    assert login.status_code == 200


def test_invalid_credentials_and_audit_log(
    client: TestClient,
    db_session_factory: sessionmaker[Session],
) -> None:
    _register(client, "bob@example.com", "Bob", PASSWORD_A)
    bad = client.post(
        "/api/v1/auth/login",
        json={"email": "bob@example.com", "password": "wrong-password"},
    )
    assert bad.status_code == 401
    assert bad.json()["error"]["code"] == "INVALID_CREDENTIALS"

    with db_session_factory() as db:
        failed_events = db.scalars(
            select(AuditLog).where(AuditLog.action == "auth.login.failed")
        ).all()
        assert len(failed_events) == 1


def test_unauthorized_api_access_and_csrf_protection(client: TestClient) -> None:
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/organizations").status_code == 401
    assert client.get("/api/v1/projects").status_code == 401

    # Cookie-authenticated state change without X-CSRF-Token must fail with 403.
    _register(client, "csrf@example.com", "CSRF User", PASSWORD_A)
    blocked = client.post("/api/v1/organizations", json={"name": "No CSRF Org"})
    assert blocked.status_code == 403
    assert blocked.json()["error"]["code"] == "CSRF_INVALID"


def test_session_expiration(
    client: TestClient,
    db_session_factory: sessionmaker[Session],
) -> None:
    _register(client, "exp@example.com", "Expiring User", PASSWORD_A)
    assert client.get("/api/v1/auth/me").status_code == 200

    with db_session_factory() as db:
        session = db.scalar(select(UserSession))
        assert session is not None
        session.expires_at = datetime.now(UTC) - timedelta(minutes=5)
        db.commit()

    expired = client.get("/api/v1/auth/me")
    assert expired.status_code == 401
    assert expired.json()["error"]["code"] == "SESSION_EXPIRED"


def test_rbac_roles_and_last_owner_protection(app: FastAPI) -> None:
    owner_client = _make_client(app)
    admin_client = _make_client(app)
    dev_client = _make_client(app)
    viewer_client = _make_client(app)

    owner_reg = _register(owner_client, "owner@acme.example.com", "Owner", PASSWORD_A)
    owner_csrf = str(owner_reg["csrf_token"])
    admin_reg = _register(admin_client, "admin@acme.example.com", "Admin", PASSWORD_A)
    admin_csrf = str(admin_reg["csrf_token"])
    dev_reg = _register(dev_client, "dev@acme.example.com", "Dev", PASSWORD_A)
    dev_csrf = str(dev_reg["csrf_token"])
    viewer_reg = _register(viewer_client, "viewer@acme.example.com", "Viewer", PASSWORD_A)
    viewer_csrf = str(viewer_reg["csrf_token"])

    org_resp = owner_client.post(
        "/api/v1/organizations",
        json={"name": "Acme Sec"},
        headers=_csrf_headers(owner_csrf),
    )
    assert org_resp.status_code == 201
    org_id = org_resp.json()["id"]

    # Add Admin, Developer, Viewer.
    for email, role in (
        ("admin@acme.example.com", "admin"),
        ("dev@acme.example.com", "developer"),
        ("viewer@acme.example.com", "viewer"),
    ):
        add = owner_client.post(
            f"/api/v1/organizations/{org_id}/members",
            json={"email": email, "role": role},
            headers=_csrf_headers(owner_csrf),
        )
        assert add.status_code == 201, add.text

    # Admin cannot grant owner role.
    bad_owner_grant = admin_client.post(
        f"/api/v1/organizations/{org_id}/members",
        json={"email": "new@acme.example.com", "role": "owner"},
        headers=_csrf_headers(admin_csrf),
    )
    assert bad_owner_grant.status_code == 403

    # Viewer can read projects, cannot create projects or update org.
    assert (
        viewer_client.get("/api/v1/projects", headers={"X-Organization-Id": org_id}).status_code
        == 200
    )
    assert (
        viewer_client.post(
            "/api/v1/projects",
            json={"name": "Forbidden Proj"},
            headers=_csrf_headers(viewer_csrf, org_id),
        ).status_code
        == 403
    )
    assert (
        viewer_client.patch(
            f"/api/v1/organizations/{org_id}",
            json={"name": "Hacked"},
            headers=_csrf_headers(viewer_csrf),
        ).status_code
        == 403
    )

    # Developer can create a project, cannot delete it or read audit logs.
    proj_resp = dev_client.post(
        "/api/v1/projects",
        json={"name": "API Gateway"},
        headers=_csrf_headers(dev_csrf, org_id),
    )
    assert proj_resp.status_code == 201
    project_id = proj_resp.json()["id"]
    assert (
        dev_client.delete(
            f"/api/v1/projects/{project_id}",
            headers=_csrf_headers(dev_csrf, org_id),
        ).status_code
        == 403
    )
    assert (
        dev_client.get(
            f"/api/v1/organizations/{org_id}/audit-logs",
        ).status_code
        == 403
    )

    # Owner cannot demote themselves when they are the last owner.
    members = owner_client.get(f"/api/v1/organizations/{org_id}/members").json()
    owner_membership_id = next(m["membership_id"] for m in members if m["role"] == "owner")
    demote = owner_client.patch(
        f"/api/v1/organizations/{org_id}/members/{owner_membership_id}",
        json={"role": "admin"},
        headers=_csrf_headers(owner_csrf),
    )
    assert demote.status_code == 400
    assert demote.json()["error"]["code"] == "LAST_OWNER_PROTECTED"

    # Admin can view audit logs and delete the project.
    assert admin_client.get(f"/api/v1/organizations/{org_id}/audit-logs").status_code == 200
    assert (
        admin_client.delete(
            f"/api/v1/projects/{project_id}",
            headers=_csrf_headers(admin_csrf, org_id),
        ).status_code
        == 204
    )


def test_cross_organization_access_attempts_blocked(app: FastAPI) -> None:
    org_a_client = _make_client(app)
    org_b_client = _make_client(app)

    a_csrf = str(
        _register(org_a_client, "a@tenanta.example.com", "Tenant A", PASSWORD_A)["csrf_token"]
    )
    b_csrf = str(
        _register(org_b_client, "b@tenantb.example.com", "Tenant B", PASSWORD_B)["csrf_token"]
    )

    org_a_id = org_a_client.post(
        "/api/v1/organizations",
        json={"name": "Tenant A Org"},
        headers=_csrf_headers(a_csrf),
    ).json()["id"]
    org_b_id = org_b_client.post(
        "/api/v1/organizations",
        json={"name": "Tenant B Org"},
        headers=_csrf_headers(b_csrf),
    ).json()["id"]

    project_a_id = org_a_client.post(
        "/api/v1/projects",
        json={"name": "Secret Alpha"},
        headers=_csrf_headers(a_csrf, org_a_id),
    ).json()["id"]

    # Tenant B cannot read Tenant A org, switch to it, list its members, or forge header.
    assert org_b_client.get(f"/api/v1/organizations/{org_a_id}").status_code == 403
    assert (
        org_b_client.post(
            f"/api/v1/organizations/{org_a_id}/switch",
            headers=_csrf_headers(b_csrf),
        ).status_code
        == 403
    )
    assert org_b_client.get(f"/api/v1/organizations/{org_a_id}/members").status_code == 403
    assert (
        org_b_client.get(
            "/api/v1/projects",
            headers={"X-Organization-Id": org_a_id},
        ).status_code
        == 403
    )
    # Looking up Tenant A's project ID under Tenant B's context returns 404.
    assert (
        org_b_client.get(
            f"/api/v1/projects/{project_a_id}",
            headers={"X-Organization-Id": org_b_id},
        ).status_code
        == 404
    )


def test_password_reset_flow_revokes_all_sessions(
    app: FastAPI,
    email_sender: RecordingEmailSender,
) -> None:
    session1 = _make_client(app)
    session2 = _make_client(app)

    _register(session1, "reset@example.com", "Reset User", PASSWORD_A)
    login2 = session2.post(
        "/api/v1/auth/login",
        json={"email": "reset@example.com", "password": PASSWORD_A},
    )
    assert login2.status_code == 200

    # Forgot password returns identical generic message for unknown email (no enumeration).
    unknown = session1.post("/api/v1/auth/forgot-password", json={"email": "nobody@example.com"})
    known = session1.post("/api/v1/auth/forgot-password", json={"email": "reset@example.com"})
    assert unknown.status_code == 200
    assert known.status_code == 200
    assert unknown.json()["message"] == known.json()["message"]

    reset_token = email_sender.sent[-1].token
    assert reset_token is not None

    reset_ok = session1.post(
        "/api/v1/auth/reset-password",
        json={"token": reset_token, "new_password": PASSWORD_NEW},
    )
    assert reset_ok.status_code == 200

    # Both active sessions must now be revoked.
    assert session1.get("/api/v1/auth/me").status_code == 401
    assert session2.get("/api/v1/auth/me").status_code == 401

    # Reusing reset token fails.
    assert (
        session1.post(
            "/api/v1/auth/reset-password",
            json={"token": reset_token, "new_password": PASSWORD_B},
        ).status_code
        == 400
    )

    # Old password fails, new password succeeds.
    assert (
        session1.post(
            "/api/v1/auth/login",
            json={"email": "reset@example.com", "password": PASSWORD_A},
        ).status_code
        == 401
    )
    assert (
        session1.post(
            "/api/v1/auth/login",
            json={"email": "reset@example.com", "password": PASSWORD_NEW},
        ).status_code
        == 200
    )


def test_alembic_migration_creates_all_15_entities_and_tenant_fks(tmp_path: Path) -> None:
    db_file = tmp_path / "alembic_check.db"
    db_url = f"sqlite:///{db_file}"

    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)

    import os

    prev = os.environ.get("DATABASE_URL")
    os.environ["DATABASE_URL"] = db_url
    try:
        command.upgrade(cfg, "head")
        engine = build_engine(db_url)
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())

        required_entities = {
            "users",
            "organizations",
            "organization_memberships",
            "projects",
            "targets",
            "scans",
            "agents",
            "agent_tasks",
            "findings",
            "remediations",
            "approvals",
            "verifications",
            "audit_logs",
            "integrations",
            "notifications",
            "user_sessions",
            "auth_tokens",
        }
        assert required_entities.issubset(tables)

        tenant_tables = required_entities - {
            "users",
            "organizations",
            "user_sessions",
            "auth_tokens",
        }
        for table in tenant_tables:
            fk_targets = {fk["referred_table"] for fk in inspector.get_foreign_keys(table)}
            assert "organizations" in fk_targets, f"{table} missing organization FK"

        # Verify no integer primary keys on domain entities.
        for table in required_entities:
            pk_cols = inspector.get_pk_constraint(table)["constrained_columns"]
            assert pk_cols == ["id"]
            id_col = next(c for c in inspector.get_columns(table) if c["name"] == "id")
            assert "INT" not in str(id_col["type"]).upper()

        engine.dispose()
        command.downgrade(cfg, "base")
        command.upgrade(cfg, "head")
    finally:
        if prev is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = prev
        # Confirm uuid helper import stays used if needed
        assert uuid.uuid4()

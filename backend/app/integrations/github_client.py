"""GitHub App client, minimal permissions, JWT signing, state HMAC, and webhook verification.

Security invariants:
- Never stores private keys in source code (reads from env PEM or path at runtime).
- Never exposes GitHub App private keys or short-lived installation tokens to frontend.
- Requests minimal read-only permissions sufficient for repository scanning.
- Uses constant-time HMAC-SHA256 verification for incoming webhooks and install state.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import jwt
from fastapi import status

from backend.app.common.errors import AppError
from backend.app.common.settings import Settings, get_settings

# Minimal least-privilege GitHub App permissions for Phase 4 (read-only).
# Remediation write permissions are intentionally omitted until a later phase.
GITHUB_MINIMAL_PERMISSIONS: dict[str, str] = {
    "metadata": "read",
    "contents": "read",
    "pull_requests": "read",
}


@dataclass(frozen=True)
class GitHubRepositoryInfo:
    external_id: str
    full_name: str
    name: str
    owner_login: str
    html_url: str
    clone_url: str
    private: bool
    default_branch: str
    latest_commit_sha: str | None = None
    latest_commit_message: str | None = None
    branches: tuple[str, ...] = ()


def verify_github_webhook_signature(
    *,
    payload_body: bytes,
    signature_header: str | None,
    webhook_secret: str | None,
) -> bool:
    """Verify `X-Hub-Signature-256` in constant time using HMAC-SHA256."""
    if not webhook_secret or not signature_header:
        return False
    if not signature_header.startswith("sha256="):
        return False
    expected = (
        "sha256="
        + hmac.new(
            webhook_secret.encode("utf-8"),
            payload_body,
            hashlib.sha256,
        ).hexdigest()
    )
    return hmac.compare_digest(expected, signature_header.strip())


def create_install_state(
    *,
    organization_id: uuid.UUID,
    user_id: uuid.UUID,
    secret_key: str,
    ttl_minutes: int = 15,
) -> str:
    """Create an HMAC-signed state token binding GitHub App install callback to org + user."""
    payload = {
        "org_id": str(organization_id),
        "user_id": str(user_id),
        "nonce": secrets.token_hex(16),
        "exp": int(time.time()) + ttl_minutes * 60,
    }
    raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(secret_key.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return f"{raw.decode('ascii')}.{sig}"


def verify_install_state(
    *,
    state: str,
    secret_key: str,
) -> tuple[uuid.UUID, uuid.UUID]:
    """Validate HMAC signature and expiry of GitHub installation state."""
    parts = state.split(".")
    if len(parts) != 2:
        raise AppError(
            "Invalid GitHub installation state format.",
            code="INVALID_STATE",
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    raw_b64, provided_sig = parts
    expected_sig = hmac.new(
        secret_key.encode("utf-8"),
        raw_b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise AppError(
            "GitHub installation state signature verification failed.",
            code="INVALID_STATE_SIGNATURE",
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    try:
        padded = raw_b64 + "=" * (-len(raw_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if int(payload["exp"]) < int(time.time()):
            raise AppError(
                "GitHub installation state has expired.",
                code="STATE_EXPIRED",
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        return uuid.UUID(payload["org_id"]), uuid.UUID(payload["user_id"])
    except AppError:
        raise
    except (ValueError, KeyError, json.JSONDecodeError) as exc:
        raise AppError(
            "Invalid GitHub installation state payload.",
            code="INVALID_STATE",
            status_code=status.HTTP_400_BAD_REQUEST,
        ) from exc


def _load_private_key_pem(settings: Settings) -> str:
    if settings.github_app_private_key_pem:
        return settings.github_app_private_key_pem.replace("\\n", "\n")
    if settings.github_app_private_key_path:
        key_path = Path(settings.github_app_private_key_path)
        if key_path.is_file():
            return key_path.read_text(encoding="utf-8")
    raise AppError(
        "GitHub App credentials are not configured on this server.",
        code="INTEGRATION_NOT_CONFIGURED",
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
    )


def build_app_jwt(settings: Settings) -> str:
    """Mint a short-lived (9 min) RS256 GitHub App JWT strictly on the backend."""
    if not settings.github_app_id:
        raise AppError(
            "GITHUB_APP_ID is not configured on this server.",
            code="INTEGRATION_NOT_CONFIGURED",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )
    private_key = _load_private_key_pem(settings)
    now = int(time.time())
    claims = {
        "iat": now - 30,
        "exp": now + 9 * 60,
        "iss": settings.github_app_id,
    }
    return jwt.encode(claims, private_key, algorithm="RS256")


class GitHubAppClient:
    """Server-side GitHub App REST client keeping installation tokens strictly in memory."""

    def __init__(self, settings: Settings, http_client: httpx.Client | None = None) -> None:
        self._settings = settings
        self._base_url = settings.github_api_base_url.rstrip("/")
        self._http_client = http_client

    def _request(
        self,
        method: str,
        path: str,
        *,
        bearer_token: str,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        url = f"{self._base_url}{path}"
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {bearer_token}",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        owns_client = self._http_client is None
        client = self._http_client or httpx.Client(timeout=10.0)
        try:
            response = client.request(method, url, headers=headers, json=json_body)
            if response.status_code == 401 or response.status_code == 403:
                raise AppError(
                    "GitHub rejected installation credentials (possibly revoked).",
                    code="GITHUB_AUTH_FAILED",
                    status_code=status.HTTP_403_FORBIDDEN,
                )
            if response.status_code == 404:
                raise AppError(
                    "GitHub resource or installation not found.",
                    code="GITHUB_NOT_FOUND",
                    status_code=status.HTTP_404_NOT_FOUND,
                )
            if response.status_code >= 400:
                raise AppError(
                    f"GitHub API error (HTTP {response.status_code}).",
                    code="GITHUB_API_ERROR",
                    status_code=status.HTTP_502_BAD_GATEWAY,
                )
            if response.status_code == 204:
                return None
            return response.json()
        finally:
            if owns_client:
                client.close()

    def _create_installation_token(self, installation_id: str) -> str:
        """Exchange App JWT for a short-lived read-scoped installation token (never exposed)."""
        app_jwt = build_app_jwt(self._settings)
        data = self._request(
            "POST",
            f"/app/installations/{installation_id}/access_tokens",
            bearer_token=app_jwt,
            json_body={"permissions": GITHUB_MINIMAL_PERMISSIONS},
        )
        token = str(data.get("token", ""))
        if not token:
            raise AppError(
                "GitHub did not return an installation access token.",
                code="GITHUB_API_ERROR",
                status_code=status.HTTP_502_BAD_GATEWAY,
            )
        return token

    def list_repositories(self, installation_id: str) -> list[GitHubRepositoryInfo]:
        token = self._create_installation_token(installation_id)
        data = self._request(
            "GET",
            "/installation/repositories?per_page=100",
            bearer_token=token,
        )
        repos: list[GitHubRepositoryInfo] = []
        for item in data.get("repositories", []):
            owner_obj = item.get("owner") or {}
            repos.append(
                GitHubRepositoryInfo(
                    external_id=str(item["id"]),
                    full_name=str(item["full_name"]),
                    name=str(item["name"]),
                    owner_login=str(owner_obj.get("login", "")),
                    html_url=str(item["html_url"]),
                    clone_url=str(item.get("clone_url", item["html_url"])),
                    private=bool(item.get("private", False)),
                    default_branch=str(item.get("default_branch", "main")),
                )
            )
        return repos

    def get_repository_metadata(
        self,
        installation_id: str,
        full_name: str,
    ) -> GitHubRepositoryInfo:
        token = self._create_installation_token(installation_id)
        repo = self._request("GET", f"/repos/{full_name}", bearer_token=token)
        default_branch = str(repo.get("default_branch", "main"))

        branches_data = self._request(
            "GET",
            f"/repos/{full_name}/branches?per_page=20",
            bearer_token=token,
        )
        branch_names = tuple(str(b["name"]) for b in branches_data if "name" in b)

        latest_sha: str | None = None
        latest_msg: str | None = None
        commits_data = self._request(
            "GET",
            f"/repos/{full_name}/commits?sha={default_branch}&per_page=1",
            bearer_token=token,
        )
        if isinstance(commits_data, list) and commits_data:
            top = commits_data[0]
            latest_sha = str(top.get("sha", "")) or None
            commit_info = top.get("commit") or {}
            latest_msg = str(commit_info.get("message", "")).splitlines()[0][:200] or None

        owner_obj = repo.get("owner") or {}
        return GitHubRepositoryInfo(
            external_id=str(repo["id"]),
            full_name=str(repo["full_name"]),
            name=str(repo["name"]),
            owner_login=str(owner_obj.get("login", "")),
            html_url=str(repo["html_url"]),
            clone_url=str(repo.get("clone_url", repo["html_url"])),
            private=bool(repo.get("private", False)),
            default_branch=default_branch,
            latest_commit_sha=latest_sha,
            latest_commit_message=latest_msg,
            branches=branch_names,
        )


def get_github_client() -> GitHubAppClient:
    """FastAPI dependency returning the GitHub App client."""
    return GitHubAppClient(get_settings())

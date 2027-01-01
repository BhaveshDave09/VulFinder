"""Domain ownership verification (DNS TXT / HTTP file) and pre-scan authorization gate."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

import dns.resolver
import httpx

from backend.app.database.models import Target
from security_engine.network_guard import (
    DnsResolver,
    EgressBlockedError,
    is_url_in_scope,
    normalize_hostname,
    safe_http_get,
    validate_destination,
)
from shared.enums import (
    SCAN_POLICY_ALLOWED_PROFILES,
    ScanPolicy,
    TargetType,
    TargetVerificationStatus,
)

DNS_VERIFICATION_PREFIX = "_vulfinder-verification"
HTTP_VERIFICATION_PATH = "/.well-known/vulfinder-verification.txt"


class TxtResolver(Protocol):
    """Protocol returning TXT record strings for a hostname."""

    def resolve_txt(self, fqdn: str) -> list[str]: ...


class SystemTxtResolver:
    """Default DNS TXT resolver powered by dnspython."""

    def resolve_txt(self, fqdn: str) -> list[str]:
        try:
            answers = dns.resolver.resolve(fqdn, "TXT", lifetime=5.0)
        except Exception:
            return []
        values: list[str] = []
        for rdata in answers:
            chunks = [part.decode("utf-8", errors="ignore") for part in rdata.strings]
            values.append("".join(chunks))
        return values


@dataclass(frozen=True)
class VerificationCheckResult:
    verified: bool
    detail: str
    resolved_ips: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScanAuthorizationDecision:
    authorized: bool
    reason_code: str
    message: str
    resolved_ips: tuple[str, ...] = ()


def expected_txt_record_value(token: str) -> str:
    return f"vulfinder-verify={token}"


def verify_dns_txt(
    *,
    domain: str,
    token: str,
    txt_resolver: TxtResolver | None = None,
) -> VerificationCheckResult:
    fqdn = f"{DNS_VERIFICATION_PREFIX}.{normalize_hostname(domain)}"
    expected = expected_txt_record_value(token)
    resolver = txt_resolver or SystemTxtResolver()
    records = resolver.resolve_txt(fqdn)
    if any(expected == rec.strip() for rec in records):
        return VerificationCheckResult(
            verified=True,
            detail=f"Matched DNS TXT record at {fqdn}.",
        )
    return VerificationCheckResult(
        verified=False,
        detail=f"TXT record '{expected}' not found at {fqdn}.",
    )


def verify_http_file(
    *,
    base_url: str,
    domain: str,
    token: str,
    dns_resolver: DnsResolver | None = None,
    http_client: httpx.Client | None = None,
) -> VerificationCheckResult:
    verify_url = f"{base_url.rstrip('/')}{HTTP_VERIFICATION_PATH}"
    expected = expected_txt_record_value(token)
    try:
        response, destination = safe_http_get(
            verify_url,
            client=http_client,
            resolver=dns_resolver,
            allowed_hosts=(domain,),
            allowed_paths=(HTTP_VERIFICATION_PATH,),
            max_redirects=2,
            timeout=5.0,
        )
    except EgressBlockedError as exc:
        return VerificationCheckResult(verified=False, detail=exc.message)
    except httpx.HTTPError as exc:
        return VerificationCheckResult(verified=False, detail=f"HTTP fetch failed: {exc}")

    if response.status_code != 200:
        return VerificationCheckResult(
            verified=False,
            detail=f"Verification file returned HTTP {response.status_code}.",
            resolved_ips=destination.resolved_ips,
        )
    if response.text.strip() != expected:
        return VerificationCheckResult(
            verified=False,
            detail="Verification file contents did not match expected token.",
            resolved_ips=destination.resolved_ips,
        )
    return VerificationCheckResult(
        verified=True,
        detail=f"Matched HTTP verification file at {destination.url}.",
        resolved_ips=destination.resolved_ips,
    )


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)
    except ValueError:
        return None


def authorize_dynamic_scan(
    *,
    target: Target | None,
    requested_url: str,
    requested_profile: ScanPolicy,
    dns_resolver: DnsResolver | None = None,
) -> ScanAuthorizationDecision:
    """Mandatory deterministic 4-step gate before ANY dynamic scan.

    Checks:
      1. Target is registered as a live web/API target.
      2. Ownership verification is valid, unrevoked, and unexpired.
      3. Destination passes SSRF/egress guard and matches explicit host/path allowlist.
      4. Requested scan profile is permitted by the target's scan policy.
    """
    if target is None or target.target_type not in {
        TargetType.WEB_APP.value,
        TargetType.API.value,
    }:
        return ScanAuthorizationDecision(
            authorized=False,
            reason_code="TARGET_NOT_REGISTERED",
            message="Target is not registered as a scannable website or API.",
        )

    meta = target.metadata_json or {}
    v_status = str(meta.get("verification_status", TargetVerificationStatus.PENDING.value))
    if v_status == TargetVerificationStatus.REVOKED.value:
        return ScanAuthorizationDecision(
            authorized=False,
            reason_code="AUTHORIZATION_REVOKED",
            message="Target scan authorization has been revoked.",
        )
    if v_status != TargetVerificationStatus.VERIFIED.value:
        return ScanAuthorizationDecision(
            authorized=False,
            reason_code="OWNERSHIP_NOT_VERIFIED",
            message="Target ownership must be verified before scanning.",
        )

    authorized_until = _parse_iso(meta.get("authorized_until"))
    if authorized_until is None or authorized_until <= datetime.now(UTC):
        return ScanAuthorizationDecision(
            authorized=False,
            reason_code="AUTHORIZATION_EXPIRED",
            message="Target scan authorization has expired.",
        )

    allowed_hosts = list(meta.get("allowed_hosts") or [])
    allowed_paths = list(meta.get("allowed_paths") or ["/"])

    if not is_url_in_scope(
        requested_url,
        allowed_hosts=allowed_hosts,
        allowed_paths=allowed_paths,
    ):
        return ScanAuthorizationDecision(
            authorized=False,
            reason_code="OUT_OF_SCOPE",
            message="Requested URL does not match the target host/path allowlist.",
        )

    try:
        destination = validate_destination(
            requested_url,
            resolver=dns_resolver,
            allowed_hosts=allowed_hosts,
            allowed_paths=allowed_paths,
        )
    except EgressBlockedError as exc:
        return ScanAuthorizationDecision(
            authorized=False,
            reason_code=exc.code,
            message=exc.message,
        )

    policy_raw = str(meta.get("scan_policy", ScanPolicy.PASSIVE_ONLY.value))
    try:
        policy = ScanPolicy(policy_raw)
    except ValueError:
        policy = ScanPolicy.PASSIVE_ONLY

    if requested_profile not in SCAN_POLICY_ALLOWED_PROFILES[policy]:
        return ScanAuthorizationDecision(
            authorized=False,
            reason_code="SCAN_PROFILE_NOT_AUTHORIZED",
            message=f"Scan profile '{requested_profile.value}' exceeds policy '{policy.value}'.",
            resolved_ips=destination.resolved_ips,
        )

    return ScanAuthorizationDecision(
        authorized=True,
        reason_code="AUTHORIZED",
        message="Target is verified, in scope, egress-safe, and authorized for requested profile.",
        resolved_ips=destination.resolved_ips,
    )

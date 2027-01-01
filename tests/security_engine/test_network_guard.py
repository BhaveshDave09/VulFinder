"""Unit tests for SSRF, private IP, metadata, DNS rebinding, and redirect blocking."""

from __future__ import annotations

import httpx
import pytest

from security_engine.network_guard import (
    EgressBlockedError,
    is_url_in_scope,
    safe_http_get,
    validate_destination,
)


class FakeDnsResolver:
    def __init__(self, mapping: dict[str, list[str]]) -> None:
        self._mapping = mapping

    def resolve(self, hostname: str) -> list[str]:
        return self._mapping.get(hostname, [])


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1/",
        "http://127.0.0.2:8080/admin",
        "http://localhost/health",
        "http://sub.localhost/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://10.0.0.5/",
        "http://172.16.10.20/",
        "http://192.168.1.1/",
        "http://100.64.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.170.2/v2/credentials",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "https://user:pass@app.example.com/",
    ],
)
def test_blocks_unsafe_urls_and_private_ips(blocked_url: str) -> None:
    resolver = FakeDnsResolver({"app.example.com": ["93.184.216.34"]})
    with pytest.raises(EgressBlockedError):
        validate_destination(blocked_url, resolver=resolver)


def test_blocks_dns_rebinding_mixed_public_and_private_records() -> None:
    resolver = FakeDnsResolver({"evil.example.com": ["93.184.216.34", "169.254.169.254"]})
    with pytest.raises(EgressBlockedError, match="blocked"):
        validate_destination("https://evil.example.com/", resolver=resolver)


def test_blocks_unapproved_redirect_to_metadata_or_out_of_scope() -> None:
    resolver = FakeDnsResolver(
        {
            "app.example.com": ["93.184.216.34"],
            "other.example.net": ["93.184.216.35"],
        }
    )

    def metadata_redirect(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

    client_meta = httpx.Client(transport=httpx.MockTransport(metadata_redirect))
    with pytest.raises(EgressBlockedError):
        safe_http_get(
            "https://app.example.com/.well-known/vulfinder-verification.txt",
            client=client_meta,
            resolver=resolver,
            allowed_hosts=("app.example.com",),
            allowed_paths=("/.well-known/vulfinder-verification.txt",),
        )

    def cross_host_redirect(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://other.example.net/steal"})

    client_scope = httpx.Client(transport=httpx.MockTransport(cross_host_redirect))
    with pytest.raises(EgressBlockedError, match="scope"):
        safe_http_get(
            "https://app.example.com/.well-known/vulfinder-verification.txt",
            client=client_scope,
            resolver=resolver,
            allowed_hosts=("app.example.com",),
            allowed_paths=("/.well-known/vulfinder-verification.txt",),
        )


def test_dns_rebinding_detected_between_redirect_hops() -> None:
    class FlippingResolver:
        def __init__(self) -> None:
            self.calls = 0

        def resolve(self, hostname: str) -> list[str]:
            self.calls += 1
            return ["93.184.216.34"] if self.calls == 1 else ["127.0.0.1"]

    def self_redirect(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://app.example.com/step2"})

    client = httpx.Client(transport=httpx.MockTransport(self_redirect))
    with pytest.raises(EgressBlockedError):
        safe_http_get(
            "https://app.example.com/step1",
            client=client,
            resolver=FlippingResolver(),
            allowed_hosts=("app.example.com",),
            allowed_paths=("/",),
        )


def test_scope_allowlist_matching() -> None:
    assert is_url_in_scope(
        "https://app.example.com/api/v1/users",
        allowed_hosts=("app.example.com",),
        allowed_paths=("/api",),
    )
    assert not is_url_in_scope(
        "https://admin.example.com/api/v1/users",
        allowed_hosts=("app.example.com",),
        allowed_paths=("/api",),
    )
    assert not is_url_in_scope(
        "https://app.example.com/internal/metrics",
        allowed_hosts=("app.example.com",),
        allowed_paths=("/api",),
    )
    assert is_url_in_scope(
        "https://staging.app.example.com/health",
        allowed_hosts=("*.app.example.com",),
        allowed_paths=("/",),
    )

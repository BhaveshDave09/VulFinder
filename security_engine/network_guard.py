"""Deterministic SSRF, DNS rebinding, and scope allowlist network egress guard.

Security invariants:
- Never relies on an LLM to enforce scan scope or egress safety.
- Blocks loopback, RFC1918 private, link-local, CGNAT, multicast, reserved,
  unspecified, cloud metadata endpoints, and IPv4-mapped IPv6 bypasses.
- Resolves DNS explicitly and rejects a host if ANY returned A/AAAA record
  points to a non-public IP address.
- Follows HTTP redirects manually with `follow_redirects=False`, re-validating
  every redirect target against BOTH egress policy and optional scope allowlist.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urljoin, urlparse

import httpx

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})

BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
    }
)

BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT / shared address space
    ipaddress.ip_network("127.0.0.0/8"),  # IPv4 loopback
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local & AWS/Azure/GCP metadata
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),  # Multicast
    ipaddress.ip_network("240.0.0.0/4"),  # Reserved
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),  # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),  # IPv6 unique local
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
    ipaddress.ip_network("ff00::/8"),  # IPv6 multicast
    ipaddress.ip_network("fd00:ec2::/32"),  # AWS EC2 IPv6 metadata
)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class EgressBlockedError(ValueError):
    """Raised when a URL, hostname, IP, or redirect violates network egress policy."""

    def __init__(self, message: str, *, code: str = "EGRESS_BLOCKED") -> None:
        super().__init__(message)
        self.message = message
        self.code = code


class DnsResolver(Protocol):
    """Protocol returning all IPv4/IPv6 addresses for a hostname."""

    def resolve(self, hostname: str) -> list[str]: ...


class SystemDnsResolver:
    """Default DNS resolver using OS `getaddrinfo`."""

    def resolve(self, hostname: str) -> list[str]:
        try:
            infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            raise EgressBlockedError(
                f"DNS resolution failed for host '{hostname}'.",
                code="DNS_RESOLUTION_FAILED",
            ) from exc

        addresses: list[str] = []
        seen: set[str] = set()
        for info in infos:
            raw_ip = str(info[4][0])
            # Strip IPv6 zone identifier if present (e.g. fe80::1%eth0)
            cleaned = raw_ip.split("%", 1)[0]
            if cleaned not in seen:
                seen.add(cleaned)
                addresses.append(cleaned)
        return addresses


@dataclass(frozen=True)
class ValidatedDestination:
    """Validated outbound destination with pinned public IP addresses."""

    url: str
    scheme: str
    hostname: str
    port: int
    path: str
    resolved_ips: tuple[str, ...]


def normalize_hostname(hostname: str) -> str:
    return hostname.strip().lower().rstrip(".")


def validate_ip_is_public(raw_ip: str) -> IPAddress:
    """Parse an IP string and reject any non-public, private, loopback, or metadata IP."""
    cleaned = raw_ip.strip().split("%", 1)[0]
    try:
        ip_obj: IPAddress = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise EgressBlockedError(f"Invalid IP address: '{raw_ip}'.", code="INVALID_IP") from exc

    # Defend against IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1).
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    for network in BLOCKED_NETWORKS:
        if ip_obj in network:
            raise EgressBlockedError(
                f"Destination IP '{ip_obj}' is blocked by network egress policy.",
                code="PRIVATE_IP_BLOCKED",
            )

    if not ip_obj.is_global:
        raise EgressBlockedError(
            f"Destination IP '{ip_obj}' is not globally routable.",
            code="NON_PUBLIC_IP_BLOCKED",
        )
    return ip_obj


def validate_url_syntax(url: str) -> tuple[str, str, int, str]:
    """Validate URL scheme, absence of embedded credentials, and hostname presence."""
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise EgressBlockedError(
            f"URL scheme '{scheme or 'empty'}' is not allowed.",
            code="SCHEME_NOT_ALLOWED",
        )
    if parsed.username is not None or parsed.password is not None:
        raise EgressBlockedError(
            "Embedded credentials in URLs are not allowed.",
            code="CREDENTIALS_IN_URL_BLOCKED",
        )
    if not parsed.hostname:
        raise EgressBlockedError("URL must include a hostname.", code="MISSING_HOSTNAME")

    hostname = normalize_hostname(parsed.hostname)
    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".localhost"):
        raise EgressBlockedError(
            f"Host '{hostname}' is blocked by network egress policy.",
            code="HOST_BLOCKED",
        )
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    return scheme, hostname, port, path


def is_url_in_scope(
    url: str,
    *,
    allowed_hosts: Iterable[str],
    allowed_paths: Iterable[str],
) -> bool:
    """Deterministically verify URL hostname and path match the target allowlist."""
    parsed = urlparse(url.strip())
    if not parsed.hostname:
        return False
    host = normalize_hostname(parsed.hostname)
    normalized_hosts = [normalize_hostname(h) for h in allowed_hosts if h.strip()]
    if not normalized_hosts:
        return False

    host_allowed = False
    for pattern in normalized_hosts:
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".example.com"
            if host.endswith(suffix) and host != suffix[1:]:
                host_allowed = True
                break
        elif host == pattern:
            host_allowed = True
            break
    if not host_allowed:
        return False

    path = parsed.path or "/"
    normalized_paths = [p.strip() for p in allowed_paths if p.strip()]
    if not normalized_paths:
        return True
    return any(
        path == prefix or path.startswith(prefix if prefix.endswith("/") else f"{prefix}/")
        for prefix in normalized_paths
    )


def validate_destination(
    url: str,
    *,
    resolver: DnsResolver | None = None,
    allowed_hosts: Iterable[str] | None = None,
    allowed_paths: Iterable[str] | None = None,
) -> ValidatedDestination:
    """Validate URL syntax, scope allowlist, and EVERY DNS-resolved IP address."""
    scheme, hostname, port, path = validate_url_syntax(url)

    # Check if hostname is already an IP literal before scope check so SSRF
    # violations always report their specific egress error code.
    try:
        ip_obj = validate_ip_is_public(hostname)
        if allowed_hosts is not None and not is_url_in_scope(
            url,
            allowed_hosts=allowed_hosts,
            allowed_paths=allowed_paths or ("/",),
        ):
            raise EgressBlockedError(
                f"Destination '{url}' is outside the authorized scan scope.",
                code="OUT_OF_SCOPE",
            )
        return ValidatedDestination(
            url=url,
            scheme=scheme,
            hostname=hostname,
            port=port,
            path=path,
            resolved_ips=(str(ip_obj),),
        )
    except EgressBlockedError as exc:
        if exc.code != "INVALID_IP":
            raise

    if allowed_hosts is not None and not is_url_in_scope(
        url,
        allowed_hosts=allowed_hosts,
        allowed_paths=allowed_paths or ("/",),
    ):
        raise EgressBlockedError(
            f"Destination '{url}' is outside the authorized scan scope.",
            code="OUT_OF_SCOPE",
        )

    active_resolver = resolver or SystemDnsResolver()
    resolved = active_resolver.resolve(hostname)
    if not resolved:
        raise EgressBlockedError(
            f"Host '{hostname}' did not resolve to any IP address.",
            code="DNS_EMPTY",
        )

    validated_ips = tuple(str(validate_ip_is_public(addr)) for addr in resolved)
    return ValidatedDestination(
        url=url,
        scheme=scheme,
        hostname=hostname,
        port=port,
        path=path,
        resolved_ips=validated_ips,
    )


def safe_http_get(
    url: str,
    *,
    client: httpx.Client | None = None,
    resolver: DnsResolver | None = None,
    allowed_hosts: Iterable[str] | None = None,
    allowed_paths: Iterable[str] | None = None,
    max_redirects: int = 3,
    timeout: float = 5.0,
) -> tuple[httpx.Response, ValidatedDestination]:
    """Perform an SSRF-safe HTTP GET with manual redirect re-validation and IP checks.

    Re-validates DNS before every hop to mitigate DNS rebinding attacks and refuses
    unapproved redirects to private/loopback/metadata IPs or out-of-scope hosts.
    """
    current_url = url
    owns_client = client is None
    http_client = client or httpx.Client(timeout=timeout, follow_redirects=False)
    try:
        for hop in range(max_redirects + 1):
            destination = validate_destination(
                current_url,
                resolver=resolver,
                allowed_hosts=allowed_hosts,
                allowed_paths=allowed_paths,
            )
            response = http_client.get(
                destination.url,
                follow_redirects=False,
                headers={"User-Agent": "VulFinder-Verifier/0.1"},
            )
            if response.status_code in {301, 302, 303, 307, 308}:
                location = response.headers.get("location")
                if not location:
                    raise EgressBlockedError(
                        "Redirect response missing Location header.",
                        code="INVALID_REDIRECT",
                    )
                if hop >= max_redirects:
                    raise EgressBlockedError(
                        "Maximum redirect hops exceeded.",
                        code="TOO_MANY_REDIRECTS",
                    )
                next_url = urljoin(destination.url, location)
                # Re-validate redirect target BEFORE issuing next request.
                validate_destination(
                    next_url,
                    resolver=resolver,
                    allowed_hosts=allowed_hosts,
                    allowed_paths=allowed_paths,
                )
                current_url = next_url
                continue
            return response, destination

        raise EgressBlockedError("Maximum redirect hops exceeded.", code="TOO_MANY_REDIRECTS")
    finally:
        if owns_client:
            http_client.close()

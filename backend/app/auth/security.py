"""Cryptographic helpers: Argon2id password hashing and hashed opaque tokens."""

from __future__ import annotations

import hashlib
import re
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

# Argon2id with OWASP-recommended baseline parameters.
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)

SLUG_INVALID_RE = re.compile(r"[^a-z0-9-]+")


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Verify a plaintext password against an Argon2id hash in constant time."""
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    """Return True if stored hash parameters should be upgraded."""
    try:
        return _password_hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return False


def generate_opaque_token(nbytes: int = 32) -> str:
    """Generate a URL-safe cryptographically random token (256 bits default)."""
    return secrets.token_urlsafe(nbytes)


def hash_token(raw_token: str) -> str:
    """Compute SHA-256 hex digest for storing session/auth tokens safely at rest."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def constant_time_equal(a: str, b: str) -> bool:
    """Timing-safe string equality comparison."""
    return secrets.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def normalize_email(email: str) -> str:
    """Normalize email addresses consistently for uniqueness and lookups."""
    return email.strip().lower()


def slugify(value: str) -> str:
    """Produce a safe lowercase URL slug."""
    cleaned = SLUG_INVALID_RE.sub("-", value.strip().lower()).strip("-")
    return cleaned[:100] or "workspace"

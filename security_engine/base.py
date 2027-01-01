"""Base interfaces for deterministic security scanner adapters."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from shared.schemas import FindingContract


@dataclass(frozen=True)
class ScanRequest:
    """Normalized request handed to an isolated scanner adapter."""

    scan_id: str
    target_uri: str
    commit_sha: str | None = None


class ScannerAdapter(Protocol):
    """Contract implemented by pinned, sandboxed deterministic scanners."""

    tool_name: str
    tool_version: str

    async def run(self, request: ScanRequest) -> list[FindingContract]:
        """Execute deterministic scan and return normalized findings."""
        ...

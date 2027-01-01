"""Base protocol for AI agents.

Security invariant: AI agents emit untrusted hypotheses (`FindingProvenance.AI_HYPOTHESIS`).
They must not directly confirm vulnerabilities, approve remediations, or merge pull requests.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from shared.enums import FindingProvenance, FindingStatus
from shared.schemas import FindingContract


@dataclass(frozen=True)
class AgentContext:
    """Bounded, read-only input context passed to an agent invocation."""

    scan_id: str
    target_id: str
    untrusted_artifacts: tuple[str, ...] = ()


class HypothesisAgent(Protocol):
    """Contract for any agent that analyzes evidence and proposes hypotheses."""

    name: str
    version: str

    async def analyze(self, context: AgentContext) -> list[FindingContract]:
        """Return candidate findings tagged strictly as AI hypotheses."""
        ...


def ensure_hypothesis_contract(finding: FindingContract) -> FindingContract:
    """Enforce that agent-produced records never claim confirmed or verified status."""
    if finding.provenance != FindingProvenance.AI_HYPOTHESIS:
        raise ValueError("Agent outputs must use FindingProvenance.AI_HYPOTHESIS.")
    if finding.status != FindingStatus.AI_HYPOTHESIS:
        raise ValueError("Agent outputs must start in FindingStatus.AI_HYPOTHESIS.")
    return finding

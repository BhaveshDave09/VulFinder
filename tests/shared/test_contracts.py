"""Tests for shared finding lifecycle and AI hypothesis trust boundary."""

import pytest

from agents.base import ensure_hypothesis_contract
from shared.enums import ALLOWED_STATUS_TRANSITIONS, FindingProvenance, FindingStatus, Severity
from shared.schemas import FindingContract
from workers.worker import main as worker_main


def test_ai_hypothesis_cannot_jump_directly_to_verified_remediation() -> None:
    allowed = ALLOWED_STATUS_TRANSITIONS[FindingStatus.AI_HYPOTHESIS]
    assert FindingStatus.VERIFIED_REMEDIATION not in allowed
    assert FindingStatus.HUMAN_APPROVED_REMEDIATION not in allowed


def test_agent_output_guard_rejects_confirmed_status() -> None:
    finding = FindingContract(
        title="Suspicious SQL string concatenation",
        severity=Severity.HIGH,
        provenance=FindingProvenance.AI_HYPOTHESIS,
        status=FindingStatus.CONFIRMED,
    )
    with pytest.raises(ValueError, match="AI_HYPOTHESIS"):
        ensure_hypothesis_contract(finding)


def test_agent_output_guard_accepts_hypothesis() -> None:
    finding = FindingContract(
        title="Candidate SSRF sink",
        severity=Severity.MEDIUM,
        provenance=FindingProvenance.AI_HYPOTHESIS,
        status=FindingStatus.AI_HYPOTHESIS,
    )
    assert ensure_hypothesis_contract(finding).status == FindingStatus.AI_HYPOTHESIS


def test_worker_healthcheck_exits_zero() -> None:
    assert worker_main(["--healthcheck"]) == 0

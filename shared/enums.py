"""Canonical enums separating deterministic evidence, AI hypotheses, and verified fixes."""

from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingProvenance(StrEnum):
    """Source class of a finding record."""

    DETERMINISTIC_SCAN = "deterministic_scan"
    AI_HYPOTHESIS = "ai_hypothesis"
    MANUAL_REPORT = "manual_report"


class FindingStatus(StrEnum):
    """Explicit lifecycle states preventing unverified AI output from masquerading as confirmed."""

    UNVERIFIED_SCAN_RESULT = "unverified_scan_result"
    AI_HYPOTHESIS = "ai_hypothesis"
    CONFIRMED = "confirmed"
    DISMISSED = "dismissed"
    HUMAN_APPROVED_REMEDIATION = "human_approved_remediation"
    VERIFIED_REMEDIATION = "verified_remediation"


ALLOWED_STATUS_TRANSITIONS: dict[FindingStatus, frozenset[FindingStatus]] = {
    FindingStatus.UNVERIFIED_SCAN_RESULT: frozenset(
        {
            FindingStatus.AI_HYPOTHESIS,
            FindingStatus.CONFIRMED,
            FindingStatus.DISMISSED,
        }
    ),
    FindingStatus.AI_HYPOTHESIS: frozenset(
        {
            FindingStatus.CONFIRMED,
            FindingStatus.DISMISSED,
        }
    ),
    FindingStatus.CONFIRMED: frozenset(
        {
            FindingStatus.HUMAN_APPROVED_REMEDIATION,
            FindingStatus.DISMISSED,
        }
    ),
    FindingStatus.HUMAN_APPROVED_REMEDIATION: frozenset(
        {
            FindingStatus.VERIFIED_REMEDIATION,
            FindingStatus.CONFIRMED,
        }
    ),
    FindingStatus.VERIFIED_REMEDIATION: frozenset({FindingStatus.CONFIRMED}),
    FindingStatus.DISMISSED: frozenset({FindingStatus.CONFIRMED}),
}


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class OrganizationRole(StrEnum):
    """Multi-tenant RBAC roles ordered from highest to lowest privilege."""

    OWNER = "owner"
    ADMIN = "admin"
    DEVELOPER = "developer"
    VIEWER = "viewer"


class AuthTokenPurpose(StrEnum):
    EMAIL_VERIFICATION = "email_verification"
    PASSWORD_RESET = "password_reset"


class TargetType(StrEnum):
    REPOSITORY = "repository"
    WEB_APP = "web_app"
    API = "api"
    CONTAINER_IMAGE = "container_image"


class AgentTaskStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class RemediationStatus(StrEnum):
    PROPOSED = "proposed"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    APPLIED = "applied"
    VERIFIED = "verified"


class ApprovalDecision(StrEnum):
    APPROVED = "approved"
    REJECTED = "rejected"


class VerificationOutcome(StrEnum):
    VERIFIED_FIXED = "verified_fixed"
    STILL_VULNERABLE = "still_vulnerable"
    INCONCLUSIVE = "inconclusive"


class IntegrationProvider(StrEnum):
    GITHUB = "github"
    GITLAB = "gitlab"
    SLACK = "slack"
    JIRA = "jira"


class TargetVerificationMethod(StrEnum):
    DNS_TXT = "dns_txt"
    HTTP_FILE = "http_file"


class TargetVerificationStatus(StrEnum):
    PENDING = "pending"
    VERIFIED = "verified"
    EXPIRED = "expired"
    REVOKED = "revoked"


class ScanPolicy(StrEnum):
    PASSIVE_ONLY = "passive_only"
    STANDARD_DAST = "standard_dast"
    AUTHENTICATED_DAST = "authenticated_dast"


SCAN_POLICY_ALLOWED_PROFILES: dict[ScanPolicy, frozenset[ScanPolicy]] = {
    ScanPolicy.PASSIVE_ONLY: frozenset({ScanPolicy.PASSIVE_ONLY}),
    ScanPolicy.STANDARD_DAST: frozenset({ScanPolicy.PASSIVE_ONLY, ScanPolicy.STANDARD_DAST}),
    ScanPolicy.AUTHENTICATED_DAST: frozenset(
        {
            ScanPolicy.PASSIVE_ONLY,
            ScanPolicy.STANDARD_DAST,
            ScanPolicy.AUTHENTICATED_DAST,
        }
    ),
}

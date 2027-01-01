"""Email delivery abstraction for verification and password reset flows.

No external SMTP provider is configured in Phase 3. Outbound emails are recorded
in an explicit dev/test adapter; production deployments must inject a real provider.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Protocol

logger = logging.getLogger("vulfinder.email")


@dataclass(frozen=True)
class OutboundEmail:
    to_email: str
    subject: str
    body_text: str
    action_url: str
    token: str | None = None


class EmailSender(Protocol):
    def send(self, email: OutboundEmail) -> None: ...


@dataclass
class RecordingEmailSender:
    """Non-production email adapter recording messages in memory for tests/dev."""

    sent: list[OutboundEmail] = field(default_factory=list)

    def send(self, email: OutboundEmail) -> None:
        self.sent.append(email)
        # Never log raw token values in structured logs.
        logger.info(
            "email_queued_dev_adapter",
            extra={
                "extra_fields": {
                    "to": email.to_email,
                    "subject": email.subject,
                }
            },
        )


_default_sender = RecordingEmailSender()


def get_email_sender() -> RecordingEmailSender:
    """FastAPI dependency returning the configured email sender."""
    return _default_sender

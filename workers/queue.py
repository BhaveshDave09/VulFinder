"""Redis-backed idempotent scan job queue with cancellation and retry support."""

from __future__ import annotations

import json
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Protocol

import redis
from pydantic import BaseModel, Field

from backend.app.common.settings import get_settings

QUEUE_KEY = "vulfinder:scans:queue"
IDEMPOTENCY_PREFIX = "vulfinder:scans:idem:"
CANCEL_PREFIX = "vulfinder:scans:cancel:"


class ScanJobMessage(BaseModel):
    """Serializable scan job message dispatched through Redis."""

    scan_id: uuid.UUID
    organization_id: uuid.UUID
    idempotency_key: str
    attempt: int = Field(default=1, ge=1)
    max_retries: int = Field(default=2, ge=0, le=5)


class ScanQueue(Protocol):
    """Queue interface for scan job dispatch, idempotency, retries, and cancellation."""

    def enqueue(self, message: ScanJobMessage) -> bool:
        """Enqueue a job once per idempotency_key. Returns False if duplicate."""
        ...

    def dequeue(self) -> ScanJobMessage | None: ...

    def requeue_for_retry(self, message: ScanJobMessage) -> bool:
        """Re-enqueue with incremented attempt if retries remain."""
        ...

    def request_cancel(self, scan_id: uuid.UUID) -> None: ...

    def is_cancelled(self, scan_id: uuid.UUID) -> bool: ...


class RedisScanQueue:
    """Production Redis-backed scan queue with SETNX idempotency and cancel keys."""

    def __init__(self, redis_url: str, *, ttl_seconds: int = 86400) -> None:
        self._client: redis.Redis = redis.from_url(redis_url, decode_responses=True)  # type: ignore[no-untyped-call]
        self._ttl_seconds = ttl_seconds

    def enqueue(self, message: ScanJobMessage) -> bool:
        idem_key = f"{IDEMPOTENCY_PREFIX}{message.idempotency_key}"
        acquired = self._client.set(idem_key, "1", nx=True, ex=self._ttl_seconds)
        if not acquired:
            return False
        self._client.lpush(QUEUE_KEY, message.model_dump_json())
        return True

    def dequeue(self) -> ScanJobMessage | None:
        raw = self._client.rpop(QUEUE_KEY)
        if not raw:
            return None
        data = json.loads(str(raw))
        return ScanJobMessage.model_validate(data)

    def requeue_for_retry(self, message: ScanJobMessage) -> bool:
        if message.attempt > message.max_retries:
            return False
        next_msg = message.model_copy(update={"attempt": message.attempt + 1})
        self._client.lpush(QUEUE_KEY, next_msg.model_dump_json())
        return True

    def request_cancel(self, scan_id: uuid.UUID) -> None:
        self._client.set(f"{CANCEL_PREFIX}{scan_id}", "1", ex=self._ttl_seconds)

    def is_cancelled(self, scan_id: uuid.UUID) -> bool:
        return bool(self._client.exists(f"{CANCEL_PREFIX}{scan_id}"))


@dataclass
class InMemoryScanQueue:
    """Deterministic in-memory queue mirroring Redis idempotency/retry/cancel semantics."""

    _queue: deque[ScanJobMessage] = field(default_factory=deque)
    _seen_keys: set[str] = field(default_factory=set)
    _cancelled: set[uuid.UUID] = field(default_factory=set)

    def enqueue(self, message: ScanJobMessage) -> bool:
        if message.idempotency_key in self._seen_keys:
            return False
        self._seen_keys.add(message.idempotency_key)
        self._queue.append(message)
        return True

    def dequeue(self) -> ScanJobMessage | None:
        if not self._queue:
            return None
        return self._queue.popleft()

    def requeue_for_retry(self, message: ScanJobMessage) -> bool:
        if message.attempt > message.max_retries:
            return False
        self._queue.append(message.model_copy(update={"attempt": message.attempt + 1}))
        return True

    def request_cancel(self, scan_id: uuid.UUID) -> None:
        self._cancelled.add(scan_id)

    def is_cancelled(self, scan_id: uuid.UUID) -> bool:
        return scan_id in self._cancelled


_queue_singleton: ScanQueue | None = None


def get_scan_queue() -> ScanQueue:
    """FastAPI dependency returning the configured Redis scan queue."""
    global _queue_singleton
    if _queue_singleton is None:
        _queue_singleton = RedisScanQueue(get_settings().redis_url)
    return _queue_singleton

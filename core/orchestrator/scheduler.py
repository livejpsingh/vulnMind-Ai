"""Scan job scheduler and queue abstraction (supports Redis/Celery or local async)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import uuid4

from database.models.schema import OperatingMode


@dataclass
class ScheduledScanJob:
    source: str
    mode: OperatingMode = OperatingMode.PASSIVE
    authorized_scope: list[str] = field(default_factory=list)
    priority: int = 5
    job_id: str = field(default_factory=lambda: str(uuid4()))
    status: str = "queued"
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


class ScanScheduler:
    """In-memory priority queue for scan jobs (Celery/Redis adapter hook for production)."""

    def __init__(self) -> None:
        self._queue: list[ScheduledScanJob] = []

    def enqueue(
        self,
        source: str,
        mode: OperatingMode = OperatingMode.PASSIVE,
        authorized_scope: list[str] | None = None,
        priority: int = 5,
    ) -> ScheduledScanJob:
        job = ScheduledScanJob(
            source=source,
            mode=mode,
            authorized_scope=authorized_scope or [],
            priority=priority,
        )
        self._queue.append(job)
        self._queue.sort(key=lambda j: j.priority)
        return job

    def dequeue(self) -> ScheduledScanJob | None:
        for job in self._queue:
            if job.status == "queued":
                job.status = "running"
                return job
        return None

    def list_jobs(self) -> list[ScheduledScanJob]:
        return list(self._queue)

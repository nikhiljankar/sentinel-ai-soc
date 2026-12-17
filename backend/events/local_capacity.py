"""Bounded event-plane admission for the single-process SQLite development profile."""

import logging
import os
from threading import Lock
from time import perf_counter_ns

from fastapi import HTTPException, Request

from backend.database.connection import get_database_backend

LOCAL_BATCH_SIZE = 20
RETRY_AFTER_SECONDS = "1"
_lane = Lock()
_logger = logging.getLogger(__name__)


def local_capacity_enabled():
    return (os.environ.get("SENTINEL_LOCAL_EVENT_CAPACITY") == "1"
            and get_database_backend().name == "sqlite")


async def admit_local_event_work(request: Request):
    if not local_capacity_enabled():
        yield
        return

    operation = request.scope["route"].name
    if not _lane.acquire(blocking=False):
        # At this point neither the URL tenant nor workload headers are trusted.
        _logger.warning("local_event_admission_rejected operation=%s", operation)
        raise HTTPException(429, "Local event plane busy", headers={"Retry-After": RETRY_AFTER_SECONDS})
    started = perf_counter_ns()
    try:
        yield
    finally:
        _lane.release()
        _logger.info("local_event_admission_completed operation=%s elapsed_us=%d",
                     operation, (perf_counter_ns() - started) // 1000)


def backlog_full(connection, tenant_id):
    if not local_capacity_enabled() or getattr(connection, "dialect", None) == "postgresql":
        return False
    return connection.execute(
        """SELECT 1 WHERE EXISTS (
               SELECT 1 FROM event_outbox WHERE tenant_id=? AND status IN ('pending','leased')
               LIMIT 1 OFFSET ?
           ) OR EXISTS (
               SELECT 1 FROM correlation_outbox WHERE tenant_id=? AND status IN ('pending','leased')
               LIMIT 1 OFFSET ?
           )""",
        (tenant_id, LOCAL_BATCH_SIZE - 1, tenant_id, LOCAL_BATCH_SIZE - 1),
    ).fetchone() is not None

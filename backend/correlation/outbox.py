"""Transactional correlation outbox repository and leased delivery contract.

Mirrors the event outbox (backend/events/handoff.py) so correlation processing
is asynchronous, retryable and crash-safe without blocking event ingestion.
"""
import json
import re
import secrets
import sqlite3
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from backend.database.connection import transaction
from backend.events.queue_scheduling import fair_candidates
from backend.events.outbox_archive import archived_identity
from backend.events.canonical import CanonicalSecurityEvent


@dataclass(frozen=True)
class CorrelationOutboxEntry:
    tenant_id: str
    outbox_id: str
    event_id: str
    event_schema_version: str
    canonical_event_json: str
    created_at: datetime
    available_at: datetime
    status: str
    retry_count: int
    retry_limit: int
    lease_owner: str | None = None
    lease_token: str | None = None
    lease_expires_at: datetime | None = None
    completed_at: datetime | None = None
    last_error: str | None = None


class DurableCorrelationHandoff(Protocol):
    def enqueue(self, connection: sqlite3.Connection, event: CanonicalSecurityEvent) -> str: ...
    def claim_batch(self, connection: sqlite3.Connection, *, worker_id: str,
                    now: datetime, lease_seconds: int, limit: int) -> Sequence[CorrelationOutboxEntry]: ...
    def complete(self, connection: sqlite3.Connection, *, tenant_id: str,
                 outbox_id: str, lease_token: str, completed_at: datetime) -> bool: ...
    def retry(self, connection: sqlite3.Connection, *, tenant_id: str,
              outbox_id: str, lease_token: str, retry_at: datetime,
              safe_error: str) -> bool: ...
    def dead_letter(self, connection: sqlite3.Connection, *, tenant_id: str,
                    outbox_id: str, lease_token: str, failed_at: datetime,
                    safe_error: str) -> bool: ...
    def release(self, connection: sqlite3.Connection, *, tenant_id: str,
                outbox_id: str, lease_token: str, available_at: datetime) -> bool: ...


_ERROR_LIMIT = 500
_REASON_LIMIT = 128
_MAX_BATCH = 100
_MAX_RETRIES = 100
_MAX_LEASE_SECONDS = 86400
_ENTRY_SELECT = """SELECT tenant_id,outbox_id,event_id,schema_version,
    canonical_event_json,created_at,available_at,status,retry_count,retry_limit,
    lease_owner,lease_token,lease_expires_at,completed_at,last_error
    FROM correlation_outbox"""


def _utc_text(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("outbox timestamps must include a UTC offset")
    return value.astimezone(UTC).isoformat(
        timespec="microseconds").replace("+00:00", "Z")


def _parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


def _entry(row) -> CorrelationOutboxEntry:
    return CorrelationOutboxEntry(
        tenant_id=row[0], outbox_id=row[1], event_id=row[2],
        event_schema_version=row[3], canonical_event_json=row[4],
        created_at=_parse_time(row[5]), available_at=_parse_time(row[6]),
        status=row[7], retry_count=row[8], retry_limit=row[9],
        lease_owner=row[10], lease_token=row[11],
        lease_expires_at=_parse_time(row[12]), completed_at=_parse_time(row[13]),
        last_error=row[14],
    )


def _require_transaction(connection):
    if not connection.in_transaction:
        raise RuntimeError("correlation outbox operations require the caller's active transaction")


def _safe_error(value: str) -> str:
    if not isinstance(value, str):
        value = type(value).__name__
    cleaned = "".join(" " if ord(char) < 32 or ord(char) == 127 else char
                      for char in value)
    cleaned = " ".join(cleaned.split())
    return (cleaned or "unspecified processing error")[:_ERROR_LIMIT]


def _record_transition(connection, *, tenant_id, outbox_id, from_status,
                       to_status, worker_id, reason, occurred_at):
    safe_reason = re.sub(r"[^A-Za-z0-9_.:-]", "_", reason)[:_REASON_LIMIT] or "state_change"
    connection.execute(
        """INSERT INTO correlation_outbox_history
           (tenant_id,transition_id,outbox_id,from_status,to_status,worker_id,reason,occurred_at)
           VALUES(?,?,?,?,?,?,?,?)""",
        (tenant_id, "cobt_" + secrets.token_hex(16), outbox_id,
         from_status, to_status, worker_id, safe_reason, occurred_at),
    )


class CorrelationEventOutbox:
    """Transaction-bound SQLite repository; callers own begin/commit/rollback."""

    def __init__(self, *, retry_limit=5):
        if (isinstance(retry_limit, bool) or not isinstance(retry_limit, int)
                or not 0 <= retry_limit <= _MAX_RETRIES):
            raise ValueError(f"retry_limit must be between 0 and {_MAX_RETRIES}")
        self.retry_limit = retry_limit

    def enqueue(self, connection, event):
        _require_transaction(connection)
        if not isinstance(event, CanonicalSecurityEvent):
            raise TypeError("correlation outbox enqueue requires a CanonicalSecurityEvent")
        payload = event.model_dump(mode="json", exclude={"raw_source_payload"})
        event_json = json.dumps(payload, ensure_ascii=False, allow_nan=False,
                                sort_keys=True, separators=(",", ":"))
        now = _utc_text(datetime.now(UTC))
        outbox_id = "cob_" + secrets.token_hex(16)
        cursor = connection.execute(
            """INSERT INTO correlation_outbox
               (tenant_id,outbox_id,event_id,schema_version,canonical_event_json,
                status,created_at,available_at,retry_count,retry_limit)
               VALUES(?,?,?,?,?,'pending',?,?,0,?) ON CONFLICT(tenant_id,event_id) DO NOTHING""",
            (event.tenant_id, outbox_id, event.event_id, event.schema_version,
             event_json, now, now, self.retry_limit),
        )
        if cursor.rowcount == 1:
            _record_transition(connection, tenant_id=event.tenant_id,
                               outbox_id=outbox_id, from_status=None,
                               to_status="pending", worker_id=None,
                               reason="accepted_event", occurred_at=now)
            return outbox_id
        existing = connection.execute(
            _ENTRY_SELECT + " WHERE tenant_id=? AND event_id=?",
            (event.tenant_id, event.event_id),
        ).fetchone()
        if existing is None:
            archived = archived_identity(
                connection, "correlation_outbox", event.tenant_id, event.event_id, event.schema_version, event_json,
            )
            if archived is not None:
                return archived
            raise sqlite3.IntegrityError("correlation outbox insert was ignored by an unrelated constraint")
        if existing[3] != event.schema_version or existing[4] != event_json:
            raise sqlite3.IntegrityError("correlation outbox identity conflicts with existing handoff")
        return existing[1]

    def get(self, connection, *, tenant_id, outbox_id):
        row = connection.execute(
            _ENTRY_SELECT + " WHERE tenant_id=? AND outbox_id=?", (tenant_id, outbox_id)
        ).fetchone()
        return _entry(row) if row else None

    def for_event(self, connection, *, tenant_id, event_id):
        row = connection.execute(
            _ENTRY_SELECT + " WHERE tenant_id=? AND event_id=?", (tenant_id, event_id)
        ).fetchone()
        return _entry(row) if row else None

    def claim_batch(self, connection, *, worker_id, now, lease_seconds=60, limit=50):
        _require_transaction(connection)
        if (not isinstance(worker_id, str) or not worker_id.strip()
                or len(worker_id) > 128 or any(ord(char) < 32 for char in worker_id)):
            raise ValueError("worker_id must be a bounded non-empty string")
        if (isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int)
                or not 1 <= lease_seconds <= _MAX_LEASE_SECONDS):
            raise ValueError(f"lease_seconds must be between 1 and {_MAX_LEASE_SECONDS}")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= _MAX_BATCH:
            raise ValueError(f"limit must be between 1 and {_MAX_BATCH}")
        now_text = _utc_text(now)
        expiry_text = _utc_text(now + timedelta(seconds=lease_seconds))
        candidates = fair_candidates(connection, "correlation_outbox", _ENTRY_SELECT, now_text, limit)
        leased = []
        for row in candidates:
            tenant_id, outbox_id, event_id = row[0], row[1], row[2]
            previous_status, retry_count, retry_limit = row[7], row[8], row[9]
            if previous_status == "leased" and retry_count >= retry_limit:
                connection.execute(
                    """UPDATE correlation_outbox SET status='dead_letter',lease_owner=NULL,
                       lease_token=NULL,lease_expires_at=NULL,
                       last_error=COALESCE(last_error,'lease expired at retry limit')
                       WHERE tenant_id=? AND outbox_id=? AND status='leased'
                         AND lease_expires_at<=?""",
                    (tenant_id, outbox_id, now_text),
                )
                _record_transition(connection, tenant_id=tenant_id,
                                   outbox_id=outbox_id, from_status="leased",
                                   to_status="dead_letter", worker_id=worker_id,
                                   reason="lease_expired_retry_limit", occurred_at=now_text)
                continue
            next_retry_count = retry_count + 1 if previous_status == "leased" else retry_count
            token = secrets.token_hex(24)
            result = connection.execute(
                """UPDATE correlation_outbox SET status='leased',retry_count=?,lease_owner=?,
                   lease_token=?,lease_expires_at=? WHERE tenant_id=? AND outbox_id=?
                   AND status=?""",
                (next_retry_count, worker_id, token, expiry_text,
                 tenant_id, outbox_id, previous_status),
            )
            if result.rowcount != 1:
                continue
            reason = "lease_reclaimed" if previous_status == "leased" else "lease_acquired"
            _record_transition(connection, tenant_id=tenant_id,
                               outbox_id=outbox_id, from_status=previous_status,
                               to_status="leased", worker_id=worker_id,
                               reason=reason, occurred_at=now_text)
            leased.append(_entry(connection.execute(
                _ENTRY_SELECT + " WHERE tenant_id=? AND outbox_id=?",
                (tenant_id, outbox_id),
            ).fetchone()))
        return leased

    def complete(self, connection, *, tenant_id, outbox_id, lease_token, completed_at):
        _require_transaction(connection)
        completed_text = _utc_text(completed_at)
        row = connection.execute(
            "SELECT status,lease_owner FROM correlation_outbox WHERE tenant_id=? AND outbox_id=? AND lease_token=?",
            (tenant_id, outbox_id, lease_token),
        ).fetchone()
        if row is None or row[0] != "leased":
            return False
        updated = connection.execute(
            """UPDATE correlation_outbox SET status='completed',completed_at=?,lease_owner=NULL,
               lease_token=NULL,lease_expires_at=NULL WHERE tenant_id=? AND outbox_id=?
                AND status='leased' AND lease_token=?""",
            (completed_text, tenant_id, outbox_id, lease_token),
        )
        if updated.rowcount != 1:
            return False
        _record_transition(connection, tenant_id=tenant_id, outbox_id=outbox_id,
                           from_status="leased", to_status="completed", worker_id=row[1],
                           reason="processing_completed", occurred_at=completed_text)
        return True

    acknowledge = complete

    def retry(self, connection, *, tenant_id, outbox_id, lease_token,
              retry_at, safe_error):
        _require_transaction(connection)
        retry_text = _utc_text(retry_at)
        row = connection.execute(
            "SELECT retry_count,retry_limit,lease_owner FROM correlation_outbox WHERE tenant_id=?"
            " AND outbox_id=? AND status='leased' AND lease_token=?",
            (tenant_id, outbox_id, lease_token),
        ).fetchone()
        if row is None:
            return False
        current, retry_limit, worker_id = row[0], row[1], row[2]
        next_count = current + 1
        target = "pending" if next_count <= retry_limit else "dead_letter"
        stored_count = min(next_count, retry_limit)
        error = _safe_error(safe_error)
        updated = connection.execute(
            """UPDATE correlation_outbox SET status=?,retry_count=?,available_at=?,
               lease_owner=NULL,lease_token=NULL,lease_expires_at=NULL,
               completed_at=?,last_error=? WHERE tenant_id=? AND outbox_id=?
                 AND status='leased' AND lease_token=?""",
            (target, stored_count, retry_text, None, error,
             tenant_id, outbox_id, lease_token),
        )
        if updated.rowcount != 1:
            return False
        _record_transition(connection, tenant_id=tenant_id, outbox_id=outbox_id,
                           from_status="leased", to_status=target, worker_id=worker_id,
                           reason="retry_scheduled" if target == "pending" else "retry_limit_exhausted",
                           occurred_at=retry_text)
        return True

    def dead_letter(self, connection, *, tenant_id, outbox_id, lease_token,
                    failed_at, safe_error):
        _require_transaction(connection)
        failed_text = _utc_text(failed_at)
        row = connection.execute(
            "SELECT status,lease_owner FROM correlation_outbox WHERE tenant_id=? AND outbox_id=?"
            " AND status='leased' AND lease_token=?",
            (tenant_id, outbox_id, lease_token),
        ).fetchone()
        if row is None:
            return False
        updated = connection.execute(
            """UPDATE correlation_outbox SET status='dead_letter',lease_owner=NULL,
               lease_token=NULL,lease_expires_at=NULL,last_error=?
               WHERE tenant_id=? AND outbox_id=? AND status='leased' AND lease_token=?""",
            (_safe_error(safe_error), tenant_id, outbox_id, lease_token),
        )
        if updated.rowcount != 1:
            return False
        _record_transition(connection, tenant_id=tenant_id, outbox_id=outbox_id,
                           from_status="leased", to_status="dead_letter", worker_id=row[1],
                           reason="worker_dead_letter", occurred_at=failed_text)
        return True

    def release(self, connection, *, tenant_id, outbox_id, lease_token, available_at):
        _require_transaction(connection)
        available_text = _utc_text(available_at)
        row = connection.execute(
            "SELECT status,lease_owner FROM correlation_outbox WHERE tenant_id=? AND outbox_id=?"
            " AND status='leased' AND lease_token=?",
            (tenant_id, outbox_id, lease_token),
        ).fetchone()
        if row is None:
            return False
        updated = connection.execute(
            """UPDATE correlation_outbox SET status='pending',available_at=?,lease_owner=NULL,
               lease_token=NULL,lease_expires_at=NULL WHERE tenant_id=? AND outbox_id=?
                 AND status='leased' AND lease_token=?""",
            (available_text, tenant_id, outbox_id, lease_token),
        )
        if updated.rowcount != 1:
            return False
        _record_transition(connection, tenant_id=tenant_id, outbox_id=outbox_id,
                           from_status="leased", to_status="pending", worker_id=row[1],
                           reason="lease_released", occurred_at=available_text)
        return True


@dataclass(frozen=True)
class CorrelationOutboxBatchResult:
    claimed: int
    completed: int
    retried: int
    dead_lettered: int


class RetryableCorrelationFailure(Exception):
    """The handler returned a result that must not be marked complete."""


def process_correlation_outbox_item(connection, event, entry):
    """Process one correlation outbox entry against the correlation service.

    Returns the service result. The caller (worker) commits completion or
    schedules retry/dead-letter around this call.
    """
    from backend.correlation.service import correlate_event
    event_row = connection.execute(
        """SELECT ingestion_id FROM security_events
           WHERE tenant_id=? AND event_id=? AND record_kind='normalized'""",
        (entry.tenant_id, entry.event_id),
    ).fetchone()
    if event_row is None:
        raise ValueError("canonical event reference is unavailable in this tenant")
    if event.tenant_id != entry.tenant_id or event.event_id != entry.event_id:
        raise ValueError("outbox event identity does not match its tenant-scoped row")
    return correlate_event(
        connection, event=event, ingestion_id=event_row[0],
        raw_payload_ref=event.evidence[0].evidence_id if event.evidence else entry.event_id,
        request_id=event.correlation_id or entry.outbox_id, source_ip=None,
    )


class CorrelationOutboxWorker:
    """One-shot local correlation worker; not started by the API."""

    def __init__(self, *, connection_factory: Callable[[], sqlite3.Connection],
                 handler: Callable[[sqlite3.Connection, CanonicalSecurityEvent,
                                    CorrelationOutboxEntry], object],
                 worker_id: str,
                 repository: CorrelationEventOutbox | None = None,
                 lease_seconds: int = 60, retry_delay_seconds: int = 5):
        if (isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int)
                or not 1 <= lease_seconds <= _MAX_LEASE_SECONDS
                or isinstance(retry_delay_seconds, bool)
                or not isinstance(retry_delay_seconds, int)
                or not 0 <= retry_delay_seconds <= _MAX_LEASE_SECONDS):
            raise ValueError("worker timing configuration is invalid")
        self.connection_factory = connection_factory
        self.handler = handler
        self.worker_id = worker_id
        self.repository = repository or CorrelationEventOutbox()
        self.lease_seconds = lease_seconds
        self.retry_delay_seconds = retry_delay_seconds

    def run_once(self, *, now: datetime, limit: int = 20) -> CorrelationOutboxBatchResult:
        claim_connection = self.connection_factory()
        try:
            with transaction(claim_connection):
                entries = self.repository.claim_batch(
                    claim_connection, worker_id=self.worker_id, now=now,
                    lease_seconds=self.lease_seconds, limit=limit,
                )
        finally:
            claim_connection.close()

        completed = retried = dead_lettered = 0
        for entry in entries:
            connection = self.connection_factory()
            try:
                try:
                    with transaction(connection):
                        event = CanonicalSecurityEvent.model_validate_json(entry.canonical_event_json)
                        result = self.handler(connection, event, entry)
                        if not self.repository.complete(
                                connection, tenant_id=entry.tenant_id,
                                outbox_id=entry.outbox_id,
                                lease_token=entry.lease_token,
                                completed_at=now):
                            raise RetryableCorrelationFailure("outbox_lease_lost")
                    completed += 1
                except Exception as exc:
                    with transaction(connection):
                        self.repository.retry(
                            connection, tenant_id=entry.tenant_id,
                            outbox_id=entry.outbox_id, lease_token=entry.lease_token,
                            retry_at=now + timedelta(seconds=self.retry_delay_seconds),
                            safe_error=type(exc).__name__,
                        )
                        current = self.repository.get(
                            connection, tenant_id=entry.tenant_id,
                            outbox_id=entry.outbox_id,
                        )
                        if current and current.status == "dead_letter":
                            dead_lettered += 1
                        else:
                            retried += 1
            finally:
                connection.close()
        return CorrelationOutboxBatchResult(len(entries), completed, retried, dead_lettered)

"""Backpressure and recovery for P2.9 durable ingestion.

Tracks per-tenant/workload ingestion latency and error rates to signal
backpressure to collectors. Also provides a circuit-breaker for downstream
dependencies (OpenSearch, detection) so ingestion remains available when
downstream services are degraded.

All state is process-local (in-memory) and designed for single-instance
deployments. Multi-instance deployments need a shared rate-limit service
before relying on this as a global quota.
"""

import time
from collections import deque
from threading import Lock


class BackpressureError(Exception):
    """Backpressure service failure."""


class IngestionThrottle:
    """Per-tenant/workload ingestion rate limiter.

    Tracks recent ingestion latencies and rejects new requests when the
    average latency exceeds a threshold, signaling collectors to slow down.
    """

    def __init__(self, *, max_latency_ms=5000, window_seconds=60,
                 max_requests_per_window=1000):
        self._max_latency_ms = max_latency_ms
        self._window_seconds = window_seconds
        self._max_requests_per_window = max_requests_per_window
        self._lock = Lock()
        self._buckets: dict[tuple[str, str], deque[float]] = {}

    def record(self, tenant_id: str, key_id: str, latency_ms: float) -> None:
        """Record an ingestion latency sample for a tenant/workload."""
        now = time.monotonic()
        key = (tenant_id, key_id)
        with self._lock:
            bucket = self._buckets.setdefault(key, deque())
            while bucket and bucket[0] <= now - self._window_seconds:
                bucket.popleft()
            bucket.append(latency_ms)
            if len(self._buckets) > 10000:
                cutoff = now - self._window_seconds
                for stale in [k for k, v in self._buckets.items()
                              if not v or v[-1] <= cutoff]:
                    self._buckets.pop(stale, None)

    def check(self, tenant_id: str, key_id: str) -> tuple[bool, str | None]:
        """Return (throttled, reason). If throttled, collectors should back off."""
        now = time.monotonic()
        key = (tenant_id, key_id)
        with self._lock:
            bucket = self._buckets.get(key)
            if not bucket:
                return False, None
            count = len(bucket)
            if count > self._max_requests_per_window:
                return True, "ingestion_rate_exceeded"
            recent = [v for v in bucket if v > now - self._window_seconds]
            if recent:
                avg_latency = sum(recent) / len(recent)
                if avg_latency > self._max_latency_ms:
                    return True, "ingestion_latency_high"
        return False, None

    def reset(self, tenant_id: str, key_id: str) -> None:
        """Clear the bucket for a tenant/workload (operator action)."""
        with self._lock:
            self._buckets.pop((tenant_id, key_id), None)


class DownstreamCircuitBreaker:
    """Circuit breaker for downstream dependencies (OpenSearch, detection).

    Tracks consecutive failures per dependency. When the failure count
    reaches the threshold, the circuit opens and downstream calls are
    short-circuited for a cooldown period. Ingestion continues because
    downstream failures are isolated from the acceptance path.
    """

    def __init__(self, *, failure_threshold=5, cooldown_seconds=30):
        self._failure_threshold = failure_threshold
        self._cooldown_seconds = cooldown_seconds
        self._lock = Lock()
        self._failures: dict[str, int] = {}
        self._open_until: dict[str, float] = {}

    def check(self, dependency: str) -> tuple[bool, float | None]:
        """Return (open, seconds_until_close). If open, skip the dependency."""
        now = time.monotonic()
        with self._lock:
            until = self._open_until.get(dependency, 0)
            if until > now:
                return True, until - now
            if until:
                self._open_until.pop(dependency, None)
                self._failures.pop(dependency, None)
            return False, None

    def record_success(self, dependency: str) -> None:
        with self._lock:
            self._failures.pop(dependency, None)
            self._open_until.pop(dependency, None)

    def record_failure(self, dependency: str) -> None:
        with self._lock:
            failures = self._failures.get(dependency, 0) + 1
            if failures >= self._failure_threshold:
                self._open_until[dependency] = time.monotonic() + self._cooldown_seconds
                self._failures.pop(dependency, None)
            else:
                self._failures[dependency] = failures


# Module-level singletons for the default ingestion path.
_throttle = IngestionThrottle()
_circuit_breaker = DownstreamCircuitBreaker()


def check_backpressure(tenant_id: str, key_id: str) -> tuple[bool, str | None]:
    """Module-level backpressure check for the default throttle."""
    return _throttle.check(tenant_id, key_id)


def record_ingestion(tenant_id: str, key_id: str, latency_ms: float) -> None:
    """Module-level ingestion latency record."""
    _throttle.record(tenant_id, key_id, latency_ms)


def check_downstream(dependency: str) -> tuple[bool, float | None]:
    """Module-level downstream circuit breaker check."""
    return _circuit_breaker.check(dependency)


def record_downstream_success(dependency: str) -> None:
    _circuit_breaker.record_success(dependency)


def record_downstream_failure(dependency: str) -> None:
    _circuit_breaker.record_failure(dependency)
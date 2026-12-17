"""Generate non-sensitive event examples for local development and tests."""
import argparse
import json
import uuid
from datetime import UTC, datetime


def build_synthetic_event(*, event_time=None, idempotency_key=None):
    now = datetime.now(UTC).replace(microsecond=0)
    stable_key = idempotency_key or "synthetic-" + uuid.uuid4().hex
    return {
        "schema_version": "1.0.0",
        "idempotency_key": stable_key,
        "source_event_id": "synthetic-event-" + stable_key,
        "event_time": event_time or now.isoformat().replace("+00:00", "Z"),
        "time_quality": "source",
        "source_payload": {
            "category": "authentication",
            "activity": "login",
            "outcome": "failure",
            "severity": "medium",
            "summary": "Synthetic test authentication failure",
            "source_fields": {
                "sentinel.synthetic": True,
                "sentinel.test_case": "basic-ingestion",
            },
        },
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Emit one harmless synthetic event request body")
    parser.add_argument("--idempotency-key")
    parser.add_argument("--event-time")
    args = parser.parse_args(argv)
    print(json.dumps(build_synthetic_event(
        event_time=args.event_time, idempotency_key=args.idempotency_key,
    ), sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

from datetime import UTC, datetime, timedelta

import pytest

from backend.events.broker_publisher import publish_batch
from test_event_ingestion import _credential, _signed_headers, _body, _db


class ControlledProducer:

    def __init__(self):
        self.messages = []
        self.fail = False
        self.invalid_ack = False

    def publish(self, message):
        self.messages.append(message)

        if self.fail:
            raise RuntimeError("controlled broker failure")

        if self.invalid_ack:
            return "invalid-ack"

        return message.message_id


def prepare_event(api_env, tmp_path):
    client, token, database_path = api_env

    credential, key = _credential(tmp_path)

    body = _body()

    headers = _signed_headers(
        credential["key_id"],
        key,
        "tenant_default",
        body,
    )

    response = client.post(
        "/api/v1/tenants/tenant_default/events",
        content=body,
        headers=headers,
    )

    assert response.status_code == 202, response.text

    event_id = response.json()["event_id"]

    def connection_factory():
        return _db(database_path)

    return event_id, connection_factory


def get_outbox(connection_factory, event_id):
    connection = connection_factory()

    try:
        row = connection.execute(
            """SELECT outbox_id,status,retry_count
               FROM event_outbox
               WHERE event_id=?""",
            (event_id,),
        ).fetchone()

        assert row is not None
        return dict(row)

    finally:
        connection.close()


def test_publish_completes_outbox(api_env, tmp_path):
    event_id, factory = prepare_event(api_env, tmp_path)

    before = get_outbox(factory, event_id)

    assert before["status"] == "pending"

    producer = ControlledProducer()

    result = publish_batch(
        connection_factory=factory,
        producer=producer,
        worker_id="publisher-test",
        now=datetime.now(UTC) + timedelta(seconds=2),
    )

    assert result.claimed == 1
    assert result.completed == 1

    message = producer.messages[0]

    assert message.event_id == event_id
    assert message.tenant_id == "tenant_default"
    assert message.message_id == before["outbox_id"]
    assert message.outbox_id == before["outbox_id"]
    assert message.lease_token is None
    assert "raw_source_payload" not in message.payload

    after = get_outbox(factory, event_id)

    assert after["status"] == "completed"


@pytest.mark.parametrize(
    "failure_mode",
    ["broker_error", "invalid_ack"],
)
def test_failed_publication_retries(
    api_env, tmp_path, failure_mode
):
    event_id, factory = prepare_event(api_env, tmp_path)

    producer = ControlledProducer()

    producer.fail = failure_mode == "broker_error"
    producer.invalid_ack = failure_mode == "invalid_ack"

    now = datetime.now(UTC) + timedelta(seconds=2)

    first = publish_batch(
        connection_factory=factory,
        producer=producer,
        worker_id="publisher-test",
        now=now,
    )

    assert first.completed == 0
    assert first.retried == 1

    state = get_outbox(factory, event_id)

    assert state["status"] != "completed"

    producer.fail = False
    producer.invalid_ack = False

    second = publish_batch(
        connection_factory=factory,
        producer=producer,
        worker_id="publisher-test",
        now=now + timedelta(seconds=10),
    )

    assert second.completed == 1

    assert len(producer.messages) == 2

    assert (
        producer.messages[0].message_id
        == producer.messages[1].message_id
    )

    assert get_outbox(
        factory, event_id
    )["status"] == "completed"

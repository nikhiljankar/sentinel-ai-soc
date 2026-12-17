"""Tenant-context propagation used for PostgreSQL RLS (ADR-004)."""
import asyncio

from backend.database.connection import (
    clear_current_tenant,
    get_current_tenant,
    reset_current_tenant,
    set_current_tenant,
)
from backend.database.tenant_context import create_tenant_context_assertion


def test_tenant_context_defaults_to_unset():
    clear_current_tenant()
    assert get_current_tenant() is None


def test_tenant_context_round_trips_and_clears():
    set_current_tenant("tenant_a")
    assert get_current_tenant() == "tenant_a"
    set_current_tenant("tenant_b")
    assert get_current_tenant() == "tenant_b"
    clear_current_tenant()
    assert get_current_tenant() is None


def test_nested_tenant_context_can_restore_exact_parent():
    clear_current_tenant()
    outer = set_current_tenant("tenant_a")
    inner = set_current_tenant("tenant_b")
    assert get_current_tenant() == "tenant_b"
    reset_current_tenant(inner)
    assert get_current_tenant() == "tenant_a"
    reset_current_tenant(outer)
    assert get_current_tenant() is None


def test_exception_cleanup_restores_context():
    clear_current_tenant()
    token = set_current_tenant("tenant_a")
    try:
        raise RuntimeError("controlled")
    except RuntimeError:
        reset_current_tenant(token)
    assert get_current_tenant() is None


def test_async_tasks_have_isolated_tenant_context():
    async def worker(tenant_id):
        token = set_current_tenant(tenant_id)
        await asyncio.sleep(0)
        try:
            assert get_current_tenant() == tenant_id
        finally:
            reset_current_tenant(token)

    async def run():
        clear_current_tenant()
        await asyncio.gather(worker("tenant_a"), worker("tenant_b"))
        assert get_current_tenant() is None

    asyncio.run(run())


def test_tenant_context_assertion_is_signed_and_bounded():
    secret = "11" * 32
    assertion = create_tenant_context_assertion(
        "user-a",
        "tenant-a",
        {"SENTINEL_TENANT_CONTEXT_KEY_ID": "key-1",
         "SENTINEL_TENANT_CONTEXT_SECRET_HEX": secret},
    )
    assert assertion.principal_id == "user-a"
    assert assertion.tenant_id == "tenant-a"
    assert assertion.key_id == "key-1"
    assert len(assertion.nonce) == 32
    assert len(assertion.signature) == 64
    assert assertion.expires_at - int(assertion.expires_at) == 0
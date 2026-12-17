import ssl

import pytest

from backend.security.key_management import EncryptedValue, KeyServiceError, VaultTransit


def test_transit_denies_peer_and_wrong_reference_before_provider_access(tmp_path):
    events = []
    client = VaultTransit(
        tenant_id="alpha", endpoint="https://vault.example.invalid",
        ca_file=ssl.get_default_verify_paths().cafile,
        token_file=tmp_path / "missing-token",
        audit=lambda *event: events.append(event),
    )
    with pytest.raises(PermissionError, match="scope"):
        client.encrypt("beta", b"private")
    with pytest.raises(PermissionError, match="reference"):
        client.decrypt("alpha", EncryptedValue("tenant-alpha", 2, "vault:v1:YQ=="))
    with pytest.raises(KeyServiceError, match="Transit operation failed"):
        client.encrypt("alpha", b"private")

    assert events == [
        ("encrypt", "beta", "tenant-alpha", "denied"),
        ("decrypt", "alpha", "tenant-alpha", "denied"),
        ("encrypt", "alpha", "tenant-alpha", "failed"),
    ]


def test_transit_rejects_cross_purpose_and_legacy_references(tmp_path):
    config = {
        "tenant_id": "alpha",
        "endpoint": "https://vault.example.invalid",
        "ca_file": ssl.get_default_verify_paths().cafile,
        "token_file": tmp_path / "missing-token",
    }
    events = []
    with pytest.raises(ValueError, match="key purpose"):
        VaultTransit(**config, purpose="../evidence", audit=lambda *entry: events.append(entry))
    provider = VaultTransit(**config, purpose="raw-evidence", audit=lambda *entry: events.append(entry))

    for key_reference in ("tenant-alpha", "tenant-alpha.purpose-backup"):
        with pytest.raises(PermissionError, match="reference"):
            provider.decrypt("alpha", EncryptedValue(key_reference, 1, "vault:v1:YQ=="))
    assert events == [
        ("decrypt", "alpha", "tenant-alpha.purpose-raw-evidence", "denied"),
        ("decrypt", "alpha", "tenant-alpha.purpose-raw-evidence", "denied"),
    ]

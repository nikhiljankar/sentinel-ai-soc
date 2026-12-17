import copy
import json
from pathlib import Path

import pytest

from proprietary_ai.dataset_manifest import (
    ManifestValidationError,
    assert_training_eligible,
    validate_manifest,
)

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def manifest():
    return json.loads((ROOT / "proprietary_ai/example-dataset-manifest.json").read_text())


def test_example_manifest_is_valid_and_training_eligible(manifest):
    assert assert_training_eligible(manifest)["dataset_id"] == "example-security-events"
    assert validate_manifest(json.dumps(manifest))["schema_version"] == "1.0"


@pytest.mark.parametrize("mutate", [
    lambda value: value.pop("source"),
    lambda value: value["license"].update(permitted_uses=["evaluation"]),
    lambda value: value["approval"].update(status="pending", approved_by=None, approved_at=None),
    lambda value: value["checksum"].update(value="not-a-checksum"),
    lambda value: value["retention"].update(retain_until=None, indefinite_reason=""),
])
def test_invalid_or_unapproved_manifests_fail_closed(manifest, mutate):
    candidate = copy.deepcopy(manifest)
    mutate(candidate)
    with pytest.raises(ManifestValidationError):
        assert_training_eligible(candidate)


def test_tenant_data_requires_explicit_authorization_and_never_shared_pool(manifest):
    candidate = copy.deepcopy(manifest)
    candidate["classification"] = "confidential"
    candidate["tenant_data"] = {
        "contains_tenant_data": True,
        "explicit_authorization": False,
        "authorization_reference": None,
    }
    with pytest.raises(ManifestValidationError, match="explicit authorization"):
        validate_manifest(candidate)

    candidate["tenant_data"]["explicit_authorization"] = True
    candidate["tenant_data"]["authorization_reference"] = "TENANT-AUTH-42"
    with pytest.raises(ManifestValidationError, match="shared training"):
        validate_manifest(candidate)


def test_approved_tenant_data_is_valid_only_for_authorized_nonshared_use(manifest):
    candidate = copy.deepcopy(manifest)
    candidate["classification"] = "restricted"
    candidate["license"]["permitted_uses"] = ["model_training"]
    candidate["tenant_data"] = {
        "contains_tenant_data": True,
        "explicit_authorization": True,
        "authorization_reference": "TENANT-AUTH-42",
    }
    assert_training_eligible(candidate)


def test_date_validation_rejects_invalid_calendar_dates(manifest):
    manifest["source"]["acquired_at"] = "2026-02-30"
    with pytest.raises(ManifestValidationError, match="calendar date"):
        validate_manifest(manifest)


@pytest.mark.parametrize("field,value", [
    ("classification", []),
    ("approval", {"status": [], "approved_by": None, "approved_at": None, "reference": None}),
])
def test_invalid_enum_types_fail_as_manifest_errors(manifest, field, value):
    manifest[field] = value
    with pytest.raises(ManifestValidationError):
        validate_manifest(manifest)


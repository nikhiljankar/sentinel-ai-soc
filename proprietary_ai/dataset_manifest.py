"""Fail-closed validation for dataset provenance manifests.

This module validates metadata only. It never opens or downloads dataset bytes.
It deliberately uses only the Python standard library so it can be reviewed
without adding dependencies to the production backend.
"""
from __future__ import annotations

import json
import re
from datetime import date
from typing import Any

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_REQUIRED_TOP = {
    "schema_version", "dataset_id", "version", "source", "license",
    "attribution", "classification", "approval", "checksum", "retention",
    "tenant_data",
}
_REQUIRED_SOURCE = {"identifier", "owner", "acquisition_method", "acquired_at"}
_REQUIRED_LICENSE = {"identifier", "permitted_uses", "review_reference"}
_REQUIRED_APPROVAL = {"status", "approved_by", "approved_at", "reference"}
_REQUIRED_CHECKSUM = {"algorithm", "value"}
_REQUIRED_RETENTION = {"policy", "retain_until", "indefinite_reason"}
_REQUIRED_TENANT = {"contains_tenant_data", "explicit_authorization", "authorization_reference"}


class ManifestValidationError(ValueError):
    """A manifest is incomplete or violates dataset governance policy."""


def _object(value: Any, name: str, keys: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise ManifestValidationError(f"{name} must contain exactly: {', '.join(sorted(keys))}")
    return value


def _text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ManifestValidationError(f"{name} must be a non-empty string")
    return value.strip()


def _iso_date(value: Any, name: str, *, nullable: bool = False) -> None:
    if nullable and value is None:
        return
    if not isinstance(value, str) or not _DATE.fullmatch(value):
        raise ManifestValidationError(f"{name} must be an ISO date (YYYY-MM-DD)")
    try:
        date.fromisoformat(value)
    except ValueError as exc:
        raise ManifestValidationError(f"{name} must be a real calendar date") from exc


def validate_manifest(manifest: dict[str, Any] | str | bytes) -> dict[str, Any]:
    """Validate and return a manifest metadata object; no data files are accessed."""
    if isinstance(manifest, (str, bytes)):
        try:
            manifest = json.loads(manifest)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ManifestValidationError("manifest is not valid JSON") from exc
    data = _object(manifest, "manifest", _REQUIRED_TOP)
    if data["schema_version"] != "1.0":
        raise ManifestValidationError("unsupported schema_version")
    _text(data["dataset_id"], "dataset_id")
    _text(data["version"], "version")

    source = _object(data["source"], "source", _REQUIRED_SOURCE)
    for key in _REQUIRED_SOURCE - {"acquired_at"}:
        _text(source[key], f"source.{key}")
    _iso_date(source["acquired_at"], "source.acquired_at")

    license_info = _object(data["license"], "license", _REQUIRED_LICENSE)
    _text(license_info["identifier"], "license.identifier")
    _text(license_info["review_reference"], "license.review_reference")
    permitted = license_info["permitted_uses"]
    if (not isinstance(permitted, list) or not permitted
            or any(not isinstance(item, str) or not item.strip() for item in permitted)
            or len(set(permitted)) != len(permitted)):
        raise ManifestValidationError("license.permitted_uses must be a non-empty unique string list")
    if "model_training" not in permitted:
        raise ManifestValidationError("license must explicitly permit model_training")

    attribution = data["attribution"]
    if not isinstance(attribution, dict) or set(attribution) != {"required", "text"}:
        raise ManifestValidationError("attribution must contain required and text")
    if not isinstance(attribution["required"], bool):
        raise ManifestValidationError("attribution.required must be boolean")
    if attribution["text"] is not None and not isinstance(attribution["text"], str):
        raise ManifestValidationError("attribution.text must be a string or null")
    if attribution["required"] and not (attribution["text"] or "").strip():
        raise ManifestValidationError("required attribution text must be recorded")
    if not isinstance(data["classification"], str) or data["classification"] not in {
        "public", "internal", "confidential", "restricted"
    }:
        raise ManifestValidationError("classification is not an allowed value")

    approval = _object(data["approval"], "approval", _REQUIRED_APPROVAL)
    if not isinstance(approval["status"], str) or approval["status"] not in {
        "pending", "approved", "rejected", "revoked"
    }:
        raise ManifestValidationError("approval.status is not an allowed value")
    for key in ("approved_by", "reference"):
        if approval[key] is not None:
            _text(approval[key], f"approval.{key}")
    _iso_date(approval["approved_at"], "approval.approved_at", nullable=True)
    if approval["status"] == "approved":
        if not approval["approved_by"] or not approval["approved_at"] or not approval["reference"]:
            raise ManifestValidationError("approved datasets require approver, date, and reference")
    elif approval["approved_by"] or approval["approved_at"]:
        raise ManifestValidationError("unapproved datasets cannot record an approval grant")

    checksum = _object(data["checksum"], "checksum", _REQUIRED_CHECKSUM)
    if checksum["algorithm"] != "sha256" or not isinstance(checksum["value"], str) or not _SHA256.fullmatch(checksum["value"]):
        raise ManifestValidationError("checksum must be a lowercase SHA-256 digest")

    retention = _object(data["retention"], "retention", _REQUIRED_RETENTION)
    _text(retention["policy"], "retention.policy")
    _iso_date(retention["retain_until"], "retention.retain_until", nullable=True)
    if retention["retain_until"] is None:
        _text(retention["indefinite_reason"], "retention.indefinite_reason")
    elif retention["indefinite_reason"] is not None:
        raise ManifestValidationError("finite retention cannot have an indefinite_reason")

    tenant = _object(data["tenant_data"], "tenant_data", _REQUIRED_TENANT)
    if not isinstance(tenant["contains_tenant_data"], bool) or not isinstance(tenant["explicit_authorization"], bool):
        raise ManifestValidationError("tenant data flags must be boolean")
    if tenant["contains_tenant_data"]:
        if not tenant["explicit_authorization"]:
            raise ManifestValidationError("tenant data requires explicit authorization")
        _text(tenant["authorization_reference"], "tenant_data.authorization_reference")
    elif tenant["explicit_authorization"] or tenant["authorization_reference"] is not None:
        raise ManifestValidationError("tenant authorization fields require tenant data")
    if tenant["contains_tenant_data"] and data["classification"] not in {"confidential", "restricted"}:
        raise ManifestValidationError("tenant data must be confidential or restricted")
    if tenant["contains_tenant_data"] and "shared_training" in permitted:
        raise ManifestValidationError("tenant data cannot enter shared training data")
    return data


def assert_training_eligible(manifest: dict[str, Any] | str | bytes) -> dict[str, Any]:
    """Validate governance and require an approved source for training use."""
    data = validate_manifest(manifest)
    if data["approval"]["status"] != "approved":
        raise ManifestValidationError("dataset source is not approved for ingestion")
    return data

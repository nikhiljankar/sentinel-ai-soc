import ipaddress
import re
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    field_validator,
    model_validator,
)

AssetType = Literal[
    "server", "endpoint", "laptop", "desktop", "network_device",
    "application", "database", "cloud_resource", "cloud_instance",
    "identity", "software", "ot_ics", "other",
]
IdentifierType = Literal[
    "ip", "hostname", "fqdn", "serial_number", "cloud_resource_id",
    "package", "external_id",
]
LifecycleState = Literal[
    "discovered", "active", "inactive", "under_maintenance", "decommissioned",
]
Criticality = Literal["unknown", "low", "medium", "high", "critical"]


class AssetIdentifier(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: IdentifierType
    value: str = Field(min_length=1, max_length=512)

    @field_validator("value")
    @classmethod
    def validate_value(cls, value, info):
        value = value.strip()
        if not value:
            raise ValueError("identifier cannot be blank")
        return value

    @model_validator(mode="after")
    def validate_address_or_hostname(self):
        if self.type == "ip":
            try:
                ipaddress.ip_address(self.value)
            except ValueError as exc:
                raise ValueError("invalid IP address") from exc
        if self.type in ("hostname", "fqdn"):
            name = self.value.rstrip(".")
            if len(name) > 253 or not all(
                re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                for label in name.split(".")
            ):
                raise ValueError("invalid hostname")
            object.__setattr__(self, "value", name.lower())
        return self


class AssetCreate(BaseModel):
    """Legacy request schema retained for POST /assets compatibility."""
    model_config = ConfigDict(extra="forbid")

    asset_name: str = Field(min_length=2, max_length=100)
    ip_address: IPvAnyAddress
    asset_type: Literal["server", "laptop", "desktop", "network_device", "cloud_instance", "database"]
    operating_system: str = Field(min_length=2, max_length=100)


class AssetCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_type: AssetType
    name: str = Field(min_length=2, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    criticality: Criticality = "unknown"
    environment: str | None = Field(default=None, max_length=100)
    owner_user_id: str | None = Field(default=None, max_length=100)
    owner_team: str | None = Field(default=None, max_length=200)
    operating_system: str | None = Field(default=None, min_length=2, max_length=100)
    software_version: str | None = Field(default=None, max_length=200)
    hostname: str | None = Field(default=None, max_length=253)
    identifiers: list[AssetIdentifier] = Field(default_factory=list, max_length=100)
    tags: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("name", "description", "environment", "owner_team", "operating_system", "software_version", "hostname")
    @classmethod
    def trim_optional_text(cls, value):
        return value.strip() if value is not None else value

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, value):
        if value is None:
            return None
        return AssetIdentifier(type="hostname", value=value).value

    @field_validator("tags")
    @classmethod
    def validate_tags(cls, tags):
        normalized = [tag.strip().lower() for tag in tags]
        if any(not tag or len(tag) > 64 for tag in normalized):
            raise ValueError("tags must contain 1 to 64 characters")
        if len(set(normalized)) != len(normalized):
            raise ValueError("tags must be unique")
        return normalized


class AssetPatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=2, max_length=200)
    description: str | None = Field(default=None, max_length=2000)
    criticality: Criticality | None = None
    environment: str | None = Field(default=None, max_length=100)
    owner_user_id: str | None = Field(default=None, max_length=100)
    owner_team: str | None = Field(default=None, max_length=200)
    operating_system: str | None = Field(default=None, min_length=2, max_length=100)
    software_version: str | None = Field(default=None, max_length=200)
    hostname: str | None = Field(default=None, max_length=253)
    lifecycle_state: LifecycleState | None = None
    tags: list[str] | None = Field(default=None, max_length=100)

    @model_validator(mode="after")
    def validate_patch_fields(self):
        if not self.model_fields_set:
            raise ValueError("at least one field must be provided")
        for field in ("name", "criticality", "lifecycle_state", "tags"):
            if field in self.model_fields_set and getattr(self, field) is None:
                raise ValueError(f"{field} cannot be null")
        return self


class RelationshipCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    relationship_type: str = Field(min_length=2, max_length=64)
    target_asset_id: str = Field(min_length=1, max_length=100)
    source: str = Field(default="manual", min_length=1, max_length=100)
    confidence: float | None = Field(default=None, ge=0, le=1)

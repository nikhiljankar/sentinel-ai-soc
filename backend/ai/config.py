"""Operator-supplied model routing and tenant approval configuration."""
import json
import os
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError


class ModelRoute(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    model_id: str = Field(min_length=1, max_length=120)
    provider: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,31}$")
    provider_model: str = Field(min_length=1, max_length=200)
    capabilities: frozenset[str] = Field(min_length=1, max_length=20)
    available: bool = True
    timeout_seconds: float = Field(default=30, ge=1, le=300)  # local CPU models can be slow
    max_output_tokens: int = Field(default=1200, ge=1, le=4096)
    cost_per_1k_tokens: float | None = Field(default=None, ge=0, le=10000)


class AIConfig:
    def __init__(self, routes: dict[str, ModelRoute], tenant_models: dict[str, set[str]]):
        self.routes = routes
        self.tenant_models = tenant_models

    @classmethod
    def from_environment(cls):
        routes_raw = os.environ.get("SENTINEL_AI_MODEL_ROUTES", "[]")
        tenant_raw = os.environ.get("SENTINEL_AI_TENANT_MODELS", "{}")
        try:
            raw_routes = json.loads(routes_raw)
            raw_tenants = json.loads(tenant_raw)
            if not isinstance(raw_routes, list) or not isinstance(raw_tenants, dict):
                raise ValueError("AI route settings must be a JSON list and tenant map")
            parsed = [ModelRoute.model_validate(item) for item in raw_routes]
            routes = {route.model_id: route for route in parsed}
            if len(routes) != len(parsed):
                raise ValueError("Duplicate AI model identifiers are not allowed")
            tenants = {}
            for tenant_id, model_ids in raw_tenants.items():
                if (not isinstance(tenant_id, str) or not tenant_id or not isinstance(model_ids, list)
                        or any(not isinstance(model_id, str) for model_id in model_ids)):
                    raise ValueError("Invalid AI tenant model policy")
                if len(set(model_ids)) != len(model_ids):
                    raise ValueError("Duplicate models in tenant AI policy")
                if any(model_id not in routes for model_id in model_ids):
                    raise ValueError("Tenant policy references an unknown AI model")
                tenants[tenant_id] = set(model_ids)
            return cls(routes, tenants)
        except (json.JSONDecodeError, ValidationError, ValueError, TypeError) as exc:
            raise ValueError("AI model routing configuration is invalid") from exc


def nvidia_endpoint():
    value = os.environ.get("SENTINEL_NVIDIA_API_BASE_URL", "").strip()
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.query or parsed.fragment
            or parsed.port not in (None, 443)):
        raise ValueError("NVIDIA API endpoint must be an operator-configured HTTPS URL")
    return value.rstrip("/")


_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def ollama_endpoint():
    """Local model server (Ollama, OpenAI-compatible). Loopback only: data never leaves the host."""
    value = os.environ.get("SENTINEL_OLLAMA_BASE_URL", "http://127.0.0.1:11434/v1").strip()
    parsed = urlsplit(value)
    if (parsed.scheme not in ("http", "https") or parsed.hostname not in _LOOPBACK_HOSTS
            or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment):
        raise ValueError("Local model endpoint must be a loopback URL")
    return value.rstrip("/")

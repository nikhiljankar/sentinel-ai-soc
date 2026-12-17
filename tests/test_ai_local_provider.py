"""Local (Ollama) provider: loopback-only, no credentials, JSON mode."""
import json

import httpx
import pytest

from backend.ai.config import ModelRoute, ollama_endpoint
from backend.ai.providers import OllamaChatProvider, ProviderError

ROUTE = ModelRoute(model_id="local-analyst", provider="ollama", provider_model="qwen2.5:3b",
                   capabilities=frozenset({"security_analysis"}), timeout_seconds=120, max_output_tokens=600)


def test_local_endpoint_must_be_loopback(monkeypatch):
    monkeypatch.delenv("SENTINEL_OLLAMA_BASE_URL", raising=False)
    assert ollama_endpoint() == "http://127.0.0.1:11434/v1"
    for bad in ("http://10.0.0.5:11434/v1", "https://api.example.com/v1", "http://user:pw@127.0.0.1:11434/v1"):
        monkeypatch.setenv("SENTINEL_OLLAMA_BASE_URL", bad)
        with pytest.raises(ValueError):
            ollama_endpoint()


@pytest.mark.anyio
async def test_local_provider_sends_json_mode_without_credentials(monkeypatch):
    monkeypatch.delenv("SENTINEL_OLLAMA_BASE_URL", raising=False)
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"choices": [{"message": {"content": "{\"ok\":true}"}}],
                                         "usage": {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8}})

    result = await OllamaChatProvider(httpx.MockTransport(handler)).complete(ROUTE, [{"role": "user", "content": "x"}], "req_1")
    assert seen["url"] == "http://127.0.0.1:11434/v1/chat/completions"
    assert seen["auth"] is None
    assert seen["body"]["response_format"] == {"type": "json_object"} and seen["body"]["model"] == "qwen2.5:3b"
    assert result == {"content": "{\"ok\":true}", "usage": {"prompt_tokens": 5, "completion_tokens": 3, "total_tokens": 8}}


@pytest.mark.anyio
async def test_local_provider_misconfiguration_is_reported_safely(monkeypatch):
    monkeypatch.setenv("SENTINEL_OLLAMA_BASE_URL", "https://remote.example.com/v1")
    with pytest.raises(ProviderError) as error:
        await OllamaChatProvider().complete(ROUTE, [{"role": "user", "content": "x"}], "req_2")
    assert error.value.category == "provider_configuration_invalid"


def test_models_endpoint_lists_only_tenant_approved_models(api_env, monkeypatch):
    client, token, _ = api_env
    monkeypatch.setenv("SENTINEL_AI_MODEL_ROUTES", json.dumps([
        {"model_id": "local-analyst", "provider": "ollama", "provider_model": "qwen2.5:3b",
         "capabilities": ["security_analysis"], "timeout_seconds": 180},
        {"model_id": "other", "provider": "ollama", "provider_model": "x", "capabilities": ["security_analysis"]}]))
    monkeypatch.setenv("SENTINEL_AI_TENANT_MODELS", json.dumps({"tenant_default": ["local-analyst"]}))
    response = client.get("/api/v1/tenants/tenant_default/ai/models",
                          headers={"Authorization": f"Bearer {token('subject-a')}", "X-Tenant-ID": "tenant_default"})
    assert response.status_code == 200
    assert response.json() == {"models": [{"model_id": "local-analyst", "provider": "ollama", "available": True}],
                               "configured": True}

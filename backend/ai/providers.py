"""Provider-independent interface and OpenAI-compatible adapters (NVIDIA, local Ollama)."""
import asyncio
import json
import os
from typing import Protocol

import httpx

from backend.ai.config import ModelRoute, nvidia_endpoint, ollama_endpoint

MAX_PROVIDER_RESPONSE_BYTES = 256 * 1024


class ProviderError(Exception):
    def __init__(self, category: str, *, status_code: int = 502):
        self.category = category
        self.status_code = status_code
        super().__init__(category)


class ChatProvider(Protocol):
    async def complete(self, route: ModelRoute, messages: list[dict], request_id: str) -> dict:
        """Return provider text and usage without exposing provider internals."""


class NVIDIAChatProvider:
    def __init__(self, transport: httpx.AsyncBaseTransport | None = None):
        self.transport = transport

    async def complete(self, route: ModelRoute, messages: list[dict], request_id: str) -> dict:
        api_key = os.environ.get("SENTINEL_NVIDIA_API_KEY", "").strip()
        if not api_key or len(api_key) > 4096 or any(ord(char) < 32 for char in api_key):
            raise ProviderError("provider_credentials_unavailable", status_code=503)
        try:
            endpoint = nvidia_endpoint() + "/chat/completions"
        except ValueError as exc:
            raise ProviderError("provider_configuration_invalid", status_code=503) from exc
        body = {"model": route.provider_model, "messages": messages,
                "max_tokens": route.max_output_tokens, "temperature": 0.1}
        return await _chat_completion(self.transport, route, endpoint, body,
                                      {"Authorization": f"Bearer {api_key}"}, request_id)


class OllamaChatProvider:
    """Local model through Ollama's OpenAI-compatible API; loopback only, no credentials."""

    def __init__(self, transport: httpx.AsyncBaseTransport | None = None):
        self.transport = transport

    async def complete(self, route: ModelRoute, messages: list[dict], request_id: str) -> dict:
        try:
            endpoint = ollama_endpoint() + "/chat/completions"
        except ValueError as exc:
            raise ProviderError("provider_configuration_invalid", status_code=503) from exc
        body = {"model": route.provider_model, "messages": messages, "max_tokens": route.max_output_tokens,
                "temperature": 0.1, "response_format": {"type": "json_object"}}
        return await _chat_completion(self.transport, route, endpoint, body, {}, request_id)


async def _chat_completion(transport, route: ModelRoute, endpoint: str, body: dict, auth_headers: dict,
                           request_id: str) -> dict:
    # A single retry is permitted only when connection establishment fails;
    # timeouts after sending and HTTP errors are never retried to avoid
    # duplicate inference/billing on an uncertain provider result.
    for attempt in range(2):
        try:
            timeout = httpx.Timeout(route.timeout_seconds, connect=min(5, route.timeout_seconds))
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=False,
                                         trust_env=False, transport=transport) as client:
                async with client.stream(
                    "POST", endpoint, json=body,
                    headers={**auth_headers, "Accept": "application/json", "X-Request-ID": request_id},
                ) as response:
                    if response.status_code in (401, 403):
                        raise ProviderError("provider_credentials_rejected", status_code=503)
                    if response.status_code == 429:
                        raise ProviderError("provider_rate_limited", status_code=503)
                    if response.status_code >= 500:
                        raise ProviderError("provider_unavailable", status_code=503)
                    if response.status_code != 200:
                        raise ProviderError("provider_request_rejected", status_code=502)
                    parts, size = [], 0
                    async for part in response.aiter_bytes():
                        size += len(part)
                        if size > MAX_PROVIDER_RESPONSE_BYTES:
                            raise ProviderError("provider_response_too_large")
                        parts.append(part)
            try:
                document = json.loads(b"".join(parts))
                choice = document["choices"][0]
                content = choice["message"]["content"]
                usage = document.get("usage")
                if not isinstance(content, str) or len(content) > 100_000:
                    raise ValueError("invalid content")
                if usage is not None:
                    if not isinstance(usage, dict):
                        raise ValueError("invalid usage")
                    usage = {key: usage[key] for key in ("prompt_tokens", "completion_tokens", "total_tokens")
                             if key in usage}
                    if any(not isinstance(value, int) or value < 0 or value > 10_000_000
                           for value in usage.values()):
                        raise ValueError("invalid usage")
                return {"content": content, "usage": usage}
            except (KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError) as exc:
                raise ProviderError("provider_response_malformed") from exc
        except httpx.ConnectError as exc:
            if attempt == 0:
                await asyncio.sleep(0.1)
                continue
            raise ProviderError("provider_connection_failed", status_code=503) from exc
        except httpx.TimeoutException as exc:
            raise ProviderError("provider_timeout", status_code=504) from exc
        except httpx.HTTPError as exc:
            raise ProviderError("provider_transport_error", status_code=503) from exc
    raise ProviderError("provider_connection_failed", status_code=503)

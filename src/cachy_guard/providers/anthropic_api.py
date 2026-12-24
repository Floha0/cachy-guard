from __future__ import annotations

import json
from typing import Any

from . import AuthError, ProviderError


def _is_token(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and len(value) <= 64
        and all(ch.isalnum() or ch in "_-." for ch in value)
    )


def _mapped_error(exc: Exception, sdk: Any) -> ProviderError:
    name = type(exc).__name__
    if isinstance(exc, (sdk.AuthenticationError, sdk.PermissionDeniedError)):
        return AuthError(f"authentication failed: {name}")
    if isinstance(exc, sdk.NotFoundError):
        return ProviderError(f"model not available: {name}")
    if isinstance(exc, sdk.RateLimitError):
        return ProviderError(f"rate limit exceeded: {name}")
    if isinstance(exc, sdk.APIStatusError):
        code = exc.status_code
        if isinstance(code, int) and not isinstance(code, bool):
            return ProviderError(f"API request failed with status {code}: {name}")
        return ProviderError(f"API request failed: {name}")
    if isinstance(exc, sdk.APITimeoutError):
        return ProviderError(f"request timed out: {name}")
    if isinstance(exc, sdk.APIConnectionError):
        return ProviderError(f"connection failed: {name}")
    return ProviderError(f"request failed: {name}")


class AnthropicProvider:
    def __init__(self, provider_id: str, model: str, key: str | None) -> None:
        self.provider_id = provider_id
        self.model = model
        self._key = key
        self._base_url = (
            "https://api.meta.ai" if provider_id == "ember-api" else "https://api.anthropic.com"
        )

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(provider_id={self.provider_id!r}, "
            f"model={self.model!r})"
        )

    def _make_client(self) -> tuple[Any, Any]:
        try:
            import anthropic
        except Exception:
            raise ProviderError("python-anthropic is not installed") from None
        if not self._key:
            raise AuthError("API key is required")
        try:
            client = anthropic.Anthropic(
                api_key=self._key,
                base_url=self._base_url,
                timeout=300.0,
                max_retries=2,
                http_client=anthropic.DefaultHttpxClient(follow_redirects=False),
            )
        except Exception as exc:
            raise _mapped_error(exc, anthropic) from None
        return anthropic, client

    @staticmethod
    def _parse(response: Any) -> dict:
        if response.stop_reason != "end_turn":
            shown = response.stop_reason if _is_token(response.stop_reason) else "unknown"
            raise ProviderError(f"unexpected stop reason: {shown}")
        texts = [
            block.text
            for block in response.content
            if block.type == "text" and isinstance(block.text, str)
        ]
        if not texts:
            raise ProviderError("empty response: no text block")
        try:
            data = json.loads("".join(texts))
        except Exception as exc:
            raise ProviderError(f"invalid JSON response: {type(exc).__name__}") from None
        if not isinstance(data, dict):
            raise ProviderError("response is not a JSON object")
        return data

    def complete(self, system: str, user: str, schema: dict) -> dict:
        sdk, client = self._make_client()
        kwargs: dict[str, Any] = {
            "model": self.model,
            "max_tokens": 16000,
            "system": system,
            "messages": [{"role": "user", "content": user}],
            "output_config": {
                "effort": "medium",
                "format": {"type": "json_schema", "schema": schema},
            },
        }
        try:
            if self.provider_id == "ember-api" or self.model == "claude-haiku-5-5":
                response = client.messages.create(**kwargs)
            else:
                kwargs["betas"] = ["server-side-fallback-2026-07-01"]
                kwargs["fallbacks"] = "default"
                response = client.beta.messages.create(**kwargs)
            return self._parse(response)
        except ProviderError:
            raise
        except Exception as exc:
            raise _mapped_error(exc, sdk) from None

    def check(self) -> None:
        sdk, client = self._make_client()
        try:
            if self.provider_id == "ember-api":
                client.messages.create(
                    model=self.model,
                    max_tokens=16,
                    messages=[{"role": "user", "content": "ping"}],
                )
            else:
                client.models.list(limit=1)
        except Exception as exc:
            raise _mapped_error(exc, sdk) from None

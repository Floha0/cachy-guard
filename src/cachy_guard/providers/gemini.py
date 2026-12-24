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


def _int_code(exc: Exception) -> int | None:
    for attr in ("code", "status_code", "status"):
        value = getattr(exc, attr, None)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return None


def _invalid_api_key(exc: Exception) -> bool:
    texts = [str(getattr(exc, attr, "") or "") for attr in ("message", "details", "body")]
    texts.append(str(exc))
    lowered = " ".join(texts).lower()
    return "api key not valid" in lowered or "api_key_invalid" in lowered


def _mapped_error(exc: Exception) -> ProviderError:
    name = type(exc).__name__
    code = _int_code(exc)
    suffix = f" (code {code})" if code is not None else ""
    if code in (401, 403) or (code == 400 and _invalid_api_key(exc)):
        return AuthError(f"authentication failed: {name}{suffix}")
    return ProviderError(f"request failed: {name}{suffix}")


class GeminiProvider:
    def __init__(self, provider_id: str, model: str, key: str | None) -> None:
        self.provider_id = provider_id
        self.model = model
        self._key = key

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(provider_id={self.provider_id!r}, "
            f"model={self.model!r})"
        )

    def _make_client(self) -> Any:
        try:
            from google import genai
            from google.genai import types
        except Exception:
            raise ProviderError("python-google-genai is not installed") from None
        if not self._key:
            raise AuthError("API key is required")
        try:
            return genai.Client(
                api_key=self._key,
                http_options=types.HttpOptions(client_args={"follow_redirects": False}),
            )
        except Exception as exc:
            raise _mapped_error(exc) from None

    @staticmethod
    def _parse(response: Any) -> dict:
        if response.status != "completed":
            shown = response.status if _is_token(response.status) else "unknown"
            raise ProviderError(f"unexpected status: {shown}")
        if not isinstance(response.output_text, str) or not response.output_text:
            raise ProviderError("empty response: no output text")
        try:
            data = json.loads(response.output_text)
        except Exception as exc:
            raise ProviderError(f"invalid JSON response: {type(exc).__name__}") from None
        if not isinstance(data, dict):
            raise ProviderError("response is not a JSON object")
        return data

    def complete(self, system: str, user: str, schema: dict) -> dict:
        client = self._make_client()
        try:
            response = client.interactions.create(
                model=self.model,
                input=user,
                system_instruction=system,
                response_format={
                    "type": "text",
                    "mime_type": "application/json",
                    "schema": schema,
                },
                generation_config={"max_output_tokens": 16000},
                store=False,
                timeout=300.0,
            )
            return self._parse(response)
        except ProviderError:
            raise
        except Exception as exc:
            raise _mapped_error(exc) from None

    def check(self) -> None:
        client = self._make_client()
        try:
            next(iter(client.models.list()), None)
        except Exception as exc:
            raise _mapped_error(exc) from None

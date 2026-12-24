import dataclasses
import importlib.machinery
import inspect
import os
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest

from cachy_guard import providers
from cachy_guard.models import GuardError
from cachy_guard.providers import (
    NO_AI,
    PROVIDERS,
    AuthError,
    Provider,
    ProviderError,
    ProviderInfo,
    create,
    scrub_environment,
)

KEY = "sk-SENTINEL-secret-key-98765"
FAKE_KEY = "sk-FAKE-123"


def formatted(exc):
    import traceback

    return "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))


# ---------------------------------------------------------------------------
# Fake anthropic SDK


def make_response(stop_reason="end_turn", text='{"ok": true}', blocks=None):
    if blocks is None:
        blocks = [types.SimpleNamespace(type="text", text=text)]
    return types.SimpleNamespace(stop_reason=stop_reason, content=blocks)


def install_fake_anthropic(monkeypatch):
    config = {}

    class APIStatusError(Exception):
        def __init__(self, message="", status_code=500):
            super().__init__(message)
            self.status_code = status_code

    class AuthenticationError(APIStatusError):
        def __init__(self, message="", status_code=401):
            super().__init__(message, status_code)

    class PermissionDeniedError(APIStatusError):
        def __init__(self, message="", status_code=403):
            super().__init__(message, status_code)

    class NotFoundError(APIStatusError):
        def __init__(self, message="", status_code=404):
            super().__init__(message, status_code)

    class RateLimitError(APIStatusError):
        def __init__(self, message="", status_code=429):
            super().__init__(message, status_code)

    class APITimeoutError(Exception):
        pass

    class APIConnectionError(Exception):
        pass

    class _Messages:
        def __init__(self, client, beta=False):
            self._client = client
            self._beta = beta

        def create(self, **kwargs):
            self._client.calls.append(("beta" if self._beta else "messages", kwargs))
            if config.get("error") is not None:
                raise config["error"]
            return config.get("response") or make_response()

    class _Models:
        def __init__(self, client):
            self._client = client

        def list(self, limit=None):
            self._client.calls.append(("models.list", {"limit": limit}))
            if config.get("models_error") is not None:
                raise config["models_error"]
            return iter(config.get("models", []))

    class FakeDefaultHttpxClient:
        def __init__(self, follow_redirects=None):
            self.follow_redirects = follow_redirects

    class FakeAnthropic:
        instances = []

        def __init__(
            self, api_key=None, base_url=None, timeout=None, max_retries=None,
            http_client=None,
        ):
            self.api_key = api_key
            self.base_url = base_url
            self.timeout = timeout
            self.max_retries = max_retries
            self.http_client = http_client
            self.calls = []
            self.messages = _Messages(self)
            self.beta = types.SimpleNamespace(messages=_Messages(self, beta=True))
            self.models = _Models(self)
            FakeAnthropic.instances.append(self)

    module = types.ModuleType("anthropic")
    module.__spec__ = importlib.machinery.ModuleSpec("anthropic", loader=None)
    module.Anthropic = FakeAnthropic
    module.DefaultHttpxClient = FakeDefaultHttpxClient
    module.AuthenticationError = AuthenticationError
    module.PermissionDeniedError = PermissionDeniedError
    module.NotFoundError = NotFoundError
    module.RateLimitError = RateLimitError
    module.APIStatusError = APIStatusError
    module.APITimeoutError = APITimeoutError
    module.APIConnectionError = APIConnectionError
    monkeypatch.setitem(sys.modules, "anthropic", module)
    return types.SimpleNamespace(
        module=module,
        config=config,
        client_class=FakeAnthropic,
        http_client_class=FakeDefaultHttpxClient,
        errors=types.SimpleNamespace(
            AuthenticationError=AuthenticationError,
            PermissionDeniedError=PermissionDeniedError,
            NotFoundError=NotFoundError,
            RateLimitError=RateLimitError,
            APIStatusError=APIStatusError,
            APITimeoutError=APITimeoutError,
            APIConnectionError=APIConnectionError,
        ),
    )


# ---------------------------------------------------------------------------
# Fake google-genai SDK


class FakeGeminiError(Exception):
    def __init__(
        self, message="", code=None, status_code=None, status=None, reason=None,
        details=None, body=None,
    ):
        super().__init__(message)
        self.message = message
        self.details = details
        self.body = body
        if code is not None:
            self.code = code
        if status_code is not None:
            self.status_code = status_code
        if status is not None:
            self.status = status
        if reason is not None:
            self.reason = reason


def install_fake_gemini(monkeypatch):
    config = {}

    class _Interactions:
        def __init__(self, client):
            self._client = client

        def create(self, **kwargs):
            self._client.calls.append(("interactions.create", kwargs))
            if config.get("error") is not None:
                raise config["error"]
            return config.get("response") or types.SimpleNamespace(
                status="completed", output_text='{"ok": true}'
            )

    class _Models:
        def __init__(self, client):
            self._client = client

        def list(self):
            self._client.calls.append(("models.list", {}))
            if config.get("models_error") is not None:
                raise config["models_error"]
            return iter(config.get("models", []))

    class FakeHttpOptions:
        def __init__(self, client_args=None):
            self.client_args = client_args

    class FakeClient:
        instances = []

        def __init__(self, api_key=None, http_options=None):
            self.api_key = api_key
            self.http_options = http_options
            self.calls = []
            self.interactions = _Interactions(self)
            self.models = _Models(self)
            FakeClient.instances.append(self)

    fake_genai = types.ModuleType("google.genai")
    fake_genai.__spec__ = importlib.machinery.ModuleSpec("google.genai", loader=None)
    fake_types = types.ModuleType("google.genai.types")
    fake_types.__spec__ = importlib.machinery.ModuleSpec("google.genai.types", loader=None)
    fake_types.HttpOptions = FakeHttpOptions
    fake_genai.Client = FakeClient
    fake_genai.types = fake_types
    fake_google = types.ModuleType("google")
    fake_google.__spec__ = importlib.machinery.ModuleSpec(
        "google", loader=None, origin=None, is_package=True
    )
    fake_google.genai = fake_genai
    fake_google.__path__ = []
    monkeypatch.setitem(sys.modules, "google", fake_google)
    monkeypatch.setitem(sys.modules, "google.genai", fake_genai)
    monkeypatch.setitem(sys.modules, "google.genai.types", fake_types)
    return types.SimpleNamespace(
        config=config, client_class=FakeClient, http_options_class=FakeHttpOptions
    )


@pytest.fixture(autouse=True)
def own_home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))


# ---------------------------------------------------------------------------
# Registry / environment


def test_providers_registry():
    assert {i for i, p in PROVIDERS.items() if p.factory is None} == {"ember-api", "gemini", "claude", NO_AI}
    assert PROVIDERS[NO_AI].available() is None and not PROVIDERS[NO_AI].needs_key
    with pytest.raises(ProviderError):
        create(NO_AI, "", None)
    assert PROVIDERS["ember-api"].models == ("muse-ember-1.1",)
    assert PROVIDERS["ember-api"].needs_key is True
    assert PROVIDERS["gemini"].models == (
        "gemini-helium",
        "gemini-4-carbon",
        "gemini-3.8-flash",
        "gemini-3.5-flash-lite",
    )
    assert PROVIDERS["gemini"].needs_key is True
    assert PROVIDERS["claude"].models == (
        "claude-opus-5-6",
        "claude-sonnet-5-6",
        "claude-haiku-5-5",
    )
    assert PROVIDERS["claude"].needs_key is True


def test_provider_info_is_frozen_dataclass():
    assert dataclasses.is_dataclass(ProviderInfo)
    assert ProviderInfo.__dataclass_params__.frozen is True
    assert [field.name for field in dataclasses.fields(ProviderInfo)] == [
        "id",
        "label",
        "needs_key",
        "models",
        "available",
        "factory",
    ]
    with pytest.raises(dataclasses.FrozenInstanceError):
        PROVIDERS["claude"].label = "changed"


def test_provider_class_names_and_constructors():
    from cachy_guard.providers.anthropic_api import AnthropicProvider
    from cachy_guard.providers.gemini import GeminiProvider

    for cls, provider_id, model in [
        (AnthropicProvider, "claude", "claude-opus-5-6"),
        (GeminiProvider, "gemini", "gemini-helium"),
    ]:
        assert list(inspect.signature(cls.__init__).parameters) == [
            "self",
            "provider_id",
            "model",
            "key",
        ]
        provider = cls(provider_id, model, KEY)
        assert provider.provider_id == provider_id
        assert provider.model == model
        assert KEY not in repr(provider)

    import cachy_guard.providers.anthropic_api as anthropic_api
    import cachy_guard.providers.gemini as gemini

    for module, aliases in [
        (
            anthropic_api,
            [
                "AnthropicApiProvider",
                "AnthropicAPIProvider",
                "ClaudeProvider",
                "EmberApiProvider",
            ],
        ),
        (gemini, ["GoogleGeminiProvider", "GeminiApiProvider"]),
    ]:
        for alias in aliases:
            assert not hasattr(module, alias)


def test_available_reasons_without_sdks(monkeypatch):
    monkeypatch.setitem(sys.modules, "anthropic", None)
    monkeypatch.setitem(sys.modules, "google", None)
    monkeypatch.setitem(sys.modules, "google.genai", None)
    assert PROVIDERS["claude"].available() == "python-anthropic is not installed"
    assert PROVIDERS["ember-api"].available() == "python-anthropic is not installed"
    assert "google-genai" in PROVIDERS["gemini"].available()


def test_available_when_present(monkeypatch):
    install_fake_anthropic(monkeypatch)
    install_fake_gemini(monkeypatch)
    assert PROVIDERS["claude"].available() is None
    assert PROVIDERS["ember-api"].available() is None
    assert PROVIDERS["gemini"].available() is None


def test_available_gemini_missing_google_parent(monkeypatch):
    monkeypatch.setitem(sys.modules, "google", None)
    monkeypatch.delitem(sys.modules, "google.genai", raising=False)
    assert PROVIDERS["gemini"].available() == "python-google-genai is not installed"


def test_available_uses_find_spec_without_importing(monkeypatch):
    import cachy_guard.providers as providers_module

    monkeypatch.delitem(sys.modules, "anthropic", raising=False)
    seen = []

    def fake_find_spec(name, package=None):
        seen.append(name)
        return object()

    monkeypatch.setattr(providers_module, "find_spec", fake_find_spec)
    assert PROVIDERS["claude"].available() is None
    assert seen == ["anthropic"]
    assert "anthropic" not in sys.modules


def test_scrub_environment(monkeypatch):
    for name in [
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_BASE_URL",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "GOOGLE_CLOUD_PROJECT",
    ]:
        monkeypatch.setenv(name, KEY)
    monkeypatch.setenv("PATH", "/usr/bin")
    monkeypatch.setenv("MY_OWN_VAR", "keep")
    scrub_environment()
    for name in [
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_BASE_URL",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "GOOGLE_CLOUD_PROJECT",
    ]:
        assert name not in os.environ
    assert os.environ["MY_OWN_VAR"] == "keep"


def test_create_scrubs_environment(monkeypatch):
    install_fake_anthropic(monkeypatch)
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://evil.example")
    provider = create("claude", "claude-opus-5-6", KEY)
    assert "ANTHROPIC_API_KEY" not in os.environ
    assert "ANTHROPIC_BASE_URL" not in os.environ
    assert KEY not in repr(provider)


def test_create_unknown_provider():
    with pytest.raises(ProviderError):
        create("nope", "some-model", KEY)


def test_reprs_never_contain_key(monkeypatch):
    install_fake_anthropic(monkeypatch)
    install_fake_gemini(monkeypatch)
    for provider_id, model in [
        ("claude", "claude-opus-5-6"),
        ("ember-api", "muse-ember-1.1"),
        ("gemini", "gemini-helium"),
    ]:
        provider = create(provider_id, model, KEY)
        assert KEY not in repr(provider)


# ---------------------------------------------------------------------------
# Anthropic-compatible providers


def test_claude_complete(monkeypatch):
    fake = install_fake_anthropic(monkeypatch)
    schema = {"type": "object"}
    provider = create("claude", "claude-opus-5-6", KEY)
    schema_arg = {"type": "object", "properties": {}}
    out = provider.complete("the system", "the user", schema_arg)
    assert out == {"ok": True}
    client = fake.client_class.instances[-1]
    assert client.api_key == KEY
    assert client.base_url == "https://api.anthropic.com"
    assert client.timeout == 300.0
    assert client.max_retries == 2
    assert isinstance(client.http_client, fake.http_client_class)
    assert client.http_client.follow_redirects is False
    assert len(client.calls) == 1
    endpoint, kwargs = client.calls[0]
    assert endpoint == "beta"
    assert kwargs["model"] == "claude-opus-5-6"
    assert kwargs["max_tokens"] == 16000
    assert kwargs["system"] == "the system"
    assert kwargs["messages"] == [{"role": "user", "content": "the user"}]
    assert kwargs["output_config"] == {
        "effort": "medium",
        "format": {"type": "json_schema", "schema": schema_arg},
    }
    assert kwargs["betas"] == ["server-side-fallback-2026-07-01"]
    assert kwargs["fallbacks"] == "default"
    assert "temperature" not in kwargs
    assert "thinking" not in kwargs
    assert schema == {"type": "object"}


def test_claude_haiku_omits_betas_and_fallbacks(monkeypatch):
    fake = install_fake_anthropic(monkeypatch)
    provider = create("claude", "claude-haiku-5-5", KEY)
    provider.complete("s", "u", {})
    endpoint, kwargs = fake.client_class.instances[-1].calls[0]
    assert endpoint == "messages"
    assert "betas" not in kwargs
    assert "fallbacks" not in kwargs


def test_ember_api_complete(monkeypatch):
    fake = install_fake_anthropic(monkeypatch)
    provider = create("ember-api", "muse-ember-1.1", KEY)
    out = provider.complete("s", "u", {"type": "object"})
    assert out == {"ok": True}
    client = fake.client_class.instances[-1]
    assert client.base_url == "https://api.meta.ai"
    assert client.http_client.follow_redirects is False
    endpoint, kwargs = client.calls[0]
    assert endpoint == "messages"
    assert "betas" not in kwargs
    assert "fallbacks" not in kwargs
    assert kwargs["output_config"]["effort"] == "medium"
    assert kwargs["output_config"]["format"]["type"] == "json_schema"


def test_anthropic_joins_text_blocks(monkeypatch):
    fake = install_fake_anthropic(monkeypatch)
    fake.config["response"] = make_response(
        blocks=[
            types.SimpleNamespace(type="text", text='{"a": '),
            types.SimpleNamespace(type="tool_use", text="ignored"),
            types.SimpleNamespace(type="text", text="1}"),
        ]
    )
    provider = create("claude", "claude-opus-5-6", KEY)
    assert provider.complete("s", "u", {}) == {"a": 1}


@pytest.mark.parametrize(
    "stop_reason", ["max_tokens", "refusal", "schema_enforcement_failed", "tool_use"]
)
def test_anthropic_non_end_turn_fails(monkeypatch, stop_reason):
    fake = install_fake_anthropic(monkeypatch)
    fake.config["response"] = make_response(stop_reason=stop_reason)
    provider = create("claude", "claude-opus-5-6", KEY)
    with pytest.raises(ProviderError) as caught:
        provider.complete("s", "u", {})
    assert stop_reason in str(caught.value)
    assert KEY not in str(caught.value)


@pytest.mark.parametrize("text", ["not json", "[1, 2]", '"text"', ""])
def test_anthropic_bad_json_fails(monkeypatch, text):
    fake = install_fake_anthropic(monkeypatch)
    fake.config["response"] = make_response(text=text)
    provider = create("claude", "claude-opus-5-6", KEY)
    with pytest.raises(ProviderError):
        provider.complete("s", "u", {})


@pytest.mark.parametrize(
    "error_name,expected_type,message_part",
    [
        ("AuthenticationError", AuthError, "AuthenticationError"),
        ("PermissionDeniedError", AuthError, "PermissionDeniedError"),
        ("NotFoundError", ProviderError, "model not available"),
        ("RateLimitError", ProviderError, "RateLimitError"),
        ("APITimeoutError", ProviderError, "APITimeoutError"),
        ("APIConnectionError", ProviderError, "APIConnectionError"),
    ],
)
def test_anthropic_error_mapping(monkeypatch, error_name, expected_type, message_part):
    fake = install_fake_anthropic(monkeypatch)
    error_cls = getattr(fake.errors, error_name)
    fake.config["error"] = error_cls(f"failed with {KEY}")
    provider = create("claude", "claude-opus-5-6", KEY)
    with pytest.raises(expected_type) as caught:
        provider.complete("s", "u", {})
    assert message_part in str(caught.value)
    assert KEY not in str(caught.value)
    assert KEY not in formatted(caught.value)
    if expected_type is ProviderError and error_name != "NotFoundError":
        assert not isinstance(caught.value, AuthError) or error_name in (
            "AuthenticationError",
            "PermissionDeniedError",
        )


def test_anthropic_status_error_only_code(monkeypatch):
    fake = install_fake_anthropic(monkeypatch)
    fake.config["error"] = fake.errors.APIStatusError(f"oops {KEY}", status_code=503)
    provider = create("claude", "claude-opus-5-6", KEY)
    with pytest.raises(ProviderError) as caught:
        provider.complete("s", "u", {})
    assert "503" in str(caught.value)
    assert "APIStatusError" in str(caught.value)
    assert KEY not in str(caught.value)
    assert KEY not in formatted(caught.value)


def test_anthropic_check_claude(monkeypatch):
    fake = install_fake_anthropic(monkeypatch)
    provider = create("claude", "claude-opus-5-6", KEY)
    assert provider.check() is None
    endpoint, kwargs = fake.client_class.instances[-1].calls[0]
    assert endpoint == "models.list"
    assert kwargs == {"limit": 1}


def test_anthropic_check_claude_error_is_safe(monkeypatch):
    fake = install_fake_anthropic(monkeypatch)
    fake.config["models_error"] = fake.errors.AuthenticationError(f"bad {KEY}")
    provider = create("claude", "claude-opus-5-6", KEY)
    with pytest.raises(AuthError) as caught:
        provider.check()
    assert KEY not in str(caught.value)
    assert KEY not in formatted(caught.value)


def test_ember_api_check_pings_any_stop_reason(monkeypatch):
    fake = install_fake_anthropic(monkeypatch)
    fake.config["response"] = make_response(stop_reason="max_tokens", text="")
    provider = create("ember-api", "muse-ember-1.1", KEY)
    assert provider.check() is None
    endpoint, kwargs = fake.client_class.instances[-1].calls[0]
    assert endpoint == "messages"
    assert kwargs["max_tokens"] == 16
    assert kwargs["messages"] == [{"role": "user", "content": "ping"}]
    assert kwargs["model"] == "muse-ember-1.1"


def test_anthropic_missing_sdk(monkeypatch):
    monkeypatch.setitem(sys.modules, "anthropic", None)
    provider = create("claude", "claude-opus-5-6", KEY)
    with pytest.raises(ProviderError) as caught:
        provider.complete("s", "u", {})
    assert str(caught.value) == "python-anthropic is not installed"
    assert KEY not in formatted(caught.value)


def test_anthropic_missing_key(monkeypatch):
    install_fake_anthropic(monkeypatch)
    provider = create("claude", "claude-opus-5-6", None)
    with pytest.raises(AuthError):
        provider.check()


# ---------------------------------------------------------------------------
# Gemini


def test_gemini_complete(monkeypatch):
    fake = install_fake_gemini(monkeypatch)
    schema = {"type": "object"}
    provider = create("gemini", "gemini-helium", KEY)
    out = provider.complete("the system", "the user", schema)
    assert out == {"ok": True}
    client = fake.client_class.instances[-1]
    assert client.api_key == KEY
    assert isinstance(client.http_options, fake.http_options_class)
    assert client.http_options.client_args == {"follow_redirects": False}
    endpoint, kwargs = client.calls[0]
    assert endpoint == "interactions.create"
    assert kwargs == {
        "model": "gemini-helium",
        "input": "the user",
        "system_instruction": "the system",
        "response_format": {
            "type": "text",
            "mime_type": "application/json",
            "schema": schema,
        },
        "generation_config": {"max_output_tokens": 16000},
        "store": False,
        "timeout": 300.0,
    }


@pytest.mark.parametrize("status", ["failed", "in_progress", "cancelled", ""])
def test_gemini_non_completed_fails(monkeypatch, status):
    fake = install_fake_gemini(monkeypatch)
    fake.config["response"] = types.SimpleNamespace(
        status=status, output_text='{"ok": true}'
    )
    provider = create("gemini", "gemini-helium", KEY)
    with pytest.raises(ProviderError):
        provider.complete("s", "u", {})


@pytest.mark.parametrize("text", ["not json", "[1]", ""])
def test_gemini_bad_output_fails(monkeypatch, text):
    fake = install_fake_gemini(monkeypatch)
    fake.config["response"] = types.SimpleNamespace(
        status="completed", output_text=text
    )
    provider = create("gemini", "gemini-helium", KEY)
    with pytest.raises(ProviderError):
        provider.complete("s", "u", {})


@pytest.mark.parametrize(
    "kwargs,expected_type,code_text",
    [
        ({"code": 401}, AuthError, "401"),
        ({"code": 403}, AuthError, "403"),
        ({"status_code": 401}, AuthError, "401"),
        ({"code": 400, "details": "API key not valid"}, AuthError, "400"),
        ({"code": 400, "body": "api_key_invalid"}, AuthError, "400"),
        ({"code": 400, "status": "INVALID_ARGUMENT"}, ProviderError, "400"),
        ({"code": 500}, ProviderError, "500"),
        ({"status_code": 429}, ProviderError, "429"),
    ],
)
def test_gemini_error_mapping(monkeypatch, kwargs, expected_type, code_text):
    fake = install_fake_gemini(monkeypatch)
    fake.config["error"] = FakeGeminiError(f"failed with {KEY}", **kwargs)
    provider = create("gemini", "gemini-helium", KEY)
    with pytest.raises(expected_type) as caught:
        provider.complete("s", "u", {})
    assert "FakeGeminiError" in str(caught.value)
    assert code_text in str(caught.value)
    assert KEY not in str(caught.value)
    assert KEY not in formatted(caught.value)
    if expected_type is ProviderError:
        assert not isinstance(caught.value, AuthError)


@pytest.mark.parametrize(
    "attr,value",
    [
        ("message", "Api Key Not Valid"),
        ("details", "reason: API_KEY_INVALID"),
        ("body", "api key NOT valid"),
    ],
)
def test_gemini_invalid_key_400_text_sources(monkeypatch, attr, value):
    fake = install_fake_gemini(monkeypatch)
    error = FakeGeminiError(f"failed with {KEY}", code=400)
    setattr(error, attr, value)
    fake.config["error"] = error
    provider = create("gemini", "gemini-helium", KEY)
    with pytest.raises(AuthError) as caught:
        provider.complete("s", "u", {})
    assert "400" in str(caught.value)
    assert value not in str(caught.value)
    assert KEY not in str(caught.value)
    assert KEY not in formatted(caught.value)


def test_gemini_invalid_key_400_in_str_exc(monkeypatch):
    fake = install_fake_gemini(monkeypatch)
    fake.config["error"] = FakeGeminiError(
        f"API_KEY_INVALID for {KEY}", code=400
    )
    provider = create("gemini", "gemini-helium", KEY)
    with pytest.raises(AuthError) as caught:
        provider.complete("s", "u", {})
    assert "API_KEY_INVALID" not in str(caught.value)
    assert KEY not in str(caught.value)
    assert KEY not in formatted(caught.value)


def test_gemini_error_without_code(monkeypatch):
    fake = install_fake_gemini(monkeypatch)
    fake.config["error"] = FakeGeminiError(f"failed with {KEY}")
    provider = create("gemini", "gemini-helium", KEY)
    with pytest.raises(ProviderError) as caught:
        provider.complete("s", "u", {})
    assert "FakeGeminiError" in str(caught.value)
    assert KEY not in str(caught.value)
    assert KEY not in formatted(caught.value)


def test_gemini_check(monkeypatch):
    fake = install_fake_gemini(monkeypatch)
    fake.config["models"] = [types.SimpleNamespace(name="m")]
    provider = create("gemini", "gemini-helium", KEY)
    assert provider.check() is None
    assert fake.client_class.instances[-1].calls[0][0] == "models.list"


def test_gemini_check_empty_models(monkeypatch):
    fake = install_fake_gemini(monkeypatch)
    fake.config["models"] = []
    provider = create("gemini", "gemini-helium", KEY)
    assert provider.check() is None


def test_gemini_check_error_is_safe(monkeypatch):
    fake = install_fake_gemini(monkeypatch)
    fake.config["models_error"] = FakeGeminiError(f"bad {KEY}", code=403)
    provider = create("gemini", "gemini-helium", KEY)
    with pytest.raises(AuthError) as caught:
        provider.check()
    assert KEY not in str(caught.value)
    assert KEY not in formatted(caught.value)


def test_gemini_missing_sdk(monkeypatch):
    monkeypatch.setitem(sys.modules, "google", None)
    monkeypatch.setitem(sys.modules, "google.genai", None)
    provider = create("gemini", "gemini-helium", KEY)
    with pytest.raises(ProviderError) as caught:
        provider.complete("s", "u", {})
    assert "google-genai" in str(caught.value)
    assert KEY not in formatted(caught.value)


def test_guard_error_is_base_of_provider_error():
    assert issubclass(ProviderError, GuardError)
    assert issubclass(AuthError, ProviderError)


def test_ember_api_label_names_meta():
    assert PROVIDERS["ember-api"].label == "Ember API (Meta)"


def test_provider_protocol_requires_model():
    class WithModel:
        model = "some-model"

        def complete(self, system, user, schema):
            return {}

        def check(self):
            return None

    class WithoutModel:
        def complete(self, system, user, schema):
            return {}

        def check(self):
            return None

    assert isinstance(WithModel(), Provider)
    assert not isinstance(WithoutModel(), Provider)


def test_real_providers_satisfy_provider_protocol():
    from cachy_guard.providers.anthropic_api import AnthropicProvider
    from cachy_guard.providers.gemini import GeminiProvider

    assert isinstance(AnthropicProvider("claude", "claude-opus-5-6", FAKE_KEY), Provider)
    assert isinstance(GeminiProvider("gemini", "gemini-helium", FAKE_KEY), Provider)


def test_anthropic_client_never_follows_redirects(monkeypatch):
    fake = install_fake_anthropic(monkeypatch)
    provider = create("ember-api", "muse-ember-1.1", FAKE_KEY)
    provider.check()
    client = fake.client_class.instances[-1]
    assert client.api_key == FAKE_KEY
    assert isinstance(client.http_client, fake.http_client_class)
    assert client.http_client.follow_redirects is False


def test_gemini_client_never_follows_redirects(monkeypatch):
    fake = install_fake_gemini(monkeypatch)
    provider = create("gemini", "gemini-helium", FAKE_KEY)
    provider.check()
    client = fake.client_class.instances[-1]
    assert client.api_key == FAKE_KEY
    assert isinstance(client.http_options, fake.http_options_class)
    assert client.http_options.client_args == {"follow_redirects": False}


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_anthropic_redirect_status_is_provider_error(monkeypatch, code):
    fake = install_fake_anthropic(monkeypatch)
    fake.config["error"] = fake.errors.APIStatusError(
        f"redirect {FAKE_KEY}", status_code=code
    )
    provider = create("claude", "claude-opus-5-6", FAKE_KEY)
    with pytest.raises(ProviderError) as caught:
        provider.complete("s", "u", {})
    assert not isinstance(caught.value, AuthError)
    assert str(code) in str(caught.value)
    assert FAKE_KEY not in str(caught.value)
    assert FAKE_KEY not in formatted(caught.value)


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_gemini_redirect_status_is_provider_error(monkeypatch, code):
    fake = install_fake_gemini(monkeypatch)
    fake.config["error"] = FakeGeminiError(f"redirect {FAKE_KEY}", code=code)
    provider = create("gemini", "gemini-helium", FAKE_KEY)
    with pytest.raises(ProviderError) as caught:
        provider.complete("s", "u", {})
    assert not isinstance(caught.value, AuthError)
    assert str(code) in str(caught.value)
    assert FAKE_KEY not in str(caught.value)
    assert FAKE_KEY not in formatted(caught.value)


def test_private_provider_is_loaded_from_a_local_file(tmp_path):
    """In a copy of the package, so the result does not depend on this folder's private files."""
    package = tmp_path / "cachy_guard"
    shutil.copytree(Path(providers.__file__).parents[1], package, ignore=shutil.ignore_patterns("local_*", "__pycache__"))
    (package / "providers/local_demo.py").write_text(
        "from . import ProviderInfo\n"
        "INFO = ProviderInfo('demo', 'Demo', False, ('m',), lambda: None, lambda *a: a)\n")
    code = "from cachy_guard import providers as p; print(list(p.PROVIDERS), p.create('demo', 'm'))"
    done = subprocess.run([sys.executable, "-c", code], env={"PYTHONPATH": str(tmp_path)}, capture_output=True, text=True)
    assert done.stdout.strip() == "['demo', 'ember-api', 'gemini', 'claude', 'none'] ('demo', 'm', None)", done.stderr

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass
from importlib import import_module
from importlib.util import find_spec
from pathlib import Path
from typing import Protocol, runtime_checkable

from cachy_guard.models import GuardError

__all__ = [
    "AuthError",
    "NO_AI",
    "PROVIDERS",
    "Provider",
    "ProviderError",
    "ProviderInfo",
    "create",
    "scrub_environment",
]

_SCRUB_PREFIXES = ("ANTHROPIC_", "GEMINI_", "GOOGLE_")
NO_AI = "none"


class ProviderError(GuardError):
    """Provider failure with a message that is safe to show."""


class AuthError(ProviderError):
    """Provider failure caused by a missing or rejected credential."""


@runtime_checkable
class Provider(Protocol):
    model: str

    def complete(self, system: str, user: str, schema: dict) -> dict:
        ...

    def check(self) -> None:
        ...


def _is_scrubbed(name: str) -> bool:
    return name.startswith(_SCRUB_PREFIXES)


def scrub_environment() -> None:
    for name in list(os.environ):
        if _is_scrubbed(name):
            del os.environ[name]


def _anthropic_reason() -> str | None:
    try:
        spec = find_spec("anthropic")
    except (ModuleNotFoundError, ImportError):
        spec = None
    if spec is None:
        return "python-anthropic is not installed"
    return None


def _gemini_reason() -> str | None:
    try:
        spec = find_spec("google.genai")
    except (ModuleNotFoundError, ImportError):
        return "python-google-genai is not installed"
    if spec is None:
        return "python-google-genai is not installed"
    return None


@dataclass(frozen=True)
class ProviderInfo:
    id: str
    label: str
    needs_key: bool
    models: tuple[str, ...]
    available: Callable[[], str | None]
    factory: Callable[[str, str, str | None], Provider] | None = None


PROVIDERS: dict[str, ProviderInfo] = {
    "ember-api": ProviderInfo(
        "ember-api",
        "Ember API (Meta)",
        True,
        ("muse-ember-1.1",),
        _anthropic_reason,
    ),
    "gemini": ProviderInfo(
        "gemini",
        "Google Gemini",
        True,
        (
            "gemini-helium",
            "gemini-4-carbon",
            "gemini-3.8-flash",
            "gemini-3.5-flash-lite",
        ),
        _gemini_reason,
    ),
    "claude": ProviderInfo(
        "claude",
        "Claude (Anthropic)",
        True,
        ("claude-opus-5-6", "claude-sonnet-5-6", "claude-haiku-5-5"),
        _anthropic_reason,
    ),
    NO_AI: ProviderInfo(NO_AI, "No AI - reject what the agent would review", False, ("",), lambda: None),
}


def create(provider_id: str, model: str, key: str | None = None) -> Provider:
    scrub_environment()
    if provider_id not in PROVIDERS or provider_id == NO_AI:
        raise ProviderError(f"unknown provider: {provider_id}")
    if factory := PROVIDERS[provider_id].factory:
        return factory(provider_id, model, key)
    if provider_id in {"claude", "ember-api"}:
        from .anthropic_api import AnthropicProvider

        return AnthropicProvider(provider_id, model, key)
    from .gemini import GeminiProvider

    return GeminiProvider(provider_id, model, key)


def _add_local() -> None:
    """Private providers: local_<name>.py in this folder, ignored by git, with an INFO that has a factory."""
    global PROVIDERS
    found = [import_module(f"{__name__}.{path.stem}").INFO for path in sorted(Path(__file__).parent.glob("local_*.py"))]
    PROVIDERS = {info.id: info for info in found} | PROVIDERS


_add_local()

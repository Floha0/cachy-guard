from __future__ import annotations

import getpass
import sys
import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from cachy_guard.models import GuardError


def _attrs(provider_id: str) -> dict[str, str]:
    return {"application": "cachy-guard", "provider": provider_id}


def _label(provider_id: str) -> str:
    return f"cachy-guard: {provider_id}"


def _unlock(collection: Any) -> bool:
    try:
        try:
            return collection.unlock(timeout=120)
        except TypeError:
            return collection.unlock()
    except Exception as exc:
        name = type(exc).__name__.lower()
        if isinstance(exc, TimeoutError) or "timeout" in name or name == "promptdismissed":
            raise GuardError("the keyring was not unlocked in time") from None
        raise


@contextmanager
def _collection() -> Iterator[Any]:
    try:
        import secretstorage
    except Exception as exc:
        raise GuardError(
            f"secret storage is unavailable: {type(exc).__name__}"
        ) from None
    bus: Any = None
    try:
        bus = secretstorage.dbus_init()
        collection = secretstorage.get_default_collection(bus)
        if collection.is_locked():
            if _unlock(collection):
                raise GuardError("the keyring was not unlocked")
            if collection.is_locked():
                raise GuardError("the keyring was not unlocked")
    except GuardError:
        _close(bus)
        raise
    except Exception as exc:
        _close(bus)
        raise GuardError(
            f"secret storage is unavailable: {type(exc).__name__}"
        ) from None
    try:
        yield collection
    finally:
        _close(bus)


def _close(bus: Any) -> None:
    if bus is None:
        return
    try:
        bus.close()
    except Exception:
        pass


def load(provider_id: str) -> str | None:
    with _collection() as collection:
        try:
            items = list(collection.search_items(_attrs(provider_id)))
            if not items:
                return None
            return items[0].get_secret().decode("utf-8")
        except Exception as exc:
            raise GuardError(
                f"could not read secret: {type(exc).__name__}"
            ) from None


def store(provider_id: str, key: str) -> None:
    with _collection() as collection:
        try:
            collection.create_item(
                _label(provider_id), _attrs(provider_id), key.encode(), replace=True
            )
        except Exception as exc:
            raise GuardError(
                f"could not store secret: {type(exc).__name__}"
            ) from None


def delete(provider_id: str) -> None:
    with _collection() as collection:
        try:
            for item in list(collection.search_items(_attrs(provider_id))):
                item.delete()
        except Exception as exc:
            raise GuardError(
                f"could not delete secret: {type(exc).__name__}"
            ) from None


def prompt(label: str) -> str:
    try:
        tty = sys.stdin is not None and sys.stdin.isatty()
    except Exception:
        tty = False
    if not tty:
        raise GuardError("a terminal is required to read a key")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            raw = getpass.getpass(label)
    except Exception as exc:
        raise GuardError(f"could not read key: {type(exc).__name__}") from None
    if not isinstance(raw, str):
        raise GuardError("could not read key: invalid type")
    key = raw.strip()
    if not key:
        raise GuardError("no key entered")
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in key):
        raise GuardError("API key contains invalid characters")
    return key

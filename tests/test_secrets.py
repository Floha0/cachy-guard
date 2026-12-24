import getpass
import sys
import traceback
import types
import warnings

import pytest

from cachy_guard import secrets
from cachy_guard.models import GuardError

SENTINEL = "SENTINEL-SECRET-KEY-98765"


class UnlockPromptCancelled(Exception):
    pass


class PromptDismissed(Exception):
    pass


class UnlockTimeout(Exception):
    pass


class FakeItem:
    def __init__(self, collection, label, attributes, secret):
        self.collection = collection
        self.label = label
        self.attributes = dict(attributes)
        self._secret = secret

    def get_secret(self):
        return self._secret

    def set_secret(self, secret):
        self._secret = secret

    def delete(self):
        if self in self.collection.items:
            self.collection.items.remove(self)


class FakeCollection:
    def __init__(self, items):
        self.items = items
        self.locked = False
        self.unlock_error = None
        self.unlock_calls = 0
        self.unlock_timeouts = []
        self.unlock_result = False
        self.unlock_stays_locked = False

    def is_locked(self):
        return self.locked

    def unlock(self, timeout=None):
        self.unlock_calls += 1
        self.unlock_timeouts.append(timeout)
        if self.unlock_error is not None:
            raise self.unlock_error
        if not self.unlock_stays_locked:
            self.locked = False
        return self.unlock_result

    def search_items(self, attributes):
        return [
            item
            for item in list(self.items)
            if all(item.attributes.get(k) == v for k, v in attributes.items())
        ]

    def create_item(self, label, attributes, secret, replace=False):
        if replace:
            for item in self.search_items(attributes):
                item.delete()
        item = FakeItem(self, label, attributes, secret)
        self.items.append(item)
        return item


class FakeBus:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


@pytest.fixture
def fake_secret(monkeypatch):
    items = []
    bus = FakeBus()
    collection = FakeCollection(items)

    def dbus_init():
        return bus

    def get_default_collection(bus_arg):
        assert bus_arg is bus
        return collection

    module = types.ModuleType("secretstorage")
    module.dbus_init = dbus_init
    module.get_default_collection = get_default_collection
    monkeypatch.setitem(sys.modules, "secretstorage", module)
    return types.SimpleNamespace(items=items, bus=bus, collection=collection, module=module)


class FakeStdin:
    def __init__(self, tty):
        self._tty = tty

    def isatty(self):
        return self._tty


def formatted(exc):
    return "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))


def test_store_load_roundtrip_and_replace(fake_secret):
    secrets.store("claude", "first-key")
    assert fake_secret.items[0].label == "cachy-guard: claude"
    assert fake_secret.items[0]._secret == b"first-key"
    assert fake_secret.items[0].attributes == {
        "application": "cachy-guard",
        "provider": "claude",
    }
    secrets.store("claude", "second-key")
    assert len(fake_secret.items) == 1
    assert fake_secret.items[0]._secret == b"second-key"
    assert secrets.load("claude") == "second-key"
    assert fake_secret.bus.closed is True


def test_store_failure_keeps_old_key(fake_secret, monkeypatch):
    secrets.store("claude", "first-key")

    def failing_create_item(*args, **kwargs):
        raise RuntimeError(f"create failed {SENTINEL}")

    monkeypatch.setattr(
        fake_secret.collection, "create_item", failing_create_item
    )
    with pytest.raises(GuardError) as caught:
        secrets.store("claude", "second-key")
    assert SENTINEL not in str(caught.value)
    assert SENTINEL not in formatted(caught.value)
    assert secrets.load("claude") == "first-key"


def test_load_missing_returns_none(fake_secret):
    assert secrets.load("gemini") is None


def test_delete(fake_secret):
    secrets.store("claude", "some-key")
    secrets.delete("claude")
    assert fake_secret.items == []
    secrets.delete("claude")


def test_unlock_when_locked(fake_secret):
    fake_secret.collection.locked = True
    secrets.store("claude", "some-key")
    assert fake_secret.collection.unlock_calls == 1
    assert fake_secret.collection.unlock_timeouts == [120]
    assert secrets.load("claude") == "some-key"


def test_unlock_without_timeout_argument_falls_back(fake_secret, monkeypatch):
    # Older SecretStorage (and old fakes) accept no argument at all.
    fake_secret.collection.locked = True
    calls = []

    def unlock_without_argument():
        calls.append(())
        fake_secret.collection.locked = False
        return False

    monkeypatch.setattr(fake_secret.collection, "unlock", unlock_without_argument)
    secrets.store("claude", "some-key")
    assert calls == [()]
    assert secrets.load("claude") == "some-key"


@pytest.mark.parametrize(
    "error",
    [
        TimeoutError(f"timed out after {SENTINEL}"),
        UnlockTimeout(f"timed out after {SENTINEL}"),
        PromptDismissed(f"dismissed {SENTINEL}"),
    ],
)
def test_unlock_timeout_is_safe_guard_error(fake_secret, error):
    fake_secret.collection.locked = True
    fake_secret.collection.unlock_error = error
    with pytest.raises(GuardError) as caught:
        secrets.load("claude")
    assert str(caught.value) == "the keyring was not unlocked in time"
    assert SENTINEL not in str(caught.value)
    assert SENTINEL not in formatted(caught.value)
    assert fake_secret.collection.unlock_timeouts == [120]
    assert fake_secret.bus.closed is True


def test_unlock_dismissed_is_safe_guard_error(fake_secret):
    fake_secret.collection.locked = True
    fake_secret.collection.unlock_error = UnlockPromptCancelled(f"cancelled {SENTINEL}")
    with pytest.raises(GuardError) as caught:
        secrets.load("claude")
    assert SENTINEL not in str(caught.value)
    assert "UnlockPromptCancelled" in str(caught.value)
    assert SENTINEL not in formatted(caught.value)


def test_unlock_returns_true_is_failure(fake_secret):
    fake_secret.collection.locked = True
    fake_secret.collection.unlock_result = True
    with pytest.raises(GuardError) as caught:
        secrets.load("claude")
    assert str(caught.value) == "the keyring was not unlocked"


def test_unlock_still_locked_is_failure(fake_secret):
    fake_secret.collection.locked = True
    fake_secret.collection.unlock_result = False
    fake_secret.collection.unlock_stays_locked = True
    with pytest.raises(GuardError) as caught:
        secrets.load("claude")
    assert str(caught.value) == "the keyring was not unlocked"


def test_secretstorage_error_contains_only_class_name(fake_secret, monkeypatch):
    marker = SENTINEL

    def failing_dbus_init():
        raise RuntimeError(f"dbus failed with {marker}")

    monkeypatch.setattr(fake_secret.module, "dbus_init", failing_dbus_init)
    with pytest.raises(GuardError) as caught:
        secrets.load("claude")
    assert SENTINEL not in str(caught.value)
    assert "RuntimeError" in str(caught.value)
    assert SENTINEL not in formatted(caught.value)


def test_secretstorage_missing(monkeypatch):
    monkeypatch.setitem(sys.modules, "secretstorage", None)
    with pytest.raises(GuardError) as caught:
        secrets.load("claude")
    assert "ModuleNotFoundError" in str(caught.value) or "ImportError" in str(caught.value)


def _fake_prompt(monkeypatch, value, tty=True):
    monkeypatch.setattr(sys, "stdin", FakeStdin(tty))
    monkeypatch.setattr(getpass, "getpass", lambda label: value)


def test_prompt_strips_whitespace(monkeypatch):
    _fake_prompt(monkeypatch, f"  {SENTINEL} \n")
    assert secrets.prompt("API key: ") == SENTINEL


def test_prompt_rejects_non_tty(monkeypatch):
    called = []

    def fake_getpass(label):
        called.append(label)
        return SENTINEL

    monkeypatch.setattr(sys, "stdin", FakeStdin(False))
    monkeypatch.setattr(getpass, "getpass", fake_getpass)
    with pytest.raises(GuardError):
        secrets.prompt("API key: ")
    assert called == []


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   \n\t  ",
        f"{SENTINEL} extra",
        f"{SENTINEL}\tmore",
        "key-é-SENTINELWORD",
        "key-\x7fSENTINELWORD",
        "key-\x01SENTINELWORD",
    ],
)
def test_prompt_rejects_invalid_keys(monkeypatch, value):
    _fake_prompt(monkeypatch, value)
    with pytest.raises(GuardError) as caught:
        secrets.prompt("API key: ")
    assert not value.strip() or value.strip() not in str(caught.value)
    assert "SENTINEL" not in str(caught.value)
    assert "SENTINEL" not in formatted(caught.value)


def test_prompt_getpass_warning_becomes_error(monkeypatch):
    def fake_getpass(label):
        warnings.warn(f"echoing {SENTINEL}", getpass.GetPassWarning)
        return SENTINEL

    monkeypatch.setattr(sys, "stdin", FakeStdin(True))
    monkeypatch.setattr(getpass, "getpass", fake_getpass)
    with pytest.raises(GuardError) as caught:
        secrets.prompt("API key: ")
    assert SENTINEL not in str(caught.value)
    assert "GetPassWarning" in str(caught.value)
    assert SENTINEL not in formatted(caught.value)


def test_prompt_getpass_exception_is_safe(monkeypatch):
    def fake_getpass(label):
        raise RuntimeError(f"boom {SENTINEL}")

    monkeypatch.setattr(sys, "stdin", FakeStdin(True))
    monkeypatch.setattr(getpass, "getpass", fake_getpass)
    with pytest.raises(GuardError) as caught:
        secrets.prompt("API key: ")
    assert SENTINEL not in str(caught.value)
    assert "RuntimeError" in str(caught.value)
    assert SENTINEL not in formatted(caught.value)

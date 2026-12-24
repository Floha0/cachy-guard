import subprocess

import pytest

from cachy_guard import flatpak
from cachy_guard.models import GuardError


def _fake(monkeypatch, outputs, calls):
    def fake_run(args, **kwargs):
        calls.append((list(args), kwargs))
        key = tuple(args)
        out = outputs[key]
        if isinstance(out, BaseException):
            raise out
        return subprocess.CompletedProcess(args, out[0], stdout=out[1], stderr="")

    monkeypatch.setattr(flatpak.subprocess, "run", fake_run)


REMOTE = ("/usr/bin/flatpak", "remote-ls", "--updates", "--columns=application,branch,version")
LIST = ("/usr/bin/flatpak", "list", "--columns=application,branch,version")
ACTIVE = ("/usr/bin/flatpak", "list", "--columns=application,branch,active")


def test_available(monkeypatch, tmp_path):
    binary = tmp_path / "flatpak"
    binary.write_text("#!/bin/sh\n")
    binary.chmod(0o755)
    monkeypatch.setattr(flatpak, "FLATPAK", str(binary))
    assert flatpak.available() is True
    binary.chmod(0o644)
    assert flatpak.available() is False
    monkeypatch.setattr(flatpak, "FLATPAK", str(tmp_path / "missing"))
    assert flatpak.available() is False


def test_pending_joins_and_names(monkeypatch):
    calls = []
    _fake(
        monkeypatch,
        {
            REMOTE: (0, "org.example.App\tstable\t2.0\norg.example.Lib\tstable\t\norg.example.Lib\tbeta\t3.0\norg.new.App\tstable\t1.0\n"),
            LIST: (0, "org.example.App\tstable\t1.0\norg.example.Lib\tstable\t0.9\norg.example.Lib\tbeta\t2.9\n"),
        },
        calls,
    )
    changes = flatpak.pending()
    assert [(c.name, c.old, c.new) for c in changes] == [
        ("org.example.App", "1.0", "2.0"),
        ("org.example.Lib//stable", "0.9", "-"),
        ("org.example.Lib//beta", "2.9", "3.0"),
        ("org.new.App", "-", "1.0"),
    ]
    assert calls[0][0] == list(REMOTE)
    assert calls[1][0] == list(LIST)
    for _args, kwargs in calls:
        assert kwargs["env"]["LC_ALL"] == "C"
        assert kwargs["timeout"] == 120
        assert kwargs["check"] is False


def test_installed_and_commits(monkeypatch):
    calls = []
    _fake(
        monkeypatch,
        {
            LIST: (0, "org.example.Lib\tstable\t0.9\norg.example.Lib\tbeta\t2.9\norg.example.App\tstable\t\n"),
            ACTIVE: (0, "org.example.Lib\tstable\tcommit-a\norg.example.Lib\tbeta\tcommit-b\norg.example.App\tstable\tcommit-c\n"),
        },
        calls,
    )
    assert flatpak.installed() == {
        "org.example.Lib//stable": "0.9",
        "org.example.Lib//beta": "2.9",
        "org.example.App": "-",
    }
    assert flatpak.commits() == {
        "org.example.Lib//stable": "commit-a",
        "org.example.Lib//beta": "commit-b",
        "org.example.App": "commit-c",
    }
    assert calls[0][0] == list(LIST)
    assert calls[1][0] == list(ACTIVE)


@pytest.mark.parametrize("out", [(1, ""), subprocess.TimeoutExpired("flatpak", 120), OSError("missing")])
def test_pending_errors(monkeypatch, out):
    calls = []
    _fake(monkeypatch, {REMOTE: out}, calls)
    with pytest.raises(GuardError):
        flatpak.pending()


def test_update(monkeypatch):
    calls = []
    _fake(monkeypatch, {("/usr/bin/flatpak", "update", "-y", "--noninteractive"): (0, "")}, calls)
    flatpak.update(True)
    assert calls[0][0] == ["/usr/bin/flatpak", "update", "-y", "--noninteractive"]
    assert calls[0][1].get("stdout") is None and calls[0][1].get("stderr") is None
    assert calls[0][1]["env"]["LC_ALL"] == "C"

    calls.clear()
    _fake(monkeypatch, {("/usr/bin/flatpak", "update"): (0, "")}, calls)
    flatpak.update(False)
    assert calls[0][0] == ["/usr/bin/flatpak", "update"]


@pytest.mark.parametrize("out", [(3, ""), OSError("missing")])
def test_update_errors(monkeypatch, out):
    key = ("/usr/bin/flatpak", "update", "-y", "--noninteractive")
    _fake(monkeypatch, {key: out}, [])
    with pytest.raises(GuardError):
        flatpak.update(True)

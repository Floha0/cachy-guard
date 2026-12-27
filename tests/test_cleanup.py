"""Build tools are removed again, and only those; the reminder to restart."""

import subprocess
import types

import pytest

from cachy_guard import cleanup, cli, privileged, report, state
from cachy_guard.models import GuardError, RunRecord

DEP = "Installed as a dependency for another package"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    for v in ("HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME"):
        monkeypatch.setenv(v, str(tmp_path))


@pytest.fixture
def pacman(monkeypatch):
    def use(packages):
        def run(argv, **kw):
            out = "\n\n".join(
                f"Name            : {n}\nDescription     : Required By : x\nRequired By     : {by or 'None'}\n"
                f"Optional For    : {opt or 'None'}\nInstall Reason  : {why}"
                for n, (by, opt, why) in packages.items() if n in argv)
            return subprocess.CompletedProcess(argv, 0, out + "\n\n", "")
        monkeypatch.setattr(cleanup.subprocess, "run", run)
    return use


def test_only_unused_dependencies_are_removable(pacman):
    pacman({"build": ("", "", DEP), "tool": ("build", "", DEP), "lib": ("tool  mine", "", DEP), "deep": ("lib", "", DEP),
            "wanted": ("", "editor", DEP), "own": ("", "", "Explicitly installed")})
    assert cleanup.removable(["build", "tool", "lib", "deep", "wanted", "own", "gone"]) == ["build", "tool"]
    assert cleanup.removable([]) == []


def test_unreadable_answer_removes_nothing(monkeypatch):
    monkeypatch.setattr(cleanup.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess([], 1, "Name : x\n", ""))
    assert cleanup.removable(["x"]) == []


def test_root_list_allows_only_what_was_installed_for_a_build():
    state.add_build_tools(["tool"])
    assert privileged._allowed(["pacman", "-Rn", "--noconfirm", "--", "tool"])
    for argv in (["pacman", "-Rn", "--", "glibc"], ["pacman", "-Rn", "--", "tool", "glibc"], ["pacman", "-Rn", "--"],
                 ["pacman", "-Rns", "--", "tool"], ["pacman", "-Rn", "--cascade", "--", "tool"], ["pacman", "-R", "--", "tool"]):
        assert not privileged._allowed(argv), argv


@pytest.fixture
def tidy(monkeypatch):
    calls = []
    monkeypatch.setattr(cli.cleanup, "removable", lambda names: sorted(set(names) - {"used"}))
    monkeypatch.setattr(privileged, "run", lambda argv, capture=False: calls.append(argv) or types.SimpleNamespace(returncode=0))
    state.add_build_tools(["tool", "used"])
    return calls


def test_auto_removes_without_a_question(tidy, monkeypatch):
    monkeypatch.setattr(cli.ui, "confirm", lambda *a: pytest.fail("asked"))
    record = RunRecord(1, "auto", "m")
    cli.tidy_up(True, record)
    assert tidy == [["pacman", "-Rn", "--noconfirm", "--", "tool"]] and record.removed == ["tool"]
    assert state.build_tools() == set() and "Build tools removed again: tool" in report.render(record)


@pytest.mark.parametrize("answer", [True, False])
def test_manual_asks_once(tidy, monkeypatch, answer):
    monkeypatch.setattr(cli.ui, "confirm", lambda *a: answer)
    cli.tidy_up(False, RunRecord(1, "manual", "m"))
    assert bool(tidy) is answer and state.build_tools() == set()


def test_failure_is_a_note_and_is_tried_again_next_time(tidy, monkeypatch):
    monkeypatch.setattr(privileged, "run", lambda argv, capture=False: types.SimpleNamespace(returncode=1))
    record = RunRecord(1, "auto", "m")
    cli.tidy_up(True, record)
    assert "could not be removed" in record.notes[0] and not record.removed and state.build_tools() == {"tool"}


def test_new_packages_are_written_down_even_after_ctrl_c(monkeypatch):
    from test_cli import PKG, SNAP
    from cachy_guard.models import AurResult, Status
    seen = iter([{"old": "1"}, {"old": "1", "tool": "1"}])
    monkeypatch.setattr(cli, "installed_versions", lambda: next(seen))
    monkeypatch.setattr(cli.build, "check_srcinfo", lambda *a: None)
    monkeypatch.setattr(cli.aur, "parse_srcinfo", lambda text: None)
    monkeypatch.setattr(cli.build, "missing_dependencies", lambda info: (["tool"], []))

    def stop(*a, **k):
        raise KeyboardInterrupt
    monkeypatch.setattr(cli.build, "install_dependencies", stop)
    snap = cli.replace(SNAP, files={".SRCINFO": ""})
    with pytest.raises(KeyboardInterrupt):
        cli.build_and_install(AurResult(PKG, snap, Status.PENDING), True)
    assert state.build_tools() == {"tool"}


def test_damaged_list_stops_the_cleanup_only(tmp_path):
    state.add_build_tools(["x"])
    next(tmp_path.rglob("build-tools.json")).write_text('{"names": "x"}')
    record = RunRecord(1, "auto", "m")
    cli.tidy_up(True, record)
    assert record.notes and not record.removed
    with pytest.raises(GuardError):
        privileged.command(["pacman", "-Rn", "--", "x"])


def test_restart_reasons(tmp_path, monkeypatch):
    monkeypatch.setattr(cleanup, "MODULES", tmp_path / "m")
    monkeypatch.setattr(cleanup.os, "uname", lambda: types.SimpleNamespace(release="7.4.0-3"))
    assert cleanup.restart_reason(["firefox"]) == ""     # no kernel folder at all, such as in a container
    (tmp_path / "m" / "7.4.0-6").mkdir(parents=True)
    (tmp_path / "m" / "7.4.0-6" / "pkgbase").write_text("linux")
    assert "kernel was replaced" in cleanup.restart_reason([])
    monkeypatch.setattr(cleanup.os, "uname", lambda: types.SimpleNamespace(release="7.4.0-6"))
    assert cleanup.restart_reason(["firefox", "linux-other", "systemd-ui"]) == ""
    assert "glibc, nvidia-utils, systemd" in cleanup.restart_reason(["systemd", "glibc", "nvidia-utils", "zoom"])
    assert "**Restart the computer:** x" in report.render(RunRecord(1, "auto", "m", restart="x"))

"""The order of an update run and what reaches the report."""

import contextlib
from dataclasses import replace

import pytest

from cachy_guard import cli, state
from cachy_guard.models import AurPackage, AurResult, Finding, GuardError, NewsItem, RunRecord, Severity, Snapshot, Status, VersionChange

PKG = AurPackage("demo", ("demo",), "1-1", "2-1", "alice")
SNAP = Snapshot("demo", "b" * 40, {"PKGBUILD": "", ".SRCINFO": "pkgbase = demo\n"})


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    for v in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(v, str(tmp_path / v))
    log, reports = [], []
    w = type("W", (), {})()
    w.log, w.reports, w.status = log, reports, Status.PENDING
    w.settings = state.Settings("claude", "m", (), str(tmp_path / "reports"))
    monkeypatch.setattr(cli.menu, "connect", lambda *a, **k: object())
    monkeypatch.setattr(cli, "repo_updates", lambda: [VersionChange("linux", "1", "2")])
    monkeypatch.setattr(cli.aur, "pending_updates", lambda ignore, left_out=None: [PKG])
    monkeypatch.setattr(cli.flatpak, "available", lambda: False)
    monkeypatch.setattr(cli.boot, "sync", lambda: log.append("boot") or "copied")
    monkeypatch.setattr(cli.backup, "available", lambda: None)
    monkeypatch.setattr(cli.backup, "busy", lambda: False)
    monkeypatch.setattr(cli.backup, "difference", lambda: log.append("compare") or cli.backup.Difference("s", "/etc/x"))
    monkeypatch.setattr(cli.backup, "create", lambda: log.append("snapshot") or "new")
    monkeypatch.setattr(cli, "installed_versions", lambda: {"linux": "2"})
    monkeypatch.setattr(cli.privileged, "run", lambda argv, capture=False: log.append(argv[0]) or type("R", (), {"returncode": 0})())
    monkeypatch.setattr(cli.privileged, "authorised", contextlib.nullcontext)
    monkeypatch.setattr(cli.feeds, "malware_lists", lambda: ({"js-digest"}, {"bad"}))
    monkeypatch.setattr(cli.feeds, "arch_news", lambda since: [])
    monkeypatch.setattr(cli.pipeline, "evaluate", lambda p, ctx, installed=False: AurResult(p, SNAP, w.status, "why", route="direct"))

    def install(result, auto):
        log.append("build")
        result.status = Status.UPDATED
    monkeypatch.setattr(cli, "build_and_install", install)
    render = cli.report.render
    monkeypatch.setattr(cli.report, "render", lambda record: reports.append(record) or render(record))
    monkeypatch.setattr(cli.ui, "confirm", lambda *a: pytest.fail("auto mode must not ask"))
    monkeypatch.setattr(cli.ui, "ask", lambda *a: pytest.fail("auto mode must not ask"))
    return w


def test_auto_run_order_and_report(world, tmp_path):
    assert cli.update(world.settings, True, False) == 0
    assert world.log == ["boot", "compare", "snapshot", "pacman", "build"]
    assert state.Approvals().get("demo").commit == "b" * 40
    text = next((tmp_path / "reports").glob("*.md")).read_text()
    assert "linux" in text and "demo" in text


@pytest.mark.parametrize("status", [s for s in Status if s not in (Status.PENDING, Status.UPDATED)])
def test_auto_installs_only_what_passed(world, status):
    world.status = status
    assert cli.update(world.settings, True, True) == 3
    assert "build" not in world.log and state.Approvals().get("demo") is None
    assert world.reports[0].aur[0].status is status


@pytest.mark.parametrize("status, asked", [
    (Status.PENDING, True), (Status.AGENT, True), (Status.NO_AGENT, True), (Status.BUILT_PACKAGE, True),
    (Status.BLACKLIST, False), (Status.CHECK_FAILED, False), (Status.NEW_DEPENDENCY, False)])
def test_manual_questions(monkeypatch, status, asked):
    seen = []
    monkeypatch.setattr(cli.ui, "ask", lambda q: seen.append(q) or "")
    assert cli.wants_install(AurResult(PKG, SNAP, status), False) is (status is Status.PENDING)   # default answer
    assert bool(seen) is asked
    monkeypatch.setattr(cli.ui, "ask", lambda q: "y")
    assert cli.wants_install(AurResult(PKG, SNAP, status), False) is asked


@pytest.mark.parametrize("step", ["boot", "timeshift"])
def test_auto_stops_before_any_update_without_backup(world, monkeypatch, step):
    def fail():
        raise GuardError("no")
    monkeypatch.setattr(*((cli.boot, "sync", fail) if step == "boot" else (cli.backup, "create", fail)))
    with pytest.raises(GuardError):
        cli.update(world.settings, True, False)
    assert "pacman" not in world.log and "build" not in world.log


def test_failed_pacman_stops_the_aur_part(world, monkeypatch):
    monkeypatch.setattr(cli.privileged, "run", lambda argv, capture=False: type("R", (), {"returncode": 1})())
    monkeypatch.setattr(cli, "installed_versions", lambda: {"linux": "1"})
    assert cli.update(world.settings, True, True) == 3
    record = world.reports[0]
    assert "build" not in world.log and record.pacman_skipped and record.aur[0].status is not Status.UPDATED


def test_report_is_written_after_a_crash(world, monkeypatch):
    monkeypatch.setattr(cli, "update_aur", lambda *a: (_ for _ in ()).throw(KeyboardInterrupt()))
    assert cli.update(world.settings, True, True) == 3
    assert world.reports[0].aur[0].package is PKG and world.reports[0].notes


def test_critical_content_in_the_built_package_cannot_be_accepted(world, monkeypatch, tmp_path):
    (tmp_path / "x").write_bytes(b"")
    monkeypatch.setattr(cli.build, "build", lambda *a, **k: [tmp_path / "x"])
    monkeypatch.setattr(cli.build, "select_installed", lambda paths, p: paths)
    monkeypatch.setattr(cli.build, "install", lambda *a, **k: world.log.append("install"))
    monkeypatch.setattr(cli.build, "read_pkginfo", lambda path: {"pkgver": ["2-1"]})
    monkeypatch.setattr(cli.ui, "ask", lambda q: "y")
    monkeypatch.setattr(cli, "installed_versions", lambda: {"demo": PKG.installed_version})
    for severity, installed in ((Severity.CRITICAL, False), (Severity.HIGH, True)):
        monkeypatch.setattr(cli.build, "inspect", lambda *a: [Finding("r", severity, "t", "f", 1, "x")])
        cli._attempt(AurResult(PKG, SNAP, Status.PENDING), False, True)
        assert ("install" in world.log) is installed
    world.log.clear()
    cli._attempt(AurResult(PKG, SNAP, Status.PENDING), True, True)     # auto never accepts it
    assert world.log == []


def test_failed_feed_is_mentioned(world, monkeypatch):
    def down(*a):
        raise GuardError("offline")
    monkeypatch.setattr(cli.feeds, "malware_lists", down)
    monkeypatch.setattr(cli.feeds, "arch_news", down)
    record = RunRecord(1, "auto", "m")
    cli.read_news(record)
    with pytest.raises(GuardError, match="never downloaded"):
        cli.make_context(world.settings, object(), record, True)
    saved = cli.lists.Blacklist.load()
    saved.merge("aur-malware-check", "package", {"bad"})
    saved.save()
    ctx = cli.make_context(world.settings, object(), record, True)
    assert len(record.notes) == 2 and ctx.blacklist.entries()


def test_baseline_needs_an_agent(world, monkeypatch):
    monkeypatch.undo()
    assert cli.menu.connect("none", "") is None
    with pytest.raises(GuardError, match="needs an AI service"):
        cli.baseline(state.Settings("none", ""))


def test_open_timeshift_window(world, monkeypatch):
    monkeypatch.setattr(cli.backup, "busy", lambda: True)
    with pytest.raises(GuardError):
        cli.update(world.settings, True, False)
    assert world.log == []                       # auto stops before anything, /boot included
    states = [True, True, False]
    monkeypatch.setattr(cli.backup, "busy", lambda: states.pop(0))
    monkeypatch.setattr(cli.ui, "confirm", lambda q, default: True)
    record = RunRecord(1, "manual", "m")
    cli.back_up(False, record)
    assert world.log == ["boot", "compare", "snapshot"] and record.backup == "created: new"
    world.log.clear()
    monkeypatch.setattr(cli.backup, "busy", lambda: True)
    monkeypatch.setattr(cli.ui, "confirm", lambda q, default: "without" in q)
    record = RunRecord(1, "manual", "m")
    cli.back_up(False, record)
    assert world.log == ["boot"] and "already running" in record.backup


# --- trouble during a run -------------------------------------------------------------------------

def test_ai_or_aur_outage_does_not_stop_the_rest(world, monkeypatch):
    def down(*a, **k):
        raise GuardError("down")
    seen = []
    monkeypatch.setattr(cli.menu, "connect", lambda *a, ask: seen.append(ask) or down())
    assert cli.update(world.settings, True, True) == 3
    assert seen == [False] and world.log == ["pacman", "build"] and "AI service" in world.reports[0].notes[0]
    monkeypatch.setattr(cli.aur, "pending_updates", down)
    assert cli.update(world.settings, True, True) == 3
    assert world.log == ["pacman", "build", "pacman"] and "AUR" in world.reports[1].notes[1]


def test_interrupted_pacman_is_reported_truthfully(world, monkeypatch):
    rows = [VersionChange("linux", "1", "2"), VersionChange("mesa", "1", "2")]
    monkeypatch.setattr(cli, "repo_updates", lambda: rows)
    monkeypatch.setattr(cli, "installed_versions", lambda: {"linux": "2", "mesa": "1"})
    monkeypatch.setattr(cli.flatpak, "available", lambda: True)
    monkeypatch.setattr(cli.flatpak, "pending", lambda: [VersionChange("app", "1", "2")])

    def stop(argv, capture=False):
        raise KeyboardInterrupt
    monkeypatch.setattr(cli.privileged, "run", stop)
    assert cli.update(world.settings, True, True) == 3
    record = world.reports[0]
    assert [r.name for r in record.pacman_updated] == ["linux"] and [r.name for r in record.pacman_skipped] == ["mesa"]
    assert record.flatpak_skipped[0].reason == "not reached" and record.notes == ["interrupted by you"]


@pytest.mark.parametrize("error, note", [(OSError(28, "x"), "OSError"), (EOFError(), "interrupted")])
def test_unexpected_end_is_explained(world, monkeypatch, error, note):
    def fail(*a):
        raise error
    monkeypatch.setattr(cli, "update_aur", fail)
    assert cli.update(world.settings, True, True) == 3
    assert note in world.reports[0].notes[0]


def test_full_disk_fails_one_package_only(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))

    def full(*a):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(cli.build, "check_srcinfo", full)
    result = AurResult(PKG, SNAP, Status.PENDING)
    cli.build_and_install(result, True)
    assert result.status is Status.BUILD_FAILED and "No space left" in result.detail


def test_srcinfo_is_checked_before_dependencies_are_installed(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))

    def wrong(*a):
        raise GuardError(".SRCINFO does not match PKGBUILD")
    monkeypatch.setattr(cli.build, "check_srcinfo", wrong)
    monkeypatch.setattr(cli.build, "missing_dependencies", lambda info: pytest.fail("too early"))
    monkeypatch.setattr(cli.build, "install_dependencies", lambda *a, **k: pytest.fail("too early"))
    result = AurResult(PKG, SNAP, Status.PENDING)
    cli.build_and_install(result, True)
    assert result.status is Status.BUILD_FAILED


def test_news_is_marked_as_seen_only_after_it_was_read(world, monkeypatch):
    asked = []
    item = NewsItem("t", "", 500, "x")
    monkeypatch.setattr(cli.aur, "pending_updates", lambda ignore, left_out=None: [])     # pacman only
    monkeypatch.setattr(cli.feeds, "arch_news", lambda since: asked.append(since) or [item])
    cli.update(world.settings, True, True)
    assert state.news_seen() == 500 and world.reports[0].news == [item]

    def down(since):
        raise GuardError("offline")
    monkeypatch.setattr(cli.feeds, "arch_news", down)
    cli.update(world.settings, True, True)
    assert state.news_seen() == 500


def test_dependent_package_gets_a_second_chance(world, monkeypatch):
    first, second = AurPackage("a", ("a",), "1-1", "2-1"), AurPackage("b", ("b",), "1-1", "2-1")
    monkeypatch.setattr(cli.aur, "pending_updates", lambda ignore, left_out=None: [first, second])
    done = []

    def install(result, auto):
        name = result.package.pkgbase
        result.status = Status.UPDATED if name == "b" or "b" in done else Status.NEW_DEPENDENCY
        done.append(name)
    monkeypatch.setattr(cli, "build_and_install", install)
    assert cli.update(world.settings, True, True) == 0 and done == ["a", "b", "a"]


def test_users_decision_against_the_check_is_recorded(monkeypatch):
    monkeypatch.setattr(cli.ui, "ask", lambda q: "y")
    result = AurResult(PKG, SNAP, Status.AGENT)
    assert cli.wants_install(result, False) and result.overrides == [Status.AGENT]
    result = AurResult(PKG, SNAP, Status.PENDING)
    assert cli.wants_install(result, False) and result.overrides == []


def test_auto_mode_never_asks_for_a_key(monkeypatch):
    monkeypatch.setattr(cli.menu.secrets, "prompt", lambda label: pytest.fail("asked"))
    monkeypatch.setattr(cli.menu.secrets, "load", lambda provider: None)
    info = cli.menu.providers.PROVIDERS["claude"]
    monkeypatch.setitem(cli.menu.providers.PROVIDERS, "claude", cli.replace(info, available=lambda: None))
    with pytest.raises(GuardError, match="no valid API key"):
        cli.menu.connect("claude", info.models[0], ask=False)


def test_errors_while_cleaning_up_do_not_hide_the_interruption(world, monkeypatch):
    def stop(argv, capture=False):
        raise KeyboardInterrupt

    def broken():
        raise GuardError("pacman -Q failed")
    monkeypatch.setattr(cli.privileged, "run", stop)
    monkeypatch.setattr(cli, "installed_versions", broken)
    assert cli.update(world.settings, True, True) == 3
    record = world.reports[0]
    assert "interrupted by you" in record.notes and record.pacman_skipped[0].reason == "not reached"


def test_unsaved_approval_does_not_stop_the_run(world, monkeypatch):
    def full(*a):
        raise OSError(28, "x")
    monkeypatch.setattr(cli.state.Approvals, "record", full)
    assert cli.update(world.settings, True, True) == 0 and world.reports[0].aur[0].status is Status.UPDATED


def test_unsaved_report_is_not_a_success(world, monkeypatch):
    def full(*a):
        raise GuardError("cannot write report")
    monkeypatch.setattr(cli.report, "save", full)
    assert cli.update(world.settings, True, True) == 3


def test_chain_of_dependencies(world, monkeypatch):
    packages = [AurPackage(n, (n,), "1-1", "2-1") for n in "abc"]
    monkeypatch.setattr(cli.aur, "pending_updates", lambda ignore, left_out=None: packages)
    installed = []

    def install(result, auto):
        name = result.package.pkgbase
        ready = name == "c" or chr(ord(name) + 1) in installed
        result.status = Status.UPDATED if ready else Status.NEW_DEPENDENCY
        installed.extend([name] if ready else [])
    monkeypatch.setattr(cli, "build_and_install", install)
    assert cli.update(world.settings, True, True) == 0 and installed == ["c", "b", "a"]


def test_auto_without_a_chosen_service_does_not_open_a_menu(monkeypatch, tmp_path):
    for v in ("HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME"):
        monkeypatch.setenv(v, str(tmp_path))
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(cli.menu, "choose_provider", lambda s: pytest.fail("menu"))
    monkeypatch.setattr(cli, "update", lambda settings, auto, no_backup: 7)
    assert cli.main(["--auto"]) == 7
    with pytest.raises(GuardError, match="no AI service"):
        cli.menu.connect("", "", ask=False)


def test_without_any_malware_list_only_aur_updates_are_left_out(world, monkeypatch):
    def down(*a):
        raise GuardError("offline")
    monkeypatch.setattr(cli.feeds, "malware_lists", down)
    assert cli.update(world.settings, True, True) == 3
    assert "build" not in world.log and "pacman" in world.log
    assert "never downloaded" in world.reports[0].aur[0].detail


@pytest.mark.parametrize("now, status", [("2-1", Status.UPDATED), ("1-1", Status.CHECK_FAILED)])
def test_ctrl_c_during_the_last_step_does_not_lose_what_was_installed(world, monkeypatch, now, status):
    def install(result, auto):
        result.built_version = "2-1"
        raise KeyboardInterrupt
    monkeypatch.setattr(cli, "build_and_install", install)
    monkeypatch.setattr(cli, "installed_versions", lambda: {"linux": "2", "demo": now})
    assert cli.update(world.settings, True, True) == 3
    assert world.reports[0].aur[0].status is status
    assert bool(state.Approvals().get("demo")) is (status is Status.UPDATED)


@pytest.mark.parametrize("now", [{}, {"demo": "9-9"}])
def test_package_removed_or_changed_during_the_run_is_not_installed(world, monkeypatch, tmp_path, now):
    (tmp_path / "x").write_bytes(b"")
    monkeypatch.setattr(cli.build, "build", lambda *a, **k: [tmp_path / "x"])
    monkeypatch.setattr(cli.build, "select_installed", lambda paths, p: paths)
    monkeypatch.setattr(cli.build, "inspect", lambda *a: [])
    monkeypatch.setattr(cli.build, "install", lambda *a, **k: pytest.fail("installed"))
    monkeypatch.setattr(cli, "installed_versions", lambda: now)
    with pytest.raises(GuardError, match="meantime"):
        cli._attempt(AurResult(PKG, SNAP, Status.PENDING), True, True)


def test_first_check_shows_the_complete_files():
    snap = replace(SNAP, files={"PKGBUILD": "everything"}, diff="only the version", base_approved=False)
    assert "everything" in cli.details(AurResult(PKG, snap))
    assert cli.details(AurResult(PKG, replace(snap, base_approved=True))) == "only the version"


def test_packages_on_an_ignore_list_are_named(world, monkeypatch, capsys):
    monkeypatch.setattr(cli.aur, "pending_updates", lambda ignore, left_out: left_out.append("zoom") or [PKG])
    assert cli.update(world.settings, True, True) == 0
    assert "- Left out by an ignore list: zoom" in cli.report.render(world.reports[0])

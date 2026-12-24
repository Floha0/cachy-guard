"""The order of an update run and what reaches the report."""

import pytest

from cachy_guard import cli, state
from cachy_guard.models import AurPackage, AurResult, Finding, GuardError, RunRecord, Severity, Snapshot, Status, VersionChange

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
    monkeypatch.setattr(cli.aur, "pending_updates", lambda ignore: [PKG])
    monkeypatch.setattr(cli.flatpak, "available", lambda: False)
    monkeypatch.setattr(cli.boot, "sync", lambda: log.append("boot") or "copied")
    monkeypatch.setattr(cli.backup, "available", lambda: None)
    monkeypatch.setattr(cli.backup, "busy", lambda: False)
    monkeypatch.setattr(cli.backup, "difference", lambda: log.append("compare") or cli.backup.Difference("s", "/etc/x"))
    monkeypatch.setattr(cli.backup, "create", lambda: log.append("snapshot") or "new")
    monkeypatch.setattr(cli, "installed_versions", lambda: {"linux": "2"})
    monkeypatch.setattr(cli.privileged, "run", lambda argv, capture=False: log.append(argv[0]) or type("R", (), {"returncode": 0})())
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
    assert state.Approvals().get("demo").commit == "b" * 40 and state.last_run() > 0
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
    monkeypatch.setattr(cli.build, "build", lambda *a, **k: [tmp_path / "x"])
    monkeypatch.setattr(cli.build, "select_installed", lambda paths, p: paths)
    monkeypatch.setattr(cli.build, "install", lambda *a, **k: world.log.append("install"))
    monkeypatch.setattr(cli.ui, "ask", lambda q: "y")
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

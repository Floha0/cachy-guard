"""Command line entry: options, lock, and the update run itself. The menus are in menu.py."""

from __future__ import annotations

import argparse
import fcntl
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from rich.text import Text

from . import (
    __version__, aur, backup, boot, build, cleanup, feeds, flatpak, lists, menu, pipeline, privileged,
    providers, report, state, ui,
)
from .models import AurPackage, AurResult, GuardError, RunRecord, Severity, Status, VersionChange

MAX_PARALLEL = 4
NEWS_WINDOW = 30 * 24 * 3600
_abandoned = False   # checks are still running in the background after Ctrl+C


# --- what is available --------------------------------------------------------------------------

def repo_updates() -> list[VersionChange]:
    """checkupdates uses its own copy of the database, so nothing is changed here."""
    if not shutil.which("checkupdates"):
        raise GuardError("pacman-contrib is required")
    done = subprocess.run(["checkupdates", "--nocolor"], capture_output=True, text=True, check=False)
    if done.returncode not in (0, 2):
        raise GuardError("could not check repository updates")
    rows = [re.fullmatch(r"(\S+) (\S+) -> (\S+)", line.strip()) for line in done.stdout.splitlines()]
    return [VersionChange(*m.groups()) for m in rows if m]


def installed_versions() -> dict[str, str]:
    done = subprocess.run(["/usr/bin/pacman", "-Q"], capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise GuardError("pacman -Q failed")
    return dict(line.split(" ", 1) for line in done.stdout.splitlines() if " " in line)


def show_available(title: str, rows: list[VersionChange]) -> None:
    if rows:
        ui.say(f"{title} ({len(rows)}):", "bold")
        ui.say("\n".join(f"  {r.name}  {r.old} -> {r.new}" for r in rows))


# --- backup -------------------------------------------------------------------------------------

def back_up(auto: bool, record: RunRecord) -> None:
    """First the copy of /boot, then the Timeshift snapshot, which thereby contains it."""
    def failed(what: str, why: str) -> str:
        ui.error(f"{what}: {why}")
        if auto or not ui.confirm("Continue without it?", False):
            raise GuardError("stopped, nothing was updated (--no-backup skips this step)")
        return f"{what}: {why}"

    while not backup.available() and backup.busy():
        ui.say("Timeshift is open or making a backup, and it runs only once at a time.", "yellow")
        if auto or not ui.confirm("Close it, or wait until it is done. Try again?", True):
            record.backup = failed("No backup", "Timeshift is already running")
            break

    ui.step("Checking /boot")
    try:
        record.boot = boot.sync()
        if record.boot:
            ui.say(record.boot)
    except GuardError as exc:
        record.boot = failed("No /boot copy", str(exc))

    if record.backup:   # the user goes on without it
        return
    ui.step("Comparing the system with the last Timeshift backup")
    problem = "No backup"
    if reason := backup.available():
        record.backup = failed(problem, reason)
        return
    try:
        found = backup.difference()
        if not found.backup_needed:
            record.backup = f"no difference since {found.latest}"
            ui.say(record.backup, "green")
            return
        if found.latest is None:
            ui.say("There is no backup yet.")
        elif found.first:
            ui.say(f"Changed since {found.latest}: {found.first}")
        else:
            ui.say(f"Could not compare with {found.latest} ({found.reason}).", "yellow")
        if not auto and not ui.confirm("Create a new Timeshift backup?", True):
            record.backup = "declined by you"
            return
        record.backup = "created: " + backup.create()
        ui.say(record.backup, "green")
    except GuardError as exc:
        record.backup = failed(problem, str(exc))


# --- pacman and flatpak -------------------------------------------------------------------------

def update_pacman(pending: list[VersionChange], auto: bool, record: RunRecord) -> bool:
    """True if AUR packages may be built now. Old libraries with newer repositories break builds."""
    if not pending:
        return True
    ui.step("Updating repository packages")
    if not auto and not ui.confirm("Proceed with the repository update?", True):
        why = "declined by you"
        record.pacman_skipped = [VersionChange(p.name, p.old, p.new, why) for p in pending]
        return False
    ok, why = False, "interrupted or failed"
    try:
        ok = privileged.run(privileged.pacman_upgrade(auto)).returncode == 0
        why = "pacman did not update it" if ok else "pacman failed"
    finally:   # also after Ctrl+C: some packages may be installed already
        now = _or_empty(installed_versions, record)
        if now:
            record.pacman_skipped = []
        for p in pending if now else ():
            version = now.get(p.name)
            if version is None and ok:
                record.pacman_updated.append(VersionChange(p.name, p.old, "replaced or removed"))
            elif version is not None and version != p.old:
                record.pacman_updated.append(VersionChange(p.name, p.old, version))
            else:
                record.pacman_skipped.append(VersionChange(p.name, p.old, p.new, why))
    if not ok:
        ui.error("pacman failed")
    return ok


def update_flatpak(pending: list[VersionChange], auto: bool, record: RunRecord) -> None:
    if not pending:
        return
    ui.step("Updating Flatpak")
    if not auto and not ui.confirm("Proceed with the Flatpak update?", True):
        why = "declined by you"
        record.flatpak_skipped = [VersionChange(p.name, p.old, p.new, why) for p in pending]
        return
    why = "interrupted or failed"
    before = flatpak.commits()
    try:
        flatpak.update(noninteractive=auto)
        why = "flatpak did not update it"
    except GuardError as exc:
        why = str(exc)
        ui.error(why)
    finally:
        after = _or_empty(flatpak.commits, record)
        if after:
            record.flatpak_skipped = []
            _sort_flatpak(pending, before, after, why, record)


def _or_empty(read: Callable[[], dict[str, str]], record: RunRecord) -> dict[str, str]:
    """For use in "finally": an error here must not replace the one that is on its way."""
    try:
        return read()
    except GuardError as exc:
        record.notes.append(f"What was updated could not be read: {exc}")
        return {}


def _sort_flatpak(
    pending: list[VersionChange], before: dict[str, str], after: dict[str, str], why: str, record: RunRecord
) -> None:
    for p in pending:
        if after.get(p.name) != before.get(p.name):
            record.flatpak_updated.append(VersionChange(p.name, p.old, p.new))
        else:
            record.flatpak_skipped.append(VersionChange(p.name, p.old, p.new, why))


# --- AUR ----------------------------------------------------------------------------------------

def refresh_blacklist(blacklist: lists.Blacklist, notes: list[str]) -> None:
    try:
        libraries, packages = feeds.malware_lists()
        blacklist.merge("aur-malware-check", "library", libraries)
        blacklist.merge("aur-malware-check", "package", packages)
        blacklist.save()
    except GuardError as exc:
        if not blacklist.has_source("aur-malware-check"):
            raise GuardError(f"the list of malicious packages was never downloaded: {exc}") from None
        notes.append("aur-malware-check could not be updated, the saved list was used: " + str(exc))


def read_news(record: RunRecord) -> None:
    try:
        record.news = feeds.arch_news(state.news_seen() or record.started - NEWS_WINDOW)
    except GuardError as exc:
        record.notes.append("Arch news could not be read: " + str(exc))


def make_context(
    settings: state.Settings, provider: providers.Provider | None, record: RunRecord, wait: bool, unavailable: str = ""
) -> pipeline.Context:
    blacklist = lists.Blacklist.load()
    refresh_blacklist(blacklist, record.notes)
    return pipeline.Context(
        provider=provider, approvals=state.Approvals(), trust=state.Trust(), blacklist=blacklist,
        whitelist=lists.Whitelist.load(), news=record.news, notes=state.agent_notes(),
        wait=wait, now=record.started, unavailable=unavailable)


def evaluate_all(packages: list[AurPackage], ctx: pipeline.Context, installed: bool = False) -> list[AurResult]:
    global _abandoned
    pool = ThreadPoolExecutor(MAX_PARALLEL)
    try:
        with ui.console.status("Checking AUR packages..."):
            return list(pool.map(lambda p: pipeline.evaluate(p, ctx, installed), packages))
    except KeyboardInterrupt:
        _abandoned = True   # do not wait for answers from the network
        raise
    finally:
        pool.shutdown(wait=not _abandoned, cancel_futures=True)


def details(result: AurResult) -> str:
    snap = result.snapshot
    if snap is None:
        return ""
    # Without an approval nothing was ever checked, so a short difference would only calm the user.
    return (snap.diff if snap.base_approved else "") or "\n".join(f"===== {name} =====\n{text}" for name, text in sorted(snap.files.items()))


def wants_install(result: AurResult, auto: bool) -> bool:
    """Auto: only what passed. Manual: the user decides, except on the blacklist and failed checks."""
    if result.status is Status.PENDING and auto:
        return True
    if auto or result.status not in (Status.PENDING, Status.AGENT, Status.NO_AGENT, Status.BUILT_PACKAGE):
        return False
    default = result.status is Status.PENDING
    hint = "[Y/n/d]" if default else "[y/N/d]"
    name = result.package.pkgbase
    while True:
        answer = ui.ask(f"Install {name}? (d = show changes, q closes them) {hint}").lower()
        if not answer:
            return default
        if answer in {"y", "yes"}:
            if not default:
                result.overrides.append(result.status)
            return True
        if answer in {"n", "no"}:
            return False
        if answer == "d":
            ui.page(details(result))


def build_and_install(result: AurResult, auto: bool) -> None:
    """Sets result.status. Only UPDATED means that the package was installed."""
    snapshot = result.snapshot
    assert snapshot is not None
    folder = state.cache_dir() / "build"
    try:
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        build.check_srcinfo(snapshot, state.cache_dir() / "git", folder)
        in_repo, elsewhere = build.missing_dependencies(aur.parse_srcinfo(snapshot.files[".SRCINFO"]))
        if elsewhere:
            result.status = Status.NEW_DEPENDENCY
            result.detail = "needs unchecked AUR packages: " + ", ".join(elsewhere)
            return
        if in_repo:
            ui.say("Installing dependencies: " + " ".join(in_repo))
            before = installed_versions()
            try:
                build.install_dependencies(in_repo, noconfirm=auto)
            finally:   # also after Ctrl+C: pacman was allowed to finish
                now = _or_empty(installed_versions, RunRecord(0, "", ""))
                if new := now.keys() - before.keys():
                    state.add_build_tools(new)
        try:
            _attempt(result, auto, offline=True)
        except build.OfflineBuildError as exc:
            if auto or not ui.confirm("The build seems to need the network, which is off while compiling. Retry with network access?", False
            ):
                raise GuardError(str(exc)) from None
            _attempt(result, auto, offline=False)
    except (GuardError, OSError) as exc:
        result.status = Status.BUILD_FAILED
        result.detail = str(exc) if isinstance(exc, GuardError) else f"{type(exc).__name__}: {exc.strerror or 'unknown'}"
        ui.error(result.detail)


def _attempt(result: AurResult, auto: bool, offline: bool) -> None:
    package, snapshot = result.package, result.snapshot
    root = state.cache_dir() / "build"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(dir=root, prefix=f"{package.pkgbase}-", ignore_cleanup_errors=True) as work:
        with ui.console.status("Preparing...") as line_below:
            paths = build.build(
                package, snapshot, state.cache_dir() / "git", Path(work), offline=offline,
                log=lambda line: ui.say(line, "dim"), status=lambda text: line_below.update(Text(ui.clean(text))))
        paths = build.select_installed(paths, package)
        if not paths:
            raise GuardError("the build made no matching package")
        inspected = build.fingerprints(paths)
        found = [f for f in build.inspect(paths, package, snapshot) if f.severity >= Severity.MEDIUM]
        if found:
            result.findings = found
            result.status, result.detail = Status.BUILT_PACKAGE, ", ".join(dict.fromkeys(f.title for f in found))
            ui.show_result(result, changes=False)
            for f in found:
                ui.say(f"  {f.severity.name} {f.title}: {f.excerpt}", "red")
            if any(f.severity >= Severity.CRITICAL for f in found) or not wants_install(result, auto):
                return
        now = installed_versions()
        if package.installed_version not in [now.get(name) for name in package.pkgnames]:
            raise GuardError("the package was removed or changed in the meantime")
        result.built_version = build.read_pkginfo(paths[0])["pkgver"][0]
        while True:
            try:
                build.install(inspected, noconfirm=auto)
                break
            except GuardError as exc:   # the finished build would be lost
                if auto or not ui.confirm(f"{exc}. Try to install it again?", False):
                    raise
        result.status, result.detail = Status.UPDATED, ""


def update_aur(packages: list[AurPackage], ctx: pipeline.Context, auto: bool, record: RunRecord) -> None:
    if not packages:
        return
    ui.step("AUR packages")
    record.aur = evaluate_all(packages, ctx)
    for result in record.aur:
        ui.show_result(result)
        if not wants_install(result, auto):
            if result.status is Status.PENDING:
                result.status, result.detail = Status.USER, ""
            continue
        _install(result, auto, ctx)
    while any(r.status is Status.UPDATED for r in record.aur):
        waiting = [r for r in record.aur if r.status is Status.NEW_DEPENDENCY]
        for result in waiting:   # what it needed may be here now
            _install(result, auto, ctx)
        if not any(r.status is Status.UPDATED for r in waiting):
            break


def tidy_up(auto: bool, record: RunRecord) -> None:
    """Remove what was installed only for a build. An error here must not spoil a finished update."""
    try:
        tools = state.build_tools()
        names = cleanup.removable(tools)
        state.forget_build_tools(tools - set(names))   # in use now, or gone: no longer our business
        if not names:
            return
        ui.step("Packages that were installed only for building")
        ui.say("  " + ", ".join(names))
        if not auto and not ui.confirm("Remove them again?", True):
            state.forget_build_tools(names)
            return
        cleanup.remove(names, noconfirm=auto)
        record.removed = names
    except (GuardError, OSError) as exc:
        record.notes.append(str(exc) if isinstance(exc, GuardError) else f"build tools: {type(exc).__name__}")
        ui.error(record.notes[-1])


def _install(result: AurResult, auto: bool, ctx: pipeline.Context) -> None:
    ui.step(f"Building {result.package.pkgbase} in a sandbox")
    try:
        build_and_install(result, auto)
    except KeyboardInterrupt:   # pacman was allowed to finish, so the package may be installed
        now = _or_empty(installed_versions, RunRecord(0, "", ""))
        if result.built_version and result.built_version in [now.get(n) for n in result.package.pkgnames]:
            result.status, result.detail = Status.UPDATED, ""
        raise
    finally:
        _approve(result, ctx)


def _approve(result: AurResult, ctx: pipeline.Context) -> None:
    if result.status is Status.UPDATED and result.snapshot:
        try:
            ctx.approvals.record(result.package.pkgbase, result.snapshot.commit, result.package.maintainer)
        except OSError as exc:   # it is installed; the next update is compared with an older commit
            ui.error(f"the approval of {result.package.pkgbase} could not be saved: {type(exc).__name__}")


# --- runs ---------------------------------------------------------------------------------------

def update(settings: state.Settings, auto: bool, no_backup: bool) -> int:
    record = RunRecord(int(time.time()), "auto" if auto else "manual", settings.model or "No AI")
    provider, unavailable = None, ""
    try:
        provider = menu.connect(settings.provider, settings.model, ask=not auto)
    except GuardError as exc:   # pacman, Flatpak and the direct route do not need it
        unavailable = str(exc)
        record.notes.append(f"The AI service is not available, updates that need it are left out: {exc}")
        ui.say(record.notes[-1], "yellow")
    ui.step("Looking for updates")
    repo = repo_updates()
    packages: list[AurPackage] = []
    try:
        packages = aur.pending_updates(settings.ignore, record.left_out)
    except GuardError as exc:
        record.notes.append(f"The AUR could not be asked for updates: {exc}")
        ui.say(record.notes[-1], "yellow")
    flat: list[VersionChange] = []
    if flatpak.available():
        try:
            flat = flatpak.pending()
        except GuardError as exc:
            record.notes.append(f"Flatpak: {exc}")
    show_available("Pacman", repo)
    show_available("AUR", [VersionChange(p.pkgbase, p.installed_version, p.new_version) for p in packages])
    show_available("Flatpak", flat)
    if record.left_out:
        ui.say("Left out by an ignore list: " + ", ".join(record.left_out), "yellow")
    if not repo and not packages and not flat:
        remind(cleanup.restart_reason(()))
        ui.say("No updates found.", "yellow") if record.notes else ui.say("Everything is up to date.", "green")
        return 3 if record.notes else 0
    if not auto:
        ui.say("Enter takes the answer in capitals. Ctrl+C stops the run.", "dim")
    if not auto and not ui.confirm("Continue?", True):
        return 0
    read_news(record)
    for item in record.news:
        ui.say(f"Arch news: {item.title}  {item.link}", "yellow")
    with privileged.authorised():
        if no_backup:
            record.backup = "skipped (--no-backup)"
        else:
            back_up(auto, record)
        _update_all(settings, auto, record, repo, packages, flat, provider, unavailable)
    skipped = record.pacman_skipped or record.flatpak_skipped or any(r.status is not Status.UPDATED for r in record.aur)
    return 3 if skipped or record.notes else 0


def _update_all(
    settings: state.Settings, auto: bool, record: RunRecord, repo: list[VersionChange], packages: list[AurPackage],
    flat: list[VersionChange], provider: providers.Provider | None, unavailable: str,
) -> None:
    """From here on something may have been changed, so every way out leads to the report."""
    record.pacman_skipped = [replace(p, reason="not reached") for p in repo]
    record.flatpak_skipped = [replace(p, reason="not reached") for p in flat]
    try:
        if update_pacman(repo, auto, record):
            try:
                ctx = make_context(settings, provider, record, auto, unavailable) if packages else None
            except GuardError as exc:   # Flatpak does not need it
                ctx, record.aur = None, [AurResult(p, detail=str(exc)) for p in packages]
                ui.error(str(exc))
            if ctx:
                update_aur(packages, ctx, auto, record)
            tidy_up(auto, record)
        else:
            why = "the repository update did not complete"
            record.aur = [AurResult(p, detail=why) for p in packages]
        update_flatpak(flat, auto, record)
    except GuardError as exc:
        record.notes.append(str(exc))
        ui.error(str(exc))
    except (KeyboardInterrupt, EOFError):
        record.notes.append("interrupted by you")
    except Exception as exc:   # only the type: a message could carry anything
        record.notes.append(f"stopped by an unexpected error: {type(exc).__name__}")
        ui.error(record.notes[-1])
    finally:
        finish(settings, record, packages)


def remind(why: str) -> None:
    if why:
        ui.say(f"Restart the computer when it suits you: {why}", "bold yellow")


def finish(settings: state.Settings, record: RunRecord, packages: list[AurPackage]) -> None:
    """The report is written even after an error, so nothing that happened goes unmentioned."""
    listed = {r.package.pkgbase for r in record.aur}
    why = "not reached"
    record.aur += [AurResult(p, detail=why) for p in packages if p.pkgbase not in listed]
    for result in record.aur:
        if result.status is Status.PENDING:
            result.status, result.detail = Status.CHECK_FAILED, why
    record.restart = cleanup.restart_reason(p.name for p in record.pacman_updated)
    text = report.render(record)
    ui.console.rule()
    report.show(text)
    try:
        path = report.save(text + report.changes(record), settings.reports(), record.started)
        if record.news:
            state.record_news(max(item.published for item in record.news))
    except (GuardError, OSError) as exc:
        record.notes.append(f"the report could not be saved: {type(exc).__name__}")   # for the exit code
        ui.error(str(exc) if isinstance(exc, GuardError) else record.notes[-1])
    else:
        ui.say("Report saved: " + str(path), "green")
    remind(record.restart)


def baseline(settings: state.Settings) -> int:
    """Let the agent review installed AUR packages once; approved ones become the starting point."""
    provider = menu.connect(settings.provider, settings.model)
    if provider is None:
        raise GuardError(
            "this check needs an AI service. Without one, review a package yourself when its next update "
            "comes in manual mode; once installed, it is the starting point for later updates")
    record = RunRecord(int(time.time()), "manual", settings.model)
    read_news(record)
    ctx = make_context(settings, provider, record, wait=False)
    packages = [p for p in aur.installed_packages(settings.ignore) if ctx.approvals.get(p.pkgbase) is None]
    if not packages:
        ui.say("Every installed AUR package was already checked.", "green")
        return 0
    results = evaluate_all(packages, ctx, installed=True)
    good = 0
    for result in results:
        if result.status is Status.PENDING and result.snapshot:
            ctx.approvals.record(result.package.pkgbase, result.snapshot.commit, result.package.maintainer)
            good += 1
        ui.show_result(result)
        snap = result.snapshot
        if snap and aur.parse_srcinfo(snap.files[".SRCINFO"]).version != result.package.installed_version:
            ui.say("  The installed version is not in the AUR history; the newest files were checked instead.", "yellow")
    for note in record.notes:
        ui.say(note, "yellow")
    ui.say(f"\n{good} of {len(results)} packages approved as a starting point.", "bold")
    return 0 if good == len(results) else 3


# --- main ---------------------------------------------------------------------------------------

def parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="cachy-guard", description=(
        "Update CachyOS/Arch and security-check AUR packages first. Without options it opens the menu."))
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--auto", action="store_true", help="update without questions; skip and report what is not safe")
    mode.add_argument("--manual", action="store_true", help="update and ask at each stage")
    mode.add_argument("--baseline", action="store_true", help="check installed AUR packages once")
    p.add_argument("--no-backup", action="store_true", help="skip /boot and Timeshift")
    p.add_argument("--version", action="version", version=__version__)
    return p.parse_args(argv)


def lock() -> object:
    state.state_dir().mkdir(parents=True, exist_ok=True, mode=0o700)
    handle = open(state.state_dir() / "lock", "w")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise GuardError("cachy-guard is already running") from None
    return handle


def run(args: argparse.Namespace) -> int:
    if os.geteuid() == 0:
        raise GuardError("Do not run this as root")
    providers.scrub_environment()  # before any SDK is imported
    held = lock()  # kept open until the end
    try:
        action = "auto" if args.auto else "manual" if args.manual else "baseline" if args.baseline else menu.main_menu()
        if action == "quit":
            return 0
        settings = state.Settings.load()
        if settings.provider not in providers.PROVIDERS and action != "auto":
            settings = menu.choose_provider(settings)
        if action == "baseline":
            return baseline(settings)
        return update(settings, action == "auto", args.no_backup)
    finally:
        held.close()  # type: ignore[attr-defined]


def main(argv: list[str] | None = None) -> int:
    code = _main(argv)
    if _abandoned:   # Python would wait for the abandoned checks
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(code)
    return code


def _main(argv: list[str] | None) -> int:
    args = parse_args(argv)
    try:
        return run(args)
    except GuardError as exc:
        ui.error(str(exc))
        return 1
    except (KeyboardInterrupt, EOFError):
        ui.error("Cancelled")
        return 130
    except Exception as exc:  # a traceback could show local variables
        ui.error("Unexpected error: " + type(exc).__name__)
        return 1


if __name__ == "__main__":
    sys.exit(main())

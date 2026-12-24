"""What happens to one AUR update between "available" and "may be built"."""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from . import ai, aur, changes, feeds, lists, rules, state
from .models import (
    AurPackage, AurResult, BlacklistHit, Change, Finding, GuardError, NewsItem, Severity, Snapshot, Status,
)
from .providers import Provider

WAITING_PERIOD = 2 * 24 * 3600
OFFICIAL_REPOS = re.compile(r"(?:core|extra|multilib|cachyos(?:-\w+)*)")


@dataclass
class Context:
    provider: Provider | None       # None: work without AI
    approvals: state.Approvals
    trust: state.Trust
    blacklist: lists.Blacklist
    whitelist: lists.Whitelist
    news: list[NewsItem]
    notes: str
    wait: bool                      # auto mode
    now: int
    osv: Callable[[lists.Library], tuple[tuple[str, ...], tuple[str, ...]]] = feeds.osv
    unavailable: str = ""           # why there is no provider although one was chosen


def is_official(name: str) -> bool:
    """Exact package name in a signed repository of Arch or CachyOS; others (chaotic-aur) do not count."""
    if not aur.NAME_RE.fullmatch(name):
        return False
    done = subprocess.run(
        ["/usr/bin/pacman", "-Si", "--", name], capture_output=True, text=True, errors="replace",
        stdin=subprocess.DEVNULL, env={"LC_ALL": "C", "PATH": "/usr/bin"}, check=False)
    repos = re.findall(r"^Repository\s*:\s*(\S+)", done.stdout, re.M)
    return done.returncode == 0 and bool(repos) and all(OFFICIAL_REPOS.fullmatch(r) for r in repos)


def evaluate(package: AurPackage, ctx: Context, installed: bool = False) -> AurResult:
    """Never raises for expected problems: those are CHECK_FAILED, which nothing treats as safe."""
    result = AurResult(package)
    try:
        _evaluate(result, ctx, installed)
    except GuardError as exc:
        result.status, result.detail = Status.CHECK_FAILED, str(exc)
    except Exception as exc:  # only the type: a message could carry anything
        result.status, result.detail = Status.CHECK_FAILED, f"internal error: {type(exc).__name__}"
    return result


def _evaluate(result: AurResult, ctx: Context, installed: bool) -> None:
    package = result.package
    approval = ctx.approvals.get(package.pkgbase)
    snapshot = result.snapshot = aur.fetch_snapshot(
        package, state.cache_dir() / "git", approval.commit if approval else None, installed)
    if not installed:
        package = result.package = aur.current(package)
        if package.new_version != aur.parse_srcinfo(snapshot.files[".SRCINFO"]).version:
            raise GuardError("the package changed in the AUR during the check, try again later")

    found = rules.scan(snapshot, package)
    result.findings = _new_findings(found, snapshot, package)
    result.hits, reported = _blacklisted(package, snapshot, ctx)
    result.findings += reported
    critical = [f for f in found if f.severity >= Severity.CRITICAL]
    result.hits += [BlacklistHit(f.title, "pattern", ("cachy-guard",), f"{f.file}:{f.line}") for f in critical]
    if result.hits:
        result.findings = critical or result.findings
        result.status, result.detail = Status.BLACKLIST, ", ".join(dict.fromkeys(h.name for h in result.hits))
        return

    note = ""
    if approval and snapshot.base_approved and approval.maintainer != package.maintainer:
        note = f"maintainer changed from {approval.maintainer or 'nobody'} to {package.maintainer or 'nobody'}"
    listed = changes.classify(
        snapshot, package, maintainer_note=note, is_official=is_official, vercmp=aur.vercmp,
        allowed_names=ctx.whitelist.names())
    named = {c.file for c in listed if not c.allowed}   # such a file is a change already
    listed += [
        Change(len(listed) + i, "rule", f.file, f.line, "", f.excerpt, False, f.title)
        for i, f in enumerate((f for f in result.findings if f.severity >= Severity.MEDIUM and not (
            f.rule in ("binary-file", "symlink") and f.file in named)), 1)
    ]
    result.changes = listed
    open_changes = [c for c in listed if not c.allowed]
    result.route = "agent" if open_changes else "direct"

    trusted = ctx.trust.holds(
        package.pkgbase, package.maintainer, changes.source_identities(snapshot.files[".SRCINFO"]))
    if not installed and (not trusted or any(c.kind == "source" for c in open_changes)):
        trusted = False
        ctx.trust.remove(package.pkgbase)   # another maintainer or download location: the mark is gone for good
    if open_changes and ctx.unavailable:
        raise GuardError(f"needs the agent, and the AI service is not available: {ctx.unavailable}")
    if open_changes and ctx.provider is None:
        result.status = Status.NO_AGENT
        result.detail = f"{len(open_changes)} change(s) need a review, and no AI is used"
        return
    if ctx.wait and not installed and not (trusted and result.route == "direct"):
        # AUR server time; the date inside a git commit could be forged.
        result.ready_at = (package.last_modified or ctx.now) + WAITING_PERIOD
        if min(ctx.now, package.asked or ctx.now) < result.ready_at:   # the clock of this computer may be ahead
            result.status, result.detail = Status.WAITING, "younger than 2 days"
            return

    if open_changes and ctx.provider is not None:
        result.agent = ai.review(
            ctx.provider, snapshot, package, open_changes, ctx.news, ctx.notes)
        if not result.agent.approved:
            count = sum(not d.approved for d in result.agent.decisions)
            result.status = Status.AGENT
            result.detail = f"agent rejected {count} change(s)"
            return
    result.status, result.detail = Status.PENDING, ""


def _key(f: Finding) -> tuple[str, str, str]:
    excerpt = re.sub(r"[0-9a-fA-F]{32,}", "H", f.excerpt)
    return f.rule, f.file, re.sub(r"\d[\w.+~-]*", "N", excerpt)


def _new_findings(found: list[Finding], snapshot: Snapshot, package: AurPackage) -> list[Finding]:
    """Leave out what the approved commit already had, apart from version numbers."""
    if not snapshot.base_approved:
        return found
    base = replace(snapshot, files=snapshot.base_files, diff="", binary_files=(), symlinks=())
    known = {_key(f) for f in rules.scan(base, package)}
    same = {p for p, e in snapshot.entries.items() if snapshot.base_entries.get(p) == e}
    return [f for f in found if _key(f) not in known and not (f.rule in ("binary-file", "symlink") and f.file in same)]


def _blacklisted(package: AurPackage, snapshot: Snapshot, ctx: Context) -> tuple[list[BlacklistHit], list[Finding]]:
    info = aur.parse_srcinfo(snapshot.files[".SRCINFO"])
    depends = {re.split(r"[<>=]", d)[0] for d in (*info.depends, *info.makedepends, *info.checkdepends)}
    hits = ctx.blacklist.check(snapshot.files, sorted({package.pkgbase, *package.pkgnames, *info.pkgnames, *depends}))
    reported: list[Finding] = []
    before = _libraries(snapshot.base_files) if snapshot.base_approved else set()
    for library in sorted(_libraries(snapshot.files) - before, key=lambda lib: (lib.ecosystem, lib.name)):
        ids, partial = ctx.osv(library)   # an unreachable OSV raises, and the update is not installed
        if partial and not ids:
            reported.append(Finding(
                "osv-versions", Severity.HIGH, f"OSV lists malicious versions of {library.name}, and the update names no version",
                excerpt=f"{library.ecosystem}: {library.name} ({', '.join(partial)})"))
        if ids:
            hits.append(BlacklistHit(library.name, "library", ("osv",), ", ".join(ids)))
            if not library.version:
                ctx.blacklist.remember("osv", "library", library.name)
    return hits, reported


def _libraries(files: dict[str, str]) -> set[lists.Library]:
    found: set[lists.Library] = set()
    for path, text in files.items():
        found |= lists.package_json_libraries(text) if Path(path).name == "package.json" else lists.libraries(text)
    return found

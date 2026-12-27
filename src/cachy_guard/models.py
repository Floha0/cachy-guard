"""Shared data types. Every other module depends on these; keep them free of I/O."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field


class Severity(enum.IntEnum):
    INFO = 0      # worth showing, never affects the decision
    LOW = 1       # shown, never affects the decision
    MEDIUM = 2    # needs a human look
    HIGH = 3      # needs a human look
    CRITICAL = 4  # blocks


@dataclass(frozen=True)
class Finding:
    rule: str               # stable id, e.g. "pipe-to-shell"; AI findings use "ai:<slug>"
    severity: Severity
    title: str
    file: str = ""
    line: int = 0           # 1-based, 0 = not tied to a line
    excerpt: str = ""       # offending line, stripped, at most 200 chars
    detail: str = ""


@dataclass(frozen=True)
class AurPackage:
    """One pending AUR update (grouped by pkgbase)."""

    pkgbase: str
    pkgnames: tuple[str, ...]        # installed members of this pkgbase
    installed_version: str
    new_version: str
    maintainer: str | None = None    # None = orphaned
    last_modified: int = 0           # unix time
    votes: int = 0
    popularity: float = 0.0
    out_of_date: bool = False
    asked: int = 0                   # time of the AUR server when it gave this answer, 0 if unknown


@dataclass(frozen=True)
class Snapshot:
    """The exact AUR git commit that is scanned and later built."""

    pkgbase: str
    commit: str                      # full 40-char sha
    files: dict[str, str]            # path -> text, for every text file in the commit
    binary_files: tuple[str, ...] = ()   # paths that are not UTF-8 text, or too large
    symlinks: tuple[str, ...] = ()
    base_commit: str | None = None   # last approved commit, else commit of installed version
    base_approved: bool = False      # True only if base_commit was approved by this tool
    diff: str = ""                   # unified diff base_commit..commit, "" if no base
    base_files: dict[str, str] = field(default_factory=dict)   # text files of base_commit
    entries: dict[str, str] = field(default_factory=dict)      # path -> "mode oid", every entry
    base_entries: dict[str, str] = field(default_factory=dict)
    binary_notes: dict[str, str] = field(default_factory=dict)   # path -> verified facts


@dataclass(frozen=True)
class Change:
    """One difference between the approved and the new package files, numbered from 1."""

    id: int
    kind: str                 # "version", "checksum", "source", "dependency", "file", "code", "rule", ...
    file: str
    line: int                 # line in the new file, 0 if none
    old: str                  # removed text, "" if nothing was removed
    new: str                  # added text, "" if nothing was added
    allowed: bool             # on the whitelist: needs no agent
    note: str = ""            # why the code did or did not allow it


@dataclass(frozen=True)
class ChangeDecision:
    change: Change
    approved: bool
    reason: str               # untrusted model text, for display only


@dataclass(frozen=True)
class AgentResult:
    decisions: tuple[ChangeDecision, ...]   # exactly one for each change that was sent
    summary: str
    model: str

    @property
    def approved(self) -> bool:
        return bool(self.decisions) and all(d.approved for d in self.decisions)


@dataclass(frozen=True)
class BlacklistHit:
    name: str
    kind: str                 # "library", "package" or "pattern"
    sources: tuple[str, ...]  # e.g. ("aur-malware-check", "manual")
    where: str                # file:line or the package name


class Status(enum.Enum):
    UPDATED = "updated"
    PENDING = "pending"              # decided, not built yet
    BLACKLIST = "blacklist"          # blocked by the lists or a critical pattern; no agent was asked
    AGENT = "agent"                  # the agent rejected at least one change
    NO_AGENT = "no-agent"            # needs the agent, but the user chose to work without AI
    WAITING = "waiting"              # younger than the waiting period
    CHECK_FAILED = "check-failed"    # any error on the way; never means safe
    BUILD_FAILED = "build-failed"
    BUILT_PACKAGE = "built-package"  # unexpected content in the built package
    NEW_DEPENDENCY = "new-dependency"
    USER = "user"                    # declined by the user


@dataclass(frozen=True)
class NewsItem:
    title: str
    link: str
    published: int            # unix time
    text: str                 # plain text, at most 2000 characters


@dataclass
class AurResult:
    package: AurPackage
    snapshot: Snapshot | None = None
    status: Status = Status.CHECK_FAILED
    detail: str = ""                                   # short reason
    changes: list[Change] = field(default_factory=list)
    hits: list[BlacklistHit] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)   # static rules and built package
    agent: AgentResult | None = None
    route: str = ""                                    # "direct" or "agent"
    ready_at: int = 0                                  # unix time, for WAITING
    overrides: list[Status] = field(default_factory=list)   # what the user installed it in spite of
    built_version: str = ""                            # version of the built package, "" if not built


@dataclass(frozen=True)
class VersionChange:
    name: str
    old: str
    new: str
    reason: str = ""          # only for items that were not updated


@dataclass
class RunRecord:
    """Everything the report needs."""

    started: int
    mode: str                                              # "auto" or "manual"
    model: str
    backup: str = ""                                       # one line about Timeshift
    boot: str = ""                                         # one line about /boot
    news: list[NewsItem] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)         # e.g. "OSV could not be reached"
    pacman_updated: list[VersionChange] = field(default_factory=list)
    pacman_skipped: list[VersionChange] = field(default_factory=list)
    flatpak_updated: list[VersionChange] = field(default_factory=list)
    flatpak_skipped: list[VersionChange] = field(default_factory=list)
    aur: list[AurResult] = field(default_factory=list)
    left_out: list[str] = field(default_factory=list)      # AUR packages on an ignore list
    removed: list[str] = field(default_factory=list)       # build tools that were installed only for this run
    restart: str = ""                                      # why the computer should be restarted


class GuardError(Exception):
    """Expected failure with a message that is safe to show. Never include secrets."""

from __future__ import annotations

import os
import re
import tempfile
from datetime import datetime
from pathlib import Path

from rich.markdown import Markdown

from . import ui
from .models import (
    AurResult,
    Change,
    GuardError,
    RunRecord,
    Severity,
    Status,
    VersionChange,
)

MAX_LINES = 1000   # per file
MAX_WIDTH = 1000


def _text(value: object) -> str:
    text = " ".join(ui.clean(str(value)).split())
    text = text.replace("\\", "\\\\")
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = text.replace("`", "\\`").replace("*", "\\*").replace("[", "\\[").replace("]", "\\]")
    text = text.replace("|", "\\|").replace("~", "\\~")
    text = re.sub(r"(?<!\w)_|_(?!\w)", r"\_", text)
    if text.startswith("#"):
        text = "\\" + text
    if text[:1] in {"-", "+"} and text[1:2] == " ":
        text = "\\" + text
    return text


def _cell(value: object) -> str:
    return _text(value) or "-"


def _when(ts: int) -> str:
    try:
        return datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return "-"


def _day(ts: int) -> str:
    try:
        return datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d")
    except (OverflowError, OSError, ValueError):
        return "-"


def _code_block(text: str, language: str = "") -> str:
    cleaned = ui.clean(text, multiline=True)
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", cleaned)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{language}\n{cleaned.rstrip(chr(10))}\n{fence}"


def _link(url: object) -> str | None:
    link = ui.clean(str(url)).strip()
    if not link.startswith("https://archlinux.org/"):
        return None
    if any(c.isspace() or c in "\"'<>`()\\|^ {}" for c in link):
        return None
    return link


def _table(headers: list[str], rows: list[list[str]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    lines.extend("| " + " | ".join(row) + " |" for row in rows)
    return "\n".join(lines)


def _reason(result: AurResult) -> str:
    if result.detail.strip():
        prefix = "blacklisted: " if result.status is Status.BLACKLIST else ""
        return prefix + _text(result.detail)
    waiting = f"waiting until {_when(result.ready_at)}"
    return {
        Status.BLACKLIST: "blacklisted",
        Status.AGENT: "rejected by the agent",
        Status.NO_AGENT: "needs a review, and no AI is used",
        Status.WAITING: waiting,
        Status.BUILT_PACKAGE: "unexpected content in the built package",
        Status.NEW_DEPENDENCY: "new AUR dependency",
        Status.CHECK_FAILED: "check could not be completed",
        Status.BUILD_FAILED: "build failed",
        Status.USER: "declined by you",
        Status.PENDING: "pending",
        Status.UPDATED: "-",
    }[result.status]


def _where(file: str, line: int) -> str:
    if file and line:
        return f"{_text(file)}:{line}"
    if file:
        return _text(file)
    return ""


def _finding_texts(result: AurResult, critical_only: bool = False) -> list[str]:
    out: list[str] = []
    for finding in result.findings:
        if critical_only and finding.severity != Severity.CRITICAL:
            continue
        parts = [_text(finding.title)] if finding.title else []
        where = _where(finding.file, finding.line)
        if where:
            parts.append(where)
        if critical_only:
            if finding.excerpt:
                parts.append(_text(finding.excerpt))
        else:
            extra = finding.excerpt or finding.detail
            if extra:
                parts.append(_text(extra))
        if parts:
            out.append("- " + " — ".join(p for p in parts if p))
    return out


def _agent_texts(result: AurResult, rejected_only: bool = False) -> list[str]:
    if result.agent is None:
        return []
    decisions = sorted(result.agent.decisions, key=lambda d: (d.approved, d.change.id))
    out: list[str] = []
    for d in decisions:
        if rejected_only and d.approved:
            continue
        out += _change_texts(d.change, "approved" if d.approved else "rejected", d.reason)
    return out


def _change_texts(change: Change, word: str, reason: str) -> list[str]:
    where = _text(change.file)
    if where and change.line:
        where = f"{where}:{change.line}"
    out = [" - ".join(p for p in (f"Change {change.id}", where, word) if p)]
    if reason.strip():
        out.append(_text(reason))
    lines = [f"{sign} {line}" for sign, text in (("-", change.old), ("+", change.new))
             for line in text.rstrip("\n").split("\n") if text]
    if lines:
        out.append(_code_block("\n".join(lines), "diff"))
    return out


def _unreviewed_texts(result: AurResult) -> list[str]:
    out: list[str] = []
    for change in result.changes:
        if not change.allowed:
            out += _change_texts(change, "not reviewed", change.note)
    return out


def _decision_texts(result: AurResult) -> list[str]:
    out: list[str] = []
    for override in result.overrides:
        if override is Status.AGENT:
            out.extend(_agent_texts(result, rejected_only=True))
        elif override is Status.NO_AGENT:
            out.extend(_unreviewed_texts(result))
        elif override is Status.BUILT_PACKAGE:
            out.extend(_finding_texts(result))
    return out


_OVERRIDE_WORDS: dict[Status, str] = {
    Status.AGENT: "against the agent",
    Status.NO_AGENT: "not reviewed",
    Status.BUILT_PACKAGE: "unexpected content",
}


def _route(result: AurResult) -> str:
    if result.overrides:
        words = [_OVERRIDE_WORDS.get(o, _text(getattr(o, "value", o))) for o in result.overrides]
        return "you: " + ", ".join(words)
    if result.route in ("direct", "agent"):
        return result.route
    return _cell(result.route)


def _reason_texts(result: AurResult) -> list[str]:
    out: list[str] = []
    if result.status is Status.BLACKLIST:
        menu = "can be changed in the Blacklist menu"
        for hit in result.hits:
            parts = [
                f"{_text(hit.name)} ({_text(hit.kind)})",
                f"sources: {_cell(', '.join(hit.sources))}",
                f"where: {_cell(hit.where)}",
            ]
            if hit.kind != "pattern" and set(hit.sources) != {"osv"}:
                parts.append(menu)
            out.append("- " + " — ".join(parts))
        out.extend(_finding_texts(result, critical_only=True))
        if not out and result.detail.strip():
            out.append(_text(result.detail))
        return out
    if result.status is Status.NO_AGENT:
        return _unreviewed_texts(result)
    if result.status is Status.AGENT:
        out.extend(_agent_texts(result))
        if not out and result.detail.strip():
            out.append(_text(result.detail))
        return out
    if result.status is Status.WAITING:
        if result.ready_at:
            out.append(
                f"Can be installed from {_when(result.ready_at)}"
            )
        if result.detail.strip():
            out.append(_text(result.detail))
        out.extend(_finding_texts(result))
        return out
    if result.detail.strip():
        out.append(_text(result.detail))
    out.extend(_finding_texts(result))
    if not out:
        out.append(_reason(result))
    return out


_GROUPS: tuple[tuple[Status, str], ...] = (
    (Status.BLACKLIST, "Blacklisted"),
    (Status.AGENT, "Rejected by the agent"),
    (Status.NO_AGENT, "Rejected without a review (No AI)"),
    (Status.WAITING, "Waiting (2 days)"),
    (Status.BUILT_PACKAGE, "Unexpected content in the built package"),
    (Status.NEW_DEPENDENCY, "New AUR dependency"),
    (Status.CHECK_FAILED, "Check could not be completed"),
    (Status.BUILD_FAILED, "Build failed"),
    (Status.USER, "Declined by you"),
)


def render(record: RunRecord) -> str:
    aur_updated = [r for r in record.aur if r.status is Status.UPDATED]
    aur_skipped = [r for r in record.aur if r.status is not Status.UPDATED]
    not_count = len(record.pacman_skipped) + len(record.flatpak_skipped) + len(aur_skipped)

    mode = (
        "auto"
        if record.mode == "auto"
        else "manual"
        if record.mode == "manual"
        else _cell(record.mode)
    )
    summary = [
        f"- Mode: {mode}",
        f"- Model: {_cell(record.model)}",
        f"- Updated: Pacman {len(record.pacman_updated)} · "
        f"AUR {len(aur_updated)} · Flatpak {len(record.flatpak_updated)}",
        f"- Not updated: {not_count}",
    ]
    if record.restart:
        summary.append(f"- **Restart the computer:** {_text(record.restart)}")
    if record.removed:
        summary.append(f"- Build tools removed again: {_text(', '.join(record.removed))}")
    if record.left_out:
        summary.append(f"- Left out by an ignore list: {_text(', '.join(record.left_out))}")
    if record.backup.strip():
        summary.append(f"- Backup: {_text(record.backup)}")
    if record.boot.strip():
        summary.append(f"- Boot: {_text(record.boot)}")
    if record.notes:
        summary.append("- Notes:")
        summary.extend(f"  - {_text(note)}" for note in record.notes)

    sections = [
        f"# cachy-guard update report — {_when(record.started)}",
        "## Summary\n\n" + "\n".join(summary),
    ]

    if record.news:
        lines: list[str] = []
        for item in record.news:
            title = _text(item.title) or "-"
            link = _link(item.link)
            text = f"[{title}]({link})" if link else title
            lines.append(f"- {text} — {_text(_day(item.published))}")
        sections.append("## News\n\n" + "\n".join(lines))

    def updated_table(
        rows: list[VersionChange], extra: list[str] | None = None
    ) -> str:
        if not rows and extra is None:
            return "none"
        headers = ["Name", "Old version", "New version"]
        body = [[_cell(v.name), _cell(v.old), _cell(v.new)] for v in rows]
        if extra is not None:
            headers.append("Route")
            body = [row + [route] for row, route in zip(body, extra, strict=True)]
        return _table(headers, body)

    aur_routes = [_route(result) for result in aur_updated]
    aur_rows = [
        VersionChange(r.package.pkgbase, r.package.installed_version, r.built_version or r.package.new_version)
        for r in aur_updated
    ]

    def _section(title: str, body: str) -> str:
        return f"### {title}\n\n{body}"

    sections.append(
        "## Updated\n\n"
        + "\n\n".join(
            [
                _section("Pacman", updated_table(record.pacman_updated)),
                _section("AUR", updated_table(aur_rows, aur_routes) if aur_rows else "none"),
                _section("Flatpak", updated_table(record.flatpak_updated)),
            ]
        )
    )

    overridden = [r for r in aur_updated if r.overrides]
    if overridden:
        blocks = []
        for result in overridden:
            lines = [f"#### {_cell(result.package.pkgbase)}", *_decision_texts(result)]
            blocks.append("\n\n".join(lines))
        sections.append("## Installed by your decision\n\n" + "\n\n".join(blocks))

    skipped_rows: list[list[str]] = []
    for change in record.pacman_skipped:
        skipped_rows.append(
            ["Pacman", _cell(change.name), _cell(change.old), _cell(change.new), _cell(change.reason)]
        )
    for result in aur_skipped:
        skipped_rows.append(
            [
                "AUR",
                _cell(result.package.pkgbase),
                _cell(result.package.installed_version),
                _cell(result.package.new_version),
                _reason(result),
            ]
        )
    for change in record.flatpak_skipped:
        skipped_rows.append(
            ["Flatpak", _cell(change.name), _cell(change.old), _cell(change.new), _cell(change.reason)]
        )
    if skipped_rows:
        not_body = _table(
            [
                "Source",
                "Name",
                "Installed",
                "Available",
                "Reason",
            ],
            skipped_rows,
        )
    else:
        not_body = "none"
    sections.append(f"## Not updated\n\n{not_body}")

    reason_sections: list[str] = []
    for status, title in _GROUPS:
        group = [r for r in record.aur if r.status is status]
        if not group:
            continue
        blocks = [f"### {title}"]
        for result in group:
            blocks.append(f"#### {_cell(result.package.pkgbase)}")
            blocks.extend(_reason_texts(result))
        reason_sections.append("\n\n".join(blocks))
    if reason_sections:
        sections.append("## Reasons\n\n" + "\n\n".join(reason_sections))

    return "\n\n".join(sections) + "\n"


def changes(record: RunRecord) -> str:
    """Only for the saved file: the differences of every AUR update. The screen showed them already."""
    blocks: list[str] = []
    for result in record.aur:
        snap = result.snapshot
        if snap is None:
            continue
        blocks.append(f"### {_cell(result.package.pkgbase)}")
        if not snap.base_approved:
            blocks.append("first check, there was no approved version to compare with")
            continue
        files = ui.diff_files(snap.diff)
        if not files:
            blocks.append("no changed files")
        for name, lines in files:
            shown = [line if len(line) <= MAX_WIDTH else line[:MAX_WIDTH] + "…" for line in lines[:MAX_LINES]]
            blocks += [_text(name), _code_block("\n".join(shown), "diff")]
            if len(lines) > MAX_LINES:
                blocks.append(f"{len(lines) - MAX_LINES} more lines are not shown")
    return "\n## Changes in AUR packages\n\n" + "\n\n".join(blocks) + "\n" if blocks else ""


def save(text: str, directory: Path, started: int) -> Path:
    directory = Path(directory)
    target = directory
    tmp: Path | None = None
    try:
        directory.mkdir(parents=True, exist_ok=True)
        stamp = datetime.fromtimestamp(int(started)).strftime("%Y-%m-%d_%H-%M-%S")
        target = directory / f"{stamp}.md"
        number = 2
        while target.exists():
            target = directory / f"{stamp}-{number}.md"
            number += 1
        fd, name = tempfile.mkstemp(dir=directory, prefix=".report-", suffix=".tmp")
        tmp = Path(name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
        except BaseException:
            Path(name).unlink(missing_ok=True)
            raise
        os.replace(tmp, target)
        tmp = None
        return target
    except OSError:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
        raise GuardError(f"cannot write report to {target}") from None
    except (OverflowError, ValueError):
        raise GuardError(f"cannot write report to {target}") from None


def show(text: str) -> None:
    ui.console.print(Markdown(text, hyperlinks=False))

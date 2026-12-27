"""Terminal output and questions. Everything printed goes through clean()."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import unicodedata

from rich.console import Console
from rich.text import Text

from .models import AurResult, Status

console = Console(highlight=False)
MAX_CHANGED = 60    # lines per package on the screen
MAX_WIDTH = 300


def clean(text: str, multiline: bool = False) -> str:
    """Drop control, bidi and other invisible characters from untrusted text."""
    keep = "\n\t" if multiline else ""
    return "".join(
        c if c in keep or unicodedata.category(c) not in {"Cc", "Cf", "Cs", "Co", "Zl", "Zp"} else " "
        for c in text
    )


def say(text: str, style: str = "") -> None:
    console.print(Text(clean(text, multiline=True), style=style))


def step(text: str) -> None:
    console.print()
    console.print(Text("==> ", style="bold blue") + Text(clean(text), style="bold"))


def error(text: str) -> None:
    console.print(Text("==> ", style="bold red") + Text(clean(text)))


def ask(question: str) -> str:
    """EOF counts as an empty answer only for the caller's safe default, so raise instead."""
    console.print(Text("-> ", style="bold blue") + Text(clean(question), style="bold"), end=" ")
    return input().strip()


def confirm(question: str, default: bool) -> bool:
    hint = "[Y/n]" if default else "[y/N]"
    while True:
        answer = ask(f"{question} {hint}").lower()
        if not answer:
            return default
        if answer in {"y", "yes"}:
            return True
        if answer in {"n", "no"}:
            return False


def page(text: str) -> None:
    text = clean(text, multiline=True)
    if shutil.which("less"):
        env = {k: v for k, v in os.environ.items() if k not in {"LESSOPEN", "LESSCLOSE"}}
        subprocess.run(["less", "-F", "-X"], input=text.encode(), env=env | {"LESSSECURE": "1"}, check=False)
    else:
        say(text)


def diff_files(diff: str) -> list[tuple[str, list[str]]]:
    """(file, lines from the first "@@" on) for each file of a git diff. Package text cannot forge a
    heading: inside a file every line starts with " ", "+", "-", "\\" or "@@"."""
    files: list[tuple[str, list[str]]] = []
    inside = False
    for line in diff.split("\n"):
        if line.startswith("diff --git "):
            files.append((line.removeprefix("diff --git ").split(" b/", 1)[-1].strip('"'), []))
            inside = False
        elif files and (inside or line.startswith("@@")):
            inside = True
            files[-1][1].append(line)
        elif files and line.startswith(("new file", "deleted file", "rename ", "old mode", "new mode")):
            files[-1][1].append(f"({line})")
    if any(name == "PKGBUILD" for name, _ in files):   # makes the same change readable once
        files = [(name, lines) for name, lines in files if name != ".SRCINFO"]
    return files


def show_changes(result: AurResult) -> None:
    """The changed lines, whatever was decided about them."""
    snap = result.snapshot
    if snap is None:
        return
    if not snap.base_approved:   # a difference to something that was never checked would only calm the user
        names = ", ".join(sorted({*snap.files, *snap.binary_files, *snap.symlinks}))
        say(f"  first check, there is no approved version to compare with: {clean(names)}", "dim")
        return
    rows: list[tuple[str, str]] = []
    for name, lines in diff_files(snap.diff):
        rows.append((f"  {clean(name)}", "bold"))
        for line in lines:
            if line[:1] in ("+", "-", "(") and line[1:].strip():
                text = line[0] + re.sub(r"\b([0-9a-fA-F]{12})[0-9a-fA-F]{28,}\b", r"\1…", clean(line[1:]).strip())
                rows.append((f"    {text[:MAX_WIDTH]}{'…' if len(text) > MAX_WIDTH else ''}",
                             {"+": "green", "-": "red"}.get(line[0], "dim")))
    for text, style in rows[:MAX_CHANGED] or [("  no changed files", "dim")]:
        say(text, style)
    if len(rows) > MAX_CHANGED:
        say(f"    … {len(rows) - MAX_CHANGED} more lines, see the report", "yellow")


def show_result(result: AurResult, changes: bool = True) -> None:
    """One package on the screen; the full reasons are in the report."""
    p = result.package
    label, style = {
        Status.PENDING: ("OK", "bold green"),
        Status.UPDATED: ("UPDATED", "bold green"),
        Status.WAITING: ("WAITING", "bold cyan"),
        Status.BLACKLIST: ("BLOCKED", "bold white on red"),
        Status.AGENT: ("AGENT REJECTED", "bold red"),
        Status.NO_AGENT: ("REJECTED, NOT REVIEWED", "bold red"),
    }.get(result.status, ("NOT CHECKED", "bold yellow"))
    route = {"direct": "no agent needed", "agent": "agent"}.get(result.route, "")
    console.print()
    console.print(
        Text(clean(p.pkgbase), style="bold") + Text(f"  {clean(p.installed_version)} -> {clean(p.new_version)}  ")
        + Text(f" {label} ", style=style) + Text(f" {route}", style="dim")
    )
    if result.detail:
        say(f"  {clean(result.detail)}", "dim")
    if changes:
        show_changes(result)
    for hit in result.hits:
        say(f"  {clean(hit.name)} ({', '.join(hit.sources)}) {clean(hit.where)}", "red")
    for c in result.changes if result.status is Status.NO_AGENT else ():
        if not c.allowed:
            say(f"  ? {c.id}. {clean(c.file)}  {clean(c.note)}", "yellow")
    # Rejected ones last, next to the question that may follow.
    for d in sorted(result.agent.decisions, key=lambda d: not d.approved) if result.agent else ():
        mark, color = ("✓", "green") if d.approved else ("✗", "red")
        say(f"  {mark} {d.change.id}. {clean(d.change.file)}  {clean(d.reason)}", color)

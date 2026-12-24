from __future__ import annotations

import os
import subprocess
from collections import Counter

from .models import GuardError, VersionChange

FLATPAK = "/usr/bin/flatpak"
TIMEOUT = 120


def available() -> bool:
    return os.access(FLATPAK, os.X_OK)


def _env() -> dict[str, str]:
    env = {"LC_ALL": "C"}
    for key in ("PATH", "HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def _run(args: list[str]) -> str:
    try:
        proc = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_env(),
            timeout=TIMEOUT,
            text=True,
            errors="replace",
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise GuardError(f"{args[1]} failed") from None
    if proc.returncode != 0:
        raise GuardError(f"{args[1]} failed")
    out = proc.stdout or ""
    if isinstance(out, bytes):
        return out.decode("utf-8", "replace")
    return str(out)


def _remote_rows() -> list[tuple[str, str, str]]:
    out = _run([FLATPAK, "remote-ls", "--updates", "--columns=application,branch,version"])
    return _parse(out)


def _parse(out: str) -> list[tuple[str, str, str]]:
    rows: list[tuple[str, str, str]] = []
    for line in out.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        app = parts[0].strip()
        if not app:
            continue
        branch = parts[1].strip() if len(parts) > 1 else ""
        value = parts[2].strip() if len(parts) > 2 else ""
        rows.append((app, branch, value))
    return rows


def _list_rows(columns: str) -> list[tuple[str, str, str]]:
    out = _run([FLATPAK, "list", f"--columns={columns}"])
    return _parse(out)


def _named(rows: list[tuple[str, str, str]]) -> dict[tuple[str, str], tuple[str, str]]:
    counts = Counter(app for app, _branch, _value in rows)
    named: dict[tuple[str, str], tuple[str, str]] = {}
    for app, branch, value in rows:
        name = f"{app}//{branch}" if counts[app] > 1 and branch else app
        named[(app, branch)] = (name, value or "-")
    return named


def installed() -> dict[str, str]:
    rows = _list_rows("application,branch,version")
    return {name: value for name, value in _named(rows).values()}


def commits() -> dict[str, str]:
    rows = _list_rows("application,branch,active")
    return {name: value for name, value in _named(rows).values()}


def pending() -> list[VersionChange]:
    updates = _remote_rows()
    rows = _list_rows("application,branch,version")
    named = _named(rows)
    counts = Counter(app for app, _branch, _value in rows)
    changes: list[VersionChange] = []
    for app, branch, version in updates:
        found = named.get((app, branch))
        if found is not None:
            name, old = found
        else:
            name = f"{app}//{branch}" if counts[app] > 1 and branch else app
            old = "-"
        changes.append(VersionChange(name=name, old=old, new=version or "-"))
    return changes


def update(noninteractive: bool) -> None:
    args = [FLATPAK, "update", *(["-y", "--noninteractive"] if noninteractive else [])]
    try:
        proc = subprocess.run(args, env=_env(), check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise GuardError("update failed") from None
    if proc.returncode != 0:
        raise GuardError("update failed")

"""After an update: build tools that are no longer needed, and whether the computer must be restarted."""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Iterable
from pathlib import Path

from . import privileged, state
from .models import GuardError

MODULES = Path("/usr/lib/modules")
# Programs keep using the old version of these until the next start.
CORE = re.compile(r"systemd|glibc|(?:amd|intel)-ucode|linux-firmware(?:-\w+)?|nvidia(?:-\w+)*-utils|dbus-broker|mesa")


def removable(names: Iterable[str]) -> list[str]:
    """Those of the names that pacman still lists as a dependency and that nothing outside this list uses.

    A package that the user installed by hand in the meantime is "explicitly installed" for pacman, and
    what it needs is "required": neither can end up here."""
    wanted = sorted(set(names))
    if not wanted:
        return []
    done = subprocess.run(
        ["/usr/bin/pacman", "-Qi", "--", *wanted], capture_output=True, text=True, errors="replace",
        stdin=subprocess.DEVNULL, env={"LC_ALL": "C", "PATH": "/usr/bin"}, check=False)
    users: dict[str, set[str]] = {}
    for block in done.stdout.split("\n\n"):
        fields = dict(re.findall(r"(?m)^(\w[\w ]*?)\s*: (.*)$", block))
        if fields.get("Install Reason") == "Installed as a dependency for another package" and all(
                k in fields for k in ("Name", "Required By", "Optional For")):
            users[fields["Name"]] = {
                n for k in ("Required By", "Optional For") for n in fields[k].split() if n != "None"}
    while used := {name for name, by in users.items() if by - users.keys()}:
        for name in used:
            del users[name]
    return sorted(users)


def remove(names: list[str], noconfirm: bool) -> None:
    code = privileged.run(privileged.pacman_remove(names, noconfirm)).returncode
    if code != 0:
        raise GuardError(f"the build tools could not be removed, pacman failed with exit code {code}")
    state.forget_build_tools(names)


def restart_reason(updated: Iterable[str]) -> str:
    """Why the computer should be restarted, "" if there is no reason."""
    try:
        kernels = {p.parent.name for p in MODULES.glob("*/pkgbase")}
    except OSError:
        kernels = set()
    if kernels and os.uname().release not in kernels:
        return "the running kernel was replaced, new devices may not work until then"
    core = sorted(n for n in updated if CORE.fullmatch(n))
    return f"updated while in use: {', '.join(core)}" if core else ""

"""Keep one copy of /boot on the system partition.

Timeshift's BTRFS mode cannot include /boot when it is a separate FAT partition. The copy lies
inside the root subvolume and is refreshed before the snapshot, so every Timeshift snapshot holds
the /boot that belongs to it. Files that did not change use no extra space.
"""

from __future__ import annotations

import os
import re

from . import privileged
from .models import GuardError


def sync() -> str:
    """Copy what changed in /boot and describe it in one line. "" if /boot needs no copy."""
    if not os.path.ismount("/boot"):
        return ""
    if privileged.run(privileged.boot_directory()).returncode != 0:
        raise GuardError("cannot create the /boot copy folder")
    done = privileged.run(privileged.boot_copy(), capture=True)
    if done.returncode != 0:
        raise GuardError("copying /boot failed")
    changed = [line for line in done.stdout.splitlines() if re.match(r"(?:>f|\*deleting)", line)]
    if not changed:
        return "/boot copy is up to date"
    return f"/boot copy updated ({len(changed)} files)"

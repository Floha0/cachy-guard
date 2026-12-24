"""Take a Timeshift snapshot when the system differs from the newest one."""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from . import privileged
from .models import GuardError

CONFIG = Path("/etc/timeshift/timeshift.json")
LOCK = Path("/run/lock/timeshift/lock")


@dataclass(frozen=True)
class Difference:
    latest: str | None   # name of the newest snapshot
    first: str | None    # first differing path, None = no difference
    reason: str = ""     # why the comparison was not possible; then a backup is due

    @property
    def backup_needed(self) -> bool:
        return self.latest is None or self.first is not None or bool(self.reason)


def available() -> str | None:
    if not os.access("/usr/bin/timeshift", os.X_OK):
        return "timeshift is not installed"
    if not CONFIG.is_file():
        return "timeshift is not set up yet"
    return None


def busy() -> bool:
    """Timeshift refuses to do anything while its window is open or another backup is running."""
    try:
        pid = int(LOCK.read_text("ascii").split(";")[0])   # "4670;"
        return Path(f"/proc/{pid}/comm").read_text("utf-8").startswith("timeshift")
    except (OSError, ValueError):
        return False


def snapshots() -> list[str]:
    done = privileged.run(privileged.timeshift_list(), capture=True)
    if done.returncode != 0:
        said = [line.strip() for line in done.stdout.splitlines() if line.strip()]
        raise GuardError("timeshift could not list its snapshots" + (f": {said[-1][:200]}" if said else ""))
    # Rows look like "0    >  2026-12-24_02-00-01  O  comment"; a comment may hold anything.
    row = re.compile(r"\s*\d+\s+>\s+(" + privileged.SNAPSHOT_NAME.pattern + r")(?:\s|$)")
    return sorted(m.group(1) for line in done.stdout.splitlines() if (m := row.match(line)))


def _settings() -> tuple[str, bool]:
    try:
        data = json.loads(CONFIG.read_text("utf-8"))
        uuid, btrfs = data["backup_device_uuid"], data["btrfs_mode"] == "true"
    except (OSError, ValueError, KeyError, TypeError):
        raise GuardError("cannot read the timeshift settings") from None
    if not isinstance(uuid, str) or not privileged.UUID.fullmatch(uuid):
        raise GuardError("timeshift has no backup device")
    return uuid, btrfs


def _is_noise(change: str, path: str) -> bool:
    """A directory's own timestamp, or the root of another file system (/boot, /home).

    Timeshift stores those as empty directories, so they would differ on every run.
    """
    return bool(re.fullmatch(r"\.d\.\.t\.+", change)) or (path.endswith("/") and os.path.ismount(path))


def _first_difference(snapshot: Path) -> str | None:
    """Stop at the first real difference."""
    proc = subprocess.Popen(
        privileged.command(privileged.compare(snapshot)),
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace",
    )
    assert proc.stdout is not None
    try:
        for line in proc.stdout:
            change, _, path = line.rstrip("\n").partition(" ")
            path = "/" + path.strip()
            if path != "/" and not _is_noise(change, path):
                return path
    finally:
        proc.stdout.close()  # rsync ends at its next write
        try:
            code = proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            code = None
    if code != 0:
        raise GuardError("the comparison did not finish")
    return None


def difference() -> Difference:
    names = snapshots()
    if not names:
        return Difference(None, None)
    latest = names[-1]
    try:
        uuid, btrfs = _settings()
        target = privileged.mount_dir()
        target.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.path.ismount(target):
            privileged.run(privileged.umount())
        if privileged.run(privileged.mount(uuid, "btrfs" if btrfs else "auto")).returncode != 0:
            raise GuardError("cannot mount the backup device")
        try:
            inside = ("timeshift-btrfs", "@") if btrfs else ("timeshift", "localhost")
            return Difference(latest, _first_difference(target / inside[0] / "snapshots" / latest / inside[1]))
        finally:
            privileged.run(privileged.umount())
    except (GuardError, OSError) as exc:
        reason = str(exc) if isinstance(exc, GuardError) else type(exc).__name__
        return Difference(latest, None, reason)  # when in doubt, back up


def create() -> str:
    """Create a snapshot and make sure that it exists. Old ones are never deleted."""
    before = set(snapshots())
    done = privileged.run(privileged.timeshift_create())
    new = set(snapshots()) - before
    if done.returncode != 0 or not new:
        raise GuardError("timeshift did not create a snapshot")
    return max(new)

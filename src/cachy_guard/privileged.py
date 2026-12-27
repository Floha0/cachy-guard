"""The only place that may run something as root.

Every command must match one of the exact shapes below. Nothing here takes input from an AI:
models only return findings, and those never become a command.
"""

from __future__ import annotations

import os
import re
import subprocess
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .models import GuardError
from .state import build_tools, cache_dir

NAME = r"[a-zA-Z0-9@_+][a-zA-Z0-9@._+:-]*"
DEPENDENCY = re.compile(NAME + r"(?:[<>=]{1,2}[a-zA-Z0-9._+:~-]+)?")
UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
SNAPSHOT_NAME = re.compile(r"\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d")
COMMENT = "cachy-guard: before update"
BOOT_COPY = "/var/lib/cachy-guard/boot"
MOUNT_OPTIONS = {"btrfs": "ro,nosuid,nodev,noexec,subvolid=5", "auto": "ro,nosuid,nodev,noexec"}

# Changes here happen by themselves while the system runs; they are not worth a new backup.
VOLATILE = (
    "/dev/*", "/proc/*", "/sys/*", "/run/*", "/tmp/*", "/mnt/*", "/media/*", "/lost+found",
    "/home/*", "/root/.cache", "/swapfile", "/swap/*", "/timeshift", "/.snapshots",
    "/var/log/*", "/var/cache/*", "/var/tmp/*", "/var/spool/*", "/var/lib/pacman/sync",
    "/var/lib/systemd", "/var/lib/NetworkManager", "/var/lib/upower", "/var/lib/bluetooth",
    "/var/lib/colord", "/var/lib/plocate", "/var/lib/logrotate.status", "/var/lib/AccountsService",
    "/etc/timeshift", "/etc/cups/subscriptions.conf*", "/etc/adjtime",
)


def mount_dir() -> Path:
    return cache_dir() / "timeshift-mount"


def pacman_upgrade(noconfirm: bool) -> list[str]:
    return ["pacman", "-Syu", *(["--noconfirm"] if noconfirm else [])]


def pacman_dependencies(deps: list[str], noconfirm: bool) -> list[str]:
    return ["pacman", "-S", "--needed", "--asdeps", *(["--noconfirm"] if noconfirm else []), "--", *deps]


def pacman_install(paths: list[Path], noconfirm: bool) -> list[str]:
    return ["pacman", "-U", *(["--noconfirm"] if noconfirm else []), "--", *map(str, paths)]


def pacman_remove(names: list[str], noconfirm: bool) -> list[str]:
    """Without -s and -c: pacman refuses if another package still needs one of them."""
    return ["pacman", "-Rn", *(["--noconfirm"] if noconfirm else []), "--", *names]


def timeshift_list() -> list[str]:
    return ["timeshift", "--list", "--scripted"]


def timeshift_create() -> list[str]:
    return ["timeshift", "--create", "--comments", COMMENT, "--tags", "O", "--scripted"]


def mount(uuid: str, kind: str) -> list[str]:
    return ["mount", "-t", kind, "-o", MOUNT_OPTIONS[kind], "--", f"/dev/disk/by-uuid/{uuid}", str(mount_dir())]


def boot_directory() -> list[str]:
    return ["install", "-d", "-m", "700", "--", BOOT_COPY]


def boot_copy() -> list[str]:
    """Checksums, because FAT time stamps are coarse; only files that differ are written."""
    return [
        "rsync", "-rt", "--checksum", "--modify-window=2", "--delete", "--delay-updates",
        "--out-format=%i %n", "--", "/boot/", f"{BOOT_COPY}/",
    ]


def umount() -> list[str]:
    return ["umount", "-l", "--", str(mount_dir())]


def compare(snapshot: Path) -> list[str]:
    """rsync as a comparison only: --dry-run, onto a read-only mount."""
    return [
        "timeout", "-k", "5", "300", "rsync", "--dry-run", "-rlptgoDx", "--delete",
        "--out-format=%i %n", *(f"--exclude={p}" for p in VOLATILE), "--", "/", f"{snapshot}/",
    ]


def _allowed(argv: list[str]) -> bool:
    fixed = [pacman_upgrade(False), pacman_upgrade(True), timeshift_list(), timeshift_create(), umount(),
             boot_directory(), boot_copy()]
    if argv in fixed:
        return True
    if not argv or "--" not in argv:
        return False
    at = argv.index("--")
    rest = argv[at + 1:]
    if not rest:
        return False
    head = argv[: at + 1]
    if argv[:2] == ["pacman", "-S"]:
        return head in (pacman_dependencies([], False), pacman_dependencies([], True)) and all(
            DEPENDENCY.fullmatch(d) for d in rest)
    if argv[:2] == ["pacman", "-U"]:
        return head in (pacman_install([], False), pacman_install([], True)) and all(map(_is_built_package, rest))
    if argv[:2] == ["pacman", "-Rn"]:   # only what this program itself installed for a build
        return head in (pacman_remove([], False), pacman_remove([], True)) and set(rest) <= build_tools() and all(
            re.fullmatch(NAME, n) for n in rest)
    if argv[0] == "mount":
        uuid = rest[0].removeprefix("/dev/disk/by-uuid/")
        return bool(UUID.fullmatch(uuid)) and any(argv == mount(uuid, kind) for kind in MOUNT_OPTIONS)
    if argv[0] == "timeout":
        root = Path(rest[-1].rstrip("/"))
        return len(rest) == 2 and argv == compare(root) and _is_snapshot(root)
    return False


def _is_built_package(name: str) -> bool:
    path, root = Path(name), cache_dir() / "build"
    return (
        path.is_absolute() and ".." not in path.parts and ".pkg.tar" in path.name
        and path.is_relative_to(root) and path.is_file()
        and path.resolve() == root.resolve() / path.relative_to(root)  # no symlink on the way
    )


def _is_snapshot(path: Path) -> bool:
    base = mount_dir()
    return any(
        path == base / top / "snapshots" / path.parent.name / leaf and SNAPSHOT_NAME.fullmatch(path.parent.name)
        for top, leaf in (("timeshift-btrfs", "@"), ("timeshift", "localhost"))
    )


def command(argv: list[str]) -> list[str]:
    """Check argv against the list and return it with sudo and absolute program paths."""
    if not _allowed(argv):
        raise GuardError("refused to run a command as root that is not on the allowed list")
    program = f"/usr/bin/{argv[0]}"
    for name in ("sudo", "doas", "run0"):
        if os.access(f"/usr/bin/{name}", os.X_OK):
            return [f"/usr/bin/{name}", program, *argv[1:]]
    raise GuardError("sudo, doas or run0 is required")


def run(argv: list[str], capture: bool = False) -> subprocess.CompletedProcess[str]:
    full = command(argv)
    try:
        proc = subprocess.Popen(full, text=True, errors="replace", stdout=subprocess.PIPE if capture else None)
    except OSError as exc:
        raise GuardError(f"cannot run {argv[0]}: {type(exc).__name__}") from None
    try:
        out, _ = proc.communicate()
    except KeyboardInterrupt:
        # Ctrl+C reached the command as well. A root process cannot be killed from here, and pacman
        # must be allowed to finish cleanly, so wait for it and then stop the run.
        while True:
            try:
                proc.communicate()
                break
            except KeyboardInterrupt:
                continue
        raise
    return subprocess.CompletedProcess(full, proc.returncode, out)


@contextmanager
def authorised() -> Iterator[None]:
    """Ask for the password once at the start and keep it valid, so that a long build does not end
    at a question nobody answers. Only sudo offers this."""
    sudo = "/usr/bin/sudo"
    if not os.access(sudo, os.X_OK):
        yield
        return
    if subprocess.run([sudo, "-v"], check=False).returncode != 0:
        raise GuardError("no root permission, nothing was updated")
    done = threading.Event()

    def refresh() -> None:
        while not done.wait(50):
            subprocess.run([sudo, "-n", "-v"], check=False, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    threading.Thread(target=refresh, daemon=True).start()
    try:
        yield
    finally:
        done.set()

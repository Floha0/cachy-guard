import os
import re
import signal
from pathlib import Path
from subprocess import CompletedProcess

import pytest

from cachy_guard import backup, privileged as p
from cachy_guard.models import GuardError

UUID = "01234567-89ab-cdef-0123-456789abcdef"
SNAP = "2026-12-24_02-00-01"


@pytest.fixture(autouse=True)
def cache(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    return tmp_path / "cachy-guard"


def package(cache, name="a-1-1-x86_64.pkg.tar.zst"):
    path = cache / "build" / "a-x" / "out" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"")
    return path


def test_allowed(cache):
    snap = p.mount_dir() / "timeshift-btrfs/snapshots" / SNAP / "@"
    for argv in (
        p.pacman_upgrade(True), p.pacman_dependencies(["go", "lib>=1:2.0-1"], False),
        p.pacman_install([package(cache)], True), p.timeshift_list(), p.timeshift_create(),
        p.mount(UUID, "btrfs"), p.mount(UUID, "auto"), p.umount(), p.compare(snap),
    ):
        full = p.command(argv)
        assert full[1] == f"/usr/bin/{argv[0]}" and full[2:] == argv[1:]


@pytest.mark.parametrize("argv", [
    ["bash", "-c", "id"], ["pacman", "-Rns", "--", "linux"], ["pacman", "-Syu", "--overwrite=*"],
    ["pacman", "-S", "--needed", "--asdeps", "--", "--config=/tmp/x"],
    ["pacman", "-S", "--needed", "--asdeps", "--", "a;id"],
    ["pacman", "-S", "--needed", "--asdeps", "--"],
    ["pacman", "-U", "--", "/tmp/evil-1-1-any.pkg.tar.zst"],
    ["pacman", "-U", "--", "https://x.example/a.pkg.tar.zst"],
    ["timeshift", "--delete-all"], ["timeshift", "--restore"],
    ["timeshift", "--create", "--comments", "x", "--tags", "O", "--scripted"],
    ["mount", "-t", "btrfs", "-o", "rw,subvolid=5", "--", f"/dev/disk/by-uuid/{UUID}", "/mnt"],
    ["umount", "-l", "--", "/"], [],
])
def test_refused(argv):
    with pytest.raises(GuardError):
        p.command(argv)


def test_refused_paths(cache):
    link = cache / "build" / "l.pkg.tar.zst"
    package(cache)
    link.symlink_to("/etc/passwd")
    for path in (link, cache / "build" / ".." / "x.pkg.tar.zst", cache / "build" / "none.pkg.tar.zst"):
        with pytest.raises(GuardError):
            p.command(p.pacman_install([path], True))
    for snap in (Path("/etc"), p.mount_dir() / "timeshift-btrfs/snapshots/../x/@"):
        with pytest.raises(GuardError):
            p.command(p.compare(snap))
    changed = [a for a in p.compare(p.mount_dir() / "timeshift/snapshots" / SNAP / "localhost") if a != "--dry-run"]
    with pytest.raises(GuardError):
        p.command(changed)


def test_nothing_else_uses_root_or_a_shell():
    root = Path(p.__file__).parent
    for path in root.rglob("*.py"):
        text = path.read_text()
        assert "shell=True" not in text and "os.system" not in text, path
        if path.name != "privileged.py":
            assert not re.search(r"""["'](?:/usr/bin/)?(?:sudo|doas|run0|pkexec)["']""", text) or path.name in ("rules.py", "lists.py"), path  # these two only search for the word


LISTING = f"Num     Name                 Tags  Description\n0    >  2026-12-20_01-00-00  D\n1    >  {SNAP}  O  9 > 2099-01-01_00-00-00\n"


@pytest.fixture
def system(monkeypatch, tmp_path):
    calls = []

    def run(argv, capture=False):
        p.command(argv)
        calls.append(argv)
        return CompletedProcess(argv, 0, LISTING if capture else None)
    monkeypatch.setattr(p, "run", run)
    config = tmp_path / "timeshift.json"
    config.write_text(f'{{"backup_device_uuid": "{UUID}", "btrfs_mode": "true"}}')
    monkeypatch.setattr(backup, "CONFIG", config)
    return calls


def fake_rsync(monkeypatch, tmp_path, output, code=0):
    script = tmp_path / "rsync.sh"
    script.write_text(f"printf '%s' '{output}'\nexit {code}\n")
    monkeypatch.setattr(p, "command", lambda argv: ["/bin/sh", str(script)])


def test_snapshot_names(system):
    assert backup.snapshots()[-1] == SNAP


@pytest.mark.parametrize("output, code, first, needed", [
    ("", 0, None, False),
    (".d..t...... etc/\n", 0, None, False),
    (".d..t...... etc/\n>f.st...... etc/a b\n", 0, "/etc/a b", True),
    ("*deleting   usr/bin/x\n", 0, "/usr/bin/x", True),
    ("", 23, None, True),
])
def test_difference(system, monkeypatch, tmp_path, output, code, first, needed):
    fake_rsync(monkeypatch, tmp_path, output, code)
    d = backup.difference()
    assert (d.latest, d.first, d.backup_needed) == (SNAP, first, needed)
    assert system[-1] == p.umount()


def test_other_file_systems_are_not_a_difference(system, monkeypatch, tmp_path):
    monkeypatch.setattr(backup.os.path, "ismount", lambda p: str(p) == "/boot/")
    fake_rsync(monkeypatch, tmp_path, ".d..tp..... boot/\n")
    assert not backup.difference().backup_needed
    fake_rsync(monkeypatch, tmp_path, ".d..tp..... boot/\n.d...p..... etc/\n")
    assert backup.difference().first == "/etc/"


def test_create_must_produce_a_snapshot(system):
    with pytest.raises(GuardError):
        backup.create()


def test_boot_copy_has_one_fixed_target():
    assert p.command(p.boot_copy())[-2:] == ["/boot/", "/var/lib/cachy-guard/boot/"]
    assert p.command(p.boot_directory())
    for bad in (p.boot_copy()[:-1] + ["/etc/"], p.boot_copy()[:-2] + ["/etc/", "/var/lib/cachy-guard/boot/"],
                p.boot_directory()[:-1] + ["/etc"], p.boot_copy() + ["/x"]):
        with pytest.raises(GuardError):
            p.command(bad)


def test_boot_sync(monkeypatch):
    from cachy_guard import boot
    calls = []

    def run(argv, capture=False):
        calls.append(argv)
        return CompletedProcess(argv, 0, ">fc.t...... vmlinuz\n.d..t...... ./\n*deleting   old\n")
    monkeypatch.setattr(p, "run", run)
    monkeypatch.setattr(boot.os.path, "ismount", lambda path: False)
    assert boot.sync() == "" and calls == []          # never mirror an unmounted, empty /boot
    monkeypatch.setattr(boot.os.path, "ismount", lambda path: True)
    assert "2" in boot.sync() and calls == [p.boot_directory(), p.boot_copy()]
    monkeypatch.setattr(p, "run", lambda argv, capture=False: CompletedProcess(argv, 1, ""))
    with pytest.raises(GuardError):
        boot.sync()


def test_timeshift_busy(monkeypatch, tmp_path):
    import os
    lock = tmp_path / "lock"
    monkeypatch.setattr(backup, "LOCK", lock)
    assert not backup.busy()
    for content in ("", "x", "999999999", str(os.getpid())):    # stale, damaged, or another program's number
        lock.write_text(content)
        assert not backup.busy()
    lock.write_text("4670;")
    monkeypatch.setattr(backup, "Path", lambda path: tmp_path / path.strip("/").replace("/", "_"))
    (tmp_path / "proc_4670_comm").write_text("timeshift-gtk\n")
    assert backup.busy()


def test_timeshift_error_is_passed_on(monkeypatch):
    monkeypatch.setattr(p, "run", lambda argv, capture=False: CompletedProcess(argv, 1, "x\nAnother instance is running\n\n"))
    with pytest.raises(GuardError, match="Another instance"):
        backup.snapshots()


def test_ctrl_c_waits_for_the_root_command_and_stops_the_run(monkeypatch, tmp_path):
    """The command gets the same signal from the terminal and must be able to finish cleanly."""
    done = tmp_path / "done"
    monkeypatch.setattr(p, "command", lambda argv: ["/bin/sh", "-c", f"kill -INT {os.getpid()}; sleep 0.3; echo x > {done}"])
    before = signal.signal(signal.SIGINT, signal.default_int_handler)   # a background shell ignores it
    try:
        with pytest.raises(KeyboardInterrupt):
            p.run(["pacman"])
    finally:
        signal.signal(signal.SIGINT, before)
    assert done.exists()


def test_password_is_asked_once_and_refusal_stops(monkeypatch):
    calls = []
    monkeypatch.setattr(p.os, "access", lambda path, mode: True)
    monkeypatch.setattr(p.subprocess, "run", lambda argv, **k: calls.append(argv) or CompletedProcess(argv, len(calls) - 1))
    with p.authorised():
        pass
    assert calls == [["/usr/bin/sudo", "-v"]]
    with pytest.raises(p.GuardError), p.authorised():
        pytest.fail("must not go on")

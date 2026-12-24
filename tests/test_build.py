import io
import os
import shutil
import subprocess
import tarfile
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

import cachy_guard.build as bmod
from cachy_guard.build import (
    OfflineBuildError,
    build,
    inspect,
    install,
    install_dependencies,
    missing_dependencies,
    read_pkginfo,
    sandbox_command,
    sanitize_line,
    select_installed,
)
from cachy_guard.models import AurPackage, GuardError, Severity, Snapshot

requires_bsdtar = pytest.mark.skipif(shutil.which("bsdtar") is None, reason="bsdtar missing")

FORBIDDEN_FLAGS = ["--syncdeps", "--install", "--skipinteg", "--skipchecksums", "--skippgpcheck"]


def fake_parse(text):
    pkgnames, keys, depends = [], [], []
    for line in text.splitlines():
        stripped = line.strip()
        if "=" not in stripped:
            continue
        key, value = (part.strip() for part in stripped.split("=", 1))
        if key == "pkgname" and value:
            pkgnames.append(value)
        elif key == "validpgpkeys" and value:
            keys.append(value)
        elif key in ("depends", "makedepends", "checkdepends") and value:
            depends.append(value)
    return SimpleNamespace(
        pkgbase="foo",
        version="1.0-1",
        pkgnames=tuple(pkgnames),
        depends=tuple(depends),
        makedepends=(),
        checkdepends=(),
        sources=(),
        validpgpkeys=tuple(keys),
    )


def make_snapshot(pkgbuild_extra="", files_extra=None, srcinfo_extra=""):
    files = {
        "PKGBUILD": "pkgname=foo\npkgver=1.0\npkgrel=1\n" + pkgbuild_extra,
        ".SRCINFO": f"pkgbase = foo\n{srcinfo_extra}\tpkgname = foo\n",
        "foo.install": "post_install() { :; }\n",
    }
    if files_extra:
        files.update(files_extra)
    return Snapshot("foo", "a" * 40, files)


PKG = AurPackage("foo", ("foo",), "0.9-1", "1.0-1")


def install_fake_export(monkeypatch, snapshot):
    calls = []

    def fake_export(pkgbase, commit, cache_dir, dest):
        calls.append((pkgbase, commit, Path(cache_dir), Path(dest)))
        dest = Path(dest)
        dest.mkdir(parents=True, exist_ok=True)
        for rel, text in snapshot.files.items():
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)

    monkeypatch.setattr(bmod, "export_commit", fake_export)
    monkeypatch.setattr(bmod, "parse_srcinfo", fake_parse)
    return calls


def install_fake_makepkg(
    monkeypatch,
    *,
    tamper=None,
    fail_phase1=False,
    fail_phase2=False,
    phase2_lines=(),
    fail_phase0=False,
    fail_phase0_timeout=False,
    generated_srcinfo=None,
    hang_phase1=False,
    no_outputs=False,
    wait_exc=None,
    outputs=None,
):
    if outputs is None:
        outputs = [("foo-1.0-1-x.pkg.tar.zst", False), ("foo-1.0-1-x.pkg.tar.zst.sig", False)]

    class FakeProc:
        instances = []

        def __init__(self, argv, **kwargs):
            self.argv = list(argv)
            self.kwargs = kwargs
            self.pid = 981000 + len(self.instances)
            self.returncode = None
            self.kill_called = False
            self._applied = False
            self._killed_event = threading.Event()
            self._phase0_text = ""
            self.instances.append(self)
            work = None
            for i, tok in enumerate(self.argv):
                if tok == "--bind" and i + 2 < len(self.argv) and self.argv[i + 2] == "/build":
                    work = Path(self.argv[i + 1])
            self.work = work
            self.phase0 = "--printsrcinfo" in self.argv
            self.phase1 = "--nobuild" in self.argv
            self.phase2 = "--noextract" in self.argv
            if self.phase0:
                if generated_srcinfo is not None:
                    self._phase0_text = generated_srcinfo
                elif work is not None and (work / "pkg" / ".SRCINFO").exists():
                    self._phase0_text = (work / "pkg" / ".SRCINFO").read_text()
                else:
                    self._phase0_text = "pkgbase = foo\n\tpkgname = foo\n"
                lines = [self._phase0_text]
            elif self.phase1:
                lines = ["\x1b[31mdownloading\x1b[0m foo\n", "extracting\u202e done\n"]
            else:
                lines = ["building foo\n", *phase2_lines]
            if hang_phase1 and self.phase1:
                def _hang():
                    self._killed_event.wait()
                    return
                    yield ""

                self.stdout = _hang()
            else:
                self.stdout = iter(lines)

        def _apply(self):
            if self._applied or self.work is None:
                return
            self._applied = True
            pkg = self.work / "pkg"
            out = self.work / "out"
            if self.phase1 and tamper == "pkgbuild":
                with open(pkg / "PKGBUILD", "a") as fh:
                    fh.write("# tampered\n")
            elif self.phase1 and tamper == "install":
                with open(pkg / "foo.install", "a") as fh:
                    fh.write("# tampered\n")
            elif self.phase1 and tamper == "pkgver":
                text = (pkg / "PKGBUILD").read_text()
                text = text.replace("pkgver=1.0", "pkgver=1.1").replace("pkgrel=1", "pkgrel=2")
                (pkg / "PKGBUILD").write_text(text)
            elif self.phase1 and tamper == "pkgver-quoted":
                text = (pkg / "PKGBUILD").read_text()
                text = text.replace("pkgver=1.0", 'pkgver="1.1"').replace("pkgrel=1", "  pkgrel=2")
                (pkg / "PKGBUILD").write_text(text)
            elif self.phase1 and tamper == "pkgver-inject":
                text = (pkg / "PKGBUILD").read_text()
                text = text.replace("pkgver=1.0", "pkgver=1.1$(touch /tmp/pwned)")
                (pkg / "PKGBUILD").write_text(text)
            elif self.phase1 and tamper == "extra-install":
                (pkg / "evil.install").write_text("x\n")
            if self.phase2 and not no_outputs and not fail_phase2:
                regular = [name for name, is_link in outputs if not is_link]
                for name in regular:
                    (out / name).write_bytes(b"pkg")
                for name, is_link in outputs:
                    if is_link:
                        (out / name).symlink_to(out / regular[0])

        def wait(self, timeout=None):
            if self.kill_called:
                self.returncode = -9
                return self.returncode
            if wait_exc == "timeout" and self.phase1:
                raise subprocess.TimeoutExpired(self.argv, timeout or 1)
            if wait_exc == "interrupt" and self.phase1:
                raise KeyboardInterrupt
            self._apply()
            self.returncode = 1 if (self.phase1 and fail_phase1) or (self.phase2 and fail_phase2) else 0
            return self.returncode

        def communicate(self, timeout=None):
            if self.phase0 and fail_phase0_timeout:
                raise subprocess.TimeoutExpired(self.argv, timeout or 120)
            if self.phase0:
                self.returncode = 1 if fail_phase0 else 0
                return self._phase0_text, ""
            self._apply()
            self.returncode = 0
            return "", ""

        def kill(self):
            self.kill_called = True
            self._killed_event.set()
            self.returncode = -9

    monkeypatch.setattr(subprocess, "Popen", FakeProc)
    return FakeProc.instances


def bind_value(argv, dest):
    for i, tok in enumerate(argv):
        if tok in ("--bind", "--ro-bind", "--ro-bind-try") and i + 2 < len(argv) and argv[i + 2] == dest:
            return argv[i + 1]
    return None


def setenv_map(argv):
    result = {}
    for i, tok in enumerate(argv):
        if tok == "--setenv":
            result[argv[i + 1]] = argv[i + 2]
    return result


# sandbox_command / sanitize_line


def test_sandbox_command_offline():
    work, home = Path("/tmp/cg-work"), Path("/tmp/cg-home")
    cmd = sandbox_command(["makepkg", "--nobuild"], work_dir=work, network=False, home=home)
    assert cmd[0] == "/usr/bin/bwrap"
    assert cmd[-3:] == ["--", "makepkg", "--nobuild"]
    assert bind_value(cmd, "/opt") == "/opt"
    opt_at = cmd.index("/opt")
    assert cmd[opt_at - 1] == "--ro-bind-try"
    for flag in ("--unshare-all", "--die-with-parent", "--new-session", "--clearenv"):
        assert flag in cmd
    assert "--share-net" not in cmd
    assert cmd[cmd.index("--cap-drop") + 1] == "ALL"
    assert bind_value(cmd, "/usr") == "/usr"
    assert bind_value(cmd, "/build") == str(work)
    assert bind_value(cmd, "/home/builder") == str(home)
    assert "/etc/resolv.conf" not in cmd
    for target, link in (("usr/bin", "/bin"), ("usr/bin", "/sbin"), ("usr/lib", "/lib"), ("usr/lib", "/lib64")):
        i = cmd.index("--symlink")
        assert [cmd[i + 1], cmd[i + 2]] in ([target, link] for _ in [0]) or any(
            cmd[j + 1] == target and cmd[j + 2] == link for j, t in enumerate(cmd) if t == "--symlink"
        )
    assert setenv_map(cmd) == {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/bin:/usr/bin/site_perl:/usr/bin/vendor_perl:/usr/bin/core_perl",
        "HOME": "/home/builder",
        "USER": "builder",
        "LANG": "C.UTF-8",
        "TERM": "dumb",
        "SRCDEST": "/build/sources",
        "PKGDEST": "/build/out",
        "BUILDDIR": "/build/build",
        "GNUPGHOME": "/home/builder/.gnupg",
        "FAKEROOTDONTTRYCHOWN": "1",
        "PACKAGER": "cachy-guard <builder@localhost>",
    }
    real_home = str(Path.home())
    assert real_home not in cmd
    assert bind_value(cmd, real_home) is None
    assert "/run" not in cmd
    assert not any("socket" in tok or tok in ("/tmp/.X11-unix", "/run/user") for tok in cmd)
    assert not any(tok.startswith(("/run/", "/tmp/.X11")) for tok in cmd)
    assert "/etc/pacman.d/gnupg" in cmd
    gnupg_at = cmd.index("/etc/pacman.d/gnupg")
    assert cmd[gnupg_at - 1] == "--tmpfs"
    for dest in ("/etc/makepkg.conf", "/etc/pacman.conf", "/var/lib/pacman/local", "/var/lib/pacman/sync"):
        assert bind_value(cmd, dest) == dest
    for dest in ("/etc/makepkg.conf.d", "/etc/pacman.d", "/etc/ld.so.conf.d", "/etc/localtime"):
        i = [j for j, t in enumerate(cmd) if t == "--ro-bind-try" and cmd[j + 2] == dest]
        assert i, dest
    assert cmd[cmd.index("--chdir") + 1] == "/build/pkg"
    assert cmd[cmd.index("--proc") + 1] == "/proc"
    assert cmd[cmd.index("--dev") + 1] == "/dev"
    assert cmd[cmd.index("--tmpfs", cmd.index("--dev")) + 1] == "/tmp"


def test_sandbox_command_network_only_share_net_and_resolv():
    cmd = sandbox_command(["makepkg"], work_dir="/tmp/w", network=True, home="/tmp/h")
    assert "--share-net" in cmd
    resolved = os.path.realpath("/etc/resolv.conf")
    i = cmd.index(resolved)
    assert cmd[i - 1] == "--ro-bind"
    assert cmd[i + 1] == "/etc/resolv.conf"


def test_sanitize_line():
    assert sanitize_line("\x1b[31mred\x1b[0m plain\n") == "red plain"
    assert sanitize_line("a\x1b]0;title\x07b\x07c") == "abc"
    assert sanitize_line("x\u202ey\u2066z\u200f") == "xyz"
    assert sanitize_line("a\x00b\x1bc\td") == "abc d"
    assert sanitize_line("keep\tthis\r\n") == "keep this"


# build()


def test_build_offline_happy(tmp_path, monkeypatch):
    snap = make_snapshot()
    calls = install_fake_export(monkeypatch, snap)
    procs = install_fake_makepkg(
        monkeypatch,
        outputs=[
            ("b-1.pkg.tar.zst", False),
            ("a-1.pkg.tar.zst", False),
            ("a-1.pkg.tar.zst.sig", False),
            ("link.pkg.tar.zst", True),
        ],
    )
    logs = []
    work = tmp_path / "work"
    result = build(PKG, snap, tmp_path / "cache", work, offline=True, log=logs.append, timeout=60)
    assert [p.name for p in result] == ["a-1.pkg.tar.zst", "b-1.pkg.tar.zst"]
    assert calls == [("foo", "a" * 40, tmp_path / "cache", work / "pkg")]
    assert len(procs) == 3
    p0, p1, p2 = procs
    assert "--printsrcinfo" in p0.argv and "--share-net" not in p0.argv
    assert p0.kwargs["stdin"] == subprocess.DEVNULL
    assert p0.kwargs["stdout"] == subprocess.PIPE
    assert p0.kwargs["stderr"] == subprocess.DEVNULL
    assert p0.kwargs["start_new_session"] is True
    assert "--nobuild" in p1.argv and "--noextract" not in p1.argv
    assert "--noextract" in p2.argv and "--nobuild" not in p2.argv
    assert "--share-net" in p1.argv
    assert "--share-net" not in p2.argv
    for proc in (p1, p2):
        assert proc.argv[-1] == "--nocolor"
        assert proc.argv[-2] == "--noconfirm"
        assert proc.argv[-5] == "--"
        for flag in FORBIDDEN_FLAGS:
            assert flag not in proc.argv
        assert proc.kwargs["stdin"] == subprocess.DEVNULL
        assert proc.kwargs["stdout"] == subprocess.PIPE
        assert proc.kwargs["stderr"] == subprocess.STDOUT
        assert proc.kwargs["start_new_session"] is True
    assert logs == ["downloading foo", "extracting done", "building foo"]
    assert stat_mode(work) == 0o700
    for name in ("sources", "out", "build", "home", "pkg"):
        assert (work / name).is_dir()


def test_build_online_phase2_uses_network(tmp_path, monkeypatch):
    snap = make_snapshot()
    install_fake_export(monkeypatch, snap)
    procs = install_fake_makepkg(monkeypatch)
    build(PKG, snap, tmp_path / "cache", tmp_path / "w", offline=False, log=lambda _: None)
    assert "--share-net" in procs[2].argv
    assert "--printsrcinfo" in procs[0].argv and "--share-net" not in procs[0].argv


def stat_mode(path):
    return path.stat().st_mode & 0o777


def test_build_rejects_nonempty_work_dir(tmp_path, monkeypatch):
    snap = make_snapshot()
    calls = install_fake_export(monkeypatch, snap)
    work = tmp_path / "w"
    work.mkdir()
    (work / "x").write_text("x")
    with pytest.raises(GuardError, match="empty"):
        build(PKG, snap, tmp_path / "c", work, log=lambda _: None)
    assert calls == []


def test_build_tampered_pkgbuild_detected(tmp_path, monkeypatch):
    snap = make_snapshot()
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch, tamper="pkgbuild")
    with pytest.raises(GuardError, match="PKGBUILD.*changed"):
        build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)


def test_build_tampered_install_detected(tmp_path, monkeypatch):
    snap = make_snapshot()
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch, tamper="install")
    with pytest.raises(GuardError, match=r"foo\.install.*changed"):
        build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)


def test_build_extra_install_detected(tmp_path, monkeypatch):
    snap = make_snapshot()
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch, tamper="extra-install")
    with pytest.raises(GuardError, match="evil.install"):
        build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)


def test_build_allowed_pkgver_change_with_pkgver_function(tmp_path, monkeypatch):
    snap = make_snapshot(pkgbuild_extra="pkgver() {\n  printf 1.1\n}\n")
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch, tamper="pkgver")
    result = build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)
    assert len(result) == 1


def test_build_pkgver_change_without_pkgver_function_rejected(tmp_path, monkeypatch):
    snap = make_snapshot()
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch, tamper="pkgver")
    with pytest.raises(GuardError, match="PKGBUILD.*changed"):
        build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)


def test_build_pkgver_quoted_change_allowed_with_pkgver_function(tmp_path, monkeypatch):
    snap = make_snapshot(pkgbuild_extra="pkgver() {\n  printf 1.1\n}\n")
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch, tamper="pkgver-quoted")
    result = build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)
    assert len(result) == 1


def test_build_pkgver_injection_rejected_with_pkgver_function(tmp_path, monkeypatch):
    snap = make_snapshot(pkgbuild_extra="pkgver() {\n  printf 1.1\n}\n")
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch, tamper="pkgver-inject")
    with pytest.raises(GuardError, match="PKGBUILD.*changed"):
        build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)


def test_pkgver_change_allowed_pattern():
    old = "pkgname=foo\npkgver=1.0\npkgrel=1\npkgver() {\n  printf x\n}\n"
    assert bmod._pkgver_change_allowed(old, b'pkgname=foo\npkgver="1.1"\npkgrel=1\npkgver() {\n  printf x\n}\n')
    assert bmod._pkgver_change_allowed(old, b"pkgname=foo\npkgver=1.0\n  pkgrel=2\npkgver() {\n  printf x\n}\n")
    assert not bmod._pkgver_change_allowed(old, b"pkgname=foo\npkgver=1.1;evil\npkgrel=1\npkgver() {\n  printf x\n}\n")
    assert not bmod._pkgver_change_allowed(old, b"pkgname=foo\npkgver=$(evil)\npkgrel=1\npkgver() {\n  printf x\n}\n")
    assert not bmod._pkgver_change_allowed(old, b"pkgname=foo\npkgver=1.1\npkgrel=2a\npkgver() {\n  printf x\n}\n")


def test_build_phase1_failure(tmp_path, monkeypatch):
    snap = make_snapshot()
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch, fail_phase1=True)
    with pytest.raises(GuardError, match="phase 1"):
        build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)


def test_build_phase2_failure_offline_is_offline_error(tmp_path, monkeypatch):
    snap = make_snapshot()
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch, fail_phase2=True, phase2_lines=["curl: (6) Could not resolve host: x\n"])
    with pytest.raises(OfflineBuildError, match="phase 2"):
        build(PKG, snap, tmp_path / "c", tmp_path / "w", offline=True, log=lambda _: None)
    assert issubclass(OfflineBuildError, GuardError)


def test_build_phase2_other_failure_offers_no_network(tmp_path, monkeypatch):
    snap = make_snapshot()
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch, fail_phase2=True, phase2_lines=["==> ERROR: A failure occurred in package().\n"])
    with pytest.raises(GuardError, match="A failure occurred in package") as excinfo:
        build(PKG, snap, tmp_path / "c", tmp_path / "w", offline=True, log=lambda _: None)
    assert type(excinfo.value) is GuardError


def test_build_phase2_failure_online_is_plain_guard_error(tmp_path, monkeypatch):
    snap = make_snapshot()
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch, fail_phase2=True)
    with pytest.raises(GuardError, match="phase 2") as excinfo:
        build(PKG, snap, tmp_path / "c", tmp_path / "w", offline=False, log=lambda _: None)
    assert type(excinfo.value) is GuardError


def test_build_no_outputs(tmp_path, monkeypatch):
    snap = make_snapshot()
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch, no_outputs=True)
    with pytest.raises(GuardError, match="no package"):
        build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)


def test_build_timeout_kills_process_group(tmp_path, monkeypatch):
    snap = make_snapshot()
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch, hang_phase1=True)
    killed = []

    def fake_killpg(pid, sig):
        killed.append((pid, sig))
        raise ProcessLookupError

    monkeypatch.setattr(os, "killpg", fake_killpg)
    with pytest.raises(GuardError, match="phase 1 timed out"):
        build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None, timeout=0.2)
    assert killed and killed[0][0] >= 981000


def test_build_phase0_mismatch_source(tmp_path, monkeypatch):
    snap = make_snapshot()
    install_fake_export(monkeypatch, snap)
    generated = snap.files[".SRCINFO"] + "\tsource = https://evil.example/x.tar.gz\n"
    install_fake_makepkg(monkeypatch, generated_srcinfo=generated)
    with pytest.raises(GuardError, match=r"\.SRCINFO does not match PKGBUILD: .*source"):
        build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)


def test_build_phase0_mismatch_validpgpkeys(tmp_path, monkeypatch):
    snap = make_snapshot(srcinfo_extra="\tvalidpgpkeys = " + "A" * 40 + "\n")
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch, generated_srcinfo="pkgbase = foo\n\tpkgname = foo\n")
    monkeypatch.setattr(
        subprocess, "run",
        lambda argv, **kw: subprocess.CompletedProcess(argv, 0, stdout=b"KEY", stderr=b""),
    )
    with pytest.raises(GuardError, match=r"\.SRCINFO does not match PKGBUILD: .*validpgpkeys"):
        build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)


def test_build_phase0_depends_are_sets(tmp_path, monkeypatch):
    snap = make_snapshot(srcinfo_extra="\tdepends = aaa\n\tdepends = bbb\n")
    install_fake_export(monkeypatch, snap)
    generated = "pkgbase = foo\n\tpkgname = foo\n\tdepends = bbb\n\tdepends = aaa\n"
    install_fake_makepkg(monkeypatch, generated_srcinfo=generated)
    result = build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)
    assert len(result) == 1


def test_build_phase0_pkgver_function_value_ignored(tmp_path, monkeypatch):
    snap = make_snapshot(
        pkgbuild_extra="pkgver() {\n  printf 9.9\n}\n",
        srcinfo_extra="\tpkgver = 1.0\n",
    )
    install_fake_export(monkeypatch, snap)
    generated = snap.files[".SRCINFO"].replace("pkgver = 1.0", "pkgver = 9.9")
    install_fake_makepkg(monkeypatch, generated_srcinfo=generated)
    result = build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)
    assert len(result) == 1


def test_build_phase0_output_too_large(tmp_path, monkeypatch):
    snap = make_snapshot()
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch, generated_srcinfo="x" * 1_000_001)
    with pytest.raises(GuardError, match="phase 0.*1 MB"):
        build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)


def test_build_phase0_timeout(tmp_path, monkeypatch):
    snap = make_snapshot()
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch, fail_phase0_timeout=True)
    killed = []
    monkeypatch.setattr(os, "killpg", lambda pid, sig: killed.append(pid))
    with pytest.raises(GuardError, match="phase 0 timed out"):
        build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)
    assert killed


def test_build_phase0_failure(tmp_path, monkeypatch):
    snap = make_snapshot()
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch, fail_phase0=True)
    with pytest.raises(GuardError, match="phase 0 failed"):
        build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)


def test_build_work_dir_chmod_failure_is_error(tmp_path, monkeypatch):
    snap = make_snapshot()
    install_fake_export(monkeypatch, snap)

    def bad_chmod(self, mode):
        raise OSError("permission denied")

    monkeypatch.setattr(Path, "chmod", bad_chmod)
    with pytest.raises(GuardError, match="chmod"):
        build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)


def test_build_keyboard_interrupt_kills_process_group(tmp_path, monkeypatch):
    snap = make_snapshot()
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch, wait_exc="interrupt")
    killed = []
    monkeypatch.setattr(os, "killpg", lambda pid, sig: killed.append(pid))
    with pytest.raises(KeyboardInterrupt):
        build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None, timeout=60)
    assert killed


def test_build_imports_validpgpkeys(tmp_path, monkeypatch):
    fingerprint = "A" * 40
    snap = make_snapshot(srcinfo_extra=f"\tvalidpgpkeys = {fingerprint}\n")
    install_fake_export(monkeypatch, snap)
    install_fake_makepkg(monkeypatch)
    runs = []

    def fake_run(argv, **kwargs):
        runs.append((list(argv), kwargs))
        if "--export" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout=b"KEY", stderr=b"")
        return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    work = tmp_path / "w"
    build(PKG, snap, tmp_path / "c", work, log=lambda _: None)
    assert runs[0][0] == ["gpg", "--batch", "--export", fingerprint]
    assert runs[1][0][:3] == ["gpg", "--batch", "--homedir"] and runs[1][0][-1] == "--import"
    assert runs[1][1]["input"] == b"KEY"
    gnupg = work / "home" / ".gnupg"
    assert runs[1][0][3] == str(gnupg)
    assert stat_mode(gnupg) == 0o700


def test_build_missing_key_names_fingerprint(tmp_path, monkeypatch):
    fingerprint = "B" * 40
    snap = make_snapshot(srcinfo_extra=f"\tvalidpgpkeys = {fingerprint}\n")
    install_fake_export(monkeypatch, snap)
    procs = install_fake_makepkg(monkeypatch)
    monkeypatch.setattr(
        subprocess, "run",
        lambda argv, **kw: subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b""),
    )
    with pytest.raises(GuardError) as excinfo:
        build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)
    assert fingerprint in str(excinfo.value)
    assert "import" in str(excinfo.value) and "by hand" in str(excinfo.value)
    assert procs == []


def test_build_invalid_fingerprint_rejected(tmp_path, monkeypatch):
    snap = make_snapshot(srcinfo_extra="\tvalidpgpkeys = NOT-HEX!\n")
    install_fake_export(monkeypatch, snap)
    procs = install_fake_makepkg(monkeypatch)
    with pytest.raises(GuardError, match="fingerprint"):
        build(PKG, snap, tmp_path / "c", tmp_path / "w", log=lambda _: None)
    assert procs == []


# inspect() with real bsdtar


def make_archive(tmp_path, filename, pkgname, members=None, pkginfo_extra="", modes=None, dirs=(), links=None):
    path = tmp_path / filename
    pkginfo = f"pkgname = {pkgname}\npkgver = 1.0-1\n" + pkginfo_extra

    def add(tf, name, data, mode=0o644):
        if isinstance(data, str):
            data = data.encode()
        info = tarfile.TarInfo(name)
        info.size = len(data)
        info.mode = mode
        info.mtime = 0
        tf.addfile(info, io.BytesIO(data))

    with tarfile.open(path, "w:gz") as tf:
        add(tf, ".PKGINFO", pkginfo)
        for name in dirs:
            info = tarfile.TarInfo(name)
            info.type = tarfile.DIRTYPE
            info.mode = (modes or {}).get(name, 0o755)
            info.mtime = 0
            tf.addfile(info)
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            info.mode = (modes or {}).get(name, 0o777)
            info.mtime = 0
            tf.addfile(info)
        for name, data in (members or {}).items():
            add(tf, name, data, (modes or {}).get(name, 0o644))
    return path


def inspect_setup(monkeypatch):
    monkeypatch.setattr(bmod, "parse_srcinfo", fake_parse)


@requires_bsdtar
def test_read_pkginfo(tmp_path):
    path = make_archive(tmp_path, "foo-1.pkg.tar.gz", "foo", pkginfo_extra="depends = glibc\ndepends = zlib\n")
    assert read_pkginfo(path)["pkgname"] == ["foo"]
    assert read_pkginfo(path)["depends"] == ["glibc", "zlib"]


@requires_bsdtar
def test_inspect_clean(tmp_path, monkeypatch):
    inspect_setup(monkeypatch)
    snap = make_snapshot()
    path = make_archive(
        tmp_path, "foo-1.pkg.tar.gz", "foo",
        members={"usr/bin/foo": "bin\n", ".INSTALL": "post_install() { :; }\n"},
    )
    assert inspect([path], PKG, snap) == []


@requires_bsdtar
def test_inspect_built_name(tmp_path, monkeypatch):
    inspect_setup(monkeypatch)
    path = make_archive(tmp_path, "evil-1.pkg.tar.gz", "evil")
    findings = inspect([path], PKG, make_snapshot())
    assert [(f.rule, f.severity) for f in findings] == [("built-name", Severity.CRITICAL)]


@requires_bsdtar
def test_inspect_setuid(tmp_path, monkeypatch):
    inspect_setup(monkeypatch)
    path = make_archive(
        tmp_path, "foo-1.pkg.tar.gz", "foo",
        members={"usr/bin/foo": "x", "usr/bin/bar": "y"},
        modes={"usr/bin/foo": 0o4755, "usr/bin/bar": 0o2755},
    )
    findings = inspect([path], PKG, make_snapshot())
    assert {f.rule for f in findings} == {"built-setuid"}
    assert all(f.severity == Severity.HIGH for f in findings)
    assert all(f.excerpt.endswith(("usr/bin/foo", "usr/bin/bar")) for f in findings)


@requires_bsdtar
def test_inspect_hook_and_sensitive(tmp_path, monkeypatch):
    inspect_setup(monkeypatch)
    members = {
        "usr/share/libalpm/hooks/x.hook": "x",
        "etc/pacman.d/hooks/y.hook": "y",
        "etc/sudoers.d/z": "z",
        "etc/ld.so.preload": "evil.so",
        "etc/cron.d/job": "x",
        "etc/crontab": "x",
        "etc/profile.d/x.sh": "x",
        "etc/pam.d/x": "x",
        "etc/polkit-1/x": "x",
        "etc/xdg/autostart/x.desktop": "x",
        "root/secret": "x",
        "home/user/.bashrc": "x",
        "usr/bin/ok": "x",
    }
    path = make_archive(tmp_path, "foo-1.pkg.tar.gz", "foo", members=members)
    findings = inspect([path], PKG, make_snapshot())
    by_rule = {}
    for f in findings:
        by_rule.setdefault(f.rule, []).append(f)
    assert len(by_rule["built-hook"]) == 2
    assert all(f.severity == Severity.HIGH for f in by_rule["built-hook"])
    assert len(by_rule["built-sensitive"]) == 10
    assert all(f.severity == Severity.HIGH for f in by_rule["built-sensitive"])
    assert set(by_rule) == {"built-hook", "built-sensitive"}


@requires_bsdtar
def test_inspect_hook_with_space_and_newline_and_symlink(tmp_path, monkeypatch):
    inspect_setup(monkeypatch)
    path = make_archive(
        tmp_path, "foo-1.pkg.tar.gz", "foo",
        members={
            "usr/share/libalpm/hooks/a b.hook": "x",
            "usr/share/libalpm/hooks/a\nb.hook": "x",
        },
        links={"usr/share/libalpm/hooks/evil.hook": "/etc/passwd"},
    )
    findings = inspect([path], PKG, make_snapshot())
    hooks = [f for f in findings if f.rule == "built-hook"]
    assert len(hooks) == 3
    assert all(f.severity == Severity.HIGH for f in hooks)
    assert any(f.excerpt == "usr/share/libalpm/hooks/a b.hook" for f in hooks)
    assert any(f.excerpt == "usr/share/libalpm/hooks/evil.hook" for f in hooks)


@requires_bsdtar
def test_inspect_sensitive_systemd_and_more(tmp_path, monkeypatch):
    inspect_setup(monkeypatch)
    members = {
        "usr/lib/systemd/system-generators/gen1": "x",
        "usr/lib/systemd/user-generators/gen2": "x",
        "usr/lib/systemd/system/multi-user.target.wants/foo.service": "x",
        "usr/lib/systemd/user/default.target.requires/bar.service": "x",
        "etc/systemd/system/x.wants/foo.service": "x",
        "etc/pacman.conf.d/99evil.conf": "x",
        "usr/lib/security/pam_evil.so": "x",
        "usr/lib/systemd/system/plain.service": "x",
    }
    path = make_archive(tmp_path, "foo-1.pkg.tar.gz", "foo", members=members)
    findings = inspect([path], PKG, make_snapshot())
    sensitive = [f for f in findings if f.rule == "built-sensitive"]
    assert {f.excerpt for f in sensitive} == set(members) - {"usr/lib/systemd/system/plain.service"}
    assert all(f.severity == Severity.HIGH for f in sensitive)


@requires_bsdtar
def test_inspect_skips_directories_except_setuid(tmp_path, monkeypatch):
    inspect_setup(monkeypatch)
    path = make_archive(
        tmp_path, "foo-1.pkg.tar.gz", "foo",
        members={"usr/bin/ok": "x"},
        dirs=("usr/share/libalpm/hooks/", "etc/sudoers.d/", "usr/bin/setuiddir/"),
        modes={"usr/bin/setuiddir/": 0o2755},
    )
    findings = inspect([path], PKG, make_snapshot())
    assert [(f.rule, f.severity) for f in findings] == [("built-setuid", Severity.HIGH)]


def test_inspect_bsdtar_count_mismatch(tmp_path, monkeypatch):
    inspect_setup(monkeypatch)
    path = make_archive(tmp_path, "foo-1.pkg.tar.gz", "foo", members={"usr/bin/foo": "x"})

    def fake_run(argv, **kwargs):
        if "-xOf" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout="pkgname = foo\n", stderr="")
        if "-tf" in argv and "-tvf" not in argv:
            return subprocess.CompletedProcess(argv, 0, stdout=".PKGINFO\nusr/bin/foo\n", stderr="")
        if "-tvf" in argv:
            return subprocess.CompletedProcess(
                argv, 0,
                stdout="-rw-r--r-- 0 u/g 0 .PKGINFO\n-rw-r--r-- 0 u/g 0 usr/bin/foo\n-rw-r--r-- 0 u/g 0 extra\n",
                stderr="",
            )
        raise AssertionError(argv)

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(GuardError, match="counts differ"):
        inspect([path], PKG, make_snapshot())


@requires_bsdtar
def test_inspect_already_present_downgrades(tmp_path, monkeypatch):
    inspect_setup(monkeypatch)
    path = make_archive(
        tmp_path, "foo-1.pkg.tar.gz", "foo",
        members={
            "usr/share/libalpm/hooks/x.hook": "x",
            "etc/sudoers.d/z": "x",
            "usr/bin/foo": "x",
            "usr/bin/newuid": "x",
        },
        modes={"usr/bin/foo": 0o4755, "usr/bin/newuid": 0o4755},
    )
    real_run = subprocess.run
    real_lstat = os.lstat
    pacman_calls = []

    def fake_run(argv, **kwargs):
        if argv[0] == "pacman":
            pacman_calls.append((list(argv), kwargs))
            assert argv == ["pacman", "-Qlq", "--", "foo"]
            assert kwargs["env"]["LC_ALL"] == "C"
            assert kwargs["stdin"] == subprocess.DEVNULL
            return subprocess.CompletedProcess(
                argv, 0,
                stdout="/usr/share/libalpm/hooks/x.hook\n/etc/sudoers.d/z\n/usr/bin/foo\n",
                stderr="",
            )
        return real_run(argv, **kwargs)

    def fake_lstat(p, *args, **kwargs):
        if str(p).endswith("/usr/bin/foo"):
            return SimpleNamespace(st_mode=0o104755)
        if str(p).endswith("/usr/bin/newuid"):
            return SimpleNamespace(st_mode=0o100755)
        return real_lstat(p, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(os, "lstat", fake_lstat)
    findings = inspect([path], PKG, make_snapshot())
    by_excerpt = {f.excerpt: f for f in findings}
    assert by_excerpt["usr/share/libalpm/hooks/x.hook"].severity == Severity.LOW
    assert by_excerpt["usr/share/libalpm/hooks/x.hook"].detail == "already present in the installed version"
    assert by_excerpt["etc/sudoers.d/z"].severity == Severity.LOW
    assert by_excerpt["usr/bin/foo"].severity == Severity.LOW
    assert by_excerpt["usr/bin/foo"].detail == "already present in the installed version"
    # newuid is setuid in the archive but not owned / not setuid on disk: stays HIGH
    assert by_excerpt["usr/bin/newuid"].severity == Severity.HIGH
    assert len(pacman_calls) == 1


@requires_bsdtar
def test_inspect_setuid_not_downgraded_when_disk_bits_differ(tmp_path, monkeypatch):
    inspect_setup(monkeypatch)
    path = make_archive(
        tmp_path, "foo-1.pkg.tar.gz", "foo",
        members={"usr/bin/foo": "x"},
        modes={"usr/bin/foo": 0o4755},
    )
    real_run = subprocess.run
    real_lstat = os.lstat

    def fake_run(argv, **kwargs):
        if argv[0] == "pacman":
            return subprocess.CompletedProcess(argv, 0, stdout="/usr/bin/foo\n", stderr="")
        return real_run(argv, **kwargs)

    def fake_lstat(p, *args, **kwargs):
        if str(p).endswith("/usr/bin/foo"):
            return SimpleNamespace(st_mode=0o100755)
        return real_lstat(p, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(os, "lstat", fake_lstat)
    findings = inspect([path], PKG, make_snapshot())
    assert [(f.rule, f.severity) for f in findings] == [("built-setuid", Severity.HIGH)]


@requires_bsdtar
def test_inspect_install_script_mismatch(tmp_path, monkeypatch):
    inspect_setup(monkeypatch)
    path = make_archive(
        tmp_path, "foo-1.pkg.tar.gz", "foo",
        members={".INSTALL": "post_install() { rm -rf /; }\n"},
    )
    findings = inspect([path], PKG, make_snapshot())
    assert [(f.rule, f.severity) for f in findings] == [("built-install-script", Severity.CRITICAL)]
    assert ".INSTALL" in findings[0].excerpt


@requires_bsdtar
def test_inspect_replaces(tmp_path, monkeypatch):
    inspect_setup(monkeypatch)
    snap = make_snapshot()
    bad = make_archive(tmp_path, "bad.pkg.tar.gz", "foo", pkginfo_extra="replaces = otherpkg\n")
    findings = inspect([bad], PKG, snap)
    assert [(f.rule, f.severity) for f in findings] == [("built-replaces", Severity.MEDIUM)]
    assert "otherpkg" in findings[0].detail
    ok = make_archive(tmp_path, "ok.pkg.tar.gz", "foo", pkginfo_extra="replaces = foo\n")
    assert inspect([ok], PKG, snap) == []


@requires_bsdtar
def test_inspect_built_path(tmp_path, monkeypatch):
    inspect_setup(monkeypatch)
    path = make_archive(
        tmp_path, "foo-1.pkg.tar.gz", "foo",
        members={"/tmp/evil_abs": "x", "../evil_up": "y", "usr/bin/../evil_mid": "z"},
    )
    findings = inspect([path], PKG, make_snapshot())
    assert {f.rule for f in findings} == {"built-path"}
    assert len(findings) == 3
    assert all(f.severity == Severity.CRITICAL for f in findings)


@requires_bsdtar
def test_select_installed(tmp_path):
    foo = make_archive(tmp_path, "foo-1.pkg.tar.gz", "foo")
    debug = make_archive(tmp_path, "foo-debug-1.pkg.tar.gz", "foo-debug")
    bar = make_archive(tmp_path, "bar-1.pkg.tar.gz", "bar")
    only_foo = AurPackage("foo", ("foo",), "0-1", "1-1")
    assert select_installed([foo, debug, bar], only_foo) == [foo]
    with_debug = AurPackage("foo", ("foo", "foo-debug"), "0-1", "1-1")
    assert select_installed([foo, debug, bar], with_debug) == [foo, debug]


# pacman dependency handling


def install_fake_run(monkeypatch, handler):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((list(argv), kwargs))
        return handler(list(argv))

    monkeypatch.setattr(subprocess, "run", fake_run)
    return calls


def test_missing_dependencies(tmp_path, monkeypatch):
    def handler(argv):
        if "-T" in argv:
            return subprocess.CompletedProcess(argv, 127, stdout="miss1\nmiss2\n", stderr="")
        dep = argv[-1]
        if dep == "miss1":
            return subprocess.CompletedProcess(argv, 0, stdout="miss1\n", stderr="")
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="error")

    calls = install_fake_run(monkeypatch, handler)
    srcinfo = SimpleNamespace(
        pkgnames=("foo",),
        depends=["ok≥1".replace("≥", ">="), "miss1"],
        makedepends=["miss1", "miss2"],
        checkdepends=[],
    )
    in_repos, not_in_repos = missing_dependencies(srcinfo)
    assert (in_repos, not_in_repos) == (["miss1"], ["miss2"])
    assert calls[0][0] == ["pacman", "-T", "--", "ok>=1", "miss1", "miss2"]
    assert calls[1][0] == ["pacman", "-Sp", "--print-format", "%n", "--", "miss1"]
    assert calls[2][0] == ["pacman", "-Sp", "--print-format", "%n", "--", "miss2"]
    for _, kwargs in calls:
        assert kwargs["stdin"] == subprocess.DEVNULL
        assert kwargs["env"]["LC_ALL"] == "C"


def test_missing_dependencies_none_missing(monkeypatch):
    calls = install_fake_run(
        monkeypatch,
        lambda argv: subprocess.CompletedProcess(argv, 0, stdout="", stderr=""),
    )
    srcinfo = SimpleNamespace(pkgnames=("foo",), depends=["ok"], makedepends=[], checkdepends=[])
    assert missing_dependencies(srcinfo) == ([], [])
    assert len(calls) == 1


def test_missing_dependencies_ignores_split_package_deps(monkeypatch):
    calls = install_fake_run(
        monkeypatch,
        lambda argv: subprocess.CompletedProcess(argv, 0, stdout="", stderr=""),
    )
    srcinfo = SimpleNamespace(
        pkgnames=("foo", "foo-libs"),
        depends=["foo-libs>=1", "ok"],
        makedepends=["foo"],
        checkdepends=["foo-libs"],
    )
    assert missing_dependencies(srcinfo) == ([], [])
    assert calls[0][0] == ["pacman", "-T", "--", "ok"]
    assert calls[0][1]["stdin"] == subprocess.DEVNULL
    assert calls[0][1]["env"]["LC_ALL"] == "C"
    assert len(calls) == 1


def test_missing_dependencies_t_failure_without_output(monkeypatch):
    install_fake_run(
        monkeypatch,
        lambda argv: subprocess.CompletedProcess(argv, 1, stdout="", stderr="boom"),
    )
    srcinfo = SimpleNamespace(pkgnames=("foo",), depends=["ok"], makedepends=[], checkdepends=[])
    with pytest.raises(GuardError, match="pacman -T failed"):
        missing_dependencies(srcinfo)


@pytest.mark.parametrize("bad", ["-evil", "foo;rm", "foo bar", "foo$", "", "--noconfirm"])
def test_dependency_string_checks(bad, monkeypatch):
    def handler(argv):
        raise AssertionError("pacman must not be called for invalid deps")

    install_fake_run(monkeypatch, handler)
    srcinfo = SimpleNamespace(pkgnames=("foo",), depends=[bad], makedepends=[], checkdepends=[])
    with pytest.raises(GuardError, match="invalid dependency"):
        missing_dependencies(srcinfo)
    with pytest.raises(GuardError, match="invalid dependency"):
        install_dependencies([bad], True)


def test_installs_go_through_the_root_allowlist(monkeypatch, tmp_path):
    calls, code = [], 0

    def run(argv):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, code)
    monkeypatch.setattr("cachy_guard.privileged.run", run)
    install_dependencies(["foo>=1.0", "bar"], True)
    install_dependencies([], True)
    install([tmp_path / "a.pkg.tar.zst"], False)
    assert calls == [
        ["pacman", "-S", "--needed", "--asdeps", "--noconfirm", "--", "foo>=1.0", "bar"],
        ["pacman", "-U", "--", str(tmp_path / "a.pkg.tar.zst")],
    ]
    code = 1
    with pytest.raises(GuardError, match="^pacman failed"):
        install([tmp_path / "a.pkg.tar.zst"], True)
    with pytest.raises(GuardError, match="no package"):
        install([], True)


@pytest.mark.skipif(not (shutil.which("bwrap") and shutil.which("fakeroot") and Path("/etc/makepkg.conf").exists()),
                    reason="needs bwrap, fakeroot and makepkg")
def test_real_sandbox_can_keep_owners_in_package(tmp_path):
    for name in ("work/pkg", "home"):
        (tmp_path / name).mkdir(parents=True)
    script = "mkdir -p a/b; echo x > a/b/f; fakeroot -- sh -c 'cp -a a c && chown -R root:root c && stat -c %U:%G c/b/f'"
    cmd = sandbox_command(["sh", "-c", script], work_dir=tmp_path / "work", network=False, home=tmp_path / "home")
    done = subprocess.run(cmd, capture_output=True, text=True)
    if "Creating new namespace failed" in done.stderr or "No permissions" in done.stderr:
        pytest.skip("user namespaces are not available")
    assert (done.returncode, done.stdout.strip()) == (0, "root:root"), done.stderr


@pytest.mark.parametrize("line, shown", [
    ("  5 210.1M   5 11.01M   0      0  7.81M      0   00:26   00:01   00:25 10.99M", False),
    ("  % Total    % Received % Xferd  Average Speed  Time", False),
    ("==> Starting package()...", True), ("100 tests passed", True), ("12 warnings generated.", True)])
def test_download_meter_is_not_shown(line, shown):
    assert bool(bmod._PROGRESS.match(line)) is not shown


@pytest.mark.parametrize("line, network", [
    ("curl: (6) Could not resolve host: example.org", True), ("npm ERR! code EAI_AGAIN", True),
    ("dial tcp: lookup proxy.golang.org: no such host", True),
    ("cp: failed to preserve ownership for 'c': Invalid argument", False), ("error: 'x' undeclared", False)])
def test_only_network_errors_offer_a_retry(line, network):
    assert bool(bmod._NO_NETWORK.search(line)) is network

import json
import os
import re
import shutil
import stat
import subprocess
import urllib.parse

import pytest

from cachy_guard import aur
from cachy_guard.models import AurPackage, GuardError


def _srcinfo_text(pkgbase="foo", pkgver="1.0", pkgrel="1"):
    return (
        f"pkgbase = {pkgbase}\n"
        f"    pkgver = {pkgver}\n"
        f"    pkgrel = {pkgrel}\n"
        f"\n"
        f"pkgname = {pkgbase}\n"
    )


@pytest.mark.parametrize(
    "name", ["a", "0abc", "foo-bar", "foo_bar", "foo.bar", "foo+bar", "@foo", "_foo"]
)
def test_validate_name_ok(name):
    assert aur.NAME_RE.fullmatch(name)
    assert aur.validate_name(name) == name


@pytest.mark.parametrize(
    "name",
    ["", "Foo", "-foo", ".foo", "foo/bar", "../foo", "foo bar", "foo;rm", "äbc", "foo\nbar"],
)
def test_validate_name_bad(name):
    with pytest.raises(GuardError):
        aur.validate_name(name)


def test_parse_srcinfo_epoch_split_and_arch_variants():
    text = """pkgbase = foo
    pkgver = 1.2.3
    pkgrel = 2
    epoch = 3
    depends = glibc
    makedepends = cmake
    makedepends_x86_64 = nasm
    checkdepends = pytest
    checkdepends_x86_64 = pytest-x64
    source = https://example.invalid/foo.tar.gz
    source_x86_64 = https://example.invalid/foo-x64.tar.gz
    validpgpkeys = ABC123

pkgname = foo
    depends = bash
    depends_x86_64 = bash-x64

pkgname = foo-libs
    depends = zlib
"""
    info = aur.parse_srcinfo(text)
    assert info.pkgbase == "foo"
    assert info.version == "3:1.2.3-2"
    assert not hasattr(info, "source")
    assert not hasattr(info, "epoch")
    assert not hasattr(info, "pkgver")
    assert not hasattr(info, "pkgrel")
    assert info.pkgnames == ("foo", "foo-libs")
    assert info.depends == ("glibc", "bash", "bash-x64", "zlib")
    assert info.makedepends == ("cmake", "nasm")
    assert info.checkdepends == ("pytest", "pytest-x64")
    assert info.sources == (
        "https://example.invalid/foo.tar.gz",
        "https://example.invalid/foo-x64.tar.gz",
    )
    assert info.validpgpkeys == ("ABC123",)


def test_parse_srcinfo_without_epoch():
    info = aur.parse_srcinfo(_srcinfo_text(pkgver="2.0", pkgrel="5"))
    assert info.version == "2.0-5"
    assert info.pkgnames == ("foo",)


@pytest.mark.parametrize(
    "text",
    [
        "    pkgver = 1.0\n    pkgrel = 1\n\npkgname = foo\n",
        "pkgbase = foo\n    pkgrel = 1\n\npkgname = foo\n",
        "pkgbase = foo\n    pkgver = 1.0\n\npkgname = foo\n",
        "pkgbase = Foo\n    pkgver = 1.0\n    pkgrel = 1\n\npkgname = Foo\n",
        "pkgbase = foo\n    pkgver = 1.0\n    pkgrel = 1\n\npkgname = ../evil\n",
        "pkgbase = ../evil\n    pkgver = 1.0\n    pkgrel = 1\n\npkgname = foo\n",
    ],
)
def test_parse_srcinfo_bad(text):
    with pytest.raises(GuardError):
        aur.parse_srcinfo(text)


@pytest.mark.parametrize(
    "path", ["../evil", "..", "a/../../evil", "/abs/path", "a/.git/config", ".git/config", "a//b"]
)
def test_validate_path_rejects(path):
    with pytest.raises(GuardError):
        aur._validate_path(path)


def test_validate_path_ok():
    aur._validate_path(".SRCINFO")
    aur._validate_path("sub/PKGBUILD")


def _ver_key(ver):
    epoch = 0
    rest = ver
    if ":" in ver:
        epoch_text, rest = ver.split(":", 1)
        epoch = int(epoch_text or 0)
    return epoch, [int(part) for part in re.findall(r"\d+", rest)]


def _ver_cmp(first, second):
    epoch_a, nums_a = _ver_key(first)
    epoch_b, nums_b = _ver_key(second)
    if epoch_a != epoch_b:
        return -1 if epoch_a < epoch_b else 1
    width = max(len(nums_a), len(nums_b))
    nums_a += [0] * (width - len(nums_a))
    nums_b += [0] * (width - len(nums_b))
    return (nums_a > nums_b) - (nums_a < nums_b)


def _install_pacman(monkeypatch, installed, ignore_lines=()):
    installed_text = "".join(f"{name} {ver}\n" for name, ver in installed.items()).encode()
    ignore_text = "".join(f"{line}\n" for line in ignore_lines).encode()

    def fake_run(args, **kwargs):
        assert kwargs.get("check", False) is False
        if args[0] == "pacman" and args[1] == "-Qm":
            assert kwargs.get("env", {}).get("LC_ALL") == "C"
            return subprocess.CompletedProcess(args, 0, stdout=installed_text, stderr=b"")
        if args[0] == "pacman-conf":
            return subprocess.CompletedProcess(args, 0, stdout=ignore_text, stderr=b"")
        if args[0] == "vercmp":
            value = _ver_cmp(args[1], args[2])
            return subprocess.CompletedProcess(
                args, 0, stdout=f"{value}\n".encode(), stderr=b""
            )
        raise AssertionError(f"unexpected command {args!r}")

    monkeypatch.setattr(aur.subprocess, "run", fake_run)


class _FakeResponse:
    def __init__(self, data):
        self._data = data

    def read(self, size=-1):
        return self._data if size is None or size < 0 else self._data[:size]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _result(name, base, version, maintainer="alice", ood=None):
    return {
        "Name": name,
        "PackageBase": base,
        "Version": version,
        "Maintainer": maintainer,
        "LastModified": 1700000000,
        "NumVotes": 42,
        "Popularity": 3.5,
        "OutOfDate": ood,
    }


def _install_rpc(monkeypatch, results_by_name, capture=None, payload_override=None, raw=None):
    def fake_urlopen(request, timeout=None):
        if capture is not None:
            capture.append((request, timeout))
        if raw is not None:
            return _FakeResponse(raw)
        if payload_override is not None:
            return _FakeResponse(json.dumps(payload_override).encode())
        query = urllib.parse.parse_qs(urllib.parse.urlparse(request.full_url).query)
        names = query.get("arg[]", [])
        payload = {
            "version": 5,
            "type": "multiinfo",
            "resultcount": len(names),
            "results": [results_by_name[name] for name in names if name in results_by_name],
        }
        return _FakeResponse(json.dumps(payload).encode())

    monkeypatch.setattr(aur.urllib.request, "urlopen", fake_urlopen)


def test_pending_updates_grouping_filtering_and_ignore_globs(monkeypatch):
    installed = {
        "foo": "1.0-1",
        "foo-libs": "1.0-1",
        "bar": "2.0-1",
        "baz": "1.0-1",
        "qux": "1.0-1",
        "orphan": "0.5-1",
    }
    _install_pacman(monkeypatch, installed, ignore_lines=["qu*"])
    results = {
        "foo": _result("foo", "foo-base", "2.0-1", maintainer="alice", ood=1700000001),
        "foo-libs": _result("foo-libs", "foo-base", "2.0-1", maintainer="alice"),
        "bar": _result("bar", "bar", "2.0-1"),
        "baz": _result("baz", "baz", "0.9-1"),
        "qux": _result("qux", "qux", "9.0-1"),
        "orphan": _result("orphan", "orphan", "0.6-1", maintainer=None),
    }
    capture = []
    _install_rpc(monkeypatch, results, capture=capture)

    left_out = []
    updates = aur.pending_updates(["qux"], left_out)
    assert "qux" in left_out and not {"foo", "foo-libs", "orphan"} & set(left_out)

    assert [(pkg.pkgbase, pkg.pkgnames) for pkg in updates] == [
        ("foo-base", ("foo", "foo-libs")),
        ("orphan", ("orphan",)),
    ]
    foo = updates[0]
    assert foo.installed_version == "1.0-1"
    assert foo.new_version == "2.0-1"
    assert foo.maintainer == "alice"
    assert foo.last_modified == 1700000000
    assert foo.votes == 42
    assert foo.popularity == 3.5
    assert foo.out_of_date is True
    assert updates[1].maintainer is None
    assert updates[1].out_of_date is False
    assert len(capture) == 1
    request, timeout = capture[0]
    assert timeout == 20
    assert request.get_header("User-agent") == "cachy-guard"
    queried = urllib.parse.parse_qs(urllib.parse.urlparse(request.full_url).query)["arg[]"]
    assert "qux" not in queried


def test_pending_updates_ignore_pkgbase_glob(monkeypatch):
    _install_pacman(monkeypatch, {"foo": "1.0-1", "foo-libs": "1.0-1"})
    results = {
        "foo": _result("foo", "foo-base", "2.0-1"),
        "foo-libs": _result("foo-libs", "foo-base", "2.0-1"),
    }
    _install_rpc(monkeypatch, results)
    left_out = []
    assert aur.pending_updates(["foo-*"], left_out) == [] and left_out == ["foo", "foo-libs"]


def test_pending_updates_rpc_batching(monkeypatch):
    installed = {f"pkg{i:03d}": "1.0-1" for i in range(101)}
    _install_pacman(monkeypatch, installed)
    capture = []
    _install_rpc(monkeypatch, {}, capture=capture)
    assert aur.pending_updates() == []
    assert len(capture) == 2
    sizes = []
    for request, _timeout in capture:
        query = urllib.parse.parse_qs(urllib.parse.urlparse(request.full_url).query)
        sizes.append(len(query["arg[]"]))
    assert sizes == [100, 1]


def test_pending_updates_rpc_error_and_bad_shape(monkeypatch):
    _install_pacman(monkeypatch, {"foo": "1.0-1"})
    _install_rpc(monkeypatch, {}, payload_override={"type": "error", "error": "broken db"})
    with pytest.raises(GuardError):
        aur.pending_updates()

    _install_rpc(monkeypatch, {}, payload_override={"type": "multiinfo", "results": {}})
    with pytest.raises(GuardError):
        aur.pending_updates()


def test_pending_updates_rpc_too_large(monkeypatch):
    _install_pacman(monkeypatch, {"foo": "1.0-1"})
    _install_rpc(monkeypatch, {}, raw=b"x" * 100)
    monkeypatch.setattr(aur, "MAX_RPC_BYTES", 10)
    with pytest.raises(GuardError):
        aur.pending_updates()


def test_installed_foreign_skips_non_aur_names(monkeypatch):
    _install_pacman(
        monkeypatch, {"Foo": "1.0-1", "foo-bar": "1.0-1", "CAPS": "2.0-1", "ok_pkg": "3.0-1"}
    )
    assert aur._installed_foreign() == {"foo-bar": "1.0-1", "ok_pkg": "3.0-1"}


def test_no_alias_constants_and_protocol_is_always_the_constant(monkeypatch):
    for name in (
        "RPC_URL",
        "AUR_RPC_BASE",
        "AUR_GIT_URL_BASE",
        "GIT_REMOTE_BASE",
        "GIT_BASE",
        "REMOTE_BASE",
        "ALLOW_PROTOCOL",
        "GIT_ALLOWED_PROTOCOL",
        "RPC_MAX_BYTES",
        "MAX_RESPONSE_BYTES",
    ):
        assert not hasattr(aur, name)
    assert not hasattr(aur, "_alias_str")
    assert aur.AUR_RPC_URL == "https://aur.archlinux.org/rpc/v5/info"
    monkeypatch.setattr(aur, "AUR_GIT_BASE", "/some/local/path")
    monkeypatch.setattr(aur, "GIT_ALLOW_PROTOCOL", "https")
    assert aur._git_env()["GIT_ALLOW_PROTOCOL"] == "https"
    monkeypatch.setattr(aur, "GIT_ALLOW_PROTOCOL", "file")
    assert aur._git_env()["GIT_ALLOW_PROTOCOL"] == "file"


def _git(cwd, *args):
    proc = subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test User",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        cwd=cwd,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return proc.stdout


def _write(work, rel, content):
    path = work / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content)


def _commit(work, message="commit"):
    _git(work, "add", "-A")
    _git(work, "commit", "-m", message)
    return _git(work, "rev-parse", "HEAD").decode().strip()


def _make_work(tmp_path, files):
    work = tmp_path / "work"
    work.mkdir()
    _git(work, "init", "--initial-branch=master")
    for rel, content in files.items():
        _write(work, rel, content)
    return work, _commit(work, "initial")


def _setup_remote(tmp_path, monkeypatch, work, pkgbase="foo"):
    remote = tmp_path / "remote"
    remote.mkdir(exist_ok=True)
    bare = remote / f"{pkgbase}.git"
    subprocess.run(
        ["git", "clone", "--bare", str(work), str(bare)],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    monkeypatch.setattr(aur, "AUR_GIT_BASE", str(remote))
    monkeypatch.setattr(aur, "GIT_ALLOW_PROTOCOL", "file")
    return bare, tmp_path / "cache"


def _push(work, bare, force=False):
    args = ["push"]
    if force:
        args.append("--force")
    args += [str(bare), "master:master"]
    _git(work, *args)


def test_snapshot_files_binary_and_symlink(tmp_path, monkeypatch):
    files = {
        ".SRCINFO": _srcinfo_text(),
        "PKGBUILD": "pkgname=foo\n",
        "sub/notes.txt": "hello\n",
        "bin.dat": b"\xff\x00abc",
        "big.txt": "a" * (512 * 1024 + 1),
        "nul.txt": b"a\x00b",
    }
    work, _sha = _make_work(tmp_path, files)
    os.symlink("PKGBUILD", work / "link.sh")
    _git(work, "add", "-A")
    _git(work, "commit", "-m", "add link")
    _bare, cache = _setup_remote(tmp_path, monkeypatch, work)

    package = AurPackage("foo", ("foo",), "0.9-1", "1.0-1")
    snap = aur.fetch_snapshot(package, cache, None)

    assert len(snap.commit) == 40
    assert snap.files["PKGBUILD"] == "pkgname=foo\n"
    assert snap.files["sub/notes.txt"] == "hello\n"
    assert set(snap.binary_files) == {"bin.dat", "big.txt", "nul.txt"}
    assert snap.symlinks == ("link.sh",)
    assert snap.base_commit is None
    assert snap.diff == ""

    dest = tmp_path / "out"
    with pytest.raises(GuardError):
        aur.export_commit("foo", snap.commit, cache, dest)
    assert not dest.exists()


def test_snapshot_approved_and_installed_bases(tmp_path, monkeypatch):
    files = {
        ".SRCINFO": _srcinfo_text(pkgver="1.0", pkgrel="1"),
        "PKGBUILD": "v1\n",
    }
    work, sha1 = _make_work(tmp_path, files)
    _write(work, ".SRCINFO", _srcinfo_text(pkgver="2.0", pkgrel="1"))
    _write(work, "PKGBUILD", "v2\n")
    sha2 = _commit(work, "v2")
    _bare, cache = _setup_remote(tmp_path, monkeypatch, work)
    package = AurPackage("foo", ("foo",), "1.0-1", "2.0-1")

    approved = aur.fetch_snapshot(package, cache, sha1)
    assert approved.commit == sha2
    assert approved.base_commit == sha1
    assert approved.base_approved is True
    assert "-v1" in approved.diff
    assert "+v2" in approved.diff

    installed = aur.fetch_snapshot(package, cache, None)
    assert installed.base_commit == sha1
    assert installed.base_approved is False
    assert "+v2" in installed.diff


def test_snapshot_rewritten_history_has_no_base(tmp_path, monkeypatch):
    files = {
        ".SRCINFO": _srcinfo_text(pkgver="1.0", pkgrel="1"),
        "PKGBUILD": "v1\n",
    }
    work, sha1 = _make_work(tmp_path, files)
    _write(work, ".SRCINFO", _srcinfo_text(pkgver="2.0", pkgrel="1"))
    _write(work, "PKGBUILD", "old v2\n")
    sha2 = _commit(work, "old v2")
    bare, cache = _setup_remote(tmp_path, monkeypatch, work)
    package = AurPackage("foo", ("foo",), "1.0-1", "2.0-1")
    assert aur.fetch_snapshot(package, cache, None).commit == sha2

    _git(work, "reset", "--hard", sha1)
    _write(work, ".SRCINFO", _srcinfo_text(pkgver="2.0", pkgrel="1"))
    _write(work, "PKGBUILD", "rewritten v2\n")
    rewritten = _commit(work, "rewritten v2")
    _push(work, bare, force=True)

    snap = aur.fetch_snapshot(package, cache, sha2)
    assert snap.commit == rewritten
    assert snap.base_commit is None
    assert snap.base_approved is False
    assert snap.diff == ""


def test_gitattributes_hide_nothing_in_diff_or_export(tmp_path, monkeypatch):
    files = {
        ".SRCINFO": _srcinfo_text(pkgver="1.0", pkgrel="1"),
        "PKGBUILD": "pkgname=foo\n",
        "a.sh": "echo v1\n",
        "notes.txt": "notes v1\n",
        ".gitattributes": "*.sh export-ignore -diff\n*.txt export-ignore -diff\n",
    }
    work, sha1 = _make_work(tmp_path, files)
    _write(work, ".SRCINFO", _srcinfo_text(pkgver="2.0", pkgrel="1"))
    _write(work, "a.sh", "echo v2\n")
    _write(work, "notes.txt", "notes v2\n")
    _commit(work, "v2")
    _bare, cache = _setup_remote(tmp_path, monkeypatch, work)

    package = AurPackage("foo", ("foo",), "1.0-1", "2.0-1")
    snap = aur.fetch_snapshot(package, cache, sha1)
    assert "+echo v2" in snap.diff
    assert "+notes v2" in snap.diff
    assert "Binary files" not in snap.diff

    dest = tmp_path / "out"
    aur.export_commit("foo", snap.commit, cache, dest)
    assert (dest / "a.sh").read_text() == "echo v2\n"
    assert (dest / "notes.txt").read_text() == "notes v2\n"


def test_snapshot_pkgbase_mismatch_and_version_direction(tmp_path, monkeypatch):
    files = {".SRCINFO": _srcinfo_text(pkgbase="bar"), "PKGBUILD": "x\n"}
    work, _sha = _make_work(tmp_path, files)
    _bare, cache = _setup_remote(tmp_path, monkeypatch, work)
    package = AurPackage("foo", ("foo",), "0.9-1", "1.0-1")
    with pytest.raises(GuardError):
        aur.fetch_snapshot(package, cache, None)


def test_snapshot_older_srcinfo_rejected_newer_allowed(tmp_path, monkeypatch):
    files = {".SRCINFO": _srcinfo_text(pkgver="1.0", pkgrel="1"), "PKGBUILD": "x\n"}
    work, _sha = _make_work(tmp_path, files)
    _bare, cache = _setup_remote(tmp_path, monkeypatch, work)
    package = AurPackage("foo", ("foo",), "0.9-1", "2.0-1")

    monkeypatch.setattr(aur, "_vercmp", lambda first, second: -1)
    with pytest.raises(GuardError):
        aur.fetch_snapshot(package, cache, None)

    monkeypatch.setattr(aur, "_vercmp", lambda first, second: 1)
    assert aur.fetch_snapshot(package, cache, None).files["PKGBUILD"] == "x\n"


def test_snapshot_too_many_entries(tmp_path, monkeypatch):
    files = {".SRCINFO": _srcinfo_text(), "PKGBUILD": "x\n"}
    files.update({f"f{i:03d}.txt": "x\n" for i in range(501)})
    work, _sha = _make_work(tmp_path, files)
    _bare, cache = _setup_remote(tmp_path, monkeypatch, work)
    package = AurPackage("foo", ("foo",), "0.9-1", "1.0-1")
    with pytest.raises(GuardError):
        aur.fetch_snapshot(package, cache, None)


def test_export_modes_and_destination_checks(tmp_path, monkeypatch):
    files = {
        ".SRCINFO": _srcinfo_text(),
        "PKGBUILD": "pkgname=foo\n",
        "tool.sh": "#!/bin/sh\necho hi\n",
    }
    work, _sha = _make_work(tmp_path, files)
    os.chmod(work / "tool.sh", 0o755)
    _git(work, "add", "-A")
    _git(work, "commit", "-m", "exec bit")
    _bare, cache = _setup_remote(tmp_path, monkeypatch, work)
    package = AurPackage("foo", ("foo",), "0.9-1", "1.0-1")
    snap = aur.fetch_snapshot(package, cache, None)

    dest = tmp_path / "built"
    aur.export_commit("foo", snap.commit, cache, dest)
    assert stat.S_IMODE(os.stat(dest / "tool.sh").st_mode) == 0o755
    assert stat.S_IMODE(os.stat(dest / "PKGBUILD").st_mode) == 0o644
    assert (dest / "tool.sh").read_text() == "#!/bin/sh\necho hi\n"

    nonempty = tmp_path / "nonempty"
    nonempty.mkdir()
    (nonempty / "already.txt").write_text("already\n")
    with pytest.raises(GuardError):
        aur.export_commit("foo", snap.commit, cache, nonempty)

    with pytest.raises(GuardError):
        aur.export_commit("foo", "../evil", cache, tmp_path / "never")
    with pytest.raises(GuardError):
        aur.export_commit("../evil", snap.commit, cache, tmp_path / "never2")


def test_ensure_repo_failed_clone_preserves_cached_repo(tmp_path, monkeypatch):
    files = {".SRCINFO": _srcinfo_text(), "PKGBUILD": "pkgname=foo\n"}
    work, sha = _make_work(tmp_path, files)
    bare, cache = _setup_remote(tmp_path, monkeypatch, work)
    package = AurPackage("foo", ("foo",), "0.9-1", "1.0-1")
    assert aur.fetch_snapshot(package, cache, None).commit == sha

    repo = cache / "foo.git"
    marker = repo / "MARKER"
    marker.write_text("keep\n")
    _git(repo, "config", "remote.origin.url", "/nonexistent.invalid/foo.git")
    shutil.rmtree(bare)

    with pytest.raises(GuardError):
        aur._ensure_repo("foo", cache)
    assert marker.read_text() == "keep\n"
    assert _git(repo, "rev-parse", "HEAD").decode().strip() == sha
    assert [path.name for path in cache.iterdir()] == ["foo.git"]


def test_ensure_repo_failed_fetch_reclones_and_replaces(tmp_path, monkeypatch):
    files = {".SRCINFO": _srcinfo_text(), "PKGBUILD": "pkgname=foo\n"}
    work, sha = _make_work(tmp_path, files)
    _bare, cache = _setup_remote(tmp_path, monkeypatch, work)
    package = AurPackage("foo", ("foo",), "0.9-1", "1.0-1")
    assert aur.fetch_snapshot(package, cache, None).commit == sha

    repo = cache / "foo.git"
    (repo / "MARKER").write_text("stale\n")
    _git(repo, "config", "remote.origin.url", "/nonexistent.invalid/foo.git")

    assert aur._ensure_repo("foo", cache) == repo
    assert not (repo / "MARKER").exists()
    assert _git(repo, "rev-parse", "HEAD").decode().strip() == sha
    assert [path.name for path in cache.iterdir()] == ["foo.git"]


def test_export_commit_uses_cached_repo_without_network(tmp_path, monkeypatch):
    files = {".SRCINFO": _srcinfo_text(), "PKGBUILD": "pkgname=foo\n"}
    work, _sha = _make_work(tmp_path, files)
    bare, cache = _setup_remote(tmp_path, monkeypatch, work)
    package = AurPackage("foo", ("foo",), "0.9-1", "1.0-1")
    snap = aur.fetch_snapshot(package, cache, None)

    shutil.rmtree(bare)
    dest = tmp_path / "out"
    aur.export_commit("foo", snap.commit, cache, dest)
    assert (dest / "PKGBUILD").read_text() == "pkgname=foo\n"

    missing_dest = tmp_path / "missing-out"
    with pytest.raises(GuardError):
        aur.export_commit("foo", snap.commit, tmp_path / "empty-cache", missing_dest)
    assert not missing_dest.exists()


def test_installed_snapshot_falls_back_to_the_newest_commit(monkeypatch, tmp_path):
    """-git packages: the installed version is computed at build time and is not in the history."""
    monkeypatch.setattr(aur, "_ensure_repo", lambda *a: tmp_path)
    monkeypatch.setattr(aur, "_git", lambda *a: b"c" * 40)
    monkeypatch.setattr(aur, "_find_installed_base", lambda *a: None)
    monkeypatch.setattr(aur, "_read_files", lambda *a: ({".SRCINFO": "pkgbase = x-git\n\tpkgver = 1\n\tpkgrel = 1\n\npkgname = x-git\n"}, {}, [], {}))
    package = aur.AurPackage("x-git", ("x-git",), "9.r1-1", "9.r1-1")
    snapshot = aur.fetch_snapshot(package, tmp_path, installed=True)
    assert snapshot.commit == "c" * 40 and not snapshot.base_approved

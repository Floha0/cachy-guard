from __future__ import annotations

import hashlib
import os
import re
import signal
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from cachy_guard import privileged
from cachy_guard.aur import SrcInfo, export_commit, parse_srcinfo, srcinfo_fields
from cachy_guard.models import AurPackage, Finding, GuardError, Severity, Snapshot

__all__ = [
    "OfflineBuildError",
    "build",
    "inspect",
    "install",
    "install_dependencies",
    "missing_dependencies",
    "read_pkginfo",
    "sandbox_command",
    "sanitize_line",
    "select_installed",
]


class OfflineBuildError(GuardError):
    """Phase 2 failed while offline, and its output looks like it wanted the network."""


_PROGRESS = re.compile(r"\s*(?:% Total|Dload\s|\d{1,3}\s+[\d.]+[kMGT]?\s+\d{1,3}\s+[\d.]+[kMGT]?\s+\d)")   # curl
_NO_NETWORK = re.compile(
    r"could not resolve|couldn't resolve|name resolution|name or service not known|network is unreachable"
    r"|getaddrinfo|ENOTFOUND|EAI_AGAIN|ENETUNREACH|ECONNREFUSED|dial tcp|dns error|failed to (?:download|fetch)"
    r"|could not connect|failed to connect|connection refused|no address associated|unable to access 'http",
    re.IGNORECASE)


MAX_OWN = 1 << 24   # .PKGINFO, .INSTALL, .MTREE and the like
_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_DEP_RE = re.compile(r"[a-zA-Z0-9@._+:-]+(?:[<>=]+[a-zA-Z0-9._+:~-]+)?")
_HEX_RE = re.compile(r"[0-9A-Fa-f]+")
_PKGVER_LINE_RE = re.compile(r"[ \t]*pkgver=(?:[A-Za-z0-9._+]+|\"[A-Za-z0-9._+]+\"|'[A-Za-z0-9._+]+')")
_PKGREL_LINE_RE = re.compile(r"[ \t]*pkgrel=(?:[0-9.]+|\"[0-9.]+\"|'[0-9.]+')")
_PKGVER_FUNC_RE = re.compile(r"(?m)^[ \t]*pkgver[ \t]*\(\)")
_PKGVER_VALUE_RE = re.compile(r"(?m)^[ \t]*pkgver=(\"[^\"]*\"|'[^']*'|[^\s;#'\"\\]+)")


def sanitize_line(text: str) -> str:
    text = _ANSI_RE.sub("", text)
    out: list[str] = []
    for char in text:
        code = ord(char)
        if (
            code in (0x061C, 0x200E, 0x200F)
            or 0x202A <= code <= 0x202E
            or 0x2066 <= code <= 0x2069
            or 0x206A <= code <= 0x206F
        ):
            continue
        if char == "\t":
            out.append(" ")
        elif code < 32 or 127 <= code < 160 or code in (0x2028, 0x2029):
            continue
        else:
            out.append(char)
    return "".join(out).rstrip()


def _validate_dependency(dep: str) -> str:
    if not isinstance(dep, str) or dep.startswith("-") or _DEP_RE.fullmatch(dep) is None:
        raise GuardError(f"invalid dependency name: {sanitize_line(str(dep))!r}")
    return dep


def _validate_dependencies(deps: Iterable[str]) -> list[str]:
    return [_validate_dependency(dep) for dep in deps]


def sandbox_command(
    argv: Sequence[str],
    *,
    work_dir: Path | str,
    network: bool,
    home: Path | str,
) -> list[str]:
    cmd: list[str] = ["/usr/bin/bwrap", "--unshare-all"]
    if network:
        cmd.append("--share-net")
    cmd += ["--die-with-parent", "--new-session", "--clearenv", "--cap-drop", "ALL"]
    cmd += ["--ro-bind", "/usr", "/usr"]
    cmd += ["--ro-bind-try", "/opt", "/opt"]
    for target, link in (
        ("usr/bin", "/bin"),
        ("usr/bin", "/sbin"),
        ("usr/lib", "/lib"),
        ("usr/lib", "/lib64"),
    ):
        cmd += ["--symlink", target, link]

    try_binds = {"/etc/makepkg.conf.d", "/etc/pacman.d", "/etc/ld.so.conf.d", "/etc/localtime"}
    for path in (
        "/etc/makepkg.conf",
        "/etc/makepkg.conf.d",
        "/etc/pacman.conf",
        "/etc/pacman.d",
        "/etc/ssl",
        "/etc/ca-certificates",
        "/etc/passwd",
        "/etc/group",
        "/etc/ld.so.cache",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d",
        "/etc/localtime",
        "/etc/nsswitch.conf",
        "/etc/hosts",
    ):
        cmd += ["--ro-bind-try" if path in try_binds else "--ro-bind", path, path]
    cmd += ["--ro-bind", "/var/lib/pacman/local", "/var/lib/pacman/local"]
    cmd += ["--ro-bind", "/var/lib/pacman/sync", "/var/lib/pacman/sync"]
    cmd += ["--tmpfs", "/etc/pacman.d/gnupg"]
    for name in ("pubring.gpg", "trustdb.gpg"):   # public keys only; pacman warns without them
        cmd += ["--ro-bind-try", f"/etc/pacman.d/gnupg/{name}", f"/etc/pacman.d/gnupg/{name}"]
    if network:
        cmd += ["--ro-bind", os.path.realpath("/etc/resolv.conf"), "/etc/resolv.conf"]
    cmd += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    cmd += ["--bind", str(work_dir), "/build"]
    cmd += ["--bind", str(home), "/home/builder"]
    for key, value in (
        ("PATH", "/usr/local/sbin:/usr/local/bin:/usr/bin:/usr/bin/site_perl:/usr/bin/vendor_perl:/usr/bin/core_perl"),
        ("HOME", "/home/builder"),
        ("USER", "builder"),
        ("LANG", "C.UTF-8"),
        ("TERM", "dumb"),
        ("SRCDEST", "/build/sources"),
        ("PKGDEST", "/build/out"),
        ("BUILDDIR", "/build/build"),
        ("GNUPGHOME", "/home/builder/.gnupg"),
        ("PACKAGER", "cachy-guard <builder@localhost>"),
        # The sandbox has no root user to give files to. fakeroot then only records the owner,
        # which is all that the package needs; without this "cp -a" fails in package().
        ("FAKEROOTDONTTRYCHOWN", "1"),
    ):
        cmd += ["--setenv", key, value]
    cmd += ["--chdir", "/build/pkg"]
    cmd += ["--", *argv]
    return cmd


def _kill_group(proc: subprocess.Popen[str]) -> None:
    if isinstance(proc.pid, int):
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            return
        except Exception:
            pass
    try:
        proc.kill()
    except Exception:
        pass


class _Ticker:
    """Says once a second what is going on, because makepkg is silent during a long download."""

    def __init__(self, what: str, folder: Path, show: Callable[[str], None]) -> None:
        self.what, self.folder, self.show = what, folder, show
        self.percent: int | None = None
        self._done = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def stop(self) -> None:
        self._done.set()

    def _files(self) -> dict[str, int]:
        sizes: dict[str, int] = {}
        for top, _, names in os.walk(self.folder):
            for name in names:
                try:
                    sizes[os.path.join(top, name)] = os.lstat(os.path.join(top, name)).st_size
                except OSError:   # renamed or removed in between
                    pass
        return sizes

    def _run(self) -> None:
        start = grown = time.monotonic()
        before, text = self._files(), ""
        self.show(f"{self.what}...")
        while not self._done.wait(1):
            now, files = time.monotonic(), self._files()
            growth = {name: size - before.get(name, 0) for name, size in files.items()}
            name = max(growth, key=growth.__getitem__, default="")
            if name and growth[name] > 0:
                grown = now
                shown = sanitize_line(os.path.relpath(name, self.folder)).removesuffix(".part")
                percent = f", {self.percent}%" if self.percent is not None else ""
                text = f"Downloading {shown[:60]}: {_size(files[name])}{percent}, {_size(growth[name])}/s"
            before = files
            if not text or now - grown > 5:
                self.percent = None
                text = f"{self.what}... {int(now - start) // 60}:{int(now - start) % 60:02}"
            if not self._done.is_set():
                self.show(text)


def _size(number: float) -> str:
    for unit in ("B", "kB", "MB"):
        if number < 1000:
            return f"{number:.0f} {unit}"
        number /= 1000
    return f"{number:.2f} GB"


def _run_phase(
    cmd: list[str],
    *,
    phase: str,
    offline_phase2: bool,
    log: Callable[[str], None],
    timeout: float | None,
    ticker: _Ticker | None = None,
) -> None:
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=True,
        )
    except OSError as exc:
        raise GuardError(f"{phase} could not start: {sanitize_line(str(exc))}") from exc
    wants_network, last_error = False, ""
    timed_out = threading.Event()
    timer: threading.Timer | None = None
    if timeout is not None:
        def _on_timeout() -> None:
            timed_out.set()
            _kill_group(proc)

        timer = threading.Timer(timeout, _on_timeout)
        timer.daemon = True
        timer.start()
    try:
        if proc.stdout is not None:
            for line in proc.stdout:
                wants_network = wants_network or bool(_NO_NETWORK.search(line[:2000]))
                if "ERROR" in line:
                    last_error = ": " + sanitize_line(line).strip("=> ")[:200]
                if not _PROGRESS.match(line):
                    log(sanitize_line(line))
                elif ticker is not None and (m := re.match(r"\s*(\d{1,3})\s", line)):
                    ticker.percent = int(m.group(1))
        waited = proc.wait()
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        try:
            proc.wait(timeout=5)
        except BaseException:
            pass
        raise GuardError(f"{phase} timed out") from None
    except KeyboardInterrupt:
        _kill_group(proc)
        try:
            proc.wait(timeout=5)
        except BaseException:
            pass
        raise
    finally:
        if timer is not None:
            timer.cancel()
        if ticker is not None:
            ticker.stop()
    if timed_out.is_set():
        raise GuardError(f"{phase} timed out")
    rc = waited if isinstance(waited, int) else proc.returncode
    if rc != 0:
        if phase == "phase 2" and offline_phase2 and wants_network:
            raise OfflineBuildError(f"phase 2 (build) failed, probably because it has no network{last_error}")
        raise GuardError(f"{phase} failed with exit code {rc}{last_error}")


def _pkgver_change_allowed(old_text: str, new_data: bytes) -> bool:
    if _PKGVER_FUNC_RE.search(old_text) is None:
        return False
    try:
        new_text = new_data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    old_lines = old_text.splitlines()
    new_lines = new_text.splitlines()
    if len(old_lines) != len(new_lines):
        return False
    for old, new in zip(old_lines, new_lines):
        if old == new:
            continue
        if re.match(r"[ \t]*pkgver[ \t]*=", old) and _PKGVER_LINE_RE.fullmatch(new):
            continue
        if re.match(r"[ \t]*pkgrel[ \t]*=", old) and _PKGREL_LINE_RE.fullmatch(new):
            continue
        return False
    return True


def _verify_pkg_tree(pkg_dir: Path, snapshot: Snapshot) -> None:
    if not pkg_dir.is_dir():
        raise GuardError("exported package directory is missing after phase 1")
    expected = {
        name: text
        for name, text in snapshot.files.items()
        if name == "PKGBUILD" or name.endswith(".install")
    }
    found: set[str] = set()
    if (pkg_dir / "PKGBUILD").exists():
        found.add("PKGBUILD")
    for path in pkg_dir.rglob("*.install"):
        found.add(path.relative_to(pkg_dir).as_posix())
    for name in sorted(set(expected) | found):
        if name not in expected:
            raise GuardError(f"{name} appeared during phase 1 and is not in the scanned snapshot")
        if name not in found:
            raise GuardError(f"{name} is missing after phase 1")
        path = pkg_dir / name
        if path.is_symlink() or not path.is_file():
            raise GuardError(f"{name} is not a regular file after phase 1")
        data = path.read_bytes()
        if name == "PKGBUILD" and _pkgver_change_allowed(expected[name], data):
            continue
        if data != expected[name].encode("utf-8"):
            raise GuardError(f"{name} changed during phase 1 (download/prepare)")


def _import_keys(keys: Iterable[str], gnupg_dir: Path) -> None:
    for raw in keys:
        fingerprint = re.sub(r"\s+", "", str(raw).strip())
        if _HEX_RE.fullmatch(fingerprint) is None:
            raise GuardError(
                f"invalid PGP fingerprint {sanitize_line(fingerprint)!r} in .SRCINFO"
            )
        try:
            exported = subprocess.run(
                ["gpg", "--batch", "--export", fingerprint],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except OSError as exc:
            raise GuardError(
                f"public key {fingerprint} could not be exported; "
                "import it by hand into your keyring"
            ) from exc
        if exported.returncode != 0 or not exported.stdout:
            raise GuardError(
                f"public key {fingerprint} is not in your keyring; "
                "it must be imported by hand before building"
            )
        try:
            imported = subprocess.run(
                ["gpg", "--batch", "--homedir", str(gnupg_dir), "--import"],
                input=exported.stdout,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except OSError as exc:
            raise GuardError(
                f"public key {fingerprint} could not be imported; "
                "import it by hand into your keyring"
            ) from exc
        if imported.returncode != 0:
            raise GuardError(
                f"public key {fingerprint} could not be imported; "
                "it must be imported by hand before building"
            )


def _srcinfo_values(text: str) -> dict[str, list[str]]:
    values: dict[str, list[str]] = {}
    for key, value in srcinfo_fields(text):
        values.setdefault(key, []).append(value)
    return values


def check_srcinfo(snapshot: Snapshot, cache_dir: Path, folder: Path) -> None:
    """Compare .SRCINFO with the PKGBUILD before anything named in it is installed."""
    with tempfile.TemporaryDirectory(dir=folder, prefix="srcinfo-", ignore_cleanup_errors=True) as name:
        work = Path(name)
        for sub in ("sources", "out", "build", "home"):
            (work / sub).mkdir()
        export_commit(snapshot.pkgbase, snapshot.commit, cache_dir, work / "pkg")
        _check_printed_srcinfo(work, work / "home", snapshot)


def _check_printed_srcinfo(work: Path, home: Path, snapshot: Snapshot) -> None:
    text = snapshot.files.get(".SRCINFO")
    if text is None:
        raise GuardError(".SRCINFO does not match PKGBUILD: .SRCINFO missing from snapshot")
    cmd = sandbox_command(["makepkg", "--printsrcinfo"], work_dir=work, network=False, home=home)
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=True,
        )
    except OSError as exc:
        raise GuardError(f"phase 0 could not start: {sanitize_line(str(exc))}") from exc
    try:
        out, _ = proc.communicate(timeout=120)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
        raise GuardError("phase 0 timed out") from None
    except KeyboardInterrupt:
        _kill_group(proc)
        try:
            proc.wait(timeout=5)
        except BaseException:
            pass
        raise
    if proc.returncode != 0:
        raise GuardError(f"phase 0 failed with exit code {proc.returncode}")
    if len(out.encode("utf-8", "replace")) > 1_000_000:
        raise GuardError("phase 0 makepkg --printsrcinfo output exceeds 1 MB")

    expected = _srcinfo_values(text)
    actual = _srcinfo_values(out)
    pkgbuild = snapshot.files.get("PKGBUILD", "")
    if _PKGVER_FUNC_RE.search(pkgbuild) is not None:
        match = _PKGVER_VALUE_RE.search(pkgbuild)
        if match is not None:
            literal = match.group(1).strip("'\"")
            if literal:
                for values in (expected, actual):
                    for key in values:
                        values[key] = [value.replace(literal, "<pkgver>") for value in values[key]]
        for values in (expected, actual):
            values.pop("pkgver", None)

    diffs: list[str] = []
    sequence_keys = {
        key
        for key in set(expected) | set(actual)
        if key in ("pkgbase", "pkgname", "install", "validpgpkeys")
        or key.startswith("source")
        or "sums" in key
    }
    for key in sorted(sequence_keys):
        if expected.get(key, []) != actual.get(key, []):
            diffs.append(key)
    for base in ("depends", "makedepends", "checkdepends"):
        def dep_set(values: dict[str, list[str]], base: str = base) -> set[str]:
            return {
                value
                for key, entries in values.items()
                if key == base or key.startswith(base + "_")
                for value in entries
            }

        if dep_set(expected) != dep_set(actual):
            diffs.append(base)
    if diffs:
        raise GuardError(f".SRCINFO does not match PKGBUILD: {', '.join(sorted(diffs))}")


def build(
    package: AurPackage,
    snapshot: Snapshot,
    cache_dir: Path | str,
    work_dir: Path | str,
    offline: bool = True,
    log: Callable[[str], None] = print,
    timeout: float | None = 7200,
    status: Callable[[str], None] | None = None,
) -> list[Path]:
    work = Path(work_dir)
    if work.is_symlink():
        raise GuardError("work_dir must not be a symlink")
    if work.exists():
        if not work.is_dir():
            raise GuardError("work_dir exists and is not a directory")
        if any(work.iterdir()):
            raise GuardError("work_dir must be new or empty")
    else:
        work.mkdir(parents=True, exist_ok=True)
    try:
        work.chmod(0o700)
    except OSError as exc:
        raise GuardError(f"work_dir chmod failed: {sanitize_line(str(exc))}") from exc

    pkg_dir = work / "pkg"
    home = work / "home"
    for name in ("sources", "out", "build", "home"):
        (work / name).mkdir(parents=True, exist_ok=True)

    try:
        export_commit(snapshot.pkgbase, snapshot.commit, Path(cache_dir), pkg_dir)
    except GuardError:
        raise
    except Exception as exc:
        raise GuardError(f"failed to export {snapshot.pkgbase} at {snapshot.commit}: {sanitize_line(str(exc))}") from exc

    validpgpkeys: tuple[str, ...] = ()
    srcinfo_text = snapshot.files.get(".SRCINFO")
    if srcinfo_text is not None:
        try:
            parsed = parse_srcinfo(srcinfo_text)
        except GuardError:
            raise
        except Exception as exc:
            raise GuardError(f"failed to parse .SRCINFO: {sanitize_line(str(exc))}") from exc
        validpgpkeys = tuple(parsed.validpgpkeys or ())
    if validpgpkeys:
        gnupg_dir = home / ".gnupg"
        gnupg_dir.mkdir(parents=True, exist_ok=True)
        gnupg_dir.chmod(0o700)
        _import_keys(validpgpkeys, gnupg_dir)

    _check_printed_srcinfo(work, home, snapshot)
    _run_phase(
        sandbox_command(
            ["makepkg", "--nobuild", "--noconfirm", "--nocolor"],
            work_dir=work,
            network=True,
            home=home,
        ),
        phase="phase 1",
        offline_phase2=False,
        log=log,
        timeout=timeout,
        ticker=_Ticker("Preparing the sources", work / "sources", status) if status else None,
    )
    _verify_pkg_tree(pkg_dir, snapshot)
    _run_phase(
        sandbox_command(
            ["makepkg", "--noextract", "--noconfirm", "--nocolor"],
            work_dir=work,
            network=not offline,
            home=home,
        ),
        phase="phase 2",
        offline_phase2=offline,
        log=log,
        timeout=timeout,
        ticker=_Ticker("Building", work / "sources", status) if status else None,
    )

    out_dir = work / "out"
    if out_dir.is_symlink() or not out_dir.is_dir():
        raise GuardError("the output folder was replaced during the build")
    results = sorted(
        (
            path
            for path in out_dir.glob("*.pkg.tar.*")
            if path.is_file() and not path.is_symlink() and not path.name.endswith(".sig")
        ),
        key=lambda path: path.name,
    )
    if not results:
        raise GuardError("phase 2 produced no package archives in out/")
    return results


def _c_env() -> dict[str, str]:
    return {**os.environ, "LC_ALL": "C"}


@dataclass(frozen=True)
class _Member:
    path: str                # without a leading "./" and a final "/"
    kind: str                # "file", "dir", "symlink", "hardlink" or "device"
    mode: int
    digest: str              # sha256 of a file, target of a link
    capability: bool


def _members(archive: Path) -> tuple[list[_Member], dict[str, bytes]]:
    """Everything in a built package, and the text of the files that pacman itself reads.

    bsdtar uses the same library as pacman, so both see the same archive. It rewrites the package as
    a plain pax stream, which also shows hard links and extended attributes.
    """
    members: list[_Member] = []
    own: dict[str, bytes] = {}
    try:
        with subprocess.Popen(
            ["bsdtar", "-cPf", "-", "--format=pax", f"@{archive.absolute()}"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=_c_env(),
        ) as proc:
            assert proc.stdout is not None
            try:
                with tarfile.open(fileobj=proc.stdout, mode="r|", encoding="utf-8", errors="surrogateescape") as tar:
                    for item in tar:
                        _add_member(tar, item, members, own)
                while proc.stdout.read(1 << 20):
                    pass
            except BaseException:
                proc.kill()
                raise
    except (OSError, tarfile.TarError) as exc:
        raise GuardError(f"cannot read {archive.name}: {type(exc).__name__}") from None
    if proc.returncode != 0:
        raise GuardError(f"bsdtar failed for {archive.name} (exit code {proc.returncode})")
    return members, own


def _add_member(tar: tarfile.TarFile, item: tarfile.TarInfo, members: list[_Member], own: dict[str, bytes]) -> None:
    path = item.name
    while path.startswith("./"):
        path = path[2:]
    path = path.rstrip("/")
    if path in ("", "."):
        return
    digest = item.linkname
    if item.isreg():
        kind, content = "file", tar.extractfile(item)
        assert content is not None
        if path.startswith("."):
            if path in own or item.size > MAX_OWN:
                raise GuardError(f"{sanitize_line(path)} is in the built package twice or is too large")
            own[path] = content.read()
            digest = hashlib.sha256(own[path]).hexdigest()
        else:
            digest = hashlib.file_digest(content, "sha256").hexdigest()  # type: ignore[arg-type]
    elif item.isdir():
        kind = "dir"
    elif item.issym():
        kind = "symlink"
    elif item.islnk():
        kind = "hardlink"
    elif item.isdev():
        kind = "device"
    else:
        raise GuardError(f"unknown kind of file in the built package: {sanitize_line(path)}")
    if path.startswith(".") and kind != "file" and "/" not in path:
        raise GuardError(f"{sanitize_line(path)} in the built package is not a regular file")
    members.append(_Member(
        path, kind, item.mode, digest, any(key.endswith("security.capability") for key in item.pax_headers)))


def _check_tree(members: list[_Member]) -> None:
    """makepkg packs a real folder, where a name exists once and only a folder has content."""
    kinds: dict[str, str] = {}
    for m in members:
        if m.path in kinds:
            raise GuardError(f"{sanitize_line(m.path)} is in the built package twice")
        kinds[m.path] = m.kind
    for m in members:
        for i, c in enumerate(m.path):
            if c == "/" and kinds.get(m.path[:i], "dir") != "dir":
                raise GuardError(f"{sanitize_line(m.path)} lies below something that is not a folder")


def _pkginfo(text: bytes) -> dict[str, list[str]]:
    info: dict[str, list[str]] = {}
    for line in text.decode("utf-8", "replace").split("\n"):
        key, eq, value = line.partition("=")
        if eq and not line.startswith("#"):
            info.setdefault(key.strip(), []).append(value.strip())
    for key in ("pkgname", "pkgver"):
        if len(info.get(key, [])) != 1:   # pacman would take the last one
            raise GuardError(f"the built package has no unique {key}")
    return info


def read_pkginfo(path: Path | str) -> dict[str, list[str]]:
    _, own = _members(Path(path))
    if ".PKGINFO" not in own:
        raise GuardError("the built package has no .PKGINFO")
    return _pkginfo(own[".PKGINFO"])


def _snapshot_pkgnames(snapshot: Snapshot) -> tuple[str, ...]:
    text = snapshot.files.get(".SRCINFO")
    if text is None:
        raise GuardError("snapshot has no .SRCINFO")
    try:
        parsed = parse_srcinfo(text)
    except GuardError:
        raise
    except Exception as exc:
        raise GuardError(f"failed to parse .SRCINFO: {sanitize_line(str(exc))}") from exc
    return tuple(parsed.pkgnames or ())


def _installed_files(pkgnames: Sequence[str]) -> set[str]:
    if not pkgnames:
        return set()
    try:
        result = subprocess.run(
            ["pacman", "-Qlq", "--", *pkgnames],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            env=_c_env(),
        )
    except OSError:
        return set()
    if result.returncode != 0:
        return set()
    owned: set[str] = set()
    for line in result.stdout.splitlines():
        name = line.strip()
        while name.startswith("./"):
            name = name[2:]
        name = name.lstrip("/")
        if name:
            owned.add(name)
    return owned


# Places that nothing runs or loads by itself.
_HARMLESS = re.compile(
    r"usr/bin/[^/]+|usr/include/.+|usr/share/applications/[^/]+\.desktop"
    r"|usr/share/(?:doc|man|info|licenses|icons|pixmaps|locale|metainfo|appdata|help|gtk-doc|mime/packages)/.+"
    r"|usr/(?:lib|share)/(?:pkgconfig|cmake)/.+", re.DOTALL)
# Read by the system or by other programs: here even a file that was there before must not change.
_SENSITIVE = re.compile(
    r"(?!usr/|opt/).*"
    r"|usr/(?!bin/|include/|lib/|lib32/|libexec/|share/).*"
    r"|usr/share/(?:libalpm|polkit-1|dbus-1|initcpio|factory|fish/vendor_(?:conf|functions)\.d|defaults/etc|X11/xorg\.conf\.d)/.*"
    r"|usr/lib/systemd/(?!(?:system|user)/[^/]+\.(?:service|socket|timer|path|target|mount|slice)$).*"
    r"|usr/lib/(?:udev|tmpfiles\.d|sysusers\.d|sysctl\.d|modprobe\.d|modules-load\.d|binfmt\.d|environment\.d|ld\.so\.conf\.d"
    r"|initcpio|kernel|modules|security|firmware|polkit-1|pam\.d|NetworkManager|dracut|firewalld|repart\.d|glibc-hwcaps)/.*"
    r"|usr/lib/python[^/]*/(?:.*/)?(?:[^/]+\.pth|sitecustomize\.py|usercustomize\.py)"
    r"|usr/lib/(?:ld-[^/]*|libc\.so[^/]*|libnss_[^/]*)", re.DOTALL)
_HOOKS = re.compile(r"(?:usr/share/libalpm|etc/pacman\.d/hooks)/.*", re.DOTALL)
_PYTHON = re.compile(r"^usr/lib/python3\.\d+/")


class _Places:
    """Where the installed version of a package already has files of its own.

    A list of bad places is never complete, so a new file is ordinary only in a harmless place, in a
    folder that belongs to this package alone, or in a new folder with the name of the package.
    """

    def __init__(self, pkgnames: Sequence[str]) -> None:
        self.pkgnames = set(pkgnames)
        self.files = _installed_files(pkgnames)
        self.python = next((m.group() for f in self.files if (m := _PYTHON.match(f))), "")
        self.names = {self._plain(re.sub(r"-(?:bin|git|appimage|electron)$", "", n)) for n in pkgnames}
        self._own: dict[str, bool] = {}

    @staticmethod
    def _plain(name: str) -> str:
        return re.sub(r"[-_.]", "", name.lower())

    def ordinary(self, path: str) -> bool:
        if _SENSITIVE.fullmatch(path):
            return False
        if path in self.files or _HARMLESS.fullmatch(path):
            return True
        if self.python:   # a new Python version moves the files of a package
            path = _PYTHON.sub(self.python, path)
        parts = path.split("/")
        if len(parts) == 3 and parts[0] == "usr" and (m := re.match(r"lib.+?(?=\.so(?:\.|$))", parts[2])):   # another version of its library
            return any(f.startswith(f"{parts[0]}/{parts[1]}/{m.group()}.so") for f in self.files)
        first = 2 if parts[0] == "opt" else 5 if self._in_python(parts) else 3
        return any(self._belongs("/".join(parts[:n])) for n in range(first, len(parts)))

    @staticmethod
    def _in_python(parts: list[str]) -> bool:
        return len(parts) > 3 and parts[1] == "lib" and parts[2].startswith("python") and parts[3] == "site-packages"

    def _belongs(self, folder: str) -> bool:
        if folder not in self._own:
            self._own[folder] = self._check(folder)
        return self._own[folder]

    def _check(self, folder: str) -> bool:
        name = folder.rsplit("/", 1)[1]
        if not os.path.lexists(f"/{folder}"):
            name = re.sub(r"-[^-]*\.(?:dist|egg)-info$", "", name)
            siblings = f"{folder.rsplit('/', 1)[0]}/{name}"
            return folder.startswith("opt/") or self._plain(name) in self.names or (
                folder.endswith("-info") and any(f.startswith(f"{siblings}-") or f.startswith(f"{siblings}/") for f in self.files))
        if not any(f.startswith(f"{folder}/") for f in self.files):
            return False
        return _owners(folder) <= self.pkgnames


def _owners(folder: str) -> set[str]:
    done = subprocess.run(
        ["pacman", "-Qoq", "--", f"/{folder}"], capture_output=True, text=True, errors="replace",
        stdin=subprocess.DEVNULL, env=_c_env(), check=False)
    names = set(done.stdout.split())
    if done.returncode != 0 or not names:
        raise GuardError("pacman -Qo failed")
    return names


def _on_disk(member: _Member) -> str:
    """"same", "changed" or "" (not there) compared with the installed file."""
    path = Path("/") / member.path
    try:
        if member.kind == "symlink":
            return "same" if path.is_symlink() and os.readlink(path) == member.digest else "changed"
        if path.is_symlink() or not path.is_file():
            return "changed"
        with path.open("rb") as handle:
            return "same" if hashlib.file_digest(handle, "sha256").hexdigest() == member.digest else "changed"
    except FileNotFoundError:
        return ""
    except OSError:
        return "changed"   # not readable: treat it as different


def _same_mode_on_disk(member: _Member) -> bool:
    try:
        return stat.S_IMODE(os.lstat(Path("/") / member.path).st_mode) & 0o6000 == member.mode & 0o6000
    except OSError:
        return False


def inspect(paths: Iterable[Path | str], package: AurPackage, snapshot: Snapshot) -> list[Finding]:
    """What the built packages contain beyond an ordinary program, compared with the installed version."""
    findings: list[Finding] = []
    pkgnames = _snapshot_pkgnames(snapshot)
    fields = srcinfo_fields(snapshot.files.get(".SRCINFO", ""))
    install_texts = {text.encode() for name, text in snapshot.files.items() if name.endswith(".install")}
    places = _Places(package.pkgnames)

    def add(rule: str, severity: Severity, title: str, where: str, detail: str = "") -> None:
        shown = sanitize_line(where)
        findings.append(Finding(rule, severity, title, file=shown, excerpt=shown, detail=sanitize_line(detail)))

    for raw_path in paths:
        path = Path(raw_path)
        members, own = _members(path)
        _check_tree(members)
        info = _pkginfo(own.get(".PKGINFO", b""))
        if info["pkgname"][0] not in pkgnames:
            add("built-name", Severity.CRITICAL, "Built package name is not in .SRCINFO", path.name, info["pkgname"][0])
        if ".INSTALL" in own and own[".INSTALL"] not in install_texts:
            add("built-install-script", Severity.CRITICAL, "Built .INSTALL differs from scanned .install", ".INSTALL")
        known = {value for name, value in fields if re.fullmatch(r"replaces(?:_\w+)?", name)}
        if extra := [value for value in info.get("replaces", []) if value not in known]:
            add("built-replaces", Severity.MEDIUM, "Built package replaces a package not in .SRCINFO",
                path.name, ", ".join(extra))

        for m in members:
            if m.path.startswith("/") or os.path.normpath(m.path) != m.path or m.path.startswith("../"):
                add("built-path", Severity.CRITICAL, "Unsafe path in built package", m.path)
                continue
            present = m.path in places.files
            if m.mode & 0o6000:
                same = present and _same_mode_on_disk(m)
                add("built-setuid", Severity.LOW if same else Severity.HIGH, "Setuid/setgid file in built package",
                    m.path, "already present in the installed version" if same else stat.filemode(m.mode))
            if m.capability:
                add("built-capability", Severity.HIGH, "File with extra privileges (capability) in built package", m.path)
            if m.kind == "device":
                add("built-device", Severity.HIGH, "Device file in built package", m.path)
            if m.kind == "dir" or (m.path.startswith(".") and "/" not in m.path):
                continue
            if places.ordinary(m.path):
                continue
            disk = _on_disk(m) if present else ""
            rule, title = ("built-hook", "Hook file in built package") if _HOOKS.fullmatch(m.path) else (
                "built-sensitive", "File in a sensitive or unusual place in built package")
            detail = {"same": "already present in the installed version", "changed": "differs from the installed version"}
            add(rule, Severity.LOW if disk == "same" else Severity.HIGH, title, m.path, detail.get(disk, "new"))
    return findings


def select_installed(paths: Iterable[Path | str], package: AurPackage) -> list[Path]:
    wanted = set(package.pkgnames)
    selected: list[Path] = []
    for raw_path in paths:
        path = Path(raw_path)
        if read_pkginfo(path)["pkgname"][0] in wanted:
            selected.append(path)
    return selected


def missing_dependencies(srcinfo: SrcInfo) -> tuple[list[str], list[str]]:
    pkgnames = set(srcinfo.pkgnames)
    raw = [*srcinfo.depends, *srcinfo.makedepends, *srcinfo.checkdepends]
    deps = [
        dep
        for dep in raw
        if re.split(r"[<>=]", dep, maxsplit=1)[0] not in pkgnames
    ]
    ordered = list(dict.fromkeys(_validate_dependencies(deps)))
    if not ordered:
        return [], []
    try:
        result = subprocess.run(
            ["pacman", "-T", "--", *ordered],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            env=_c_env(),
        )
    except OSError as exc:
        raise GuardError(f"cannot run pacman -T: {sanitize_line(str(exc))}") from exc
    output = result.stdout or ""
    missing: list[str] = []
    if result.returncode == 0 and not output.strip():
        return [], []
    if result.returncode != 0 and not output.strip():
        raise GuardError(f"pacman -T failed with exit code {result.returncode}")
    for line in output.splitlines():
        entry = line.strip()
        if not entry:
            continue
        token = entry.split()[0]
        token = _validate_dependency(token)
        if token not in missing:
            missing.append(token)

    in_repos: list[str] = []
    not_in_repos: list[str] = []
    for dep in missing:
        try:
            found = subprocess.run(
                ["pacman", "-Sp", "--print-format", "%n", "--", dep],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                stdin=subprocess.DEVNULL,
                env=_c_env(),
            )
        except OSError as exc:
            raise GuardError(f"cannot run pacman -Sp: {sanitize_line(str(exc))}") from exc
        if found.returncode == 0:
            in_repos.append(dep)
        else:
            not_in_repos.append(dep)
    return in_repos, not_in_repos


def install_dependencies(deps: Iterable[str], noconfirm: bool) -> None:
    ordered = _validate_dependencies(deps)
    if ordered:
        _as_root(privileged.pacman_dependencies(ordered, noconfirm))


def fingerprints(paths: Iterable[Path | str]) -> dict[Path, str]:
    found: dict[Path, str] = {}
    for path in map(Path, paths):
        with path.open("rb") as handle:
            found[path] = hashlib.file_digest(handle, "sha256").hexdigest()
    return found


def install(inspected: dict[Path, str], noconfirm: bool) -> None:
    """Install archives, but only while they are still the files whose fingerprints were taken before the inspection."""
    archives = list(inspected)
    if not archives:
        raise GuardError("no package archives to install")
    if fingerprints(archives) != inspected:
        raise GuardError("the built package was changed after it was checked")
    _as_root(privileged.pacman_install(archives, noconfirm))


def _as_root(argv: list[str]) -> None:
    code = privileged.run(argv).returncode
    if code != 0:
        raise GuardError(f"pacman failed with exit code {code}")

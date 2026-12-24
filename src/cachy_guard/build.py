from __future__ import annotations

import os
import re
import signal
import stat
import subprocess
import threading
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path

from cachy_guard import privileged
from cachy_guard.aur import SrcInfo, export_commit, parse_srcinfo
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


def _run_phase(
    cmd: list[str],
    *,
    phase: str,
    offline_phase2: bool,
    log: Callable[[str], None],
    timeout: float | None,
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
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or "=" not in stripped:
            continue
        key, value = (part.strip() for part in stripped.split("=", 1))
        if key:
            values.setdefault(key, []).append(value)
    return values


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
    )

    out_dir = work / "out"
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


def _run_bsdtar(args: list[str], *, path: Path) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_c_env(),
        )
    except OSError as exc:
        raise GuardError(f"cannot run bsdtar for {path}: {sanitize_line(str(exc))}") from exc
    if result.returncode != 0:
        raise GuardError(f"bsdtar failed for {path} (exit code {result.returncode})")
    return result


def read_pkginfo(path: Path | str) -> dict[str, list[str]]:
    archive = Path(path)
    result = _run_bsdtar(["bsdtar", "-xOf", str(archive), ".PKGINFO"], path=archive)
    info: dict[str, list[str]] = {}
    for line in result.stdout.splitlines():
        if "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if key:
            info.setdefault(key, []).append(value)
    return info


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


def _setuid_bits(mode: str) -> int:
    if len(mode) < 10:
        return 0
    bits = 0
    if mode[3] in "sS":
        bits |= stat.S_ISUID
    if mode[6] in "sS":
        bits |= stat.S_ISGID
    return bits


def _same_setuid_bits_on_disk(mode: str, stripped_member: str) -> bool:
    try:
        info = os.lstat(Path("/") / stripped_member.lstrip("/"))
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and (info.st_mode & 0o6000) == _setuid_bits(mode)


def _member_finding(rule: str, severity: Severity, title: str, member: str, detail: str = "") -> Finding:
    return Finding(rule, severity, title, file=member, excerpt=member, detail=detail)


def inspect(paths: Iterable[Path | str], package: AurPackage, snapshot: Snapshot) -> list[Finding]:
    findings: list[Finding] = []
    pkgnames = _snapshot_pkgnames(snapshot)
    srcinfo_text = snapshot.files.get(".SRCINFO", "")
    install_texts = {
        text for name, text in snapshot.files.items() if name.endswith(".install")
    }
    hook_prefixes = ("usr/share/libalpm/hooks", "etc/pacman.d/hooks")
    sensitive_prefixes = (
        "etc/sudoers.d",
        "etc/profile.d",
        "etc/pam.d",
        "etc/polkit-1",
        "etc/xdg/autostart",
        "etc/pacman.conf.d",
        "usr/lib/security",
        "usr/lib/systemd/system-generators",
        "usr/lib/systemd/user-generators",
    )
    installed_files: set[str] | None = None

    def already_present(stripped_member: str) -> bool:
        nonlocal installed_files
        if installed_files is None:
            installed_files = _installed_files(package.pkgnames)
        return stripped_member.lstrip("/") in installed_files

    for raw_path in paths:
        path = Path(raw_path)
        info = read_pkginfo(path)
        pkgname = info.get("pkgname", [""])[0] if info.get("pkgname") else ""
        if pkgname not in pkgnames:
            findings.append(
                Finding(
                    "built-name",
                    Severity.CRITICAL,
                    "Built package name is not in .SRCINFO",
                    file=str(path),
                    excerpt=str(path),
                    detail=f"pkgname = {sanitize_line(pkgname)}",
                )
            )

        names = _run_bsdtar(["bsdtar", "-tf", str(path)], path=path).stdout.splitlines()
        mode_lines = _run_bsdtar(["bsdtar", "-tvf", str(path)], path=path).stdout.splitlines()
        if len(names) != len(mode_lines):
            raise GuardError(
                f"bsdtar -tf/-tvf member counts differ for {path}: {len(names)} != {len(mode_lines)}"
            )
        install_member: str | None = None
        for member, mode_line in zip(names, mode_lines):
            tokens = mode_line.split(None, 1)
            mode = tokens[0] if tokens else ""
            if len(mode) < 2 or mode[0] not in "-dlbcps":
                continue
            normalized = member
            while normalized.startswith("./"):
                normalized = normalized[2:]
            stripped = normalized.rstrip("/")
            if stripped in ("", "."):
                continue
            parts = normalized.split("/")
            setuid_bits = _setuid_bits(mode)
            is_setuid = setuid_bits != 0
            if mode.startswith("d"):
                if is_setuid:
                    severity = Severity.HIGH
                    detail = mode
                    if already_present(stripped) and _same_setuid_bits_on_disk(mode, stripped):
                        severity = Severity.LOW
                        detail = "already present in the installed version"
                    findings.append(
                        _member_finding(
                            "built-setuid", severity,
                            "Setuid/setgid file in built package", member,
                            detail=detail,
                        )
                    )
                continue
            if stripped == ".INSTALL" and install_member is None:
                install_member = member

            if member.startswith("/") or ".." in parts:
                findings.append(
                    _member_finding(
                        "built-path", Severity.CRITICAL,
                        "Unsafe path in built package", member,
                    )
                )
            if is_setuid:
                severity = Severity.HIGH
                detail = mode
                if already_present(stripped) and _same_setuid_bits_on_disk(mode, stripped):
                    severity = Severity.LOW
                    detail = "already present in the installed version"
                findings.append(
                    _member_finding(
                        "built-setuid", severity,
                        "Setuid/setgid file in built package", member,
                        detail=detail,
                    )
                )
            if any(stripped == prefix or stripped.startswith(prefix + "/") for prefix in hook_prefixes):
                severity = Severity.HIGH
                detail = ""
                if already_present(stripped):
                    severity = Severity.LOW
                    detail = "already present in the installed version"
                findings.append(
                    _member_finding(
                        "built-hook", severity,
                        "Hook file in built package", member,
                        detail=detail,
                    )
                )
            sensitive = stripped == "etc/ld.so.preload" or any(
                stripped == prefix or stripped.startswith(prefix + "/")
                for prefix in sensitive_prefixes
            )
            if not sensitive and len(parts) >= 2 and parts[0] == "etc" and parts[1].startswith("cron"):
                sensitive = True
            if not sensitive and len(parts) >= 2 and parts[0] in ("root", "home"):
                sensitive = True
            if not sensitive and (
                stripped.startswith("usr/lib/systemd/") or stripped.startswith("etc/systemd/")
            ) and any(seg.endswith((".wants", ".requires")) for seg in parts[:-1]):
                sensitive = True
            if sensitive:
                severity = Severity.HIGH
                detail = ""
                if already_present(stripped):
                    severity = Severity.LOW
                    detail = "already present in the installed version"
                findings.append(
                    _member_finding(
                        "built-sensitive", severity,
                        "Sensitive path in built package", member,
                        detail=detail,
                    )
                )

        if install_member is not None:
            installed = _run_bsdtar(["bsdtar", "-xOf", str(path), ".INSTALL"], path=path)
            if installed.stdout not in install_texts:
                findings.append(
                    _member_finding(
                        "built-install-script", Severity.CRITICAL,
                        "Built .INSTALL differs from scanned .install", install_member,
                    )
                )

        replaces = [entry for entry in info.get("replaces", []) if entry and entry not in srcinfo_text]
        if replaces:
            findings.append(
                Finding(
                    "built-replaces",
                    Severity.MEDIUM,
                    "Built package replaces a package not in .SRCINFO",
                    file=str(path),
                    excerpt=str(path),
                    detail=", ".join(sanitize_line(entry) for entry in replaces),
                )
            )
    return findings


def select_installed(paths: Iterable[Path | str], package: AurPackage) -> list[Path]:
    wanted = set(package.pkgnames)
    selected: list[Path] = []
    for raw_path in paths:
        path = Path(raw_path)
        info = read_pkginfo(path)
        names = info.get("pkgname", [])
        pkgname = names[0] if names else ""
        if pkgname in wanted:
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


def install(paths: Iterable[Path | str], noconfirm: bool) -> None:
    archives = [Path(path) for path in paths]
    if not archives:
        raise GuardError("no package archives to install")
    _as_root(privileged.pacman_install(archives, noconfirm))


def _as_root(argv: list[str]) -> None:
    code = privileged.run(argv).returncode
    if code != 0:
        raise GuardError(f"pacman failed with exit code {code}")

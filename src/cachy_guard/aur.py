from __future__ import annotations

import fnmatch
import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass, replace
from email.utils import parsedate_to_datetime
from pathlib import Path

from . import binaries
from .models import AurPackage, GuardError, Snapshot

NAME_RE = re.compile(r"^[a-z0-9@_+][a-z0-9@._+-]*$")
_SHA_RE = re.compile(r"[0-9a-fA-F]{40}")
_ANY_SHA_RE = re.compile(r"[0-9a-fA-F]{4,64}")

AUR_RPC_URL = "https://aur.archlinux.org/rpc/v5/info"
AUR_GIT_BASE = "https://aur.archlinux.org"
GIT_ALLOW_PROTOCOL = "https"

MAX_RPC_BYTES = 20 * 1024 * 1024
MAX_ENTRIES = 500
MAX_BLOB_BYTES = 512 * 1024
RPC_TIMEOUT = 20
GIT_TIMEOUT = 120

__all__ = [
    "NAME_RE",
    "SrcInfo",
    "validate_name",
    "parse_srcinfo",
    "pending_updates",
    "fetch_snapshot",
    "export_commit",
]


def validate_name(name: str) -> str:
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise GuardError(f"invalid package name: {name!r:.80}")
    return name


@dataclass(frozen=True)
class SrcInfo:
    pkgbase: str
    version: str
    pkgnames: tuple[str, ...] = ()
    depends: tuple[str, ...] = ()
    makedepends: tuple[str, ...] = ()
    checkdepends: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()
    validpgpkeys: tuple[str, ...] = ()


_LIST_KEYS = {
    "depends": "depends",
    "depends_x86_64": "depends",
    "makedepends": "makedepends",
    "makedepends_x86_64": "makedepends",
    "checkdepends": "checkdepends",
    "checkdepends_x86_64": "checkdepends",
    "source": "sources",
    "source_x86_64": "sources",
    "validpgpkeys": "validpgpkeys",
}


def srcinfo_fields(text: str) -> list[tuple[str, str]]:
    """Every "key = value" line in order. The only parser of .SRCINFO, so that no two checks can read
    the same file differently. makepkg writes exactly this form; anything else is refused."""
    fields: list[tuple[str, str]] = []
    for raw in text.split("\n"):
        line = raw.removesuffix("\r").strip(" \t")
        if not line or line.startswith("#"):
            continue
        m = re.fullmatch(r"([a-z0-9_]+) =(?: (.*))?", line)
        if not m:
            raise GuardError("unusual line in .SRCINFO")
        fields.append((m.group(1), (m.group(2) or "").strip(" \t")))
    return fields


def parse_srcinfo(text: str) -> SrcInfo:
    if not isinstance(text, str):
        raise GuardError("invalid .SRCINFO")
    pkgbase = ""
    pkgver = ""
    pkgrel = ""
    epoch = ""
    pkgnames: list[str] = []
    lists: dict[str, list[str]] = {
        name: [] for name in ("depends", "makedepends", "checkdepends", "sources", "validpgpkeys")
    }
    in_pkgbase = True
    for key, value in srcinfo_fields(text):
        if key == "pkgbase":
            pkgbase = validate_name(value)
            in_pkgbase = True
        elif key == "pkgname":
            pkgnames.append(validate_name(value))
            in_pkgbase = False
        elif key == "pkgver" and in_pkgbase and not pkgver:
            pkgver = value
        elif key == "pkgrel" and in_pkgbase and not pkgrel:
            pkgrel = value
        elif key == "epoch" and in_pkgbase and not epoch:
            epoch = value
        elif key in _LIST_KEYS:
            lists[_LIST_KEYS[key]].append(value)
    if not pkgbase:
        raise GuardError("missing pkgbase in .SRCINFO")
    validate_name(pkgbase)
    if not pkgver or not pkgrel:
        raise GuardError("missing pkgver/pkgrel in .SRCINFO")
    version = f"{epoch}:{pkgver}-{pkgrel}" if epoch else f"{pkgver}-{pkgrel}"
    return SrcInfo(
        pkgbase=pkgbase,
        version=version,
        pkgnames=tuple(pkgnames),
        depends=tuple(lists["depends"]),
        makedepends=tuple(lists["makedepends"]),
        checkdepends=tuple(lists["checkdepends"]),
        sources=tuple(lists["sources"]),
        validpgpkeys=tuple(lists["validpgpkeys"]),
    )


def _plain_env() -> dict[str, str]:
    env = {"LC_ALL": "C"}
    for key in ("PATH", "HOME"):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def _git_env() -> dict[str, str]:
    env = _plain_env()
    env.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": GIT_ALLOW_PROTOCOL,
            "LC_ALL": "C",
        }
    )
    return env


def _snippet(data: bytes | None) -> str:
    if not data:
        return ""
    text = data.decode("utf-8", "replace").strip()
    text = "".join(ch if ch.isprintable() or ch in " \t" else "?" for ch in text)
    lines = text.splitlines()
    return lines[0][:200] if lines else ""


def _run(
    args: list[str], *, env: dict[str, str], timeout: int
) -> subprocess.CompletedProcess[bytes]:
    try:
        proc = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise GuardError(f"{args[0] if args else 'command'} failed") from None
    if isinstance(proc.stdout, str):
        proc.stdout = proc.stdout.encode("utf-8", "replace")  # type: ignore[assignment]
    if isinstance(proc.stderr, str):
        proc.stderr = proc.stderr.encode("utf-8", "replace")  # type: ignore[assignment]
    return proc


def _git(repo: Path | None, *args: str) -> bytes:
    cmd = ["git", "-c", "core.hooksPath=/dev/null"]
    if repo is not None:
        cmd += ["-C", str(repo)]
    cmd += list(args)
    proc = _run(cmd, env=_git_env(), timeout=GIT_TIMEOUT)
    if proc.returncode != 0:
        snippet = _snippet(proc.stderr)
        label = args[0] if args else ""
        raise GuardError(f"git {label} failed" + (f": {snippet}" if snippet else ""))
    return proc.stdout or b""


def _remove(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink(missing_ok=True)
    elif path.exists():
        shutil.rmtree(path, ignore_errors=True)


def _ensure_repo(pkgbase: str, cache_dir: Path) -> Path:
    validate_name(pkgbase)
    cache_dir = Path(cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)
    repo = cache_dir / f"{pkgbase}.git"
    if repo.exists() or repo.is_symlink():
        try:
            _git(repo, "fetch", "--force", "origin", "master:master")
            return repo
        except GuardError:
            pass
    remote = f"{AUR_GIT_BASE}/{pkgbase}.git"
    tmp = Path(tempfile.mkdtemp(dir=cache_dir, prefix=f".{pkgbase}.clone-"))
    try:
        _git(None, "clone", "--bare", "--", remote, str(tmp))
    except GuardError:
        _remove(tmp)
        raise
    _remove(repo)
    tmp.rename(repo)
    return repo


def _vercmp(first: str, second: str) -> int:
    proc = _run(["vercmp", first, second], env=_plain_env(), timeout=30)
    if proc.returncode != 0:
        raise GuardError("vercmp failed")
    text = (proc.stdout or b"").decode("utf-8", "replace").strip().split()
    if not text:
        raise GuardError("vercmp failed")
    try:
        return int(text[0])
    except ValueError:
        try:
            value = float(text[0])
        except ValueError:
            raise GuardError("vercmp failed") from None
        return -1 if value < 0 else 1 if value > 0 else 0


def _installed_foreign() -> dict[str, str]:
    proc = _run(["pacman", "-Qm"], env=_plain_env(), timeout=30)
    # pacman also ends with 1 when there is no foreign package at all.
    if proc.returncode != 0 and (proc.returncode != 1 or (proc.stdout or b"").strip() or b"error" in (proc.stderr or b"")):
        raise GuardError("pacman -Qm failed")
    installed: dict[str, str] = {}
    for line in (proc.stdout or b"").decode("utf-8", "replace").splitlines():
        parts = line.split()
        if not parts:
            continue
        if len(parts) < 2:
            raise GuardError("invalid pacman -Qm output")
        if not NAME_RE.fullmatch(parts[0]):
            continue
        installed[parts[0]] = parts[1]
    return installed


def _ignore_patterns(ignore: Iterable[str]) -> list[str]:
    patterns: list[str] = []
    try:
        proc = _run(["pacman-conf", "IgnorePkg"], env=_plain_env(), timeout=30)
    except GuardError:
        proc = None
    if proc is not None and proc.returncode == 0:
        for line in (proc.stdout or b"").decode("utf-8", "replace").splitlines():
            line = line.strip()
            if line:
                patterns.append(line)
    if isinstance(ignore, str):
        patterns.append(ignore)
    else:
        patterns.extend(str(item) for item in ignore)
    return [pat for pat in patterns if pat]


def _ignored(name: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(name, pat) for pat in patterns)


def _rpc_info(batch: list[str]) -> list[dict]:
    query = urllib.parse.urlencode([("arg[]", name) for name in batch])
    base = AUR_RPC_URL
    url = f"{base}&{query}" if "?" in base else f"{base}?{query}"
    request = urllib.request.Request(url, headers={"User-Agent": "cachy-guard"})
    limit = MAX_RPC_BYTES
    try:
        with urllib.request.urlopen(request, timeout=RPC_TIMEOUT) as resp:
            data = resp.read(limit + 1)
            headers = getattr(resp, "headers", None)
    except GuardError:
        raise
    except Exception:
        raise GuardError("AUR RPC request failed") from None
    try:
        asked = int(parsedate_to_datetime(headers["Date"]).timestamp())
    except (TypeError, ValueError, KeyError, OverflowError):
        asked = 0
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    if not isinstance(data, (bytes, bytearray)):
        raise GuardError("invalid AUR RPC response")
    if len(data) > limit:
        raise GuardError("AUR RPC response too large")
    try:
        payload = json.loads(bytes(data).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise GuardError("invalid AUR RPC response") from None
    if not isinstance(payload, dict):
        raise GuardError("invalid AUR RPC response")
    if payload.get("type") == "error" or "error" in payload:
        detail = payload.get("error")
        snippet = str(detail)[:200] if isinstance(detail, str) else ""
        snippet = "".join(ch if ch.isprintable() else "?" for ch in snippet)
        raise GuardError("AUR RPC error" + (f": {snippet}" if snippet else ""))
    results = payload.get("results")
    if not isinstance(results, list):
        raise GuardError("invalid AUR RPC response")
    for item in results:
        if not isinstance(item, dict):
            raise GuardError("invalid AUR RPC response")
        for field in ("Name", "PackageBase", "Version"):
            if not isinstance(item.get(field), str) or not item[field]:
                raise GuardError("invalid AUR RPC response")
        validate_name(item["Name"])
        validate_name(item["PackageBase"])
        maintainer = item.get("Maintainer")
        if maintainer is not None and not (isinstance(maintainer, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,64}", maintainer)):
            raise GuardError("invalid AUR RPC response")
        for field in ("LastModified", "NumVotes"):
            value = item.get(field)
            if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 0):
                raise GuardError("invalid AUR RPC response")
        popularity = item.get("Popularity")
        if popularity is not None and (
            isinstance(popularity, bool) or not isinstance(popularity, (int, float))
        ):
            raise GuardError("invalid AUR RPC response")
        out_of_date = item.get("OutOfDate")
        if out_of_date is not None and (
            isinstance(out_of_date, bool) or not isinstance(out_of_date, int)
        ):
            raise GuardError("invalid AUR RPC response")
        item["_asked"] = asked
    return results


def installed_packages(ignore: Iterable[str] = (), left_out: list[str] | None = None) -> list[AurPackage]:
    """Every installed AUR package, grouped by pkgbase; new_version is what the AUR has now.
    The names that an ignore list keeps out are added to left_out."""
    patterns = _ignore_patterns(ignore)
    installed = _installed_foreign()
    names = sorted(name for name in installed if not _ignored(name, patterns))
    out = set(installed) - set(names)
    grouped: dict[str, dict[str, dict]] = {}
    for start in range(0, len(names), 100):
        for item in _rpc_info(names[start : start + 100]):
            if item["Name"] not in installed:
                continue
            if _ignored(item["PackageBase"], patterns):
                out.add(item["Name"])
            else:
                grouped.setdefault(item["PackageBase"], {})[item["Name"]] = item
    if left_out is not None:
        left_out += sorted(out)
    packages: list[AurPackage] = []
    for pkgbase, members in sorted(grouped.items()):
        # The member that is furthest behind decides whether there is an update.
        first = members[min(members)]
        for item in members.values():
            if _vercmp(installed[item["Name"]], installed[first["Name"]]) < 0:
                first = item
        packages.append(AurPackage(
            pkgbase=pkgbase,
            pkgnames=tuple(sorted(members)),
            installed_version=installed[first["Name"]],
            new_version=first["Version"],
            maintainer=first.get("Maintainer"),
            last_modified=int(first.get("LastModified") or 0),
            votes=int(first.get("NumVotes") or 0),
            popularity=float(first.get("Popularity") or 0.0),
            out_of_date=first.get("OutOfDate") is not None,
        ))
    return packages


def current(package: AurPackage) -> AurPackage:
    """What the AUR says now. Asked again after the files were fetched: a push in between must not
    be judged by the upload time and the maintainer that were valid before it."""
    for item in _rpc_info([package.pkgnames[0]]):
        if item["Name"] == package.pkgnames[0] and item["PackageBase"] == package.pkgbase:
            return replace(
                package, new_version=item["Version"], maintainer=item.get("Maintainer"),
                last_modified=int(item.get("LastModified") or 0), asked=item.get("_asked", 0))
    raise GuardError("the package is no longer in the AUR")


def is_update(package: AurPackage) -> bool:
    return _vercmp(package.installed_version, package.new_version) < 0


def pending_updates(ignore: Iterable[str] = (), left_out: list[str] | None = None) -> list[AurPackage]:
    return [p for p in installed_packages(ignore, left_out) if is_update(p)]


def vercmp(first: str, second: str) -> int:
    return _vercmp(first, second)


def _validate_path(path: str) -> None:
    parts = path.split("/")
    if (
        not path
        or path.startswith("/")
        or ".." in path
        or ".git" in parts
        or "" in parts
        or "." in parts
        or "\x00" in path
    ):
        raise GuardError(f"unsafe path in repository: {path!r:.80}")


def _read_tree(
    repo: Path, commit: str, *, limit: int | None = None
) -> list[tuple[str, str, str, str]]:
    raw = _git(repo, "ls-tree", "-r", "-z", commit)
    entries: list[tuple[str, str, str, str]] = []
    for chunk in raw.split(b"\x00"):
        if not chunk:
            continue
        if b"\t" not in chunk:
            raise GuardError("invalid git ls-tree output")
        meta, path_bytes = chunk.split(b"\t", 1)
        parts = meta.decode("ascii", "replace").split()
        if len(parts) != 3:
            raise GuardError("invalid git ls-tree output")
        mode, kind, oid = parts
        try:
            path = path_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raise GuardError("non-UTF-8 path in repository") from None
        _validate_path(path)
        entries.append((mode, kind, oid, path))
        if limit is not None and len(entries) > limit:
            raise GuardError("too many files in repository")
    return entries


def _blob(repo: Path, oid: str) -> bytes:
    if not _ANY_SHA_RE.fullmatch(oid):
        raise GuardError("invalid git object id")
    return _git(repo, "cat-file", "blob", oid)


def _is_ancestor(repo: Path, ancestor: str, commit: str) -> bool:
    if not _ANY_SHA_RE.fullmatch(ancestor):
        return False
    try:
        _git(repo, "merge-base", "--is-ancestor", ancestor, commit)
    except GuardError:
        return False
    return True


def _find_installed_base(repo: Path, commit: str, installed_version: str) -> str | None:
    raw = _git(repo, "log", "--format=%H", "-n", "200", commit, "--", ".SRCINFO")
    for sha in raw.decode("utf-8", "replace").splitlines():
        sha = sha.strip()
        if not _ANY_SHA_RE.fullmatch(sha):
            continue
        try:
            text = _git(repo, "cat-file", "blob", f"{sha}:.SRCINFO").decode("utf-8")
            info = parse_srcinfo(text)
        except (GuardError, UnicodeDecodeError):
            continue
        if info.version == installed_version:
            return sha
    return None


def _read_files(repo: Path, commit: str) -> tuple[dict[str, str], dict[str, str], list[str], dict[str, str]]:
    """Text files, binary files with a description, symlinks, and "mode oid" of every entry."""
    files: dict[str, str] = {}
    binary: dict[str, str] = {}
    symlinks: list[str] = []
    entries: dict[str, str] = {}
    for mode, kind, oid, path in _read_tree(repo, commit, limit=MAX_ENTRIES):
        entries[path] = f"{mode} {oid}"
        if mode in ("120000", "160000"):
            symlinks.append(path)
            continue
        if kind != "blob":
            raise GuardError("unsupported entry in repository")
        data = _blob(repo, oid)
        try:
            if len(data) > MAX_BLOB_BYTES or b"\x00" in data:
                raise ValueError
            files[path] = data.decode("utf-8")
        except ValueError:
            binary[path] = binaries.describe(data)
    return files, binary, symlinks, entries


def fetch_snapshot(
    package: AurPackage, cache_dir: Path, approved_commit: str | None = None, installed: bool = False
) -> Snapshot:
    """The newest commit, or with installed=True the commit of the installed version.

    -git packages compute their version while building, so it may not be in the history. Then the
    newest commit is taken: approving it is still a sound starting point for later comparisons.
    """
    repo = _ensure_repo(package.pkgbase, Path(cache_dir))
    head = _git(repo, "rev-parse", "--verify", "refs/heads/master^{commit}").decode("ascii", "replace").strip().lower()
    if not _SHA_RE.fullmatch(head):
        raise GuardError("invalid commit in repository")
    commit = head
    if installed:
        commit = _find_installed_base(repo, head, package.installed_version) or head
    files, binary, symlinks, entries = _read_files(repo, commit)
    if ".SRCINFO" not in files:
        raise GuardError("missing .SRCINFO in repository")
    srcinfo = parse_srcinfo(files[".SRCINFO"])
    if srcinfo.pkgbase != package.pkgbase:
        raise GuardError(".SRCINFO pkgbase does not match package")
    expected = package.new_version
    if not installed and srcinfo.version != expected and _vercmp(srcinfo.version, expected) < 0:
        raise GuardError(".SRCINFO version is older than expected version")

    base_commit: str | None = None
    base_approved = False
    if approved_commit:
        if _is_ancestor(repo, approved_commit, commit):
            base_commit, base_approved = approved_commit, True
    elif not installed:
        base_commit = _find_installed_base(repo, commit, package.installed_version)
    base_files: dict[str, str] = {}
    base_entries: dict[str, str] = {}
    diff = ""
    if base_commit is not None:
        base_files, _, _, base_entries = _read_files(repo, base_commit)
        diff = _git(
            repo, "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--text", base_commit, commit
        ).decode("utf-8", "replace")
    return Snapshot(
        pkgbase=package.pkgbase, commit=commit, files=files, binary_files=tuple(binary),
        symlinks=tuple(symlinks), base_commit=base_commit, base_approved=base_approved, diff=diff,
        base_files=base_files, entries=entries, base_entries=base_entries, binary_notes=binary,
    )


def newest_srcinfo(pkgbase: str, cache_dir: Path) -> str:
    repo = _ensure_repo(pkgbase, Path(cache_dir))
    try:
        return _git(repo, "cat-file", "blob", "refs/heads/master:.SRCINFO").decode("utf-8")
    except UnicodeDecodeError:
        raise GuardError("invalid .SRCINFO") from None


def export_commit(pkgbase: str, commit: str, cache_dir: Path, dest: Path) -> None:
    validate_name(pkgbase)
    if not isinstance(commit, str) or not _SHA_RE.fullmatch(commit):
        raise GuardError("invalid commit")
    commit = commit.lower()
    dest = Path(dest)
    repo = Path(cache_dir) / f"{pkgbase}.git"
    if not repo.is_dir():
        raise GuardError("cached repository is missing")
    entries = _read_tree(repo, commit)
    for mode, kind, _oid, path in entries:
        if mode in ("120000", "160000"):
            raise GuardError(f"refusing to export link or submodule: {path}")
        if kind != "blob":
            raise GuardError("unsupported entry in repository")
    if dest.exists() or dest.is_symlink():
        if dest.is_symlink() or not dest.is_dir() or any(dest.iterdir()):
            raise GuardError("destination must not exist or be empty")
    else:
        dest.mkdir(parents=True)
    try:
        for mode, _kind, oid, path in entries:
            data = _blob(repo, oid)
            target = dest / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            os.chmod(target, 0o755 if mode == "100755" else 0o644)
    except GuardError:
        raise
    except OSError:
        raise GuardError("failed to export commit") from None

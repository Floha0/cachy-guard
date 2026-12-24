"""Library names in shell/package.json text, and the blacklist/whitelist ledgers."""

from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass

from . import state
from .models import BlacklistHit, GuardError

NAME = re.compile(r"(?:@[a-z0-9._-]+/)?[A-Za-z0-9_][A-Za-z0-9._+-]*")
_MAX_NAME = 214
_LOCK = threading.Lock()
_SOURCES = {"manual", "aur-malware-check", "osv"}
_KINDS = {"library", "package"}
_BUILTIN_LIBRARIES = ("atomic-lockfile", "js-digest", "lockfile-js", "nextfile-js")
_FILE_SUFFIXES = (".gem", ".whl", ".tgz", ".tar.gz", ".zip", ".crate")
_SEGMENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._+-]*")
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_EXACT_VERSION = re.compile(r"(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*))*(?:[-+][0-9A-Za-z.-]+)?")
_CHECK_TOKEN = re.compile(r"[A-Za-z0-9_@.+/-]+")
_PYTHON = re.compile(r"python(?:\d+(?:\.\d+)*)?")

_SEPARATORS = {"\n", ";", ";;", "&&", "||", "|", "|&", "&", "(", ")"}
_REDIRECTS = {">", ">>", "<", "<<", ">&", "&>", "<>"}
_KEYWORDS = {
    "!", "{", "}", "then", "else", "elif", "do", "done", "fi", "esac",
    "if", "while", "until", "for", "in", "case", "select", "time",
}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ksh93", "mksh"}

_LONG_ARG_OPTS: dict[str, set[str]] = {
    "npm": {
        "--access", "--tag", "--prefix", "--registry", "--cache", "--userconfig",
        "--loglevel", "--shell", "--script-shell", "--node-options", "--workspace",
        "--workspaces", "--dir", "--cwd", "--filter", "--global-dir", "--store-dir",
        "--virtual-store-dir", "--cafile", "--cert", "--key",
    },
    "pypi": {
        "--requirement", "--constraint", "--index-url", "--extra-index-url",
        "--find-links", "--trusted-host", "--proxy", "--timeout", "--retries",
        "--cache-dir", "--src", "--cert", "--client-cert", "--prefix", "--root",
        "--target", "--platform", "--python-version", "--implementation", "--abi",
        "--config-settings", "--global-option", "--install-option", "--editable",
        "--python", "--build", "--upgrade-strategy", "--dir", "--directory",
        "--project", "--suffix", "--pip-args", "--backend", "--from",
    },
    "cargo": {
        "--root", "--registry", "--index", "--git", "--branch", "--tag", "--rev",
        "--path", "--features", "--profile", "--target", "--jobs", "--color",
        "--config", "--manifest-path", "--out-dir",
    },
    "gem": {
        "--source", "--install-dir", "--bindir", "--config-file", "--arch",
        "--platform", "--program", "--build-flags",
    },
    "go": set(),
}
_SHORT_ARG_OPTS: dict[str, set[str]] = {
    "npm": {"C"},
    "pypi": {"r", "c", "i", "f", "t", "e", "C", "p"},
    "cargo": {"j", "Z"},
    "gem": {"i", "s", "n", "a"},
    "go": {"C"},
}
_PRE_ARG_OPTS: set[str] = set().union(*_LONG_ARG_OPTS.values()) | {
    "--directory", "--project", "--python", "--manifest-path", "--color",
    "--package", "--from",
}
_PRE_ARG_SHORTS = {"C", "p"}


@dataclass(frozen=True)
class Library:
    ecosystem: str  # "npm" | "pypi" | "cargo" | "go" | "gem"
    name: str
    version: str = ""


def _valid_name(name: object) -> bool:
    return isinstance(name, str) and len(name) <= _MAX_NAME and bool(NAME.fullmatch(name))


def _require_name(name: str) -> str:
    if not _valid_name(name):
        raise GuardError("invalid name")
    return name


def _require_kind(kind: str) -> str:
    if kind not in _KINDS:
        raise GuardError("invalid kind")
    return kind


# --- shell tokenising -------------------------------------------------------

def _tokens(text: str) -> list[str]:
    tokens: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in " \t\r":
            i += 1
            continue
        if c == "\n":
            tokens.append("\n")
            i += 1
            continue
        if c == "\\" and i + 1 < n and text[i + 1] == "\n":
            i += 2
            continue
        if c == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c in ";|&()<>":
            two = text[i : i + 2]
            if two in {"&&", "||", ">>", "<<", ">&", "&>", "|&", ";;"}:
                tokens.append(two)
                i += 2
            else:
                tokens.append(c)
                i += 1
            continue
        word: list[str] = []
        while i < n:
            c = text[i]
            if c in " \t\r\n" or c in ";|&()<>":
                break
            if c == "\\":
                if i + 1 < n and text[i + 1] == "\n":
                    i += 2
                elif i + 1 < n:
                    word.append(text[i + 1])
                    i += 2
                else:
                    i += 1
                continue
            if c == "'":
                end = text.find("'", i + 1)
                if end < 0:
                    word.append(text[i + 1 :])
                    i = n
                else:
                    word.append(text[i + 1 : end])
                    i = end + 1
                continue
            if c == '"':
                i += 1
                while i < n and text[i] != '"':
                    if text[i] == "\\" and i + 1 < n and text[i + 1] in '"$`\\':
                        word.append(text[i + 1])
                        i += 2
                    elif text[i] == "\\" and i + 1 < n and text[i + 1] == "\n":
                        i += 2
                    else:
                        word.append(text[i])
                        i += 1
                if i < n:
                    i += 1
                continue
            if c == "`":
                end = text.find("`", i + 1)
                if end < 0:
                    word.append(text[i:])
                    i = n
                else:
                    word.append(text[i : end + 1])
                    i = end + 1
                continue
            if c == "$" and i + 1 < n and text[i + 1] == "(":
                depth = 0
                start = i
                while i < n:
                    if text[i] == "(":
                        depth += 1
                    elif text[i] == ")":
                        depth -= 1
                        if depth == 0:
                            i += 1
                            break
                    i += 1
                word.append(text[start:i])
                continue
            word.append(c)
            i += 1
        tokens.append("".join(word))
    return tokens


def _substitutions(token: str) -> list[str]:
    result = [m.group(1) for m in re.finditer(r"`([^`]*)`", token)]
    i = 0
    while True:
        start = token.find("$(", i)
        if start < 0:
            return result
        depth = 0
        j = start + 1
        while j < len(token):
            if token[j] == "(":
                depth += 1
            elif token[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if j >= len(token):
            return result
        result.append(token[start + 2 : j])
        i = j + 1


def _skip_redirect(tokens: list[str], i: int) -> int:
    j = i + 1
    if j < len(tokens) and tokens[j] == "&":
        j += 1
        if j < len(tokens):
            j += 1
    elif j < len(tokens):
        j += 1
    return j


def _skip_wrapper(tokens: list[str], i: int) -> int | None:
    base = tokens[i].rsplit("/", 1)[-1]
    n = len(tokens)
    if base in {"command", "builtin", "nice", "time", "nohup", "stdbuf"}:
        j = i + 1
        if base == "nice":
            while j < n and tokens[j].startswith("-") and tokens[j] not in _SEPARATORS:
                j += 2 if tokens[j] in {"-n", "--adjustment"} else 1
        elif base in {"command", "builtin", "stdbuf"}:
            while j < n and tokens[j].startswith("-") and tokens[j] not in _SEPARATORS:
                j += 1
        return j
    if base in {"sudo", "doas"}:
        j = i + 1
        while j < n and tokens[j].startswith("-") and tokens[j] not in _SEPARATORS:
            if "=" in tokens[j]:
                j += 1
            elif tokens[j] in {"-u", "-g", "-h", "-p", "-C", "-T", "--user", "--group",
                                "--host", "--prompt", "--close-from", "--chdir"}:
                j += 2
            else:
                j += 1
        return j
    if base == "env":
        j = i + 1
        while j < n and tokens[j] not in _SEPARATORS:
            if _ASSIGNMENT.match(tokens[j]):
                j += 1
            elif tokens[j].startswith("-"):
                j += 2 if tokens[j] in {"-u", "-C", "--unset", "--chdir"} and "=" not in tokens[j] else 1
            else:
                break
        return j
    if base == "exec":
        j = i + 1
        while j < n and tokens[j].startswith("-") and tokens[j] not in _SEPARATORS:
            j += 2 if tokens[j] == "-a" else 1
        return j
    if base == "timeout":
        j = i + 1
        while j < n and tokens[j].startswith("-") and tokens[j] not in _SEPARATORS:
            j += 2 if tokens[j] in {"-k", "-s", "--kill-after", "--signal"} and "=" not in tokens[j] else 1
        if j < n and tokens[j] not in _SEPARATORS:
            j += 1
        return j
    if base == "xargs":
        j = i + 1
        while j < n and tokens[j].startswith("-") and tokens[j] not in _SEPARATORS:
            t = tokens[j]
            if "=" in t:
                j += 1
            elif t in {"-I", "-L", "-n", "-P", "-s", "-a", "-d", "-E", "--arg-file",
                       "--delimiter", "--eof", "--input-file", "--max-args",
                       "--max-chars", "--max-lines", "--max-procs", "--replace"}:
                j += 2
            else:
                j += 1
        return j
    return None


def _first_positional(tokens: list[str], start: int) -> int | None:
    j = start
    while j < len(tokens):
        t = tokens[j]
        if t in _SEPARATORS or t in _REDIRECTS:
            return None
        if t.startswith("-") and t != "-":
            if "=" in t:
                j += 1
            elif t in _PRE_ARG_OPTS:
                j += 2
            elif len(t) == 2 and t[1] in _PRE_ARG_SHORTS:
                j += 2
            else:
                j += 1
            continue
        return j
    return None


def _shape(tokens: list[str], i: int, base: str) -> tuple[str, str, int] | None:
    def verb(allowed: set[str]) -> int | None:
        j = _first_positional(tokens, i + 1)
        return j if j is not None and tokens[j] in allowed else None

    if base == "npm":
        j = verb({"install", "i", "add", "exec"})
        return ("npm", "exec" if j is not None and tokens[j] == "exec" else "install", j + 1) if j is not None else None
    if base == "npx" or base == "bunx":
        return "npm", "exec", i + 1
    if base == "pnpm":
        j = verb({"add", "dlx"})
        return ("npm", "exec" if j is not None and tokens[j] == "dlx" else "install", j + 1) if j is not None else None
    if base == "yarn":
        j = _first_positional(tokens, i + 1)
        if j is not None and tokens[j] == "global":
            j = _first_positional(tokens, j + 1)
        if j is None or tokens[j] not in {"add", "dlx"}:
            return None
        return "npm", "exec" if tokens[j] == "dlx" else "install", j + 1
    if base == "bun":
        j = verb({"add", "install", "x"})
        return ("npm", "exec" if j is not None and tokens[j] == "x" else "install", j + 1) if j is not None else None
    if base in {"pip", "pip3", "pipx"}:
        j = verb({"install"})
        return ("pypi", "install", j + 1) if j is not None else None
    if base == "uvx":
        return "pypi", "exec", i + 1
    if base == "uv":
        j = _first_positional(tokens, i + 1)
        if j is None or tokens[j] != "pip":
            return None
        k = _first_positional(tokens, j + 1)
        return ("pypi", "install", k + 1) if k is not None and tokens[k] == "install" else None
    if _PYTHON.fullmatch(base):
        j = i + 1
        while j < len(tokens):
            t = tokens[j]
            if t == "-m":
                break
            if t in _SEPARATORS or t in _REDIRECTS or not t.startswith("-"):
                return None
            j += 2 if len(t) == 2 and t[1] in {"X", "W"} else 1
        if j + 1 >= len(tokens) or tokens[j + 1] != "pip":
            return None
        k = _first_positional(tokens, j + 2)
        return ("pypi", "install", k + 1) if k is not None and tokens[k] == "install" else None
    if base == "cargo":
        j = verb({"install"})
        return ("cargo", "install", j + 1) if j is not None else None
    if base == "go":
        j = verb({"install"})
        return ("go", "install", j + 1) if j is not None else None
    if base == "gem":
        j = verb({"install"})
        return ("gem", "install", j + 1) if j is not None else None
    return None


def _spec(token: str, ecosystem: str) -> tuple[str, str] | None:
    if not token or "$" in token or "`" in token or "://" in token:
        return None
    if token[0] in "#~./" or token.startswith("~"):
        return None
    if ecosystem == "go":
        idx = token.rfind("@")
        name, version = (token[:idx], token[idx + 1 :]) if idx > 0 else (token, "")
        if name.endswith("/..."):
            name = name[:-4]
        if "/" in version or len(name) > _MAX_NAME or not name:
            return None
        if any(not _SEGMENT.fullmatch(seg) for seg in name.split("/")):
            return None
        if name.lower().endswith(_FILE_SUFFIXES):
            return None
        return name, version
    if ecosystem == "pypi":
        token = re.sub(r"\[[^\]]*\]", "", token)
        best: tuple[int, str] | None = None
        for sep in ("===", "==", "~=", ">=", "<=", "!=", ">", "<", "@"):
            idx = token.find(sep)
            if idx > 0 and (best is None or idx < best[0] or (idx == best[0] and len(sep) > len(best[1]))):
                best = (idx, sep)
        if best is None:
            name, version = token, ""
        else:
            name = token[: best[0]]
            version = token[best[0] + len(best[1]) :].split(",", 1)[0]
            if best[1] == "@" and "://" in version:
                version = ""
    elif token.startswith("@"):
        if ecosystem != "npm":
            return None
        slash = token.find("/")
        if slash < 0:
            return None
        rest = token[slash + 1 :]
        if "@" in rest:
            sub, version = rest.split("@", 1)
            name = token[: slash + 1] + sub
        else:
            name, version = token, ""
    else:
        idx = token.find("@")
        if idx == 0:
            return None
        name, version = (token[:idx], token[idx + 1 :]) if idx > 0 else (token, "")
    if "/" in version or "$" in version or not _valid_name(name):
        return None
    if name.lower().endswith(_FILE_SUFFIXES):
        return None
    return name, version


def _collect(
    tokens: list[str], start: int, ecosystem: str, kind: str, depth: int
) -> tuple[set[Library], int]:
    collected: list[list[str]] = []
    extra: set[Library] = set()
    pending = ""
    has_package = False
    seen_positional = False
    after_dd = False
    arg_longs = _LONG_ARG_OPTS[ecosystem]
    arg_shorts = _SHORT_ARG_OPTS[ecosystem]
    i = start

    def take_value() -> str:
        nonlocal i
        if i + 1 < len(tokens) and tokens[i + 1] not in _SEPARATORS:
            value = tokens[i + 1]
            i += 2
            return value
        i += 1
        return ""

    def add_package(value: str) -> None:
        parsed = _spec(value, ecosystem) if value else None
        if parsed:
            collected.append([parsed[0], parsed[1] or pending])

    while i < len(tokens):
        t = tokens[i]
        if t in _SEPARATORS:
            break
        if t in _REDIRECTS:
            i = _skip_redirect(tokens, i)
            continue
        if t.isdigit() and i + 1 < len(tokens) and tokens[i + 1] in _REDIRECTS:
            i = _skip_redirect(tokens, i + 1)
            continue
        if t == "--":
            i += 1
            if kind == "exec":
                while i < len(tokens) and tokens[i] not in _SEPARATORS:
                    i += 1
                break
            after_dd = True
            continue
        if not after_dd and t.startswith("-") and t != "-":
            opt, eq, attached = t.partition("=")
            if kind == "exec" and (
                (ecosystem == "npm" and opt == "--package")
                or (ecosystem == "pypi" and opt == "--from")
            ):
                has_package = True
                add_package(attached if eq else take_value())
                continue
            if kind == "exec" and ecosystem == "npm" and opt == "--call":
                extra |= _libraries(attached if eq else take_value(), depth + 1)
                continue
            if kind == "exec" and ecosystem == "npm" and t == "-c":
                extra |= _libraries(take_value(), depth + 1)
                continue
            if kind == "exec" and ecosystem == "npm" and t.startswith("-p") and not t.startswith("--"):
                has_package = True
                if len(t) > 2:
                    add_package(t[2:])
                    i += 1
                else:
                    add_package(take_value())
                continue
            if (ecosystem == "cargo" and opt == "--version") or (
                ecosystem == "gem"
                and (opt == "--version" or (opt.startswith("-v") and not opt.startswith("--")))
            ):
                if eq:
                    pending = attached
                    i += 1
                elif opt.startswith("-v") and not opt.startswith("--") and len(opt) > 2:
                    pending = opt[2:]
                    i += 1
                else:
                    pending = take_value()
                for item in collected:
                    if not item[1]:
                        item[1] = pending
                continue
            if opt.startswith("--"):
                i += 2 if not eq and opt in arg_longs else 1
                continue
            chars = t[1:]
            consumed_next = any(
                ch in arg_shorts and idx == len(chars) - 1 for idx, ch in enumerate(chars)
            )
            i += 2 if consumed_next else 1
            continue
        if t == "-":
            i += 1
            continue
        if kind == "exec":
            if seen_positional or has_package:
                i += 1
                continue
            seen_positional = True
        parsed = _spec(t, ecosystem)
        if parsed:
            collected.append([parsed[0], parsed[1] or pending])
        i += 1
    return extra | {Library(ecosystem, name, version) for name, version in collected}, i


def _libraries(text: str, depth: int) -> set[Library]:
    if depth > 5:
        return set()
    tokens = _tokens(text)
    result: set[Library] = set()
    for token in tokens:
        for inner in _substitutions(token):
            result |= _libraries(inner, depth + 1)
    for idx, token in enumerate(tokens):
        if token.rsplit("/", 1)[-1] in _SHELLS:
            j = idx + 1
            while j < len(tokens) and tokens[j] not in _SEPARATORS:
                t = tokens[j]
                if t in _REDIRECTS:
                    j = _skip_redirect(tokens, j)
                    continue
                if t.startswith("-") and not t.startswith("--") and t[1:].isalpha() and "c" in t:
                    if j + 1 < len(tokens) and tokens[j + 1] not in _SEPARATORS:
                        result |= _libraries(tokens[j + 1], depth + 1)
                    break
                if not t.startswith("-"):
                    break
                j += 1
    i = 0
    expecting = True
    while i < len(tokens):
        t = tokens[i]
        if t in _SEPARATORS:
            expecting = True
            i += 1
            continue
        if not expecting:
            i += 1
            continue
        if t in _REDIRECTS:
            i = _skip_redirect(tokens, i)
            continue
        if t in _KEYWORDS or _ASSIGNMENT.match(t):
            i += 1
            continue
        wrapped = _skip_wrapper(tokens, i)
        if wrapped is not None:
            i = wrapped
            continue
        base = t.rsplit("/", 1)[-1]
        if base == "eval":
            args: list[str] = []
            i += 1
            while i < len(tokens) and tokens[i] not in _SEPARATORS:
                if tokens[i] in _REDIRECTS:
                    i = _skip_redirect(tokens, i)
                else:
                    args.append(tokens[i])
                    i += 1
            result |= _libraries(" ".join(args), depth + 1)
            expecting = True
            continue
        shape = _shape(tokens, i, base)
        if shape is None:
            i += 1
            while i < len(tokens) and tokens[i] not in _SEPARATORS:
                i = _skip_redirect(tokens, i) if tokens[i] in _REDIRECTS else i + 1
            expecting = True
            continue
        ecosystem, kind, start = shape
        found, i = _collect(tokens, start, ecosystem, kind, depth)
        result |= found
        expecting = True
    return result


def libraries(text: str) -> set[Library]:
    return _libraries(text, 0) if isinstance(text, str) else set()


def package_json_libraries(text: str) -> set[Library]:
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return set()
    if not isinstance(data, dict):
        return set()
    result: set[Library] = set()
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(key)
        if not isinstance(deps, dict):
            continue
        for name, value in deps.items():
            if not _valid_name(name):
                continue
            version = ""
            if isinstance(value, str):
                candidate = value[1:] if value.startswith("v") and len(value) > 1 and value[1].isdigit() else value
                if _EXACT_VERSION.fullmatch(candidate):
                    version = candidate
            result.add(Library("npm", name, version))
    return result


# --- ledgers ------------------------------------------------------------------

def _entry_copy(entry: dict) -> dict:
    return {**entry, "sources": list(entry["sources"]), "dropped": list(entry["dropped"])}


class Blacklist:
    def __init__(self, entries: Iterable[dict] | None = None) -> None:
        self._entries: list[dict] = [_entry_copy(e) for e in entries] if entries else []

    @classmethod
    def load(cls) -> Blacklist:
        data = state._read(state.config_dir() / "blacklist.json")
        raw = data.get("entries", [])
        if not isinstance(raw, list):
            raise GuardError("cannot read blacklist")
        entries: list[dict] = []
        for row in raw:
            if not isinstance(row, dict):
                raise GuardError("cannot read blacklist")
            name, kind = row.get("name"), row.get("kind")
            sources, dropped = row.get("sources", []), row.get("dropped", [])
            active, first_seen = row.get("active", True), row.get("first_seen", 0)
            if (
                not _valid_name(name)
                or kind not in _KINDS
                or not isinstance(sources, list)
                or not all(isinstance(s, str) for s in sources)
                or not isinstance(dropped, list)
                or not all(isinstance(s, str) for s in dropped)
                or not isinstance(active, bool)
                or not isinstance(first_seen, int)
                or isinstance(first_seen, bool)
            ):
                raise GuardError("cannot read blacklist")
            entries.append({
                "name": name, "kind": kind, "sources": sorted(set(sources)),
                "first_seen": first_seen, "active": active, "dropped": sorted(set(dropped)),
            })
        obj = cls(entries)
        if not entries:
            now = int(time.time())
            for name in _BUILTIN_LIBRARIES:
                obj._entries.append({
                    "name": name, "kind": "library", "sources": ["manual"],
                    "first_seen": now, "active": True, "dropped": [],
                })
        return obj

    def save(self) -> None:
        state._write(
            state.config_dir() / "blacklist.json",
            {"entries": [_entry_copy(e) for e in self._entries]},
        )

    def _find(self, name: str, kind: str) -> dict | None:
        return next((e for e in self._entries if e["name"] == name and e["kind"] == kind), None)

    def entries(self) -> list[dict]:
        return [_entry_copy(e) for e in self._entries]

    def has_source(self, source: str) -> bool:
        return any(source in entry["sources"] for entry in self._entries)

    def merge(self, source: str, kind: str, names: Iterable[str]) -> None:
        if source not in _SOURCES:
            raise GuardError("invalid source")
        _require_kind(kind)
        present_names = {n for n in names if _valid_name(n)}
        seen: set[str] = set()
        for entry in self._entries:
            if entry["kind"] != kind:
                continue
            if entry["name"] in present_names:
                seen.add(entry["name"])
                if source not in entry["sources"]:
                    entry["sources"] = sorted([*entry["sources"], source])
                if source in entry["dropped"]:
                    entry["dropped"] = [s for s in entry["dropped"] if s != source]
            elif source in entry["sources"] and source not in entry["dropped"]:
                entry["dropped"] = sorted([*entry["dropped"], source])
        now = int(time.time())
        for name in sorted(present_names - seen):
            self._entries.append({
                "name": name, "kind": kind, "sources": [source],
                "first_seen": now, "active": True, "dropped": [],
            })

    def remember(self, source: str, kind: str, name: str) -> None:
        """Add one name found during a check and save at once. Checks run in parallel."""
        with _LOCK:
            known = {e["name"] for e in self._entries if e["kind"] == kind and source in e["sources"]}
            self.merge(source, kind, known | {name})
            self.save()

    def add_manual(self, name: str, kind: str) -> None:
        _require_name(name)
        _require_kind(kind)
        entry = self._find(name, kind)
        if entry is None:
            self._entries.append({
                "name": name, "kind": kind, "sources": ["manual"],
                "first_seen": int(time.time()), "active": True, "dropped": [],
            })
            return
        if "manual" not in entry["sources"]:
            entry["sources"] = sorted([*entry["sources"], "manual"])
        entry["dropped"] = [s for s in entry["dropped"] if s != "manual"]

    def set_active(self, name: str, kind: str, active: bool) -> None:
        _require_name(name)
        _require_kind(kind)
        entry = self._find(name, kind)
        if entry is None:
            raise GuardError("not on the blacklist")
        entry["active"] = bool(active)

    def dropped_entries(self) -> list[dict]:
        result = []
        for entry in self._entries:
            if not entry["active"] or "manual" in entry["sources"]:
                continue
            non_manual = [s for s in entry["sources"] if s != "manual"]
            if non_manual and all(s in entry["dropped"] for s in non_manual):
                result.append(_entry_copy(entry))
        return result

    def check(self, texts: dict[str, str], names: Iterable[str]) -> list[BlacklistHit]:
        hits: list[BlacklistHit] = []
        libraries_by_name: dict[str, dict] = {}
        packages_by_name: dict[str, dict] = {}
        for entry in self._entries:
            if not entry["active"]:
                continue
            target = libraries_by_name if entry["kind"] == "library" else packages_by_name
            target.setdefault(entry["name"] if entry["kind"] == "package" else entry["name"].lower(), entry)
        seen_hits: set[tuple[str, str]] = set()
        if libraries_by_name:
            for path, text in texts.items():
                if not isinstance(text, str):
                    continue
                line, last = 1, 0
                for match in _CHECK_TOKEN.finditer(text):
                    line += text.count("\n", last, match.start())
                    last = match.start()
                    segments = match.group().lower().split("/")
                    idx = 0
                    while idx < len(segments):
                        seg = segments[idx]
                        candidates: list[str] = []
                        if seg.startswith("@") and idx + 1 < len(segments) and segments[idx + 1]:
                            candidates.append(seg + "/" + segments[idx + 1].split("@", 1)[0])
                            idx += 2
                        else:
                            if seg:
                                candidates.append(seg.split("@", 1)[0])
                            idx += 1
                        for candidate in candidates:
                            entry = None
                            for key in dict.fromkeys((candidate, candidate.rstrip("."))):
                                entry = libraries_by_name.get(key)
                                if entry is not None:
                                    break
                            if entry is None:
                                continue
                            where = f"{path}:{line}"
                            dedup = (entry["name"].lower(), where)
                            if dedup not in seen_hits:
                                seen_hits.add(dedup)
                                hits.append(BlacklistHit(
                                    entry["name"], "library", tuple(entry["sources"]), where
                                ))
        seen_packages: set[str] = set()
        for name in names:
            if not isinstance(name, str) or name in seen_packages:
                continue
            seen_packages.add(name)
            entry = packages_by_name.get(name)
            if entry is not None:
                hits.append(BlacklistHit(
                    entry["name"], "package", tuple(entry["sources"]), entry["name"]
                ))
        return hits


class Whitelist:
    def __init__(self, dependencies: Iterable[str] = ()) -> None:
        self._dependencies = {_require_name(name) for name in dependencies}

    @classmethod
    def load(cls) -> Whitelist:
        data = state._read(state.config_dir() / "whitelist.json")
        raw = data.get("dependencies", [])
        if not isinstance(raw, list):
            raise GuardError("cannot read whitelist")
        return cls(raw)

    def save(self) -> None:
        state._write(
            state.config_dir() / "whitelist.json",
            {"dependencies": sorted(self._dependencies)},
        )

    def add(self, name: str) -> None:
        self._dependencies.add(_require_name(name))

    def remove(self, name: str) -> None:
        self._dependencies.discard(_require_name(name))

    def names(self) -> frozenset[str]:
        return frozenset(self._dependencies)

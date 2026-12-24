"""Decide which differences are so ordinary that no agent has to look at them.

Both PKGBUILDs are reduced to a canonical form in which only whitelisted parts (literal version
values, checksums, plain dependency lists, description, licence, comments) become placeholders.
Whatever still differs is a change that needs the agent. When a part cannot be parsed with
certainty it stays as it is, so a mistake here sends too much to the agent and never too little.
"""

from __future__ import annotations

import difflib
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from .aur import srcinfo_fields
from .models import AurPackage, Change, Snapshot
from .rules import _actual_url as actual_url
from .rules import _host_path as host_path
from .rules import _url_identities as url_identities

# These can fetch and run code that nobody reviewed, so adding one is never ordinary.
DOWNLOADERS = frozenset(
    "npm nodejs pnpm yarn bun bun-bin deno corepack python-pip python-pipx uv python-uv curl wget "
    "aria2 axel git subversion mercurial cargo rust rustup go ruby rubygems composer luarocks "
    "docker podman flatpak snapd openbsd-netcat gnu-netcat socat".split()
)
# Files that makepkg does not read, as long as the PKGBUILD does not mention them.
INERT_FILES = re.compile(r"(?:\.gitignore|\.gitattributes|\.nvchecker\.toml|REUSE\.toml|LICENSES?|LICENSES/[^/]+)")

# Git finds a commit by the start of its hash, and code forges serve commits of forks and pull
# requests under the address of the original project. Such a value is new code, not a version.
HASH_VALUE = re.compile(r"(?:.*[-._+])?[vrg]?([0-9a-fA-F]{4,64})")   # code can cut the rest off
HASH_REF = re.compile(r"(?:.*-g)?([0-9a-fA-F]{4,64})")             # what git itself accepts
FORGE = re.compile(r"(?:^|\.)c?git|codeberg|bitbucket|forge|\bsr\.ht$")
FORGE_PATH = re.compile(r"/(?:-|archive|snapshot|tarball|zipball|raw|commit|tar\.gz|zip)/")
ARCHIVE = re.compile(r"\.(?:tar(?:\.\w+)?|t[gbx]z\w*|zip|patch|diff)$")

MARK = "\0"  # cannot occur in a text file, so a package cannot forge a placeholder
VERSION_LINE = re.compile(
    r"(pkgver|pkgrel|_\w*(?:ver|version|commit|build|tag|rev|rel))=(['\"]?)"
    r"(?=[A-Za-z._+]*[0-9])([A-Za-z0-9][A-Za-z0-9._+]*)\2[ \t]*")
VERSION_WORDS = frozenset(
    "v r a b p u g rc alpha beta pre preview dev post git final release stable hotfix patch sp".split())
TEXT_LINE = re.compile(r"pkgdesc=(?:\"[^\"$`\\]*\"|'[^'$`\\]*')[ \t]*")
ARRAY_START = re.compile(r"([ \t]*)([A-Za-z_]\w*)=\(")
SUMS = {"md5": 32, "sha1": 40, "sha224": 56, "sha256": 64, "sha384": 96, "sha512": 128, "b2": 128}
SUMS_NAME = re.compile(r"(md5|sha1|sha224|sha256|sha384|sha512|b2)sums(?:_\w+)?")
DEPENDS_NAME = re.compile(r"(depends|makedepends|checkdepends|optdepends)(?:_\w+)?")
SOURCE_NAME = re.compile(r"source(?:_\w+)?")
DEPENDENCY = re.compile(r"([a-zA-Z0-9@_+][a-zA-Z0-9@._+-]*)(?:[<>=]{1,2}[A-Za-z0-9._:+~-]+)?")
LICENSE = re.compile(r"[A-Za-z0-9._+: -]+")


@dataclass
class _Canon:
    lines: list[tuple[str, int, str]] = field(default_factory=list)   # canonical, line number, raw
    versions: dict[str, str] = field(default_factory=dict)
    sums: list[str] = field(default_factory=list)
    depends: dict[str, set[str]] = field(default_factory=dict)
    texts: list[str] = field(default_factory=list)


def _array(text: str, start: int) -> tuple[list[str], int] | None:
    """Words of a bash array whose "(" ends at start, and the index after ")". None if unsure."""
    words: list[str] = []
    word: str | None = None
    i = start
    while i < len(text):
        c = text[i]
        if c == ")":
            if word is not None:
                words.append(word)
            return words, i + 1
        if c in " \t\n":
            if word is not None:
                words.append(word)
            word = None
        elif c == "#" and word is None:
            end = text.find("\n", i)
            if end < 0:
                return None
            i = end
            continue
        elif c == "'":
            end = text.find("'", i + 1)
            if end < 0:
                return None
            word = (word or "") + text[i + 1:end]
            i = end
        elif c == '"':
            end = text.find('"', i + 1)
            if end < 0 or "`" in text[i:end] or "\\" in text[i:end] or "$(" in text[i:end]:
                return None
            word = (word or "") + text[i + 1:end]
            i = end
        elif c in "`\\(<>|&;*?[]!~" or text.startswith("$(", i):
            return None
        else:
            word = (word or "") + c
        i += 1
    return None


def _canonical(text: str) -> _Canon:
    out = _Canon()
    heredoc = "<<" in text
    quoted = _inside_quotes(text)
    used = set(re.findall(r"\$\{?[#!]?(pkgdesc|license)\b", text))   # then its text can reach a command
    lines = text.split("\n")
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line) + 1)
    # Literal versions first: they are replaced inside source addresses below.
    twice: set[str] = set()   # only the last value would be compared, but code in between uses the first
    for line in lines:
        if m := VERSION_LINE.fullmatch(line):
            if m.group(1) in out.versions:
                twice.add(m.group(1))
            out.versions[m.group(1)] = m.group(3)
    for name in twice:
        del out.versions[name]
    n = 0
    while n < len(lines):
        raw, number = lines[n], n + 1
        continued = n > 0 and lines[n - 1].endswith("\\")
        if n in quoted:
            out.lines.append((raw, number, raw))
        elif (m := VERSION_LINE.fullmatch(raw)) and m.group(1) not in twice:
            out.lines.append((f"{m.group(1)}={MARK}version", number, raw))
        elif TEXT_LINE.fullmatch(raw) and "pkgdesc" not in used:
            out.texts.append(raw)
            out.lines.append((f"pkgdesc={MARK}text", number, raw))
        elif not heredoc and not continued and _harmless(raw):
            if raw.strip(" \t"):
                out.texts.append(raw)
        elif (m := ARRAY_START.match(raw)) and not continued and (found := _array(text, starts[n] + m.end())):
            words, end = found
            last = n
            while starts[last + 1] <= end - 1:
                last += 1
            tail = text[end:starts[last + 1] - 1]
            block = "\n".join(lines[n:last + 1])
            canon = None if tail.strip(" \t") or m.group(2) in used else _array_canon(m.group(2), words, out)
            if canon is None:
                out.lines.extend((lines[k], k + 1, lines[k]) for k in range(n, last + 1))
            else:
                out.lines.extend((f"{m.group(1)}{m.group(2)}={MARK}{c}", number, block) for c in canon)
            n = last
        else:
            out.lines.append((raw, number, raw))
        n += 1
    return out


def _harmless(line: str) -> bool:
    """A blank line or a plain comment. Bash accepts only space and tab before "#"."""
    s = line.strip(" \t")
    return not s or (s.startswith("#") and not s.startswith("#!") and not re.search(r"[\"'`$\\]", s))


def _inside_quotes(text: str) -> set[int]:
    """Indices of the lines that begin inside a quoted string, where "#" does not start a comment."""
    found: set[int] = set()
    quote, line, i = "", 0, 0
    while i < len(text):
        c = text[i]
        if c == "\n":
            line += 1
            if quote:
                found.add(line)
        elif c == "\\" and quote != "'":
            if text[i + 1:i + 2] != "\n":
                i += 1
        elif quote:
            if c == quote[-1]:
                quote = ""
        elif c in "'\"":
            quote = "$'" if c == "'" and text[i - 1:i] == "$" else c
        elif c == "#" and (i == 0 or text[i - 1] in " \t\n;&|("):
            i = text.find("\n", i)
            if i < 0:
                break
            continue
        i += 1
    return found


def _array_canon(name: str, words: list[str], out: _Canon) -> list[str] | None:
    if any(c < " " for word in words for c in word):   # a value over several lines is not plain
        return None
    if m := SUMS_NAME.fullmatch(name):
        size = SUMS[m.group(1)]
        if not all(w == "SKIP" or re.fullmatch(rf"[0-9a-fA-F]{{{size}}}", w) for w in words):
            return None
        out.sums.extend(w.lower() for w in words)
        return ["sums " + "".join("S" if w == "SKIP" else "H" for w in words)]
    if m := DEPENDS_NAME.fullmatch(name):
        names = []
        for word in words:
            head = word.split(": ", 1)[0].rstrip(":") if m.group(1) == "optdepends" else word
            d = DEPENDENCY.fullmatch(head)
            if not d or "$" in word:
                return None
            names.append(d.group(1))
        out.depends.setdefault(m.group(1), set()).update(names)
        return ["names"]
    if name == "license":
        if not all(LICENSE.fullmatch(w) for w in words):
            return None
        out.texts.append(" ".join(words))
        return ["text"]
    if SOURCE_NAME.fullmatch(name):
        return [without_versions(w, out.versions) for w in words] or ["empty"]
    return None


def without_versions(text: str, versions: dict[str, str]) -> str:
    for name in sorted(versions, key=lambda k: -len(versions[k])):
        value = versions[name]
        # Short or purely alphabetic values could stand for anything.
        if any(c.isdigit() for c in value) and (("." in value and len(value) >= 3) or len(value) >= 6):
            text = re.sub(rf"(?<![0-9.]){re.escape(value)}(?![0-9]|\.[0-9])", MARK + name, text)
    return text


def _srcinfo(text: str) -> dict[str, set[str]]:
    values: dict[str, set[str]] = {}
    for key, value in srcinfo_fields(text):
        values.setdefault(key, set()).add(value)
    return values


def source_identities(srcinfo_text: str) -> frozenset[str]:
    """Hosts, plus owner/project on code forges, of every source address."""
    found: set[str] = set()
    for key, values in _srcinfo(srcinfo_text).items():
        if SOURCE_NAME.fullmatch(key):
            for value in values:
                found.update(url_identities(value))
    return frozenset(found)


def classify(
    snapshot: Snapshot,
    package: AurPackage,
    *,
    maintainer_note: str = "",
    is_official: Callable[[str], bool],
    vercmp: Callable[[str, str], int],
    allowed_names: frozenset[str] = frozenset(),
) -> list[Change]:
    """Every difference between the approved commit and the new one, numbered from 1."""
    rows: list[tuple] = []

    def add(kind: str, file: str, line: int, old: str, new: str, allowed: bool, note: str = "") -> None:
        rows.append((kind, file, line, old, new, allowed, note))

    if maintainer_note:
        add("maintainer", "", 0, "", "", False, maintainer_note)
    if not snapshot.base_approved:
        for name in sorted(snapshot.files):
            if name != ".SRCINFO":
                inert = _is_inert(snapshot, name)
                add("first-check", name, 0, "", "", inert,
                    "not used by the build" if inert else "first check of this package: review the complete file")
        for name in (*snapshot.binary_files, *snapshot.symlinks):
            add("first-check", name, 0, "", "", False, _hidden(snapshot, name))
        return _number(rows)

    old_text, new_text = snapshot.base_files.get("PKGBUILD", ""), snapshot.files.get("PKGBUILD", "")
    old, new = _canonical(old_text), _canonical(new_text)
    a, b = [l[0] for l in old.lines], [l[0] for l in new.lines]
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if op != "equal":
            before, after = _raw(old.lines[i1:i2]), _raw(new.lines[j1:j2])
            kind = "source" if "://" in before + after or "source" in before + after else "code"
            add(kind, "PKGBUILD", new.lines[j1][1] if j1 < len(new.lines) else 0, before, after, False,
                "not on the list of ordinary changes")

    _versions(add, old, new, vercmp, *_changed_sums(snapshot), code="\n".join(snapshot.files.values()))
    _dependencies(add, *_all_dependencies(snapshot, old, new), is_official, allowed_names)
    if old.texts != new.texts:
        add("text", "PKGBUILD", 0, "", "", True, "description, licence or comments")
    _srcinfo_changes(add, snapshot)

    for path in sorted(set(snapshot.entries) | set(snapshot.base_entries)):
        if path in ("PKGBUILD", ".SRCINFO") or snapshot.entries.get(path) == snapshot.base_entries.get(path):
            continue
        inert = _is_inert(snapshot, path)
        before, after = _file_diff(snapshot, path)
        add("file", path, 0, before, after, inert, "not used by the build" if inert else _hidden(snapshot, path, "file added, removed or changed"))
    for path in sorted(snapshot.entries):   # it changed unseen while nothing used it
        if (INERT_FILES.fullmatch(path) and snapshot.entries.get(path) == snapshot.base_entries.get(path)
                and not _is_inert(snapshot, path) and _unused(_build_text(snapshot.base_files), path)):
            add("file", path, 0, "", snapshot.files.get(path, ""), False, "the build uses this file from now on")
    if snapshot.commit != snapshot.base_commit and not rows:
        add("text", "", 0, "", "", True, "no difference that matters")
    return _number(rows)


def _is_inert(snapshot: Snapshot, path: str) -> bool:
    return (bool(INERT_FILES.fullmatch(path)) and _unused(_build_text(snapshot.files), path)
            and path not in snapshot.symlinks)


def _build_text(files: dict[str, str]) -> str:
    """.SRCINFO as well: there makepkg has written out what a pattern such as *.patch stands for."""
    return files.get("PKGBUILD", "") + "\n" + files.get(".SRCINFO", "")


def unseen_files(snapshot: Snapshot) -> list[str]:
    """Files of the package that the build does not use, whose text need not be judged."""
    return [path for path in sorted(snapshot.files) if _is_inert(snapshot, path)]


def _unused(pkgbuild: str, path: str) -> bool:
    """The PKGBUILD neither names the file nor its folder, nor reaches the package folder as a whole."""
    return not any(word in pkgbuild for word in (path, path.split("/")[0], "startdir", ".."))


def _hidden(snapshot: Snapshot, path: str, otherwise: str = "symlink, its target is not shown") -> str:
    return snapshot.binary_notes.get(path, otherwise)


def _number(rows: list[tuple]) -> list[Change]:
    return [Change(i, *row) for i, row in enumerate(rows, 1)]


def _raw(lines: list[tuple[str, int, str]]) -> str:
    out: list[str] = []
    seen = 0
    for _, number, raw in lines:
        if number != seen:   # one array gives several canonical lines
            out.append(raw)
        seen = number
    return "\n".join(out)


def _sums(srcinfo_text: str) -> dict[str, list[str]]:
    """Source entry -> its checksums. makepkg pairs both lists by position, per architecture."""
    lists: dict[str, list[str]] = {}
    for key, value in srcinfo_fields(srcinfo_text):
        if re.fullmatch(r"(?:source|\w+sums)(?:_\w+)?", key):
            lists.setdefault(key, []).append(actual_url(value))   # a new local name is not a new address
    result: dict[str, list[str]] = {}
    for key, sources in lists.items():
        if key.split("_", 1)[0] != "source":
            continue
        suffix = key[len("source"):]
        for other, sums in sorted(lists.items()):
            if re.fullmatch(r"[a-z0-9]+sums" + re.escape(suffix), other):
                for entry, value in zip(sources, sums):
                    result.setdefault(entry, []).append(value)
    return result


def _changed_sums(snapshot: Snapshot) -> tuple[list[tuple[str, str, str]], bool]:
    """Downloads whose address stayed the same but whose content is new, and whether a file that
    lies in the AUR repository changed (that file is a change of its own)."""
    old, new = _sums(snapshot.base_files.get(".SRCINFO", "")), _sums(snapshot.files.get(".SRCINFO", ""))
    changed = [(e, " ".join(old[e]), " ".join(new[e])) for e in new if e in old and old[e] != new[e]]
    return [c for c in changed if ":" in c[0]], any(":" not in c[0] for c in changed)


def _versions(
    add: Callable, old: _Canon, new: _Canon, vercmp: Callable[[str, str], int],
    same_address: list[tuple[str, str, str]], local: bool, code: str,
) -> None:
    before, after = old.versions, new.versions
    changed = [k for k in after if k in before and before[k] != after[k]]
    if changed:
        text = (", ".join(f"{k}={before[k]}" for k in changed), ", ".join(f"{k}={after[k]}" for k in changed))
        shortest = 4 if re.search(r"\bgit\b", code) else 7
        commits = [k for k in changed if "commit" in k or _names_commit(after[k], shortest)]
        lower = [k for k in changed if k not in commits and not k.endswith("pkgrel") and vercmp(after[k], before[k]) < 0]
        other = [k for k in changed if k not in commits and _more_than_a_version(k, before[k], after[k], code)]
        note = "; ".join(text + ", ".join(names) for text, names in (
            ("the version went down: ", lower), ("may name another commit: ", commits)) if names)
        add("version", "PKGBUILD", 0, *text, not note, note)
        for k in other:
            add("source", "PKGBUILD", 0, f"{k}={before[k]}", f"{k}={after[k]}", False,
                "not just a version number: it can choose a download location or switch code on")
    if old.sums != new.sums:
        moved = any(k != "pkgrel" for k in changed)
        for entry, before_sum, after_sum in same_address:
            add("checksum", "PKGBUILD", 0, f"{entry}\n{before_sum}", f"{entry}\n{after_sum}", False,
                "the address did not change but the file behind it has new content")
        if local and not moved and not same_address:
            add("checksum", "PKGBUILD", 0, "", "", True, "checksum of a file in the AUR repository, listed separately")
        elif not same_address:
            add("checksum", "PKGBUILD", 0, "", "", moved,
                "" if moved else "checksums changed although the version did not: the same file has new content")


def _more_than_a_version(name: str, old: str, new: str, code: str) -> bool:
    """The author chooses the name of a variable, so "_server" or "_debug_build" may hold anything."""
    words = {w.lower() for w in re.findall(r"[A-Za-z]+", new)} - {w.lower() for w in re.findall(r"[A-Za-z]+", old)}
    if words - VERSION_WORDS:
        return True
    if name.endswith("pkgrel"):
        return False
    if name != "pkgver" and len(new) == 1:   # 0 and 1 are a switch, not a version
        return True
    word = re.escape(name)
    return bool(re.search(r"://[^/\s\"']*\$\{?" + word + r"\b", code)
                or re.search(r"[\s\"'=@](?:\$" + word + r"|\$\{" + word + r"\})[/:]", code))


def _names_commit(value: str, shortest: int, pattern: re.Pattern[str] = HASH_VALUE) -> bool:
    m = pattern.fullmatch(value)
    return bool(m) and len(m.group(1)) >= shortest


def _commits_in(address: str) -> set[str]:
    """Parts of a source address that a code forge or git would look up as a commit."""
    url, _, fragment = actual_url(address).partition("#")
    path, _, query = url.partition("?")
    host, folders = host_path(path)
    found = {v for v in re.split(r"[=&]", fragment)[1::2] if _names_commit(v, 4, HASH_REF)}
    folders = re.sub(r"/(?:releases/download|refs/tags)/.*", "", folders)   # looked up as tags only
    parts = {ARCHIVE.sub("", p) for p in (*folders.split("/"), *re.split(r"[=&]", query))}
    if FORGE.search(host) or FORGE_PATH.search(folders):
        return found | {p for p in parts if _names_commit(p, 4, HASH_REF)}
    # Elsewhere a plain number is usually a build number or a date.
    return found | {p for p in parts if _names_commit(p, 7, HASH_REF) and not p.isdecimal()}


def _all_dependencies(snapshot: Snapshot, old: _Canon, new: _Canon) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """Dependencies of the PKGBUILD together with those that only .SRCINFO names."""
    sides = []
    for canon, files in ((old, snapshot.base_files), (new, snapshot.files)):
        depends = {key: set(names) for key, names in canon.depends.items()}
        for key, values in _srcinfo(files.get(".SRCINFO", "")).items():
            if m := DEPENDS_NAME.fullmatch(key):
                names = (v.split(": ", 1)[0].rstrip(":") if m.group(1) == "optdepends" else v for v in values)
                depends.setdefault(m.group(1), set()).update(re.split(r"[<>=]", n)[0] for n in names)
        sides.append(depends)
    return sides[0], sides[1]


def _dependencies(
    add: Callable, old: dict[str, set[str]], new: dict[str, set[str]], is_official: Callable[[str], bool],
    allowed_names: frozenset[str],
) -> None:
    for key in sorted(set(old) | set(new)):
        before, after = old.get(key, set()), new.get(key, set())
        for name in sorted(after - before):
            if name in allowed_names:
                ok, note = True, "on your whitelist"
            elif name in DOWNLOADERS:
                ok, note = False, "a tool that can download and run other code"
            elif is_official(name):
                ok, note = True, "from the official repositories"
            elif key == "optdepends":
                ok, note = True, "optional, not installed automatically"
            else:
                ok, note = False, "not in the official repositories"
            add("dependency", "PKGBUILD", 0, "", f"{key}: {name}", ok, note)
        for name in sorted(before - after):
            add("dependency", "PKGBUILD", 0, f"{key}: {name}", "", True, "dependency removed")


def _srcinfo_changes(add: Callable, snapshot: Snapshot) -> None:
    """The build checks that .SRCINFO matches the PKGBUILD, so only the sensitive keys matter here."""
    old_text, new_text = snapshot.base_files.get(".SRCINFO", ""), snapshot.files.get(".SRCINFO", "")
    for ident in sorted(source_identities(new_text) - source_identities(old_text)):
        add("source", ".SRCINFO", 0, "", ident, False, "new download location")
    old, new = _srcinfo(old_text), _srcinfo(new_text)
    addresses = [{c for k, vs in side.items() if SOURCE_NAME.fullmatch(k) for v in vs for c in _commits_in(v)}
                 for side in (old, new)]
    for commit in sorted(addresses[1] - addresses[0]):
        add("commit", ".SRCINFO", 0, "", commit, False, "a download address names another commit")
    for key in ("install", "validpgpkeys", "replaces", "pkgname", "pkgbase"):
        before, after = old.get(key, set()), new.get(key, set())
        if key == "replaces":
            before, after = ({re.split(r"[<>=]", v)[0] for v in side} for side in (before, after))
        if before != after:
            add(key, ".SRCINFO", 0, "\n".join(sorted(before - after)), "\n".join(sorted(after - before)), False,
                "sensitive package field changed")


def _file_diff(snapshot: Snapshot, path: str) -> tuple[str, str]:
    old, new = snapshot.base_files.get(path), snapshot.files.get(path)
    if (old is None and path in snapshot.base_entries) or (new is None and path in snapshot.entries):
        return "", "(binary file or symlink, its content is not shown)"
    a, b = (old or "").split("\n"), (new or "").split("\n")
    removed: list[str] = []
    added: list[str] = []
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if op != "equal":
            removed += a[i1:i2]
            added += b[j1:j2]
    return "\n".join(removed), "\n".join(added)

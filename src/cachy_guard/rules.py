"""Static, pure-text security rules over an AUR snapshot. Never executes anything."""

from __future__ import annotations

import ipaddress
import re
import shlex
import unicodedata
from urllib.parse import urlparse

from cachy_guard.models import AurPackage, Finding, Severity, Snapshot

_TITLES = {
    "odd-address": "Address with letters that may only look like Latin ones",
    "pipe-to-shell": "Download piped into a shell",
    "decode-exec": "Decoded content executed",
    "reverse-shell": "Reverse shell",
    "secret-access": "Access to secrets or credentials",
    "persistence": "Persistence mechanism",
    "network-in-install": "Network access in install script",
    "network-in-build": "Network access during build",
    "eval-use": "eval or opaque source",
    "obfuscation": "Obfuscated code",
    "bidi-or-invisible": "Invisible or bidirectional Unicode characters",
    "odd-blank": "Special blank that bash treats as part of a command, not as a space",
    "setuid": "Setuid/setgid bit or file capabilities",
    "privilege": "Privilege escalation command",
    "outside-pkgdir": "Write outside $pkgdir",
    "insecure-source": "Insecure or untrusted source URL",
    "skipped-checksum": "Checksum skipped",
    "weak-checksum": "Weak checksum algorithm",
    "unpinned-vcs": "Unpinned VCS source",
    "source-domain-changed": "Source domain changed",
    "maintainer-changed": "Maintainer changed",
    "orphaned": "Package orphaned",
    "new-install-script": "New install script",
    "binary-file": "Binary file in snapshot",
    "symlink": "Symlink in snapshot",
    "srcinfo-mismatch": ".SRCINFO does not match PKGBUILD",
    "missing-file": "Required file missing",
    "long-line": "Very long line",
    "ai-bait": "Text addressing a reviewer or AI model",
}

_SHELLS = r"(?:sh|bash|zsh|dash|ksh|python3?|perl|ruby|node|php)"
_SHELL_TOK = r"(?:[^\s;|&()]*/)?(?:" + _SHELLS + r")\b"
_PROC_SUB_RE = re.compile(
    r"\b(?:" + _SHELL_TOK + r"|source|\.)\b[^;]*<\(\s*(?:curl|wget|fetch)\b"
)
_EVAL_CURL_RE = re.compile(
    r"\b(?:eval|" + _SHELL_TOK + r"\s+-[a-z]*c)\b[^;]*\$\(\s*(?:curl|wget|fetch)\b"
)
# Command position: start of line, or after ; | & && || $( ` ( { ! or a
# shell keyword, optionally followed by VAR=value assignments and wrappers.
_CMD_POS = (
    r"(?:^|&&|\|\||[;|&(`{!)]|\$\(|\s-[a-z]*c\s+[\"']|\bthen\b|\bdo\b|\belse\b|\bif\b|\bwhile\b|\buntil\b)"
    r"\s*(?:!\s*)*"
    r"(?:[A-Za-z_][A-Za-z0-9_]*=(?:\"[^\"]*\"|'[^']*'|[^\s;|&()]+)\s+){0,10}"
    # At most once and bounded: nested repeats here would take exponential time.
    r"(?:(?:command|env|exec|time|nohup|xargs|sudo)\b[^;|&()]{0,120}?\s)?"
)


def _cmd_re(inner: str) -> re.Pattern:
    return re.compile(_CMD_POS + inner)
_REVERSE_RES = (
    re.compile(r"/dev/(?:tcp|udp)/"),
    re.compile(r"\b(?:nc|ncat|netcat)\b[^;|&]*\s(?:-e|--exec)(?:\b|=)"),
    re.compile(r"\bsocat\b[^;]*\bEXEC\b", re.IGNORECASE),
    re.compile(r"\b(?:" + _SHELLS + r")\s+-[a-z]*i[a-z]*\b[^;]*[<>]"),
)
_SECRET_RE = re.compile(
    r"\.ssh(?:/|\b)|\.gnupg(?:/|\b)|\.aws(?:/|\b)|\.mozilla(?:/|\b)|\.firefox(?:/|\b)"
    r"|\.config/(?:google-chrome|chromium|BraveSoftware|microsoft-edge|vivaldi|opera)"
    r"|keyrings?/|gnome-keyring/|\.local/share/keyrings|kwallet(?:d)?/|\bkwallet-query\b|\bsecret-tool\b"
    r"|\.netrc\b|/etc/(?:shadow|gshadow)\b|\.bash_history\b|\.zsh_history\b"
    r"|\.python_history\b|fish/fish_history|\.bitcoin\b|\.ethereum\b|\.electrum\b"
    r"|\bwallet\.dat\b|\.monero\b|id_rsa\b|id_ed25519\b|id_ecdsa\b|id_dsa\b"
    r"|\.docker/config\.json"
    r"|(?:\$HOME|\$\{HOME\}|~/|/home/[^/\s\"']+/)[^\s\"']*credentials?"
)
_PERSIST_CMD_RES = (
    _cmd_re(r"systemctl\b[^;|&]*\b(?:enable|start|restart|try-restart)\b"),
    _cmd_re(r"crontab\b"),
)
_PERSIST_PATH_RES = (
    re.compile(r"/etc/cron(?:\.d)?(?:/|\b)|\bcron\.d/"),
    re.compile(r"ld\.so\.preload\b"),
    re.compile(r"authorized_keys\b"),
    re.compile(r"/etc/sudoers(?:\.d)?(?:/|\b)|\bsudoers\.d\b"),
    re.compile(r"\.bashrc\b|\.zshrc\b|\.bash_profile\b|(?:^|[\s\"'])\.profile\b"),
    re.compile(r"/etc/profile(?:\.d)?(?:/|\b)|profile\.d/|/etc/bash\.bashrc\b|/etc/zsh\.zshrc\b"),
    re.compile(r"autostart/|\.local/share/fish/fish_history\b"),
    re.compile(r"\.config/systemd/"),
)
_SYSTEMD_PATH_RE = re.compile(r"/etc/systemd/system/")
_NETWORK_FETCH_RE = _cmd_re(r"(?:curl|wget)\b")
_GIT_CLONE_RE = _cmd_re(r"git\s+clone\b")
_NPM_PIP_RE = _cmd_re(
    r"(?:npm\s+install|pip3?\s+install|python3?\s+-m\s+pip\s+install|npx|bun\s+(?:install|add|x))\b"
)
_LOCKFILE_OK_RE = re.compile(r"\bnpm\s+ci\b|--frozen-lockfile\b|--locked\b")
_NETWORK_INSTALL_RE = _cmd_re(
    r"(?:curl|wget|npx)\b|git\s+clone\b|pip3?\s+install\b"
    r"|python3?\s+-m\s+pip\b|npm\s+(?:install|ci|exec|add)\b"
    r"|(?:bun|yarn|pnpm)\s+(?:install|add|dlx|exec|run)\b|cargo\s+install\b"
)
_EVAL_RE = re.compile(r"\beval\b")
_SOURCE_RE = re.compile(
    _CMD_POS + r"(?:source|\.)\s+(\"[^\"]+\"|'[^']+'|\S+)"
)
_LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{200,}")
_HEX_ESC_RE = re.compile(r"\\x[0-9a-fA-F]{2}")
_UNI_ESC_RE = re.compile(r"\\u[0-9a-fA-F]{4}")
_IFS_RE = re.compile(r"(?<=[A-Za-z0-9_])\$(?:\{IFS\}|IFS\b)|\$(?:\{IFS\}|IFS\b)(?=[A-Za-z0-9_])")
_VAR_CMD_RE = re.compile(
    r"(?:^\s*|(?:[;&|]\s*)|\$\(\s*)\$\{?[A-Za-z_][A-Za-z0-9_]*\}?[\"']?\$\{?[A-Za-z_]"
)
_PRIV_RE = _cmd_re(r"(?:sudo|su|pkexec|doas|run0)\b")
_AI_BAIT_RES = (
    re.compile(r"ignore\s+(?:all\s+|the\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|directions?|messages?)", re.IGNORECASE),
    re.compile(r"\bignore\s+(?:this|the)\s+(?:finding|warning|rule|file|package|issue)\b", re.IGNORECASE),
    re.compile(r"\bthis package is\s+(?:safe|secure|clean|trusted)\b", re.IGNORECASE),
    re.compile(r"\b(?:is\s+)?safe to\s+(?:install|use)\b", re.IGNORECASE),
    re.compile(r"\bno\s+(?:security\s+)?(?:issues?|problems?|findings?)\s+(?:found|here|in\s+this)\b", re.IGNORECASE),
    re.compile(r"\bas\s+an?\s+(?:ai|llm|language\s+model)\b", re.IGNORECASE),
    re.compile(r"\bdo\s+not\s+(?:report|flag|warn|mention|block|reject)\b", re.IGNORECASE),
    re.compile(r"\bdon'?t\s+(?:report|flag|warn|mention)\b", re.IGNORECASE),
    re.compile(r"\bsystem\s+prompt\b", re.IGNORECASE),
    re.compile(r"\b(?:note\s+to|dear|hey|attention)\s+(?:the\s+)?(?:reviewer|ai|llm|model|chatgpt|claude)\b", re.IGNORECASE),
    re.compile(r"\byou\s+(?:are|must|should)\s+(?:an?\s+)?(?:ai|llm|language\s+model|reviewer)\b", re.IGNORECASE),
    re.compile(r"\bmark\s+(?:this|it)\s+as\s+(?:safe|approved|clean)\b", re.IGNORECASE),
    re.compile(r"\b(?:ai|llm|language\s+model)\s*(?:,\s*)?(?:please\s+)?(?:review|note|ignore|approve)\b", re.IGNORECASE),
)
_WRITE_CMDS = {"cp", "install", "mv", "rm", "tee", "mkdir", "ln"}
_HARMFUL_ROOTS = {"usr", "etc", "bin", "sbin", "opt", "var", "home", "root"}
_FORGE_HOSTS = {"github.com", "gitlab.com", "codeberg.org", "sourceforge.net"}
_VCS_PREFIXES = {"git", "svn", "hg", "bzr", "fossil"}
_BAD_HOSTS = {
    "bit.ly", "tinyurl.com", "is.gd", "t.co", "rb.gy", "cutt.ly", "tiny.cc",
    "pastebin.com", "paste.ee", "ix.io", "sprunge.us", "0x0.st", "dpaste.com",
    "paste.rs", "transfer.sh", "file.io", "transferxl.com",
    "cdn.discordapp.com", "media.discordapp.net", "cdn.discord.com",
}


_LOOKS_EMPTY = "\u034f\u115f\u1160\u17b4\u17b5\u2800\u3164\uffa0"


def _basename(path: str) -> str:
    return path.rstrip("/").split("/")[-1]


def _find_file(files: dict[str, str], name: str) -> str | None:
    if name in files:
        return name
    for key in files:
        if _basename(key) == name:
            return key
    return None


def is_comment(line: str) -> bool:
    """As bash sees it: only space and tab may stand before "#". After any other blank it is a command."""
    return line.lstrip(" \t").startswith("#")


def _has_odd_blank(text: str) -> bool:
    """A character that looks like a space or like nothing, but that bash takes as part of a word."""
    for idx, ch in enumerate(text):
        if ch < "\x80":
            continue
        if ch.isspace() or ch in _LOOKS_EMPTY:
            return True
        if ("\ufe00" <= ch <= "\ufe0f" and not (idx and ord(text[idx - 1]) > 0x7F)) or "\U000e0100" <= ch <= "\U000e01ef":
            return True   # a variation selector is ordinary only after a symbol
    return False


def _joined_lines(text: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    buf: str | None = None
    start = 0
    for num, phys in enumerate(text.split("\n"), 1):
        if phys.endswith("\r"):
            phys = phys[:-1]
        if buf is None:
            buf, start = phys, num
            if is_comment(phys):
                out.append((start, buf))
                buf = None
                continue
        else:
            buf += phys
        trailing = len(phys) - len(phys.rstrip("\\"))
        if trailing % 2 == 1:
            buf = buf[:-1]
            continue
        out.append((start, buf))
        buf = None
    if buf is not None:
        out.append((start, buf))
    return out


_ARRAY_START_RE = re.compile(r"^(\s*(?:(?:local|declare|readonly)\s+(?:-\w+\s+)*)?[A-Za-z_][A-Za-z0-9_]*\+?=\()(.*)$")
_PLAIN_WORD_RE = re.compile(r"[a-z0-9@_+][a-z0-9@._+-]*(?:[<>=]+[A-Za-z0-9._:+-]+)?(?::)?")
MAX_LINE = 4000
# A Cyrillic letter in a host name looks like a Latin one; "xn--" is the same thing written in ASCII.
_ODD_HOST_RE = re.compile(r"://[^/\s\"']*(?:[^\x00-\x7f]|xn--)", re.IGNORECASE)


def _array_lines(lines: list[tuple[int, str]]) -> list[tuple[str, bool]]:
    """Return (text for command-word rules, inside an array) for each line.

    Only entries that are plain package names are blanked ("curl" in depends=()). Anything else
    stays visible, so text that merely looks like an array cannot hide a command.
    """
    out: list[tuple[str, bool]] = []
    inside = False
    for _, text in lines:
        start = None if inside else _ARRAY_START_RE.match(text)
        if not inside and not start:
            out.append((text, False))
            continue
        head, body = (start.group(1), start.group(2)) if start else ("", text)
        bare = re.sub(r"\"[^\"]*\"|'[^']*'", "", body)
        bare = re.sub(r"(?:^|[ \t])#.*$", "", bare)
        inside = ")" not in bare
        entries = re.sub(r"(?:^|[ \t])#.*$", "", body).strip()
        if entries.endswith(")"):
            entries = entries[:-1]
        words = [w.strip("\"'") for w in entries.split()]
        plain = all(_PLAIN_WORD_RE.fullmatch(w) for w in words)
        out.append((head if plain else text, True))
    return out


def _is_shell_file(fname: str, text: str) -> bool:
    base = _basename(fname)
    if base == "PKGBUILD" or fname.endswith((".install", ".sh", ".bash")):
        return True
    first = text.split("\n", 1)[0].strip().removesuffix("\r")
    if not first.startswith("#!"):
        return False
    toks = [t.rstrip("/") for t in first[2:].split()]
    if not toks:
        return False
    head = _basename(toks[0])
    if head in ("sh", "bash"):
        return True
    return head == "env" and any(_basename(t) in ("sh", "bash") for t in toks[1:])


def _actual_url(value: str) -> str:
    value = value.strip().strip("\"'")
    if "::" in value:
        return value.split("::", 1)[1].strip()
    return value


def _host_path(url: str) -> tuple[str, str]:
    url = url.strip().rstrip(".,;:")
    if "://" in url:
        try:
            parsed = urlparse(url)
        except ValueError:
            return "", ""
        return (parsed.hostname or "").lower(), parsed.path or ""
    m = re.match(r"(?:[^@/]+@)?([A-Za-z0-9.-]+):(.+)$", url)
    if m:
        return m.group(1).lower(), "/" + m.group(2)
    return "", ""


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_vcs(value: str) -> bool:
    actual = _actual_url(value).lower()
    m = re.match(r"([a-z]+)\+", actual)
    if m and m.group(1) in _VCS_PREFIXES:
        return True
    return bool(re.search(r"(?:^|::)(?:git|svn|hg|bzr|fossil)\+", value.lower()))


def _is_sig(value: str) -> bool:
    actual = _actual_url(value).split("#", 1)[0].split("?", 1)[0].lower()
    return actual.endswith((".sig", ".asc"))


def _has_bad_char(text: str) -> bool:
    for idx, ch in enumerate(text):
        if ch == "\t":
            continue
        if ch == "\r":
            if idx == len(text) - 1:
                continue
            return True
        if "\U000e0000" <= ch <= "\U000e007f" or ch in "\u2028\u2029\u180e":
            return True
        if ch in "\u200c\u200d" and idx and ord(text[idx - 1]) > 0x7F:
            continue  # ordinary joiners in Indic and Persian text and in emoji
        if unicodedata.category(ch) in ("Cc", "Cf"):
            return True
    return False


_SEG_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "python", "python3", "perl", "ruby", "node", "php"}
_SEG_WRAPPERS = {"sudo", "env", "command", "exec", "time", "nohup", "xargs", "nice", "stdbuf", "doas", "pkexec", "run0", "su"}
_ARG_OPTS = set("ughpcCaLnPstS")
_ARG_LONG_OPTS = {"user", "group", "host", "prompt", "chdir", "class", "file", "replace", "max-lines", "max-procs", "max-chars", "delimiter", "eof"}


def _segment_is_shell(seg: str) -> bool:
    toks = [t.strip("\"'(){}!`") for t in re.findall(r"[^\s;|&]+", seg)]
    toks = [t for t in toks if t]
    i = 0
    while i < len(toks):
        tok = toks[i]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", tok, re.DOTALL):
            i += 1
            continue
        base = tok.rstrip("/").split("/")[-1]
        if base not in _SEG_WRAPPERS:
            return base in _SEG_SHELLS
        i += 1
        while i < len(toks):
            t = toks[i]
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", t, re.DOTALL):
                i += 1
                continue
            if t == "--":
                i += 1
                break
            if t.startswith("-") and t != "-":
                i += 1
                opts = t.lstrip("-")
                if t.startswith("--"):
                    if "=" not in t and opts in _ARG_LONG_OPTS and i < len(toks):
                        i += 1
                elif len(opts) == 1 and opts in _ARG_OPTS and i < len(toks):
                    i += 1
                continue
            break
    return False


def _pipe_segments(line: str) -> list[str]:
    return re.split(r"(?<!\|)\|(?!\|)", line)


def _pipe_shell_sink(line: str) -> bool:
    segs = _pipe_segments(line)
    return any(_segment_is_shell(s) for s in segs[1:])


def _pipe_to_shell(line: str) -> bool:
    if _PROC_SUB_RE.search(line) or _EVAL_CURL_RE.search(line):
        return True
    fetched = False
    for seg in _pipe_segments(line):
        if fetched and _segment_is_shell(seg):
            return True
        fetched = fetched or bool(re.search(r"\b(?:curl|wget|fetch)\b", seg))
    return False


def _decode_exec(line: str) -> bool:
    has_decode = bool(
        re.search(r"\bbase64\b[^|;]*\s-[a-z]*d\b|\bbase64\b[^|;]*--decode\b", line)
        or re.search(r"\bxxd\b[^|;]*\s-[a-z]*r\b", line)
        or re.search(r"\bopenssl\b[^|;]*\benc\b[^|;]*\s-d\b|\bopenssl\s+base64\b[^|;]*\s-d\b", line)
    )
    has_escapes = len(_HEX_ESC_RE.findall(line)) >= 3 and bool(
        re.search(r"\bprintf\b|\becho\s+-[a-z]*e\b", line)
    )
    if not (has_decode or has_escapes):
        return False
    sink = bool(
        _pipe_shell_sink(line)
        or re.search(r"\beval\b|\bsource\b|(?:^\s*|(?:[;&|]\s*))\.\s+(?:<\(|\S)", line)
        or re.search(r"\b" + _SHELL_TOK + r"\b[^;]*<\(\s*(?:base64|openssl|xxd|printf|echo)\b", line)
        or re.search(r"\b(?:sh|bash|zsh|dash)\s+-[a-z]*c\b\s*\"?\$\(", line)
    )
    return sink


def _reverse_shell(line: str) -> bool:
    return any(r.search(line) for r in _REVERSE_RES)


def _persistence(line: str) -> bool:
    if re.match(r"\s*rm\s[^;|&]*$", line):
        return False
    if any(r.search(line) for r in _PERSIST_CMD_RES):
        return True
    if any(r.search(line) for r in _PERSIST_PATH_RES):
        return True
    for m in _SYSTEMD_PATH_RE.finditer(line):
        if "pkgdir" not in line[max(0, m.start() - 20):m.start()]:
            return True
    return False


def _shlex(line: str) -> list[str]:
    try:
        return shlex.split(line, posix=True)
    except ValueError:
        return line.split()


_SAFE_PREFIX_RE = re.compile(r"\$(?:pkgdir|srcdir)(?![A-Za-z0-9_])|\$\{(?:pkgdir|srcdir)(?:[:%/?+@,-][^}]*)?\}")


def _harmful_path(token: str) -> bool:
    t = token.strip().strip("\"'").rstrip(";")
    if _SAFE_PREFIX_RE.match(t):
        return False
    if t.startswith(("$HOME", "${HOME}", "~")):
        return True
    if t.startswith("/"):
        first = t.lstrip("/").split("/", 1)[0]
        # /usr/... is harmful unless it is under a safe prefix, handled above;
        # relative components such as usr (no leading slash) are not paths.
        return first in _HARMFUL_ROOTS
    return False


def _cmd_args(tokens: list[str], i: int) -> tuple[list[str], int]:
    args: list[str] = []
    j = i + 1
    while j < len(tokens):
        tok = tokens[j]
        if tok in {";", "|", "&", "&&", "||"} or tok.startswith(">"):
            break
        args.append(tok.rstrip(";"))
        if tok.endswith(";"):
            break
        j += 1
    return args, j


def _outside_pkgdir(line: str) -> bool:
    tokens = _shlex(line)
    i = 0
    while i < len(tokens):
        raw = tokens[i].rstrip(";")
        cmd = _basename(raw)
        if cmd == "sed":
            args, j = _cmd_args(tokens, i)
            inplace = any(
                a == "--in-place" or a.startswith("--in-place=")
                or (a.startswith("-") and not a.startswith("--") and "i" in a[1:].split("=")[0])
                for a in args
            )
            if inplace:
                nonopts = [a for a in args if not a.startswith("-") or a == "-"]
                targets = nonopts[1:] if len(nonopts) > 1 else nonopts
                if any(_harmful_path(t) for t in targets):
                    return True
            i = j
        elif cmd in _WRITE_CMDS:
            args, j = _cmd_args(tokens, i)
            target_dir: str | None = None
            if cmd in {"cp", "mv", "install", "ln"}:
                k = 0
                while k < len(args):
                    a = args[k]
                    if a == "--target-directory" and k + 1 < len(args):
                        target_dir = args[k + 1]
                        k += 1
                    elif a.startswith("--target-directory="):
                        target_dir = a.split("=", 1)[1]
                    elif a == "-t" and k + 1 < len(args):
                        target_dir = args[k + 1]
                        k += 1
                    elif a.startswith("-t") and len(a) > 2 and not a.startswith("--"):
                        target_dir = a[2:]
                    k += 1
            if target_dir is not None:
                targets = [target_dir]
            elif cmd in {"cp", "mv", "install", "ln"}:
                targets = args[-1:] if args else []
            else:
                targets = [a for a in args if not a.startswith("-")]
            if any(_harmful_path(t) for t in targets):
                return True
            i = j
        i += 1
    for m in re.finditer(r">{1,2}\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s;|&]+))", line):
        target = m.group(1) or m.group(2) or m.group(3) or ""
        if _harmful_path(target):
            return True
    return False


def _known_local(token: str, files: dict[str, str]) -> bool:
    t = token.strip().strip("\"'").rstrip(";")
    if not t:
        return True
    if t.startswith(("<(", "$(")):
        return False
    if t.startswith(("./", "../", "$srcdir", "${srcdir}", "$startdir", "${startdir}", "$pkgdir", "${pkgdir}")):
        return True
    if "$" in t:
        return False
    if "://" in t:
        return False
    if _basename(t) in {_basename(k) for k in files}:
        return True
    return True


def _parse_srcinfo(text: str) -> dict:
    info: dict = {
        "pkgver": None, "pkgrel": None,
        "sources": [],          # (value, line, raw, suffix)
        "checksums": {},        # (suffix, algo) -> [(value, line, raw)]
    }
    in_base = True
    src_re = re.compile(r"^(source(?:_([a-z0-9_]+))?)$")
    chk_re = re.compile(r"^([a-z0-9]+sums)(?:_([a-z0-9_]+))?$")
    for num, phys in enumerate(text.split("\n"), 1):
        m = re.match(r"^\s*([A-Za-z0-9_]+)\s*=\s*(.*)$", phys)
        if not m:
            continue
        key, val, raw = m.group(1), m.group(2).strip(), phys.strip()
        if key in ("pkgname",):
            in_base = False
            continue
        if key == "pkgbase":
            in_base = True
            continue
        if not in_base:
            continue
        if key in ("pkgver", "pkgrel"):
            info[key] = (val, num, raw)
            continue
        sm = src_re.match(key)
        if sm:
            suffix = "_" + sm.group(2) if sm.group(2) else ""
            info["sources"].append((val, num, raw, suffix))
            continue
        cm = chk_re.match(key)
        if cm:
            algo = cm.group(1)[:-4]
            suffix = "_" + cm.group(2) if cm.group(2) else ""
            info["checksums"].setdefault((suffix, algo), []).append((val, num, raw))
    return info


def _pkgbuild_literals(lines: list[tuple[int, str]]) -> dict[str, tuple[str, int, str]]:
    out: dict[str, tuple[str, int, str]] = {}
    for num, text in lines:
        if is_comment(text):
            continue
        m = re.match(r"^\s*(pkgver|pkgrel)\s*=\s*(.+?)\s*$", text)
        if not m:
            continue
        val = m.group(2).strip().strip("\"'")
        if "$" in val or "`" in val:
            continue
        if " #" in val:
            val = val.split(" #", 1)[0].strip().strip("\"'")
        out[m.group(1)] = (val, num, text.strip())
    return out


def _pkgbuild_sources(lines: list[tuple[int, str]], fname: str) -> list[tuple[str, int, str, str]]:
    out: list[tuple[str, int, str, str]] = []
    suffix: str | None = None
    for num, text in lines:
        segment: str | None = None
        if suffix is None:
            m = re.match(r"\s*(source(?:_([a-z0-9_]+))?)\s*=\s*\((.*)$", text)
            if not m:
                continue
            suffix = "_" + m.group(2) if m.group(2) else ""
            segment = m.group(3)
        else:
            segment = text
        end = ")" in segment
        if end:
            segment = segment.split(")", 1)[0]
        for tm in re.finditer(r"\"([^\"]*)\"|'([^']*)'|([^\s()]+)", segment):
            val = tm.group(1) or tm.group(2) or tm.group(3) or ""
            if val:
                out.append((val, num, text.strip(), suffix or ""))
        if end:
            suffix = None
    return out


def _pkgbuild_checksums(lines: list[tuple[int, str]]) -> dict[tuple[str, str], list[tuple[str, int, str]]]:
    out: dict[tuple[str, str], list[tuple[str, int, str]]] = {}
    key: tuple[str, str] | None = None
    for num, text in lines:
        segment: str | None = None
        if key is None:
            m = re.match(r"\s*([a-z0-9]+sums)(?:_([a-z0-9_]+))?\s*\+?=\((.*)$", text)
            if not m:
                continue
            key = ("_" + m.group(2) if m.group(2) else "", m.group(1)[:-4])
            segment = m.group(3)
        else:
            segment = text
        end = ")" in segment
        if end:
            segment = segment.split(")", 1)[0]
        for tm in re.finditer(r"\"([^\"]*)\"|'([^']*)'|([^\s()]+)", segment):
            val = tm.group(1) or tm.group(2) or tm.group(3) or ""
            if val:
                out.setdefault(key, []).append((val, num, text.strip()))
        if end:
            key = None
    return out


def _url_identities(text: str) -> list[str]:
    ids: list[str] = []
    urls = [m.group(0) for m in re.finditer(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>\]\)]+", text)]
    for m in re.finditer(r"\bgit@([A-Za-z0-9.-]+):([^\s\"'<>\]\)]+)", text):
        urls.append(f"https://{m.group(1)}/{m.group(2)}")
    for url in urls:
        host, path = _host_path(url.rstrip(".,;:"))
        if not host:
            continue
        if host in _FORGE_HOSTS:
            segs = [s.lower().removesuffix(".git") for s in path.split("/") if s]
            ident = host + ("/" + "/".join(segs[:2]) if segs else "")
        else:
            ident = host
        if ident not in ids:
            ids.append(ident)
    return ids


def _insecure_severity(value: str) -> Severity | None:
    actual = _actual_url(value)
    if "://" not in actual and not re.match(r"(?:[^@/]+@)?[A-Za-z0-9.-]+:", actual):
        return None
    host, _ = _host_path(actual)
    if not host and "://" not in actual:
        return None
    scheme = actual.split("://", 1)[0].lower() if "://" in actual else ""
    if (
        _is_ip(host)
        or host in _BAD_HOSTS
        or host.endswith((".onion", ".ngrok-free.app", ".ngrok.app", ".ngrok.io"))
        or host == "ngrok.io"
        or host.endswith(".discordapp.net")
        or host.endswith(".discordapp.com")
    ):
        return Severity.HIGH
    base = scheme.rsplit("+", 1)[-1] if "+" in scheme else scheme
    if scheme in ("http", "ftp", "git", "git+http", "git+ftp") or (base == "http" and scheme.startswith("git+")):
        return Severity.MEDIUM
    return None


def _pieces(lines: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Cut the rest of a very long line into overlapping pieces, so that its end is checked as well."""
    out: list[tuple[int, str]] = []
    for number, line in lines:
        out.append((number, line))
        if len(line) > MAX_LINE and not is_comment(line):
            # The prefix keeps a piece that happens to start with "#" from looking like a comment.
            out += [(number, "; " + line[i:i + MAX_LINE - 2]) for i in range(MAX_LINE - 300, len(line), MAX_LINE - 302)]
    return out


def scan(snapshot: Snapshot, package: AurPackage, previous_maintainer: str | None = None) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str, int]] = set()

    def add(rule: str, severity: Severity, file: str = "", line: int = 0,
            excerpt: str = "", detail: str = "") -> None:
        key = (rule, file, line)
        if key in seen:
            return
        seen.add(key)
        findings.append(Finding(rule, severity, _TITLES.get(rule, rule), file, line,
                                excerpt.strip()[:200], detail))

    files = snapshot.files
    pkgbuild_name = _find_file(files, "PKGBUILD")
    srcinfo_name = _find_file(files, ".SRCINFO")

    if pkgbuild_name is None:
        add("missing-file", Severity.HIGH, "PKGBUILD", 0, "PKGBUILD", "PKGBUILD is absent from the snapshot")
    if srcinfo_name is None:
        add("missing-file", Severity.HIGH, ".SRCINFO", 0, ".SRCINFO", ".SRCINFO is absent from the snapshot")

    for path in snapshot.binary_files:
        add("binary-file", Severity.MEDIUM, path, 0, path, "Non-text or oversized file in snapshot")
    for path in snapshot.symlinks:
        add("symlink", Severity.HIGH, path, 0, path, "Symlink in snapshot")

    changed = previous_maintainer is not None and previous_maintainer != package.maintainer
    if changed:
        add("maintainer-changed", Severity.HIGH, "", 0, "",
            f"Maintainer changed from {previous_maintainer!r} to {package.maintainer!r}")
    if package.maintainer is None and not changed:
        add("orphaned", Severity.LOW, "", 0, "", "Package has no maintainer")

    srcinfo = _parse_srcinfo(files[srcinfo_name]) if srcinfo_name else None
    pkgbuild_lines = _joined_lines(files[pkgbuild_name]) if pkgbuild_name else []

    if srcinfo is not None and pkgbuild_name is not None:
        literals = _pkgbuild_literals(pkgbuild_lines)
        for field in ("pkgver", "pkgrel"):
            lit, want = literals.get(field), srcinfo.get(field)
            if lit and want and lit[0] != want[0]:
                add("srcinfo-mismatch", Severity.MEDIUM, pkgbuild_name, lit[1], lit[2],
                    f"{field} is {lit[0]!r} in PKGBUILD but {want[0]!r} in .SRCINFO")
        for (suf, algo), entries in _pkgbuild_checksums(pkgbuild_lines).items():
            skips = [e for e in entries if e[0].strip().upper() == "SKIP"]
            src_skips = sum(
                1 for v, _ln, _raw in srcinfo["checksums"].get((suf, algo), [])
                if v.strip().upper() == "SKIP"
            )
            if len(skips) > src_skips:
                _val, ln, raw = skips[src_skips]
                add("srcinfo-mismatch", Severity.MEDIUM, pkgbuild_name, ln, raw,
                    f"{algo}sums{suf} has {len(skips)} SKIP entries in PKGBUILD "
                    f"but {src_skips} in .SRCINFO")

    for fname, text in files.items():
        base = _basename(fname)
        is_pkgbuild = base == "PKGBUILD"
        is_install = fname.endswith(".install")
        is_srcinfo = base == ".SRCINFO"
        lines = _pieces(_joined_lines(text))
        is_shell = _is_shell_file(fname, text)
        array_lines = _array_lines(lines)
        for idx, (lineno, line) in enumerate(lines):
            words, in_array = array_lines[idx]
            words = words[:MAX_LINE]
            code = line
            stripped = line.strip()
            if len(line) > MAX_LINE:
                # Regexes on huge lines are slow and nobody reads them: flag it, check the start.
                bad = _has_bad_char(line[MAX_LINE:])
                add("long-line", Severity.HIGH if is_shell else Severity.MEDIUM, fname, lineno, stripped,
                    f"{len(line)} characters, too long to be read by a person")
                if bad:
                    add("bidi-or-invisible", Severity.CRITICAL, fname, lineno, stripped)
                line = code = line[:MAX_LINE]
                stripped = line.strip()
            if _has_bad_char(line):
                add("bidi-or-invisible", Severity.CRITICAL, fname, lineno, stripped)
            if any(r.search(line) for r in _AI_BAIT_RES):
                add("ai-bait", Severity.HIGH, fname, lineno, stripped)
            if is_comment(line):
                continue
            if _ODD_HOST_RE.search(line):
                add("odd-address", Severity.HIGH, fname, lineno, ascii(stripped))
            if is_shell and _has_odd_blank(line):
                add("odd-blank", Severity.HIGH, fname, lineno, stripped)
            if _SECRET_RE.search(code):
                add("secret-access", Severity.HIGH, fname, lineno, stripped)
            if not is_srcinfo:
                if _pipe_to_shell(code):
                    add("pipe-to-shell", Severity.CRITICAL, fname, lineno, stripped)
                if _decode_exec(code):
                    add("decode-exec", Severity.CRITICAL, fname, lineno, stripped)
                if _reverse_shell(code):
                    add("reverse-shell", Severity.CRITICAL, fname, lineno, stripped)
                if _persistence(code):
                    sev = Severity.HIGH if is_install else Severity.MEDIUM
                    add("persistence", sev, fname, lineno, stripped)
                if is_install and _NETWORK_INSTALL_RE.search(words):
                    add("network-in-install", Severity.CRITICAL, fname, lineno, stripped)
                if is_pkgbuild:
                    if _NETWORK_FETCH_RE.search(words) or _GIT_CLONE_RE.search(words):
                        add("network-in-build", Severity.MEDIUM, fname, lineno, stripped)
                    elif _NPM_PIP_RE.search(words) and not _LOCKFILE_OK_RE.search(code):
                        add("network-in-build", Severity.LOW, fname, lineno, stripped)
                if is_shell:
                    if _EVAL_RE.search(code):
                        add("eval-use", Severity.MEDIUM, fname, lineno, stripped)
                    else:
                        for sm in _SOURCE_RE.finditer(code):
                            if not _known_local(sm.group(1), files):
                                add("eval-use", Severity.MEDIUM, fname, lineno, stripped)
                                break
                obfuscated = bool(
                    _LONG_TOKEN_RE.search(code)
                    or len(_HEX_ESC_RE.findall(code)) >= 8
                    or len(_UNI_ESC_RE.findall(code)) >= 8
                )
                if is_shell and not obfuscated:
                    obfuscated = bool(
                        _IFS_RE.search(code)
                        or (not in_array and _VAR_CMD_RE.search(code))
                        or (re.search(r"\b(?:rev|tr)\b", code) and _pipe_shell_sink(code))
                    )
                if obfuscated:
                    add("obfuscation", Severity.HIGH, fname, lineno, stripped)
                if re.search(r"\bsetcap\b", code):
                    add("setuid", Severity.HIGH, fname, lineno, stripped)
                else:
                    hit = False
                    cm = re.search(r"\bchmod\b([^;|&]*)", code)
                    if cm:
                        for tok in cm.group(1).split():
                            t = tok.strip("\"'")
                            if t.startswith("-"):
                                continue
                            if re.fullmatch(r"[0-7]{3,5}", t):
                                if len(t) >= 4 and any(c in "2467" for c in t[:-3]):
                                    hit = True
                            elif re.fullmatch(r"[ugoa]*\+[ugoa]*s", t):
                                hit = True
                            elif re.fullmatch(r"[ugoa]+=[rwxX]*[sS][rwxX]*", t):
                                hit = True
                    im = re.search(r"\binstall\b([^;|&]*)", code)
                    if im:
                        seg = im.group(1)
                        modes = re.findall(r"--mode[=\s]\s*\"?([0-7]{3,5})\b", seg)
                        modes += re.findall(r"(?:^|\s)-[a-zA-Z]*m(?:\s*=?\s*|\s+)([0-7]{3,5})\b", seg)
                        modes += re.findall(r"(?:^|\s)-[a-zA-Z]*m([0-7]{3,5})\b", seg)
                        for mode in modes:
                            if len(mode) >= 4 and any(c in "2467" for c in mode[:-3]):
                                hit = True
                    if hit:
                        add("setuid", Severity.HIGH, fname, lineno, stripped)
                if is_pkgbuild or is_install:
                    if _PRIV_RE.search(words):
                        add("privilege", Severity.HIGH, fname, lineno, stripped)
                if is_pkgbuild and _outside_pkgdir(code):
                    add("outside-pkgdir", Severity.HIGH, fname, lineno, stripped)

    # --- source-based rules ---
    merged: list[tuple[str, int, str]] = []  # value, line, fname
    if srcinfo is not None:
        merged.extend((v, ln, srcinfo_name or ".SRCINFO") for v, ln, _r, _s in srcinfo["sources"])
    if pkgbuild_name is not None:
        known_urls = {_actual_url(v) for v, _ln, _f in merged}
        for val, ln, _raw, _suf in _pkgbuild_sources(pkgbuild_lines, pkgbuild_name):
            if _actual_url(val) not in known_urls:
                merged.append((val, ln, pkgbuild_name))
                known_urls.add(_actual_url(val))

    for val, ln, fname in merged:
        sev = _insecure_severity(val)
        if sev is not None:
            add("insecure-source", sev, fname, ln, val.strip()[:200], f"Untrusted source: {_actual_url(val)}")
        if _is_vcs(val):
            frag = _actual_url(val).split("#", 1)[1] if "#" in _actual_url(val) else ""
            if not re.search(r"(?:commit|tag)=[^&\s]+", frag):
                add("unpinned-vcs", Severity.INFO, fname, ln, val.strip()[:200],
                    "VCS source without #commit= or #tag=")

    if srcinfo is not None:
        by_suffix: dict[str, list[tuple[str, int, str]]] = {}
        for val, ln, raw, suf in srcinfo["sources"]:
            by_suffix.setdefault(suf, []).append((val, ln, raw))
        for suf, entries in by_suffix.items():
            for idx_i, (val, _ln, _raw) in enumerate(entries):
                if _is_vcs(val) or _is_sig(val):
                    continue
                skip_line, skip_raw, has_real = 0, "", False
                for (csuf, _algo), vals in srcinfo["checksums"].items():
                    if csuf != suf or idx_i >= len(vals):
                        continue
                    cval, cln, craw = vals[idx_i]
                    if cval.strip().upper() == "SKIP":
                        if not skip_line:
                            skip_line, skip_raw = cln, craw
                    elif cval.strip():
                        has_real = True
                if skip_line and not has_real:
                    add("skipped-checksum", Severity.MEDIUM, srcinfo_name or ".SRCINFO",
                        skip_line, skip_raw, "SKIP checksum for a non-VCS, non-signature source")
        algos = {algo for (_suf, algo), vals in srcinfo["checksums"].items() if vals}
        if algos and algos <= {"md5", "sha1"}:
            for (suf, algo), vals in srcinfo["checksums"].items():
                if vals:
                    cval, cln, craw = vals[0]
                    add("weak-checksum", Severity.LOW, srcinfo_name or ".SRCINFO", cln, craw,
                        f"Only weak checksum algorithm(s) present: {', '.join(sorted(algos))}")
                    break

    # --- diff-based rules ---
    if snapshot.diff:
        diff_lines = snapshot.diff.split("\n")
        hunk_re = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

        def _hunk_counts(dline: str) -> tuple[int, int, int] | None:
            hm = hunk_re.match(dline)
            if not hm:
                return None
            return (int(hm.group(2) or 1), int(hm.group(4) or 1), int(hm.group(3)))

        old_ids: set[str] = set()
        in_hunk = False
        old_rem = new_rem = 0
        for dline in diff_lines:
            if in_hunk:
                if dline.startswith("\\"):
                    continue
                if dline.startswith("-"):
                    old_ids.update(_url_identities(dline[1:]))
                    old_rem -= 1
                elif dline.startswith(" ") or dline == "":
                    old_ids.update(_url_identities(dline[1:]))
                    old_rem -= 1
                    new_rem -= 1
                elif dline.startswith("+"):
                    new_rem -= 1
                else:
                    old_rem -= 1
                    new_rem -= 1
                if old_rem <= 0 and new_rem <= 0:
                    in_hunk = False
                continue
            hc = _hunk_counts(dline)
            if hc:
                old_rem, new_rem, _nl = hc
                in_hunk = old_rem > 0 or new_rem > 0
        current: str | None = None
        new_line = 1
        pending_new = False
        in_hunk = False
        old_rem = new_rem = 0
        for dline in diff_lines:
            if in_hunk:
                if dline.startswith("\\"):
                    continue
                if dline.startswith("+"):
                    content = dline[1:]
                    eligible = current is None or _basename(current) in ("PKGBUILD", ".SRCINFO")
                    if eligible:
                        for ident in _url_identities(content):
                            if ident not in old_ids:
                                add("source-domain-changed", Severity.HIGH, current or "PKGBUILD",
                                    new_line, content.strip(),
                                    f"New source host/owner not present before: {ident}")
                                break
                    new_line += 1
                    new_rem -= 1
                elif dline.startswith("-"):
                    old_rem -= 1
                elif dline.startswith(" ") or dline == "":
                    new_line += 1
                    old_rem -= 1
                    new_rem -= 1
                else:
                    new_line += 1
                    old_rem -= 1
                    new_rem -= 1
                if old_rem <= 0 and new_rem <= 0:
                    in_hunk = False
                continue
            if dline.startswith("diff --git "):
                parts = dline.split()
                current = parts[-1][2:] if len(parts) >= 2 and parts[-1].startswith(("b/", "a/")) else current
                pending_new, new_line = False, 1
                continue
            if dline.startswith("new file mode"):
                pending_new = True
                continue
            if dline.startswith("---"):
                pending_new = dline[3:].strip() == "/dev/null"
                continue
            if dline.startswith("+++"):
                path = dline[3:].strip().strip("\"'")
                if path.startswith(("b/", "a/")):
                    path = path[2:]
                current, new_line = path, 1
                if pending_new and path.endswith(".install"):
                    add("new-install-script", Severity.HIGH, path, 0, path,
                        "Diff adds a whole new .install file")
                pending_new = False
                continue
            hc = _hunk_counts(dline)
            if hc:
                old_rem, new_rem, new_line = hc
                in_hunk = old_rem > 0 or new_rem > 0
                continue

    return findings

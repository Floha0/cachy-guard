"""Arrow-key menus in raw terminal mode. Pure state/render, thin terminal I/O."""

from __future__ import annotations

import os
import shutil
import sys
import termios
import tty
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass, replace
from select import select as _poll

from . import ui
from .models import GuardError

_BACK = "← Back"
# The way out has the same colour on every screen, and no other row uses it.
LEAVE, GO, BLOCK, ALLOW, SERVICE, OPTION = "33", "32", "31", "34", "36", "35"
_CSI = {
    "A": "up", "B": "down", "C": "right", "D": "left", "H": "home", "F": "end",
    "1~": "home", "7~": "home", "4~": "end", "8~": "end",
}
_SS3 = {"A": "up", "B": "down", "C": "right", "D": "left", "H": "home", "F": "end"}


@dataclass(frozen=True)
class State:
    rows: tuple[str, ...]          # display rows, Back first when back is set
    cursor: int                    # index into rows
    checklist: bool
    back: bool = False
    title: str = ""
    footer: str = ""
    checked: frozenset[int] = frozenset()   # indices into items, checklist only
    done: bool = False
    result: int | None = None      # select only; None also means Back/Esc
    colors: tuple[str, ...] = ()   # select: one per item, "" = default; checklist: that of ticked items


def state_for(
    title: str,
    items: list[str],
    current: int = 0,
    back: bool = True,
    footer: str = "",
    checklist: bool = False,
    checked: frozenset[int] | set[int] = frozenset(),
) -> State:
    rows = ((_BACK,) if back else ()) + tuple(items)
    offset = 1 if back else 0
    if not items:
        cursor = 0
    elif checklist:
        cursor = offset
    else:
        cursor = offset + max(0, min(current, len(items) - 1))
    keep = frozenset(i for i in checked if 0 <= i < len(items)) if checklist else frozenset()
    return State(rows, cursor, checklist, back, title, footer, keep)


def press(state: State, key: str) -> State:
    if state.done:
        return state
    if not state.rows:
        return replace(state, done=True) if key in {"enter", "esc", "space"} else state
    n = len(state.rows)
    if key in {"up", "k"}:
        return replace(state, cursor=(state.cursor - 1) % n)
    if key in {"down", "j"}:
        return replace(state, cursor=(state.cursor + 1) % n)
    if key == "home":
        return replace(state, cursor=0)
    if key == "end":
        return replace(state, cursor=n - 1)
    if key == "esc":
        return replace(state, done=True, result=None)
    on_back = state.back and state.cursor == 0
    item = state.cursor - (1 if state.back else 0)
    if key == "enter":
        if state.checklist:
            if on_back:
                return replace(state, done=True)
            return replace(state, checked=state.checked ^ {item})
        return replace(state, done=True, result=None if on_back else item)
    if key == "space" and state.checklist:
        if on_back:
            return replace(state, done=True)
        return replace(state, checked=state.checked ^ {item})
    return state


def _cut(text: str, width: int) -> str:
    if width <= 0:
        return ""
    out, used = [], 0
    for c in text:
        w = 0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in {"W", "F"} else 1
        if used + w > width:   # never cut silently
            while out and used + 1 > width:
                last = out.pop()
                used -= 0 if unicodedata.combining(last) else 2 if unicodedata.east_asian_width(last) in {"W", "F"} else 1
            return "".join(out) + "…"
        out.append(c)
        used += w
    return "".join(out)


def _color(state: State, row: int) -> str:
    item = row - (1 if state.back else 0)
    if state.checklist:
        return (state.colors[0] if state.colors else GO) if item in state.checked else ""
    return state.colors[item] if item < len(state.colors) else ""


def _paint(text: str, color: str, selected: bool) -> str:
    if os.environ.get("NO_COLOR"):
        return f"\x1b[1m{text}\x1b[0m" if selected else text
    if selected:
        return f"\x1b[1;{color or SERVICE}m{text}\x1b[0m"
    return f"\x1b[{color}m{text}\x1b[0m" if color else text


def render(state: State, width: int, height: int) -> list[str]:
    width, height = max(width, 0), max(height, 0)
    overhead = (1 if state.title else 0) + (1 if state.footer else 0)
    available = max(height - overhead, 0)
    n = len(state.rows)
    if n <= available:
        start, end, extra = 0, n, 0
    else:
        extra = 2
        view = max(available - extra, 1)
        start = max(0, min(state.cursor - view // 2, n - view))
        end = start + view
        if start == 0 or end == n:
            extra = 1
            view = max(available - extra, 1)
            start = max(0, min(state.cursor - view // 2, n - view))
            end = start + view
    lines: list[str] = []
    if state.title and width:
        lines.append(f"\x1b[1m{_cut(ui.clean(state.title), width)}\x1b[0m")
    if start > 0:
        lines.append(f"\x1b[2m{_cut(f'↑ {start} more', width)}\x1b[0m")
    for row in range(start, end):
        on_back = state.back and row == 0
        marker = "❯ " if row == state.cursor else "  "
        label = ui.clean(state.rows[row])
        if state.checklist and not on_back:
            item = row - (1 if state.back else 0)
            box = "[✓] " if item in state.checked else "[ ] "
            text = f"{marker}{box}{label}"
        else:
            text = f"{marker}{label}"
        text = _cut(text, width)
        color = LEAVE if on_back else _color(state, row)
        lines.append(_paint(text, color, row == state.cursor))
    if end < n:
        lines.append(f"\x1b[2m{_cut(f'↓ {n - end} more', width)}\x1b[0m")
    if state.footer and width:
        lines.append(f"\x1b[2m{_cut(ui.clean(state.footer), width)}\x1b[0m")
    return lines


def _byte(fd: int) -> bytes:
    try:
        data = os.read(fd, 1)
    except OSError:
        raise EOFError from None
    if not data:
        raise EOFError
    return data


def _char(first: bytes, fd: int) -> str:
    lead = first[0]
    need = 4 if lead >= 0xF0 else 3 if lead >= 0xE0 else 2 if lead >= 0xC0 else 1
    raw = first
    for _ in range(need - 1):
        raw += _byte(fd)
    return raw.decode("utf-8", errors="ignore")


def _csi(fd: int) -> str:
    params = bytearray()
    for _ in range(32):
        byte = _byte(fd)
        if byte == b"\x1b":
            return "ignore"
        if 0x40 <= byte[0] <= 0x7E:
            return _CSI.get(params.decode("ascii", errors="ignore") + byte.decode(), "ignore")
        params.extend(byte)
    return "ignore"


def _read_key(fd: int) -> str:
    first = _byte(fd)
    if first == b"\x03":
        return "ctrl-c"
    if first == b"\x04":
        raise EOFError
    if first in {b"\r", b"\n"}:
        return "enter"
    if first == b" ":
        return "space"
    if first == b"\x1b":
        if not _poll([fd], [], [], 0.05)[0]:
            return "esc"
        second = _byte(fd)
        if second == b"[":
            return _csi(fd)
        if second == b"O":
            return _SS3.get(_byte(fd).decode("ascii", errors="ignore"), "ignore")
        if second == b"\x1b":
            return "esc"
        _char(second, fd)  # Alt+key: swallow the whole character
        return "ignore"
    if first in {b"\x7f", b"\x08"}:
        return "backspace"
    if first == b"\x15":
        return "clear"
    if first < b" ":
        return "ignore"
    char = _char(first, fd)
    return char if len(char) == 1 else "ignore"


def _check_tty() -> None:
    for stream in (sys.stdin, sys.stdout):
        isatty = getattr(stream, "isatty", None)
        if not callable(isatty) or not isatty():
            raise GuardError("an interactive terminal is required")


def _size(fd: int) -> tuple[int, int]:
    try:
        size = os.get_terminal_size(fd)
        return size.columns, size.lines
    except OSError:
        size = shutil.get_terminal_size((80, 24))
        return size.columns, size.lines


def _write(fd: int, text: str) -> None:
    try:
        os.write(fd, text.encode())
    except OSError:
        raise EOFError from None


def _draw(fd: int, lines: list[str], previous: int) -> int:
    parts: list[str] = []
    if previous > 1:
        parts.append(f"\x1b[{previous - 1}A")
    for i, line in enumerate(lines):
        if i:
            parts.append("\r\n")
        parts.append("\r\x1b[2K" + line)
    extra = previous - len(lines)
    if extra > 0:
        parts.extend("\r\n\x1b[2K" for _ in range(extra))
        parts.append(f"\x1b[{extra}A")
    if parts:
        _write(fd, "".join(parts))
    return len(lines)


def _run(state: State) -> State:
    _check_tty()
    try:
        fd, out = sys.stdin.fileno(), sys.stdout.fileno()
        old = termios.tcgetattr(fd)
    except (AttributeError, OSError, ValueError):
        raise GuardError("an interactive terminal is required") from None
    hidden = ended = False
    try:
        tty.setraw(fd, termios.TCSANOW)
        _write(out, "\x1b[?25l")
        hidden = True
        shown = 0
        while not state.done:
            shown = _draw(out, render(state, *_size(out)), shown)
            key = _read_key(fd)
            if key == "ctrl-c":
                raise KeyboardInterrupt
            state = press(state, key)
        shown = _draw(out, render(state, *_size(out)), shown)
        _write(out, "\r\n")
        ended = True
        return state
    finally:
        if hidden:
            try:
                if not ended:
                    _write(out, "\r\n")
                _write(out, "\x1b[?25h")
            except (EOFError, OSError):
                pass
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def _hint(keys: str, extra: str) -> str:
    return f"{keys} · {extra}" if extra else keys


def select(
    title: str, items: list[str], current: int = 0, back: bool = True, footer: str = "", colors: Sequence[str] = (),
) -> int | None:
    keys = "↑↓ move · Enter choose · Esc " + ("back" if back else "quit")
    state = state_for(title, items, current, back, _hint(keys, footer))
    return _run(replace(state, colors=tuple(colors))).result


def checklist(title: str, items: list[str], checked: set[int], back: bool = True, footer: str = "", color: str = GO) -> set[int]:
    keys = "↑↓ move · Enter ticks · Esc saves and goes back"
    state = state_for(title, items, 0, back, _hint(keys, footer), True, checked)
    return set(_run(replace(state, colors=(color,))).checked)


def text_input(title: str, prompt: str, default: str = "") -> str | None:
    """One line of text. None means Esc; an empty line gives the default."""
    _check_tty()
    try:
        fd, out = sys.stdin.fileno(), sys.stdout.fileno()
        old = termios.tcgetattr(fd)
    except (AttributeError, OSError, ValueError):
        raise GuardError("an interactive terminal is required") from None
    hint = "Enter confirms · Esc goes back" + ("" if default else " · an empty line does too")
    _write(out, f"\x1b[1m{ui.clean(title)}\x1b[0m\r\n\x1b[2m{hint}\x1b[0m\r\n")
    prompt, text = ui.clean(prompt), ""
    try:
        tty.setraw(fd, termios.TCSANOW)
        while True:
            room = max(_size(out)[0] - len(prompt) - 1, 1)   # show the end of a long line
            _write(out, f"\r\x1b[2K{prompt}{text[-room:]}")
            try:
                key = _read_key(fd)
            except EOFError:
                return None
            if key == "ctrl-c":
                raise KeyboardInterrupt
            if key == "esc":
                return None
            if key == "enter":
                return text.strip() or default
            if key == "backspace":
                text = text[:-1]
            elif key == "clear":
                text = ""
            elif key == "space":
                text += " "
            elif len(key) == 1:
                text += key
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        try:
            _write(out, "\r\n")
        except EOFError:
            pass

import fcntl
import io
import os
import pty
import re
import struct
import sys
import termios
import threading
import time

import pytest

from cachy_guard import tui
from cachy_guard.models import GuardError

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def plain(lines):
    return [ANSI.sub("", line) for line in lines]


def key_from_pipe(data, close=True):
    read, write = os.pipe()
    os.write(write, data)
    try:
        if close:
            os.close(write)
            write = None
        return tui._read_key(read)
    finally:
        os.close(read)
        if write is not None:
            os.close(write)


def run_pty(monkeypatch, keys, fn, rows=24, cols=40, raw=True):
    master, slave = pty.openpty()
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    except OSError:
        pass
    before = termios.tcgetattr(slave)
    stdin = io.TextIOWrapper(io.BufferedReader(io.FileIO(os.dup(slave), "r")), encoding="utf-8")
    stdout = io.TextIOWrapper(io.BufferedWriter(io.FileIO(os.dup(slave), "w")), encoding="utf-8")
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(sys, "stdout", stdout)
    if not raw and keys:
        os.write(master, keys)
    box = {}

    def target():
        try:
            box["result"] = fn()
        except BaseException as error:  # captured for assertions below
            box["error"] = error

    thread = threading.Thread(target=target)
    thread.start()
    if raw:
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and thread.is_alive():
            if not termios.tcgetattr(slave)[3] & termios.ICANON:
                break
            time.sleep(0.01)
        if keys and thread.is_alive():
            os.write(master, keys)
    thread.join(5)
    alive = thread.is_alive()
    if alive:
        os.close(master)
        master = -1
        thread.join(2)
    output = b""
    if master >= 0:
        os.set_blocking(master, False)
        chunks = []
        while True:
            try:
                chunk = os.read(master, 65536)
            except (BlockingIOError, OSError):
                break
            if not chunk:
                break
            chunks.append(chunk)
        output = b"".join(chunks)
    after = termios.tcgetattr(slave)
    for stream in (stdin, stdout):
        try:
            stream.close()
        except OSError:
            pass
    os.close(slave)
    if master >= 0:
        os.close(master)
    assert not alive, "pty function did not finish"
    return box.get("result"), ANSI.sub("", output.decode("utf-8", errors="ignore")), box.get("error"), before, after


# --- pure state ---

def test_select_cursor_starts_on_current_item():
    state = tui.state_for("T", ["a", "b", "c"], current=2)
    assert state.rows == ("← Back", "a", "b", "c")
    assert state.cursor == 3
    assert tui.state_for("T", ["a"], current=99, back=False).cursor == 0
    assert tui.state_for("T", ["a", "b"], current=-1, back=False).cursor == 0


def test_select_movement_wraps_and_jumps():
    state = tui.state_for("T", ["a", "b"])  # Back, a, b; cursor on a
    assert tui.press(state, "up").cursor == 0
    assert tui.press(state, "k").cursor == 0
    assert tui.press(tui.press(state, "up"), "up").cursor == 2
    assert tui.press(state, "j").cursor == 2
    assert tui.press(state, "end").cursor == 2
    assert tui.press(state, "home").cursor == 0
    assert tui.press(state, "x") == state
    assert tui.press(state, "space") == state


def test_select_enter_and_back_and_esc():
    items = ["a", "b"]
    chosen = tui.press(tui.state_for("T", items, current=1), "enter")
    assert chosen.done and chosen.result == 1
    back = tui.press(tui.state_for("T", items), "up")
    back = tui.press(back, "enter")
    assert back.done and back.result is None
    esc = tui.press(tui.state_for("T", items), "esc")
    assert esc.done and esc.result is None


def test_empty_select():
    state = tui.state_for("T", [], back=False)
    assert tui.press(state, "down") == state
    done = tui.press(state, "enter")
    assert done.done and done.result is None
    assert tui.render(state, 20, 5)


def test_checklist_toggles_and_back_keeps_changes():
    state = tui.state_for("T", ["a", "b"], back=True, checklist=True, checked={0, 99, -1})
    assert state.checked == {0}
    assert state.cursor == 1  # first item, not Back
    state = tui.press(state, "space")
    assert state.checked == frozenset() and not state.done
    state = tui.press(state, "enter")
    state = tui.press(state, "a")  # no toggle-all behaviour
    assert state.checked == {0}
    state = tui.press(tui.press(state, "down"), "enter")
    assert state.checked == {0, 1}
    state = tui.press(tui.press(state, "up"), "up")
    state = tui.press(state, "enter")  # Back
    assert state.done and state.checked == {0, 1}
    esc = tui.press(tui.state_for("T", ["a"], checklist=True, checked=set()), "esc")
    assert esc.done


def test_checklist_does_not_mutate_caller_set():
    checked = {0}
    state = tui.state_for("T", ["a"], checklist=True, checked=checked)
    tui.press(state, "space")
    assert checked == {0}


# --- pure render ---

def test_render_marks_selected_and_checks_items():
    state = tui.state_for("Title", ["a", "b"], checklist=True, checked={1}, footer="foot")
    lines = plain(tui.render(state, 40, 10))
    assert lines[0] == "Title"
    assert "❯ [ ] a" in lines
    assert "  [✓] b" in lines
    assert lines[-1] == "foot"
    assert any("\x1b[1;36m" in line for line in tui.render(state, 40, 10))


def test_render_cleans_untrusted_and_cuts_wide_rows():
    evil = "a\x1b[31mRED\x07b"
    state = tui.state_for("T", ["first", evil], back=False)
    rendered = tui.render(state, 40, 10)
    assert "\x1b[31m" not in "".join(rendered)
    assert "\x07" not in "".join(rendered)
    wide = tui.state_for("T", ["你好世界"], back=False)
    line = plain(tui.render(wide, 7, 5))[1]
    assert line.endswith("你好…")   # never cut silently


def test_render_scroll_window_around_cursor():
    items = [f"item{i}" for i in range(20)]
    state = tui.state_for("T", items, current=10, footer="foot")
    lines = plain(tui.render(state, 40, 8))
    assert len(lines) == 8
    assert lines[1] == "↑ 9 more"
    assert lines[-2] == "↓ 8 more"
    assert any("❯ item10" in line for line in lines)


# --- key decoding ---

@pytest.mark.parametrize("data,want", [
    (b"\x1b[A", "up"), (b"\x1b[B", "down"), (b"\x1bOB", "down"),
    (b"\x1b[H", "home"), (b"\x1b[8~", "end"), (b"\r", "enter"),
    (b" ", "space"), (b"j", "j"), (b"\x03", "ctrl-c"),
    (b"\x1b[999j", "ignore"), (b"\x1bj", "ignore"), (b"\x1b[Z", "ignore"),
])
def test_read_key(data, want):
    assert key_from_pipe(data) == want


def test_read_key_lone_esc_and_eof():
    assert key_from_pipe(b"\x1b", close=False) == "esc"
    read, write = os.pipe()
    os.close(write)
    with pytest.raises(EOFError):
        tui._read_key(read)
    os.close(read)


# --- text_input, non-pty paths ---

def test_non_tty_raises_guard_error(monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO())
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    with pytest.raises(GuardError):
        tui.select("T", ["a"])
    with pytest.raises(GuardError):
        tui.checklist("T", ["a"], set())
    with pytest.raises(GuardError):
        tui.text_input("T", "Name: ")


# --- pty integration ---

def test_pty_select_down_enter(monkeypatch):
    result, output, error, _, _ = run_pty(
        monkeypatch, b"\x1b[B\r", lambda: tui.select("Pick", ["Alpha", "Beta"]))
    assert error is None
    assert result == 1
    assert "Pick" in output and "Beta" in output and "❯" in output


def test_pty_select_ss3_and_unknown_sequence(monkeypatch):
    result, _, error, _, _ = run_pty(
        monkeypatch, b"\x1bj\x1bOB\r", lambda: tui.select("Pick", ["Alpha", "Beta"]))
    assert error is None and result == 1


def test_pty_select_up_to_back_and_esc(monkeypatch):
    result, _, error, _, _ = run_pty(
        monkeypatch, b"\x1b[A\r", lambda: tui.select("Pick", ["Alpha"]))
    assert error is None and result is None
    result, _, error, _, _ = run_pty(
        monkeypatch, b"\x1b", lambda: tui.select("Pick", ["Alpha"]))
    assert error is None and result is None


def test_pty_checklist(monkeypatch):
    result, output, error, _, _ = run_pty(
        monkeypatch, b" \x1b[B\r\x1b[A\x1b[A\r",
        lambda: tui.checklist("Pick", ["Alpha", "Beta"], set()))
    assert error is None
    assert result == {0, 1}
    assert "[✓]" in output


def test_pty_ctrl_c_restores_terminal(monkeypatch):
    _, _, error, before, after = run_pty(
        monkeypatch, b"\x03", lambda: tui.select("Pick", ["Alpha"]))
    assert isinstance(error, KeyboardInterrupt)
    assert after == before


def test_pty_ctrl_d_is_eof(monkeypatch):
    _, _, error, before, after = run_pty(
        monkeypatch, b"\x04", lambda: tui.select("Pick", ["Alpha"]))
    assert isinstance(error, EOFError)
    assert after == before


@pytest.mark.parametrize("keys, expected", [
    (b"hello\r", "hello"), (b"  a b \r", "a b"), (b"helx\x7flo\r", "hello"), (b"abc\x15x\r", "x"),
    ("ağ\r".encode(), "ağ"), (b"\x1b[Dab\r", "ab"), (b"\r", ""), (b"abc\x1b", None), (b"\x04", None)])
def test_pty_text_input(monkeypatch, keys, expected):
    result, output, error, _, _ = run_pty(monkeypatch, keys, lambda: tui.text_input("Title", "Name: "))
    assert error is None and result == expected
    assert "Title" in output and "Esc goes back" in output


def test_pty_text_input_default_and_interrupt(monkeypatch):
    result, _, _, _, _ = run_pty(monkeypatch, b"\r", lambda: tui.text_input("Title", "Name: ", "dflt"))
    assert result == "dflt"
    _, _, error, _, _ = run_pty(monkeypatch, b"\x03", lambda: tui.text_input("Title", "Name: "))
    assert isinstance(error, KeyboardInterrupt)


def test_every_screen_says_how_to_leave(monkeypatch):
    shown = []
    monkeypatch.setattr(tui, "_run", lambda state: shown.append(state.footer) or state)
    tui.select("T", ["a"])
    tui.select("T", ["a"], back=False)
    tui.checklist("T", ["a"], set(), footer="extra")
    assert "Esc back" in shown[0] and "Esc quit" in shown[1] and "Esc saves and goes back" in shown[2] and "extra" in shown[2]


def test_colors(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    from cachy_guard import menu
    back = [next(line for line in tui.render(s, 40, 10) if "Back" in line) for s in (
        tui.state_for("T", ["a"]), tui.state_for("T", ["a"], checklist=True))]
    assert back[0] == back[1] and f"[{tui.LEAVE}m" in back[0]
    assert menu.MAIN_COLORS[0] == tui.GO and menu.MAIN_COLORS[-1] == tui.LEAVE
    assert menu.MAIN_COLORS.count(tui.LEAVE) == 1
    monkeypatch.setenv("NO_COLOR", "1")
    assert "\x1b[3" not in "".join(tui.render(tui.state_for("T", ["a"]), 40, 10))


def test_main_menu_has_one_color_per_item(monkeypatch, tmp_path):
    from cachy_guard import menu
    for v in ("HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME"):
        monkeypatch.setenv(v, str(tmp_path))
    seen = {}
    monkeypatch.setattr(tui, "select", lambda title, items, *a, **k: seen.update(items=items, **k))
    assert menu.main_menu() == "quit"
    assert len(seen["items"]) == len(seen["colors"]) and seen["items"][-1] == "Quit"


def test_blacklist_screens(monkeypatch, tmp_path):
    from cachy_guard import lists, menu
    for v in ("HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME"):
        monkeypatch.setenv(v, str(tmp_path))
    shown, opened = [], []
    answers = iter([1, None])
    monkeypatch.setattr(tui, "select", lambda title, items, *a, **k: shown.append((items, k["colors"])) or next(answers))
    monkeypatch.setattr(tui, "checklist", lambda *a, **k: shown.append(k) or a[2])
    menu.blacklist_menu(lists.Blacklist.load())
    assert len(shown[0][0]) == len(shown[0][1]) and shown[1] == {"color": tui.BLOCK}
    ticked = tui.replace(tui.state_for("T", ["a", "b"], checklist=True, checked={1}), colors=(tui.BLOCK,))
    assert any(f"[{tui.BLOCK}m" in line and "b" in line for line in tui.render(ticked, 40, 10))
    # the numbers in main_menu belong to the right screens
    for row, name in ((4, "whitelist_menu"), (5, "blacklist_menu")):
        monkeypatch.setattr(menu, name, lambda *a, name=name: opened.append(name))
        answers = iter([row, None])
        monkeypatch.setattr(tui, "select", lambda title, items, *a, **k: opened.append(items[row]) or next(answers))
        assert menu.main_menu() == "quit"
        assert opened[-2] == name and opened[-1].lower().startswith(name[:9])

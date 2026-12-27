"""What the user sees: the changed lines of every AUR update and a sign of life during downloads."""

import time

import pytest

from cachy_guard import build, report, ui
from cachy_guard.models import AurPackage, AurResult, RunRecord, Snapshot, Status

DIFF = """diff --git a/.SRCINFO b/.SRCINFO
index 1..2 100644
--- a/.SRCINFO
+++ b/.SRCINFO
@@ -1 +1 @@
-\tpkgver = 1.0
+\tpkgver = 1.1
diff --git a/PKGBUILD b/PKGBUILD
index 1..2 100644
--- a/PKGBUILD
+++ b/PKGBUILD
@@ -1,3 +1,3 @@
 pkgname=demo
-pkgver=1.0
+pkgver=1.1
--- looks like a heading
+sha256sums=('%s')
+x=\x1b[2J[red]end
""" % ("ab" * 32)


def result(status=Status.PENDING, diff=DIFF, approved=True):
    snap = Snapshot("demo", "b" * 40, {"PKGBUILD": "whole file"}, base_commit="a" * 40, base_approved=approved, diff=diff)
    return AurResult(AurPackage("demo", ("demo",), "1.0-1", "1.1-1"), snap, status, route="direct")


@pytest.mark.parametrize("status", list(Status))
def test_changed_lines_are_shown_whatever_was_decided(capsys, status):
    ui.show_result(result(status))
    out = capsys.readouterr().out
    assert "-pkgver=1.0" in out and "+pkgver=1.1" in out and "--- looks like a heading" in out
    assert "abababababab…" in out and "ab" * 32 not in out
    assert "\x1b[2J" not in out and "[red]end" in out     # neither control codes nor markup are obeyed
    assert "pkgver = 1.1" not in out                       # .SRCINFO only repeats the PKGBUILD


def test_srcinfo_is_shown_if_it_changed_alone():
    assert [name for name, _ in ui.diff_files(DIFF[:DIFF.index("diff --git a/PKGBUILD")])] == [".SRCINFO"]


def test_long_changes_are_cut_with_a_notice_and_complete_in_the_report(capsys):
    diff = DIFF + "".join(f"+line{i}\n" for i in range(200))
    ui.show_result(result(diff=diff))
    out = capsys.readouterr().out
    assert "more lines, see the report" in out and "line199" not in out
    record = RunRecord(1, "auto", "m", aur=[result(diff=diff)])
    assert "line199" in report.changes(record) and "ab" * 32 in report.changes(record)


def test_no_difference_is_offered_for_a_first_check(capsys):
    ui.show_result(result(approved=False))
    assert "no approved version" in capsys.readouterr().out
    assert "pkgver" not in report.changes(RunRecord(1, "auto", "m", aur=[result(approved=False)]))
    assert report.changes(RunRecord(1, "auto", "m", aur=[AurResult(result().package)])) == ""


def test_fence_in_the_text_cannot_end_the_code_block():
    text = report.changes(RunRecord(1, "auto", "m", aur=[result(diff=DIFF + "+```\n+# heading\n")]))
    assert "````diff" in text


def test_ticker_names_the_growing_file(tmp_path):
    seen = []
    ticker = build._Ticker("Preparing the sources", tmp_path, seen.append)
    ticker.percent = 48
    try:
        time.sleep(0.2)
        (tmp_path / "big.jar.part").write_bytes(b"x" * 2_000_000)
        end = time.monotonic() + 5
        while not any("Downloading" in s for s in seen) and time.monotonic() < end:
            time.sleep(0.05)
    finally:
        ticker.stop()
    assert seen[0] == "Preparing the sources..." and any(s.startswith("Downloading big.jar: 2 MB, 48%") for s in seen)


def test_sizes():
    assert [build._size(n) for n in (5, 5_000, 437_099_126, 2_500_000_000)] == ["5 B", "5 kB", "437 MB", "2.50 GB"]

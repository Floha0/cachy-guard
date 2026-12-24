import stat
from datetime import datetime

import pytest

from cachy_guard import report, ui
from cachy_guard.models import (
    AgentResult,
    AurPackage,
    AurResult,
    BlacklistHit,
    Change,
    ChangeDecision,
    Finding,
    GuardError,
    NewsItem,
    RunRecord,
    Severity,
    Status,
    VersionChange,
)

START = int(datetime(2026, 12, 24, 10, 11, 12).timestamp())
READY = int(datetime(2026, 12, 26, 10, 11, 12).timestamp())


def _pkg(name="foo"):
    return AurPackage(name, (name,), "1.0-1", "2.0-1")


def _record(**kw):
    base = dict(started=START, mode="auto", model="some-model")
    base.update(kw)
    return RunRecord(**base)


def test_render_updated_and_summary():
    record = _record(
        backup="snapshot made",
        boot="boot copied",
        notes=["a note\nsecond line"],
        pacman_updated=[VersionChange("bash", "5.2", "5.3")],
        flatpak_updated=[VersionChange("org.App", "1", "2")],
        aur=[
            AurResult(_pkg("directpkg"), status=Status.UPDATED, route="direct"),
            AurResult(
                AurPackage("agentpkg", ("agentpkg",), "1.0", "2.0"),
                status=Status.UPDATED,
                route="agent",
            ),
        ],
    )
    text = report.render(record)
    assert text.startswith("# ")
    assert "2026-12-24 10:11:12" in text
    assert "auto" in text and "some-model" in text
    assert "snapshot made" in text and "boot copied" in text
    assert "a note second line" in text and "second line" in text
    assert "| bash | 5.2 | 5.3 |" in text
    assert "| org.App | 1 | 2 |" in text
    assert "| directpkg | 1.0-1 | 2.0-1 | direct |" in text
    assert "| agentpkg | 1.0 | 2.0 | agent |" in text
    assert "News" not in text
    assert text.index("Pacman") < text.index("AUR") < text.index("Flatpak")
    assert "## Not updated" in text and "none" in text
    assert "Reasons" not in text


def test_render_empty_tables_say_none():
    text = report.render(_record())
    assert text.count("none") >= 3


def test_render_news_links_only_archlinux():
    record = _record(
        news=[
            NewsItem("Good news", "https://archlinux.org/news/good/", START, ""),
            NewsItem("Bad [link](https://evil.invalid) <script>x</script>", "https://evil.invalid/x", START, ""),
            NewsItem("Tricky", "https://archlinux.org/news/x) [y](https://evil.invalid", START, ""),
        ]
    )
    text = report.render(record)
    assert "[Good news](https://archlinux.org/news/good/)" in text
    assert "https://evil.invalid" not in text or "\\[link\\]" in text
    assert "[Bad" not in text
    assert "<script>" not in text
    assert "&lt;script&gt;" in text
    assert "Tricky" in text and "[Tricky](" not in text
    assert "2026-12-24" in text


def test_render_not_updated_and_reasons_order():
    record = _record(
        pacman_skipped=[VersionChange("bash", "5.2", "5.3", "held back")],
        flatpak_skipped=[VersionChange("org.App", "1", "2", "user said no")],
        aur=[
            AurResult(_pkg("userpkg"), status=Status.USER),
            AurResult(_pkg("blackpkg"), status=Status.BLACKLIST),
            AurResult(_pkg("waitpkg"), status=Status.WAITING, ready_at=READY),
            AurResult(_pkg("agentpkg"), status=Status.AGENT),
            AurResult(_pkg("buildpkg"), status=Status.BUILD_FAILED, detail="compiler exploded"),
            AurResult(_pkg("checkpkg"), status=Status.CHECK_FAILED, detail="network gone"),
            AurResult(_pkg("deppkg"), status=Status.NEW_DEPENDENCY, detail="needs newdep"),
            AurResult(_pkg("builtpkg"), status=Status.BUILT_PACKAGE, detail="extra file"),
        ],
    )
    text = report.render(record)
    assert "| Pacman | bash | 5.2 | 5.3 | held back |" in text
    assert "| Flatpak | org.App | 1 | 2 | user said no |" in text
    assert "| AUR | userpkg | 1.0-1 | 2.0-1 | declined by you |" in text
    headings = [
        "### Blacklisted",
        "### Rejected by the agent",
        "Waiting (2 days)",
        "Unexpected content in the built package",
        "New AUR dependency",
        "Check could not be completed",
        "Build failed",
        "Declined by you",
    ]
    positions = [text.index(h) for h in headings]
    assert positions == sorted(positions)
    assert "2026-12-26" in text
    assert "compiler exploded" in text and "network gone" in text
    assert "needs newdep" in text and "extra file" in text


def test_render_blacklist():
    result = AurResult(
        _pkg("evil"),
        status=Status.BLACKLIST,
        hits=[BlacklistHit("evil-lib", "library", ("manual", "feed"), "PKGBUILD:7")],
        findings=[
            Finding("curl-pipe", Severity.CRITICAL, "pipe to shell", "PKGBUILD", 41, "curl x | sh"),
            Finding("note", Severity.LOW, "minor", "PKGBUILD", 2, "ignored"),
        ],
    )
    text = report.render(_record(aur=[result]))
    assert "evil-lib" in text and "library" in text
    assert "manual" in text and "feed" in text and "PKGBUILD:7" in text
    assert "Blacklist menu" in text
    assert "pipe to shell" in text and "PKGBUILD:41" in text and "curl x \\| sh" in text


def test_render_agent_every_change_rejected_first():
    changes = [
        Change(1, "code", "PKGBUILD", 10, "old1", "new1", False),
        Change(2, "code", "PKGBUILD", 20, "old2", "new ```tick``` 2", False),
        Change(3, "code", "PKGBUILD", 41, "old3", "new3", True),
    ]
    agent = AgentResult(
        (
            ChangeDecision(changes[2], True, "looks fine"),
            ChangeDecision(changes[0], False, "bad one"),
            ChangeDecision(changes[1], False, "worse\n[link](https://evil.invalid)"),
        ),
        "summary",
        "model",
    )
    text = report.render(_record(aur=[AurResult(_pkg("agentpkg"), status=Status.AGENT, agent=agent)]))
    assert "Change 1 - PKGBUILD:10 - rejected" in text
    assert "Change 2 - PKGBUILD:20 - rejected" in text
    assert "Change 3 - PKGBUILD:41 - approved" in text
    assert text.index("Change 1") < text.index("Change 2") < text.index("Change 3")
    assert "bad one" in text and "looks fine" in text
    assert "new1" in text and "old1" in text and "new3" in text
    assert "\\[link\\]" in text and "[link](https://evil.invalid)" not in text
    assert "````" in text  # fence longer than the three backticks in the text


def test_render_escapes_untrusted_everywhere():
    evil = "# Heading\n| cell | [x](https://evil.invalid) <b>bold</b> ![i](y)"
    record = _record(
        notes=[evil],
        pacman_updated=[VersionChange(evil, evil, evil)],
        aur=[
            AurResult(
                AurPackage(evil, (evil,), evil, evil),
                status=Status.USER,
                detail=evil,
            )
        ],
    )
    text = report.render(record)
    assert "\n# Heading" not in text
    assert "| cell |" not in text.replace("\\|", "")
    assert "[x](https://evil.invalid)" not in text
    assert "<b>" not in text and "![i](y)" not in text
    assert "#### \\# Heading" in text


def test_save(tmp_path):
    directory = tmp_path / "reports" / "deep"
    path = report.save("hello\n", directory, START)
    assert path.name == "2026-12-24_10-11-12.md"
    assert path.read_text() == "hello\n"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    second = report.save("again\n", directory, START)
    assert second.name == "2026-12-24_10-11-12-2.md"
    assert path.read_text() == "hello\n"
    third = report.save("third\n", directory, START)
    assert third.name == "2026-12-24_10-11-12-3.md"


def test_save_error_has_path(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    with pytest.raises(GuardError) as exc:
        report.save("hello", blocker, START)
    assert str(blocker) in str(exc.value)


def test_show(monkeypatch):
    seen = {}

    class FakeConsole:
        def print(self, *args, **kwargs):
            seen["args"] = args
            seen["kwargs"] = kwargs

    monkeypatch.setattr(ui, "console", FakeConsole())
    report.show("# Title\n")
    obj = seen["args"][0]
    assert type(obj).__name__ == "Markdown"
    assert getattr(obj, "hyperlinks", None) is False


def test_changes_without_a_review_are_listed():
    changes = [Change(1, "version", "PKGBUILD", 0, "1", "2", True, ""), Change(2, "code", "PKGBUILD", 7, "", "make evil", False, "not ordinary")]
    text = report.render(_record(aur=[AurResult(_pkg(), status=Status.NO_AGENT, changes=changes)]))
    assert "Rejected without a review (No AI)" in text and "Change 2 - PKGBUILD:7 - not reviewed" in text
    assert "+ make evil" in text and "Change 1" not in text


def test_render_overridden_update_route_built_version_and_section():
    approved = Change(1, "code", "PKGBUILD", 10, "old ok", "new ok fine", True)
    rejected = Change(2, "code", "PKGBUILD", 20, "old bad", "new bad", False)
    agent = AgentResult(
        (
            ChangeDecision(approved, True, "approved reason unique"),
            ChangeDecision(rejected, False, "rejected [link](https://evil.invalid)"),
        ),
        "summary",
        "model",
    )
    finding = Finding("built", Severity.HIGH, "unexpected <b>file</b>", "usr/bin/foo", 0, "setuid bit")
    overridden = AurResult(
        _pkg("overpkg"),
        status=Status.UPDATED,
        route="agent",
        overrides=[Status.BUILT_PACKAGE, Status.AGENT],
        built_version="2.0-2",
        agent=agent,
        findings=[finding],
    )
    direct = AurResult(_pkg("directpkg"), status=Status.UPDATED, route="direct")
    text = report.render(_record(aur=[overridden, direct]))
    assert "| overpkg | 1.0-1 | 2.0-2 | you: unexpected content, against the agent |" in text
    assert "| directpkg | 1.0-1 | 2.0-1 | direct |" in text
    assert text.index("## Updated") < text.index("## Installed by your decision") < text.index("## Not updated")
    assert "#### overpkg" in text
    assert "Change 2 - PKGBUILD:20 - rejected" in text
    assert "\\[link\\]" in text and "[link](https://evil.invalid)" not in text
    assert "approved reason unique" not in text and "old ok" not in text and "new ok fine" not in text
    assert "unexpected &lt;b&gt;file&lt;/b&gt;" in text and "<b>" not in text
    assert "setuid bit" in text
    assert "Installed by your decision" not in report.render(_record(aur=[direct]))


def test_render_no_agent_override_lists_unreviewed_changes():
    changes = [
        Change(1, "version", "PKGBUILD", 0, "1", "2", True, ""),
        Change(2, "code", "PKGBUILD", 7, "", "make evil", False, "not ordinary <b>note</b>"),
    ]
    result = AurResult(
        _pkg("noagentpkg"),
        status=Status.UPDATED,
        route="agent",
        overrides=[Status.NO_AGENT],
        changes=changes,
    )
    text = report.render(_record(aur=[result]))
    assert "| noagentpkg | 1.0-1 | 2.0-1 | you: not reviewed |" in text
    assert "#### noagentpkg" in text
    assert "Change 2 - PKGBUILD:7 - not reviewed" in text
    assert "not ordinary &lt;b&gt;note&lt;/b&gt;" in text and "<b>" not in text
    assert "+ make evil" in text and "Change 1" not in text


def test_render_blacklist_hint_only_for_list_entries():
    result = AurResult(
        _pkg("evil"),
        status=Status.BLACKLIST,
        hits=[
            BlacklistHit("pattern-lib", "pattern", ("manual",), "PKGBUILD:1"),
            BlacklistHit("osv-lib", "library", ("osv",), "PKGBUILD:2"),
            BlacklistHit("listed-lib", "library", ("osv", "manual"), "PKGBUILD:3"),
            BlacklistHit("feed-lib", "package", ("aur-malware-check",), "feed-lib"),
        ],
    )
    text = report.render(_record(aur=[result]))
    hint = "can be changed in the Blacklist menu"
    lines = [line for line in text.splitlines() if "sources:" in line]
    assert len(lines) == 4 and text.count(hint) == 2
    assert hint not in lines[0] and hint not in lines[1]
    assert hint in lines[2] and hint in lines[3]

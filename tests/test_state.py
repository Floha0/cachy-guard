import pytest

from cachy_guard import state
from cachy_guard.models import GuardError


@pytest.fixture(autouse=True)
def dirs(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    for v in ("XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(v, str(tmp_path / v))


def test_settings_round_trip(tmp_path):
    assert state.Settings.load() == state.Settings()
    s = state.Settings("claude", "x", ("foo",), str(tmp_path / "r"))
    s.save()
    assert state.Settings.load() == s and s.reports() == tmp_path / "r"
    assert state.Settings().reports().name == "cachy-guard-reports"


def test_corrupt_records_are_an_error():
    state.state_dir().mkdir(parents=True)
    (state.state_dir() / "approved.json").write_text("{")
    with pytest.raises(GuardError):
        state.Approvals()


def test_approval_round_trip():
    state.Approvals().record("p", "a" * 40, None)
    assert state.Approvals().get("p") == state.Approval("a" * 40, None)
    assert state.Approvals().get("q") is None


def test_only_the_users_lines_reach_the_agent():
    assert state.agent_notes() == ""
    with state.notes_path().open("a") as f:
        f.write("\n# comment\nWatch npm.\n")
    assert state.agent_notes() == "Watch npm."


@pytest.mark.parametrize("maintainer, sources", [
    ("mallory", ["github.com/a/b"]), (None, ["github.com/a/b"]), ("alice", ["github.com/a/b", "evil.example"]),
])
def test_trust_holds_only_for_the_same_identity(maintainer, sources):
    trust = state.Trust()
    trust.add("p", "alice", ["github.com/a/b"])
    assert state.Trust().holds("p", "alice", ["github.com/a/b"])
    assert not trust.holds("p", maintainer, sources)
    assert state.Trust().holds("p", "alice", ["github.com/a/b"])   # asking changes nothing


def test_news_time(tmp_path):
    assert state.news_seen() == 0
    state._write(state.state_dir() / "last-run.json", {"started": 5})   # written by an earlier version
    assert state.news_seen() == 5
    state.record_news(9)
    assert state.news_seen() == 9


@pytest.mark.parametrize("ignore", ['"zoom"', '{"zoom": 1}', '[1]', 'null', 'true'])
def test_wrong_ignore_setting_stops_instead_of_being_skipped(monkeypatch, tmp_path, ignore):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    (tmp_path / "cachy-guard").mkdir()
    (tmp_path / "cachy-guard" / "config.json").write_text(f'{{"ignore": {ignore}}}')
    with pytest.raises(GuardError, match='must be a list of names, like'):
        state.Settings.load()

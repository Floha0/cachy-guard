from cachy_guard.models import AgentResult, Change, ChangeDecision


def decisions(*approved):
    return tuple(ChangeDecision(Change(i, "k", "PKGBUILD", 1, "", "x", False, ""), a, "r") for i, a in enumerate(approved, 1))


def test_agent_approves_only_if_every_change_is_approved():
    assert AgentResult(decisions(True, True), "", "m").approved
    assert not AgentResult(decisions(True, False), "", "m").approved
    assert not AgentResult((), "", "m").approved      # no answer is not a yes

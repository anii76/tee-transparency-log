import pytest

from evallog.scenarios import SCENARIOS, honest_run, label


def test_honest_run_has_no_findings():
    w, receipts = honest_run()
    assert len(receipts) == w.d["body"]["budget"]
    assert w.check(receipts) == []


@pytest.mark.parametrize("sid, title, scenario, expected", SCENARIOS, ids=[s[0] for s in SCENARIOS])
def test_scenario_outcome(sid, title, scenario, expected):
    goal, findings = scenario()
    assert label(goal, findings) == expected, findings

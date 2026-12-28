"""T-004: how evidence/verify.py measures an undo (made-up checks, so the answers are known by hand)."""

import pytest

from test_evidence_page import load


def test_undo_one_first_full_and_longest_wait():
    v = load()
    polls = [[1, False], [5, True], [6, False], [9, True], [10, True], [12, False], [13, True]]
    # first call back at 5; last refusal at 12; longest wait between calls that worked: 5 -> 9
    assert v.undo_one(polls) == (5, 12, 4)


def test_refused_share_pools_trials_and_respects_the_window():
    v = load()
    a, b = [[10, False], [20, True], [30, False]], [[20, False], [29.9, True], [40, True]]
    assert v.refused_share([a, b], 10, 30) == pytest.approx(50.0)  # the check at 30 is outside
    assert v.refused_share([a, b], 30) == pytest.approx(50.0)


def test_target_misses_are_counted_not_hidden():
    v = load()
    u = v.undo_recovery()
    assert (v.TARGET_FIRST, v.TARGET_FULL) == (15.0, 390.0)
    assert u["first_ok"] == 20 and u["full_ok"] == 19 and u["g_full_ok"] == 3
    q = v.phase2()
    assert q["undo_full"][1] <= v.TARGET_FULL < q["undo_full"][2]  # met at the p95, missed by the slowest

import numpy as np
import pytest

from cbpoc.evidence import P0, P1, kl, scores, sessions
from cbpoc.friction import (EPS, Friction, NormalCost, _next_steps, attacker_sessions,
                            direct_time_closed_form, direct_time_exact, friction_cost, make_world,
                            move_llr, normal_sessions, race, score, tune)
from cbpoc.world import layered_graph

H = np.log(1000)


@pytest.fixture(scope="module")
def w():
    return make_world(layered_graph())


@pytest.fixture(scope="module")
def direct(w):
    return attacker_sessions(w, 4000, "direct", 10, np.random.default_rng(0))


def test_no_friction_is_the_plain_race(w, direct):
    """delta0 = 0: contained iff tau + v*T < n calls, the rule of cbpoc.evidence.p_contained."""
    S = score(direct, "H1")
    r = race(direct, S, Friction(0.0, 0.5, 2.0), w.D, v=2.0, h=H)
    tau = np.where((S >= H).any(axis=1), (S >= H).argmax(axis=1) + 1, np.inf)
    n = 3 * 11                                  # 3 rings, 10 calls and one move each
    assert np.allclose(r.t_jewel, n / 2.0) and np.all(r.added == 0)
    assert np.array_equal(r.contained(5.1), tau + 2 * 5.1 < n)


def test_z0_ignores_depth(w, direct):
    S = score(direct)
    fr = Friction(1e-3, 0.5, 0.0, 1e4)
    same = fr.delay(S, np.ones_like(direct.depth), w.D)
    assert np.array_equal(fr.delay(S, direct.depth, w.D), same)
    assert np.all(Friction(1e-3, 0.5, 2.0, 1e4).delay(S, direct.depth, w.D) >= same)


def test_tail_bound_plain_score():
    """P(sup g >= x) <= x^(-1/beta) for calls drawn from P0."""
    beta, n = 0.5, 20_000
    sup = scores(sessions(P0, n, 400, np.random.default_rng(1))).max(axis=1)
    g = np.exp(beta * np.maximum(0, sup))
    for x in (1.5, 3.0, 10.0):
        p, bound = np.mean(g >= x), x ** (-1 / beta)
        assert 0 < p <= bound + 3 * np.sqrt(bound / n)


def test_tail_bound_with_the_walk_home(w):
    """H2 keeps the bound for whole normal sessions; H1 does not (the walk is all assume_role)."""
    s = normal_sessions(w, 10_000, 400, np.random.default_rng(2))
    for x in (1.0, 2.0, 4.0):
        assert np.mean(score(s, "H2").max(axis=1) >= x) <= np.exp(-x) + 3 * np.sqrt(np.exp(-x) / 1e4)
    assert np.mean(score(s, "H1").max(axis=1) >= 2.0) > 3 * np.exp(-2.0)


def test_move_evidence_has_mean_at_most_one(w):
    """Every normal move: sum over v of q_normal * exp(move_llr) <= 1, so exp(S) cannot drift up."""
    for e, home in w.home.items():
        right, wrong = _next_steps(w, e, home)
        eps = EPS if wrong else 0.0
        mean = sum((1 - eps) / len(right) * np.exp(move_llr(w, e, v, home)) for v in right)
        mean += sum(eps / len(wrong) * np.exp(move_llr(w, e, v, home)) for v in wrong)
        assert mean <= 1 + 1e-9


def test_formulas_match_simulation_for_direct_attacker(w):
    s = attacker_sessions(w, 20_000, "direct", 10, np.random.default_rng(5))
    S = score(s, "H1")
    # depth only: no randomness, both formulas are exact
    fr = Friction(0.01, 0.0, 3.0)
    t = race(s, S, fr, w.D, 10, H).t_jewel
    assert np.allclose(t, direct_time_closed_form(fr, w.D, 10, 10))
    assert np.allclose(t, direct_time_exact(fr, w.D, 10, 10))
    # depth x score with a cap: mean against the exact distribution of S
    fr = Friction(1e-3, 0.5, 2.0, 1e3)
    t = race(s, S, fr, w.D, 10, H).t_jewel
    assert abs(t.mean() - direct_time_exact(fr, w.D, 10, 10)) < 4 * t.std() / np.sqrt(len(t))
    # no cap: the closed form with the mean score is close to the median (an approximation)
    fr = Friction(1e-3, 0.25, 2.0)
    med = np.median(race(s, S, fr, w.D, 10, H).t_jewel)
    assert direct_time_closed_form(fr, w.D, 10, 10) == pytest.approx(med, rel=0.15)
    # ... and the closed form for the mean agrees with the exact one
    fr = Friction(1e-3, 0.1, 1.0)
    assert direct_time_closed_form(fr, w.D, 10, 10, "mean") == pytest.approx(
        direct_time_exact(fr, w.D, 10, 10), rel=0.01)


def test_mean_score_per_call(direct):
    S = score(direct, "H1")[:, 9]               # after the first 10 enumeration calls
    assert abs(S.mean() - 10 * kl(P1, P0)) < 4 * S.std() / np.sqrt(len(S))


def test_normal_cost_is_monotone_in_delta0(w):
    s = normal_sessions(w, 500, 400, np.random.default_rng(3))
    S = score(s)
    cost = [friction_cost(s, S, Friction(d, 0.5, 1.0, 1e3), w.D)[0] for d in (0, 1e-4, 1e-3, 1e-2)]
    assert np.all(cost[0] == 0)
    assert all(np.all(b > a) for a, b in zip(cost, cost[1:]))


def test_more_friction_never_lowers_containment(w, direct):
    S = score(direct)
    wins = [race(direct, S, Friction(d, 0.5, 1.0, 1e4), w.D, 10, H).contained(45.2) for d in (1e-4, 1e-3)]
    assert np.all(wins[1] >= wins[0])


def test_tuned_design_meets_budget_and_depth_is_paid_by_admins(w, direct):
    rng = np.random.default_rng(4)
    users, admins = (normal_sessions(w, n, 400, rng, p) for n, p in ((8000, 0.02), (2000, 1.0)))
    groups = [NormalCost(s, score(s), w.D) for s in (users, admins)]
    S = score(direct)
    p = {}
    for label, g in (("all", groups[:1]), ("all+admin", groups)):
        for name in ("flat score", "depth x score"):
            fr = tune(name, g, direct, S, w.D, 10, H, 443.8)
            assert np.percentile(friction_cost(users, score(users), fr, w.D)[0], 95) < 1.0
            p[label, name] = race(direct, S, fr, w.D, 10, H).contained(443.8).mean()
    assert p["all", "depth x score"] > p["all", "flat score"] > 0.9
    assert p["all+admin", "depth x score"] <= p["all+admin", "flat score"] + 0.005


def test_explorer_reaches_a_jewel_and_takes_longer(w):
    e = attacker_sessions(w, 500, "explorer", 5, np.random.default_rng(6), p=P1)
    assert e.live.sum(axis=1).min() == 3 * 6 and e.live.sum(axis=1).mean() > 3 * 6
    last = e.live.sum(axis=1) - 1
    assert np.all(e.depth[np.arange(500), last] == 1)   # the last call is made next to a jewel

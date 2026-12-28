import numpy as np
import pytest

from cbpoc.evidence import (
    P0, P1, false_containment_rate, first_crossing, kl, p_contained, scores, sessions,
)


@pytest.mark.parametrize("h", [1.0, 2.0, 3.0, 4.0, 5.0])
def test_false_containment_under_bound(h):
    rng = np.random.default_rng(h.__hash__())
    n = 20_000
    rate = false_containment_rate(h, n, 400, rng)
    assert rate <= np.exp(-h) + 4 * np.sqrt(np.exp(-h) / n)


def test_attacker_detected_near_wald_time():
    # Wald: mean detection time ~ h / D(p1||p0), a bit more from overshoot.
    rng = np.random.default_rng(0)
    h = 7.0
    tau = first_crossing(scores(sessions(P1, 5000, 200, rng)), h)
    assert np.isfinite(tau).all()
    assert h / kl(P1, P0) <= tau.mean() <= h / kl(P1, P0) + 4


def test_race_monotone():
    tau = np.array([3.0, 5.0, 8.0, 13.0])
    assert p_contained(tau, 1, 0, 10) == 0.75  # tau < 10
    assert p_contained(tau, 1, 5, 10) == 0.25  # tau < 5
    assert p_contained(tau, 2, 5, 10) == 0.0  # no calls left


# --- Change 3: padding attack and fixes -------------------------------------------------

from cbpoc.evidence import (  # noqa: E402
    DECOY, LLR, LLR_DECOY_CH, LLR_TYPE_CH, P1_NO_DECOY, READ, false_containment_rate_variant,
    first_crossing_variant, p_detect_padded, padded_attacker_calls, scores_floored,
)

H1000 = np.log(1000)


def test_padded_calls_layout():
    rng = np.random.default_rng(0)
    c = padded_attacker_calls(3, 4, 2, rng)
    assert c.shape == (3, 12)
    assert (c.reshape(3, 4, 3)[:, :, 1:] == READ).all()


def test_padding_r0_detected():
    rng = np.random.default_rng(1)
    assert p_detect_padded(H1000, 0, 20_000, rng) >= 0.995


def test_padding_r1_evades():
    # Measured 0.1265 with 200k sessions; 20k sessions -> SE 0.0023, tolerance ~5 SE.
    rng = np.random.default_rng(2)
    assert abs(p_detect_padded(H1000, 1, 20_000, rng) - 0.126) < 0.012
    assert p_detect_padded(H1000, 2, 20_000, rng) < 0.02  # measured 0.009


def test_padding_no_decoy_attacker_never_detected():
    # At r=1 any stretch of the first 98 calls sums to at most 49*1.388 - 48*1.299 = 5.7 < h:
    # plain and floored detection are exactly 0. Split is 0 by measurement only.
    rng = np.random.default_rng(3)
    for v in ("plain", "floored", "split"):
        assert p_detect_padded(H1000, 1, 5000, rng, v, p=P1_NO_DECOY) == 0.0


def test_fix_floored():
    # Recursion max(0, W + e) matches; floored >= plain pathwise; padding resistance improves.
    rng = np.random.default_rng(4)
    calls = padded_attacker_calls(50, 20, 1, rng)
    W, w = scores_floored(calls), np.zeros(50)
    for j in range(calls.shape[1]):
        w = np.maximum(0, w + LLR[calls[:, j]])
        assert np.allclose(W[:, j], w)
    assert (W >= np.cumsum(LLR[calls], axis=1) - 1e-12).all()
    assert abs(p_detect_padded(H1000, 1, 20_000, rng, "floored") - 0.445) < 0.02
    # The price: benign false containment is far above e^-h already at 400 calls (~0.074).
    rate, _ = false_containment_rate_variant(H1000, 20_000, 400, rng, "floored")
    assert 0.06 < rate < 0.09


def test_fix_split():
    # Exact factorisation, each channel a mean-1 martingale under P0, cap e^-h kept,
    # and padding resistance much better than plain.
    assert np.allclose(LLR_DECOY_CH + LLR_TYPE_CH, LLR)
    assert np.isclose(np.sum(P0 * np.exp(LLR_DECOY_CH)), 1.0)
    assert np.isclose(np.sum(P0 * np.exp(LLR_TYPE_CH)), 1.0)
    assert LLR_DECOY_CH[READ] > -0.06 and LLR_DECOY_CH[DECOY] > 6
    rng = np.random.default_rng(5)
    n = 50_000
    rate, _ = false_containment_rate_variant(H1000, n, 400, rng, "split")
    assert rate <= np.exp(-H1000) + 4 * np.sqrt(np.exp(-H1000) / n)
    assert abs(p_detect_padded(H1000, 1, 20_000, rng, "split") - 0.70) < 0.02
    assert p_detect_padded(H1000, 4, 20_000, rng, "split") > 0.4  # measured 0.44


def test_harmless_tool_off_model_is_contained():
    # Change 5a: the e^-h cap holds only if benign traffic follows P0. A harmless tool whose
    # call mix is 10% read, 60% list, 30% get_secret has positive mean evidence per call
    # (0.1*(-1.299) + 0.6*0.847 + 0.3*1.388 = +0.79), so at h = ln 1000 it is contained
    # in essentially every session, after about 9 calls (measured: 100%, mean 9.4, median 9).
    q = np.zeros(len(P0))
    q[[READ, 2, 4]] = [0.10, 0.60, 0.30]  # read, list, get_secret
    assert np.isclose(q.sum(), 1.0)
    assert float(q @ LLR) > 0.7
    rng = np.random.default_rng(7)
    tau = first_crossing(scores(sessions(q, 20_000, 400, rng)), H1000)
    assert np.isfinite(tau).mean() > 0.999
    assert 8.5 < tau.mean() < 10.5
    assert np.median(tau) == 9


def test_first_crossing_variant_plain_unchanged():
    rng = np.random.default_rng(6)
    calls = sessions(P1, 200, 100, rng)
    assert np.array_equal(first_crossing_variant(calls, 5.0, "plain"),
                          first_crossing(scores(calls), 5.0))

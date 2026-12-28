import numpy as np

from cbpoc.clock import delays, summary


def test_delays_match_by_request_id():
    sent = {"a": 0.0, "b": 10.0, "c": 20.0}
    seen = {"a": 5.0, "c": 27.0, "x": 99.0}
    d = delays(sent, seen)
    assert sorted(d) == [5.0, 7.0]
    s = summary(d, len(sent))
    assert s["n_seen"] == 2 and s["n_sent"] == 3 and s["max"] == 7.0
    assert np.isclose(s["p50"], 6.0)

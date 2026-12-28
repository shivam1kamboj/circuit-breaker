"""Step 3: turn send and sighting timestamps into delay statistics."""

from __future__ import annotations

import numpy as np


def delays(sent: dict[str, float], seen: dict[str, float]) -> np.ndarray:
    """Delay (s) for every request id that was both sent and seen."""
    return np.array([seen[r] - t for r, t in sent.items() if r in seen])


def summary(d: np.ndarray, n_sent: int) -> dict[str, float]:
    """p50, p95, max and the fraction of calls that were seen at all."""
    return {
        "n_sent": n_sent,
        "n_seen": len(d),
        "p50": float(np.percentile(d, 50)),
        "p95": float(np.percentile(d, 95)),
        "max": float(d.max()),
    }

"""Step 3 figure: measured AWS detection and enforcement delays, on the Step 2 phase diagram.

Run after `python aws/step3_detection.py measure same`, `... measure unique`
and `python aws/step3_enforcement.py measure 5`:
    python scripts/step3_figure.py
Writes figures/step3_real_clock.png.
"""

import json
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

from cbpoc.clock import delays
from cbpoc.evidence import P1, first_crossing, p_contained, scores, sessions

ROOT = Path(__file__).resolve().parents[1]
TIMEOUT = 900.0  # enforcement trials give up here


def load(mode):
    sent = json.loads((ROOT / f"data/step3_{mode}_sent.json").read_text())
    raw = json.loads((ROOT / f"data/step3_{mode}_seen.json").read_text())
    return delays(sent, {r["rid"]: r["t_lambda"] for r in raw}), len(sent)


d, n = load("unique")  # each call writes its own parameter: all delivered
d_same, n_same = load("same")  # every call writes the same parameter: most dropped
p50, p95 = np.percentile(d, [50, 95])

enf = json.loads((ROOT / "data/step3_enforce_v3.json").read_text())  # fresh role per trial


def first_refusal(r):
    return next(t for t, ok in r["block_polls"] if not ok)


def last_true(polls, want):
    return max((t for t, ok in polls if ok == want), default=0.0)


first = np.array([first_refusal(r) for r in enf])
full = np.array([max(first_refusal(r), last_true(r["block_polls"], True)) if r["blocked"] else np.nan
                 for r in enf])
undo = np.array([last_true(r["undo_polls"], False) if r["restored"] else np.nan for r in enf])
censored = np.isnan(full)

rng = np.random.default_rng(0)
H, N_OBJ = np.log(1000), 50
tau = first_crossing(scores(sessions(P1, 20_000, 400, rng)), H)
t90 = np.percentile(tau, 90)
v = np.logspace(-1, 2, 120)
D = np.logspace(0, 3, 120)
P = p_contained(tau, *np.meshgrid(v, D), N_OBJ)

# Total delay = detection + enforcement, as medians.
tot_first = p50 + np.median(first)
full_filled = np.where(censored, TIMEOUT, full)  # censored trials count as >= TIMEOUT
tot_full = p50 + np.median(full_filled)  # a lower bound when most trials are censored

fig, (a, c, b) = plt.subplots(1, 3, figsize=(16, 4.6),
                              gridspec_kw={"width_ratios": [1, 1, 1.15]})

bins = np.linspace(0, max(d.max(), d_same.max()) + 1, 21)
a.hist(d, bins=bins, color="C0", label=f"unique names: {len(d)}/{n} seen")
a.hist(d_same, bins=bins, color="C1", alpha=0.7, label=f"same name: {len(d_same)}/{n_same} seen")
a.axvline(p50, c="k", ls="-", label=f"p50 {p50:.1f} s")
a.axvline(p95, c="k", ls="--", label=f"p95 {p95:.1f} s")
a.set(xlabel="detection delay (s): API call → our Lambda", ylabel="calls",
      title="Detection: CloudTrail → EventBridge")
a.legend(fontsize=8)

idx = np.arange(1, len(enf) + 1)
c.scatter(idx, first, c="C2", s=22, label="first refusal", zorder=3)
c.scatter(idx[~censored], full[~censored], c="C3", s=22, label="last call let through", zorder=3)
c.scatter(idx, undo, c="C4", marker="x", s=30, label="undo: last refused call", zorder=3)
c.scatter(idx[censored], np.full(censored.sum(), TIMEOUT), marker="^", c="C3", s=40,
          label=f"still leaking at {TIMEOUT:.0f} s", zorder=3)
for i, f_, g in zip(idx, first, full_filled):
    c.plot([i, i], [f_, g], c="C3", alpha=0.35, lw=2)
c.axhline(TIMEOUT, c="grey", ls=":", lw=1)
c.set_xticks(idx[::max(1, len(idx) // 10)])
c.set(xlabel="trial", ylabel="seconds after deny applied", ylim=(0, TIMEOUT * 1.12),
      title=f"Enforcement: session deny, fresh role, {len(enf)} trials")
c.legend(fontsize=8, loc="upper right", ncol=2)

im = b.pcolormesh(v, D, P, cmap="viridis", vmin=0, vmax=1, shading="auto")
b.axhline(p50, c="w", ls=":", lw=1.3)
b.axhline(tot_first, c="w", ls="-", lw=1.5)
b.axhline(tot_full, c="w", ls="--", lw=1.5)
b.text(0.12, p50 * 0.72, f"detection only {p50:.0f} s", c="w", fontsize=8)
b.text(0.12, tot_first * 1.1, f"+ first refusal {tot_first:.0f} s", c="w", fontsize=8)
b.text(0.12, tot_full * 1.1, f"+ full block {'≥ ' if censored.any() else ''}{tot_full:.0f} s", c="w", fontsize=8)
b.set(xscale="log", yscale="log", xlabel="attacker speed v (API calls / second)",
      ylabel="total delay D (s)", title="Measured AWS delays on the Step 2 phase diagram")
fig.colorbar(im, ax=b, label="P(contained before objective)")
fig.tight_layout()
fig.savefig(ROOT / "figures/step3_real_clock.png", dpi=150)

print(f"detection p50 {p50:.1f} s, p95 {p95:.1f} s")
print(f"first refusal p50 {np.median(first):.1f} s, p95 {np.percentile(first, 95):.1f} s")
print(f"undo complete p50 {np.nanmedian(undo):.1f} s")
print(f"fully blocked {np.sum(~censored)}/{len(enf)}; still leaking at {TIMEOUT:.0f} s: {censored.sum()}")
print(f"total (median) with first refusal {tot_first:.1f} s -> 90% containment up to "
      f"{(N_OBJ - t90) / tot_first:.2f} calls/s")
print(f"total (median) with full block {tot_full:.1f} s -> 90% containment only up to "
      f"{(N_OBJ - t90) / tot_full:.2f} calls/s")

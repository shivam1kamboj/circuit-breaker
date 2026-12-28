"""Step 2 figure: false containment vs threshold, and the race phase diagram.

Run: python scripts/step2_figure.py
Writes figures/step2_evidence_race.png and figures/step2_numbers.txt.
"""

from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

from cbpoc.evidence import (
    P0, P1, false_containment_rate, first_crossing, kl, p_contained, scores, sessions,
)

ROOT = Path(__file__).resolve().parents[1]
rng = np.random.default_rng(0)
lines = []

# Left: benign false-containment rate vs threshold h.
hs = np.arange(1, 8.5, 0.5)
fc = [false_containment_rate(h, 50_000, 400, rng) for h in hs]

# Right: race. Threshold h = ln(1000): at most 1 in 1000 benign sessions contained.
H, N_OBJ = np.log(1000), 50
tau = first_crossing(scores(sessions(P1, 20_000, 400, rng)), H)
v = np.logspace(-1, 2, 120)  # attacker calls per second
D = np.logspace(0, 3, 120)  # detection + enforcement delay, seconds
VV, DD = np.meshgrid(v, D)
P = p_contained(tau, VV, DD, N_OBJ)

fig, (a, b) = plt.subplots(1, 2, figsize=(11.5, 4.4))
a.semilogy(hs, np.exp(-hs), "-", c="k", label="bound $e^{-h}$")
a.semilogy(hs, np.maximum(fc, 1e-5), "o", c="C0", label="measured, benign sessions")
a.set(xlabel="containment threshold h", ylabel="P(benign session contained)",
      title="False containment stays under $e^{-h}$")
a.legend()

im = b.pcolormesh(v, D, P, cmap="viridis", vmin=0, vmax=1, shading="auto")
cs = b.contour(v, D, P, levels=[0.5, 0.9], colors="w", linewidths=1)
b.clabel(cs, fmt={0.5: "50%", 0.9: "90%"}, fontsize=8)
b.set(xscale="log", yscale="log", xlabel="attacker speed v (API calls / second)",
      ylabel="detection + enforcement delay D (s)",
      title=f"P(contained before objective), objective = {N_OBJ} calls")
fig.colorbar(im, ax=b)
fig.tight_layout()
fig.savefig(ROOT / "figures/step2_evidence_race.png", dpi=150)

lines.append(f"evidence per attacker call D(p1||p0) = {kl(P1, P0):.3f} nats")
lines.append("h    measured_false_containment   bound_e^-h")
lines += [f"{h:4.1f}  {f:.5f}                      {np.exp(-h):.5f}" for h, f in zip(hs, fc)]
lines.append(f"\nrace: h = ln(1000) = {H:.2f}, objective = {N_OBJ} calls")
lines.append(f"detection time tau (calls): mean {tau.mean():.1f}, p50 {np.median(tau):.0f}, "
             f"p95 {np.percentile(tau, 95):.0f}")
lines.append("max delay D (s) for 90% containment, by attacker speed:")
t90 = np.percentile(tau, 90)
for speed in [0.1, 1, 10]:
    lines.append(f"  v = {speed:5.1f} calls/s -> D < {(N_OBJ - t90) / speed:7.1f} s")
(ROOT / "figures/step2_numbers.txt").write_text("\n".join(lines) + "\n")
print("\n".join(lines))

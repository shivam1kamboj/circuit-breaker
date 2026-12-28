"""Experiment A figure: graduated containment (h_soft < h_hard) + empirical AWS leak curve.

Run: python scripts/expA_graduated_figure.py
Writes figures/expA_graduated_race.png and figures/expA_numbers.txt.
"""

from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

from cbpoc.evidence import P1, first_crossing, p_contained, scores, sessions
from cbpoc.graduated import (
    DEFAULT_BINS,
    benign_friction_rates,
    effective_leak_time,
    load_empirical_allow_curve,
    max_speed_for_target,
)

ROOT = Path(__file__).resolve().parents[1]
ENFORCE_PATH = ROOT / "data/step3_enforce_v3.json"

rng = np.random.default_rng(0)
edges, p_allow, counts = load_empirical_allow_curve(ENFORCE_PATH, DEFAULT_BINS)
d_eff = effective_leak_time(edges, p_allow)

H_SOFT = np.log(50)       # <= 2% benign soft-friction cap
H_HARD = np.log(1000)     # <= 0.1% benign hard-containment cap
H_HARD_STRICT = np.log(1e5)  # <= 0.001% benign hard-containment cap (100x fewer outages)
D_DETECT = 8.1            # measured p50 AWS write detection (Step 3)
N_OBJ = 50

# Sample attacker crossing times once for paired comparison across configs
S_att = scores(sessions(P1, 4000, 400, rng))
tau_soft = first_crossing(S_att, H_SOFT)
tau_hard = first_crossing(S_att, H_HARD)
tau_hard_strict = first_crossing(S_att, H_HARD_STRICT)

v_grid = np.geomspace(0.02, 50.0, 30)

configs = [
    ("IAM hard-only (empirical leak curve)", tau_soft, tau_hard, dict(d_detect=D_DETECT, d_soft=0.05, alpha=1.0)),
    ("Graduated: inline throttle alpha=0.2 (h_soft=ln50)", tau_soft, tau_hard, dict(d_detect=D_DETECT, d_soft=0.05, alpha=0.2)),
    ("Graduated: inline throttle alpha=0.1 (h_soft=ln50)", tau_soft, tau_hard, dict(d_detect=D_DETECT, d_soft=0.05, alpha=0.1)),
    ("Graduated: inline throttle alpha=0.05 (h_soft=ln50)", tau_soft, tau_hard, dict(d_detect=D_DETECT, d_soft=0.05, alpha=0.05)),
    ("Graduated: async EventBridge throttle alpha=0.1", tau_soft, tau_hard, dict(d_detect=D_DETECT, d_soft=D_DETECT, alpha=0.1)),
    ("Graduated + strict hard (h_hard=ln1e5, alpha=0.05)", tau_soft, tau_hard_strict, dict(d_detect=D_DETECT, d_soft=0.05, alpha=0.05)),
]

results = []
for name, ts, th, kw in configs:
    vmax, vg, probs = max_speed_for_target(ts, th, edges, p_allow, rng, target=0.90, v_grid=v_grid, n_obj=N_OBJ, **kw)
    results.append((name, vmax, vg, probs))

# Reference step-function baseline from Step 3 report: D = 8.1 + 414.8 = 422.9 s
p_step_full = p_contained(tau_hard, v_grid, D_DETECT + 414.8, N_OBJ)
vmax_step_full = float(v_grid[p_step_full >= 0.90].max()) if (p_step_full >= 0.90).any() else 0.0

# Benign UX rates (50,000 sessions of 400 calls)
soft_r, hard_r = benign_friction_rates(H_SOFT, H_HARD, 50_000, 400, rng)
_, hard_strict_r = benign_friction_rates(H_SOFT, H_HARD_STRICT, 50_000, 400, rng)

# ---------------------------------------------------------------- figure
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.5, 4.8))

# Left panel: empirical AWS IAM allow-probability curve p_allow(t)
t_plot = np.repeat(edges, 2)[1:-1]
p_plot = np.repeat(p_allow, 2)
ax1.step(edges[:-1], p_allow, where="post", lw=2, color="C3", label=f"Empirical p_allow(t) (5 trials)\nIntegral D_eff = {d_eff:.1f} s")
ax1.fill_between(edges[:-1], p_allow, step="post", alpha=0.18, color="C3")
ax1.axvline(7.8, ls="--", color="C7", lw=1, label="First refusal p50 (7.8 s)")
ax1.axvline(414.8, ls=":", color="C7", lw=1, label="Full block p50 (415 s)")
ax1.set(xlabel="Seconds after IAM deny API call", ylabel="P(call allowed)",
        title="Empirical AWS IAM Leak Curve (step3_enforce_v3.json)", ylim=(-0.02, 1.05), xlim=(0, 460))
ax1.grid(alpha=0.3)
ax1.legend(fontsize=8)

# Right panel: Containment probability vs attacker speed v
ax2.semilogx(v_grid, p_step_full, ":", color="C7", lw=1.8, label=f"Step-model D=423s (v_90={vmax_step_full:.2f}/s)")
styles = [("-", "C3"), ("--", "C0"), ("-", "C2"), ("-", "C4"), ("-.", "C1"), ("--", "C5")]
for (name, vmax, vg, probs), (ls, c) in zip(results, styles):
    short = name.split(" (")[0]
    ax2.semilogx(vg, probs, ls=ls, color=c, lw=1.8, label=f"{short} (v_90={vmax:.2f}/s)")
ax2.axhline(0.90, ls="--", color="black", lw=0.9, alpha=0.6)
ax2.set(xlabel="Attacker speed v (calls/second)", ylabel="P(contained before 50 calls)",
        title="Graduated Containment Race (n_obj=50, D_detect=8.1 s)", ylim=(-0.02, 1.03))
ax2.grid(alpha=0.3, which="both")
ax2.legend(fontsize=7.2, loc="lower left")

fig.tight_layout()
(ROOT / "figures").mkdir(exist_ok=True)
fig.savefig(ROOT / "figures/expA_graduated_race.png", dpi=150)

# ---------------------------------------------------------------- numbers
L = [
    "Experiment A: Graduated containment + empirical AWS IAM leak curve",
    f"Source data: data/step3_enforce_v3.json (5 trials, {int(counts.sum())} polls in [0, 480) s)",
    f"Effective enforcement leak integral D_eff = integral p_allow(t) dt = {d_eff:.2f} s",
    "  (vs. first-refusal 7.8 s and full-block 414.8 s)",
    "",
    "Empirical p_allow(t) bins:",
]
for i in range(len(p_allow)):
    L.append(f"  [{edges[i]:5.1f}, {edges[i+1]:5.1f}) s: p_allow = {p_allow[i]:.4f} (n={counts[i]})")
L.extend([
    "",
    f"Max attacker speed v (calls/s) for >=90% containment before n_obj={N_OBJ} (D_detect={D_DETECT} s):",
    f"  Step-function baseline (D = 422.9 s):                     {vmax_step_full:.3f} calls/s",
])
for name, vmax, _, _ in results:
    L.append(f"  {name:55s} {vmax:.3f} calls/s")
L.extend([
    "",
    "Benign UX rates (P0, 50,000 sessions x 400 calls):",
    f"  Soft-friction rate at h_soft = ln(50)  ({H_SOFT:.2f}): cap <= {np.exp(-H_SOFT):.4f}, measured {soft_r:.5f}",
    f"  Hard-outage   rate at h_hard = ln(1e3) ({H_HARD:.2f}): cap <= {np.exp(-H_HARD):.4f}, measured {hard_r:.5f}",
    f"  Hard-outage   rate at h_hard = ln(1e5) ({H_HARD_STRICT:.2f}): cap <= {np.exp(-H_HARD_STRICT):.6f}, measured {hard_strict_r:.6f}",
])
(ROOT / "figures/expA_numbers.txt").write_text("\n".join(L) + "\n")
print("\n".join(L))

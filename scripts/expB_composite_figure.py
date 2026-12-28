"""Experiment B figure: composite-null e-process + novelty-filtered padding defense.

Run: python scripts/expB_composite_figure.py
Writes figures/expB_composite_eprocess.png and figures/expB_numbers.txt.
"""

from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

from cbpoc.composite import (
    P0_FAMILY,
    composite_decoy_split_crossing,
    composite_pointwise_scores,
    composite_trajectory_scores,
    false_containment_by_profile,
    masked_composite_decoy_split_crossing,
    novelty_filtered_padded_calls,
)
from cbpoc.evidence import P1, P1_NO_DECOY, first_crossing, p_detect_padded, padded_attacker_calls

ROOT = Path(__file__).resolve().parents[1]
rng = np.random.default_rng(0)

H = np.log(1000)
N_ATTACK = 50
RS = [0, 1, 2, 3, 4]
N_DET = 10_000
N_FC = 20_000

# 1. False containment across all 5 benign profiles
modes = ["plain", "pointwise", "trajectory", "composite_split"]
fc = {m: false_containment_by_profile(H, N_FC, 400, rng, mode=m) for m in modes}

# 2. Padded attacker detection (r = 0..4)
det = {
    "plain (default)": [],
    "decoy-separate (fixed P0)": [],
    "composite pointwise": [],
    "composite trajectory": [],
    "composite decoy-split": [],
    "composite split + novelty filter (1 pad target)": [],
    "composite split + novelty filter (5 pad targets)": [],
}

for r in RS:
    det["plain (default)"].append(p_detect_padded(H, r, N_DET, rng, "plain", N_ATTACK))
    det["decoy-separate (fixed P0)"].append(p_detect_padded(H, r, N_DET, rng, "split", N_ATTACK))

    calls = padded_attacker_calls(N_DET, N_ATTACK, r, rng, p=P1)
    cutoff = (N_ATTACK - 1) * (r + 1)
    det["composite pointwise"].append(
        float(np.mean(first_crossing(composite_pointwise_scores(calls), H) <= cutoff))
    )
    det["composite trajectory"].append(
        float(np.mean(first_crossing(composite_trajectory_scores(calls), H) <= cutoff))
    )
    det["composite decoy-split"].append(
        float(np.mean(composite_decoy_split_crossing(calls, H) <= cutoff))
    )

    c1, m1 = novelty_filtered_padded_calls(N_DET, N_ATTACK, r, rng, p=P1, n_pad_resources=1)
    det["composite split + novelty filter (1 pad target)"].append(
        float(np.mean(masked_composite_decoy_split_crossing(c1, m1, H) <= cutoff))
    )

    c5, m5 = novelty_filtered_padded_calls(N_DET, N_ATTACK, r, rng, p=P1, n_pad_resources=5)
    det["composite split + novelty filter (5 pad targets)"].append(
        float(np.mean(masked_composite_decoy_split_crossing(c5, m5, H) <= cutoff))
    )

# Also check no-decoy attacker with novelty filter at r=1
c_nd, m_nd = novelty_filtered_padded_calls(N_DET, N_ATTACK, 1, rng, p=P1_NO_DECOY, n_pad_resources=1)
det_nd_novel = float(np.mean(masked_composite_decoy_split_crossing(c_nd, m_nd, H) <= (N_ATTACK - 1) * 2))

# ---------------------------------------------------------------- figure
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 4.8))

# Left panel: False containment across the 5 benign profiles
profiles = list(P0_FAMILY.keys())
x = np.arange(len(profiles))
w = 0.25
ax1.bar(x - w, [fc["plain"][p] for p in profiles], width=w, color="C3", label="Plain LLR (fixed P0)")
ax1.bar(x, [fc["trajectory"][p] for p in profiles], width=w, color="C0", label="Composite trajectory e-process")
ax1.bar(x + w, [fc["composite_split"][p] for p in profiles], width=w, color="C2", label="Composite decoy-split")
ax1.axhline(np.exp(-H), ls="--", color="black", lw=1, label=f"Ville cap e^-h = {np.exp(-H):.4f}")
ax1.set_yscale("symlog", linthresh=1e-4)
ax1.set_xticks(x)
ax1.set_xticklabels([p.replace("_", "\n") for p in profiles], fontsize=8)
ax1.set(ylabel="Benign false-containment rate (symlog)",
        title="False Containment Across 5 Benign Role Profiles (h = ln 1000)")
ax1.grid(alpha=0.3, axis="y")
ax1.legend(fontsize=7.5)

# Right panel: Detection vs padding r
plot_specs = [
    ("plain (default)", "o--", "C7"),
    ("decoy-separate (fixed P0)", "s--", "C1"),
    ("composite pointwise", "^:", "C4"),
    ("composite decoy-split", "o-", "C0"),
    ("composite split + novelty filter (5 pad targets)", "s-", "C2"),
    ("composite split + novelty filter (1 pad target)", "D-", "C3"),
]
for label, fmt, c in plot_specs:
    ax2.plot(RS, det[label], fmt, color=c, lw=1.8, ms=5, label=label)
ax2.set(xlabel="Harmless 'read' calls added after each attack call, r",
        ylabel="P(contained before 50th attack call)",
        ylim=(-0.03, 1.05), xticks=RS,
        title="Padding Resistance with Composite Null + Novelty Filter")
ax2.grid(alpha=0.3)
ax2.legend(fontsize=7.2, loc="lower left")

fig.tight_layout()
(ROOT / "figures").mkdir(exist_ok=True)
fig.savefig(ROOT / "figures/expB_composite_eprocess.png", dpi=150)

# ---------------------------------------------------------------- numbers
L = [
    f"Experiment B: Composite-null e-process + novelty-filtered padding defense (h = ln 1000 = {H:.3f})",
    f"Ville cap e^-h = {np.exp(-H):.5f}",
    "",
    f"1. Benign false-containment rate across 5 role profiles ({N_FC} sessions x 400 calls):",
    "  profile                   plain      pointwise  trajectory  composite_split",
]
for prof in profiles:
    L.append(
        f"  {prof:24s}  {fc['plain'][prof]:.5f}    {fc['pointwise'][prof]:.5f}    "
        f"{fc['trajectory'][prof]:.5f}     {fc['composite_split'][prof]:.5f}"
    )
L.extend([
    "",
    f"2. Padded attacker detection P(contained before 50th attack call), {N_DET} sessions/cell:",
    "  method                                             r=0     r=1     r=2     r=3     r=4",
])
for name, vals in det.items():
    L.append(f"  {name:49s} " + "  ".join(f"{v:.4f}" for v in vals))
L.append("")
L.append(f"3. No-decoy attacker + r=1 padding, composite split + novelty filter (1 pad target): {det_nd_novel:.4f}")
(ROOT / "figures/expB_numbers.txt").write_text("\n".join(L) + "\n")
print("\n".join(L))

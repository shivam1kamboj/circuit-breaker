"""Experiment D figure: S3 bucket-policy deny vs the Step 3 IAM inline deny.

Run after `python aws/expD_resource_enforce.py measure 5`:
    python scripts/expD_figure.py            # -> figures/expD_killswitch_tail.png
    python scripts/expD_figure.py --with-e   # adds Exp. E -> figures/expE_combined.png
    python scripts/expD_figure.py --with-f   # adds Exp. E and F -> figures/expF_control.png
"""

import json
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
DETECT_P95 = 13.4
GATE = 60.0 - DETECT_P95  # p95 full block needed for Go

runs = {"IAM inline deny, on SSM (Step 3 v3)": json.loads((ROOT / "data/step3_enforce_v3.json").read_text()),
        "S3 bucket-policy deny (Exp. D)": json.loads((ROOT / "data/expD_resource_enforce.json").read_text())}
import sys
OUT = "figures/expD_killswitch_tail.png"
if "--with-e" in sys.argv:  # Exp. E: add the IAM + bucket-policy series, separate figure
    runs["IAM + bucket policy (Exp. E)"] = json.loads((ROOT / "data/expE_combined_enforce.json").read_text())
    OUT = "figures/expE_combined.png"
if "--with-f" in sys.argv:  # Exp. F: IAM deny alone on S3 (control); all four series
    runs["IAM + bucket policy (Exp. E)"] = json.loads((ROOT / "data/expE_combined_enforce.json").read_text())
    runs["IAM inline deny, on S3 (Exp. F)"] = json.loads((ROOT / "data/expF_iam_on_s3.json").read_text())
    OUT = "figures/expF_control.png"
colors = {k: c for k, c in zip(runs, ["C0", "C3", "C2", "C1"])}


def numbers(r):
    b, u = r["block_polls"], r["undo_polls"]
    first = next(t for t, ok in b if not ok)
    full = max(first, max((t for t, ok in b if ok), default=0.0)) if r["blocked"] else np.nan
    undo = max((t for t, ok in u if not ok), default=0.0) if r["restored"] else np.nan
    return first, full, undo


fig, (a, c) = plt.subplots(1, 2, figsize=(13, 4.6))

# Left: cumulative leak integral  int_0^t p_allow dt  (seconds of open door), per trial.
# Its final value is D_eff: an attacker at v calls/s gets about v * D_eff calls through.
deff = {}
for k, data in runs.items():
    deff[k] = []
    for j, r in enumerate(data):
        t = np.array([0.0] + [p[0] for p in r["block_polls"]])
        ok = np.array([p[1] for p in r["block_polls"]], float)
        cum = np.concatenate([[0.0], np.cumsum(ok * np.diff(t))])
        deff[k].append(cum[-1])
        a.plot(t, cum, c=colors[k], alpha=0.7, lw=1.3, label=k if j == 0 else None)
a.axvline(GATE, c="k", ls="--", lw=1, label=f"Go needs full block ≤ {GATE:.1f} s")
a.set(xlabel="seconds after deny applied", ylabel="cumulative open time  ∫ p_allow dt  (s)",
      xlim=(0, 500), title="Leak after the kill switch, one line per trial")
a.legend(fontsize=8, loc="lower right")

# Right: per-trial first refusal, full block, undo complete.
labels = ["first refusal", "full block", "undo complete"]
w = 0.6 / len(runs)
for m, (k, data) in enumerate(runs.items()):
    vals = np.array([numbers(r) for r in data])
    for q in range(3):
        x = q + (m - (len(runs) - 1) / 2) * w + np.linspace(-0.05, 0.05, len(vals))
        c.scatter(x, vals[:, q], c=colors[k], s=26, label=k if q == 0 else None, zorder=3)
c.axhline(GATE, c="k", ls="--", lw=1, label=f"Go: p95 full block ≤ {GATE:.1f} s")
c.set_xticks(range(3), labels)
c.set(yscale="log", ylabel="seconds", title="Per-trial times (5 trials each)")
c.legend(fontsize=8, loc="upper left")
fig.tight_layout()
fig.savefig(ROOT / OUT, dpi=150)
print(f"wrote {OUT}")
for k, v in deff.items():
    print(f"D_eff per trial ({k}): " + ", ".join(f"{x:.1f}" for x in v) + f"  mean {np.mean(v):.1f} s")

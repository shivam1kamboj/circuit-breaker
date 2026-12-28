"""Experiment G figure: the same IAM inline session deny, timed on four services.

    python scripts/expG_figure.py   -> figures/expG_service_clock.png
"""

import json
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
GATE = 60.0 - 13.4  # p95 full block needed for Go
load = lambda p: json.loads((ROOT / p).read_text())
runs = {"SSM GetParameter (Step 3 v3)": load("data/step3_enforce_v3.json"),
        "S3 GetObject (Exp. F)": load("data/expF_iam_on_s3.json"),
        "Secrets Manager GetSecretValue (Exp. G)": load("data/expG_secrets.json"),
        "DynamoDB GetItem (Exp. G)": load("data/expG_dynamodb.json")}
colors = dict(zip(runs, ["C0", "C1", "C2", "C4"]))


def numbers(r):
    b, u = r["block_polls"], r["undo_polls"]
    first = next(t for t, ok in b if not ok)
    full = max(first, max((t for t, ok in b if ok), default=0.0))
    undo = max((t for t, ok in u if not ok), default=0.0)
    return first, full, undo


fig, (a, c) = plt.subplots(1, 2, figsize=(13, 4.8))
for k, data in runs.items():
    for j, r in enumerate(data):
        t = np.array([0.0] + [p[0] for p in r["block_polls"]])
        ok = np.array([p[1] for p in r["block_polls"]], float)
        a.plot(t, np.concatenate([[0.0], np.cumsum(ok * np.diff(t))]), c=colors[k], alpha=0.7,
               lw=1.3, label=k if j == 0 else None)
a.axvline(GATE, c="k", ls="--", lw=1, label=f"Go needs full block ≤ {GATE:.1f} s")
a.set(xlabel="seconds after IAM deny applied", ylabel="cumulative open time  ∫ p_allow dt  (s)",
      xlim=(0, 500), title="Same IAM session deny, four services (5 trials each)")
a.legend(fontsize=8, loc="center right")

labels = ["first refusal", "full block", "undo complete"]
w = 0.6 / len(runs)
for m, (k, data) in enumerate(runs.items()):
    vals = np.array([numbers(r) for r in data])
    for q in range(3):
        x = q + (m - (len(runs) - 1) / 2) * w + np.linspace(-0.04, 0.04, len(vals))
        c.scatter(x, vals[:, q], c=colors[k], s=24, label=k if q == 0 else None, zorder=3)
c.axhline(GATE, c="k", ls="--", lw=1)
c.set_xticks(range(3), labels)
c.set(yscale="log", ylim=(3, 1500), ylabel="seconds", title="Per-trial times")
c.legend(fontsize=7.5, loc="upper left", ncol=2)
fig.tight_layout()
fig.savefig(ROOT / "figures/expG_service_clock.png", dpi=150)
print("wrote figures/expG_service_clock.png")

"""Phase 2 figure: the 20 AWS explorer trials, p50 and p95 per service (T-003).

    python scripts/phase2_figure.py
Reads the same files as scripts/phase2_trials.py; writes figures/phase2_p50_p95.png.
Every dot is one trial. p95 = numpy's linear percentile; with n = 20 it lies between the two largest values.
"""

import sys
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from phase2_trials import ROOT, runs  # noqa: E402

BLOCK = [("deny written", "Block written by the detector"),
         ("stolen blocked, S3", "Stolen session blocked, S3"),
         ("stolen blocked, Secrets Manager", "Stolen session blocked,\nSecrets Manager"),
         ("earlier hop blocked, Secrets Manager", "Session it opened earlier blocked,\nSecrets Manager")]
UNDO = [("undo: first allowed (after removal)", "First call works again"),
        ("undo: fully restored (after removal)", "Fully restored")]
DOT, INK, SOFT = "#2a78d6", "#1d1d1f", "#6b6b70"


def panel(ax, rows, data, title, xlabel, xmax):
    for i, (key, _) in enumerate(rows):
        x = np.array([t[key] for t in data])
        assert len(x) >= 20, "no p95 below 20 trials"
        ax.scatter(x, i + np.linspace(-0.13, 0.13, len(x)), s=34, color=DOT, alpha=0.65, edgecolor="white", lw=0.8,
                   zorder=3)
        for q, style in ((50, "-"), (95, (0, (3, 2)))):
            v = np.percentile(x, q)
            ax.plot([v, v], [i - 0.3, i + 0.3], color=INK, lw=2, ls=style, zorder=4)
        p50, p95 = np.percentile(x, [50, 95])
        ax.text(1.02, i, f"{p50:.1f} / {p95:.1f} / {x.max():.1f}", transform=ax.get_yaxis_transform(),
                va="center", color=INK, fontsize=10)
    ax.text(1.02, -0.62, "p50 / p95 / max", transform=ax.get_yaxis_transform(), va="center", color=SOFT, fontsize=9)
    ax.set_yticks(range(len(rows)), [label for _, label in rows], fontsize=10, color=INK)
    ax.set_ylim(len(rows) - 0.5, -0.5)
    ax.set_xlim(0, xmax)
    ax.set_title(title, loc="left", fontsize=11, color=INK, pad=16)
    ax.set_xlabel(xlabel, color=SOFT)
    ax.grid(axis="x", color="#e6e6ea", lw=0.8)
    ax.tick_params(length=0, colors=SOFT)
    ax.tick_params(axis="y", labelcolor=INK)
    for s in ax.spines.values():
        s.set_visible(False)


def main():
    data = [t for _, t in runs()]
    fig, (a, b) = plt.subplots(2, 1, figsize=(10, 6.6), height_ratios=[4, 2.2], layout="constrained")
    panel(a, BLOCK, data, f"Block: one dot per trial, n = {len(data)} (solid line p50, dashed line p95)",
          "seconds after the attacker's first decoy read", 20)
    panel(b, UNDO, data, f"Undo, Secrets Manager: n = {len(data)}", "seconds after the block is removed", 420)
    out = ROOT / "figures" / "phase2_p50_p95.png"
    fig.savefig(out, dpi=160, facecolor="white")
    print(out)


if __name__ == "__main__":
    main()

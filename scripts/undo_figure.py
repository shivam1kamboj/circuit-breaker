"""T-004 figure: share of Secrets Manager calls still refused after the block is removed.

    python scripts/undo_figure.py
Reads the raw checks through evidence/verify.py; writes figures/undo_recovery.png and the copy in evidence/figures/.
"""

import importlib.util
import shutil
from pathlib import Path

import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("evidence_verify", ROOT / "evidence" / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

STEP, END = 20, 480
BLUE, ORANGE, INK, SOFT = "#2a78d6", "#c2571a", "#1d1d1f", "#6b6b70"


def curve(trials):
    """(bin centre, % refused). A trial's checks stop after 60 s without a refusal, so late bins hold fewer trials."""
    out = []
    for lo in range(0, END, STEP):
        if any(lo <= t < lo + STEP for polls in trials for t, _ in polls):
            out.append((lo + STEP / 2, v.refused_share(trials, lo, lo + STEP)))
    return zip(*out)


ours, g = v.undo_polls()
fig, ax = plt.subplots(figsize=(9, 4.6))
ax.plot(*curve(ours), color=BLUE, lw=2.4, marker="o", ms=4, label="The breaker, 20 trials")
ax.plot(*curve(g), color=ORANGE, lw=2, ls=(0, (4, 2)), marker="s", ms=4,
        label="Exp. G, 5 trials (no trust-policy deny, block up for less time)")
ax.axvline(v.TARGET_FULL, color=INK, lw=1.2, ls=":")
ax.text(v.TARGET_FULL + 5, 30, "target: 6.5 min", color=INK, fontsize=10)
ax.set(xlim=(0, END), ylim=(0, 72), xlabel="seconds after the block is removed", ylabel="calls refused, %")
ax.set_title("Undo of the breaker: about 1 call in 4 is refused for 5 minutes, then almost none", loc="left", color=INK, fontsize=12)
ax.grid(axis="y", color="#e6e6ea", lw=0.8)
ax.spines[["top", "right"]].set_visible(False)
ax.tick_params(colors=SOFT)
ax.legend(frameon=False, loc="upper right")
fig.tight_layout()
out = ROOT / "figures" / "undo_recovery.png"
fig.savefig(out, dpi=160)
shutil.copy(out, ROOT / "evidence" / "figures" / out.name)
print(out)

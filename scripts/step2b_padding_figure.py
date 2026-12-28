"""Step 2b figure: padding attack on the evidence score, and two candidate fixes.

Run: python scripts/step2b_padding_figure.py
Writes figures/step2b_padding.png and figures/step2b_padding_numbers.txt.

Attacker draws calls from P1 and adds r harmless "read" calls after each one.
Detection = score reaches h = ln 1000 before the 50th attack call (score checked after
every call, padding included). Variants: plain sum (default), floored at zero (CUSUM),
decoy-separate (two channel scores, each at h + ln 2).
"""

from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

from cbpoc.evidence import (
    CALL_TYPES, LLR, LLR_DECOY_CH, LLR_TYPE_CH, P0, P1, P1_NO_DECOY, VARIANTS, DECOY,
    false_containment_rate_variant, p_detect_padded,
)

ROOT = Path(__file__).resolve().parents[1]
rng = np.random.default_rng(0)
H, N_ATTACK = np.log(1000), 50
RS = range(5)
N_DET = 20_000  # attacker sessions per point
N_FC = 200_000  # benign sessions per false-containment estimate
LABEL = {"plain": "plain sum (default)", "floored": "floored at 0 (CUSUM)",
         "split": "decoy-separate (2 channels, h + ln 2 each)"}

det = {v: [p_detect_padded(H, r, N_DET, rng, v, N_ATTACK) for r in RS] for v in VARIANTS}
det_nd = {v: [p_detect_padded(H, r, N_DET, rng, v, N_ATTACK, p=P1_NO_DECOY) for r in RS]
          for v in VARIANTS}
fc = {v: {n: false_containment_rate_variant(H, N_FC, n, rng, v) for n in (400, 4000)}
      for v in VARIANTS}

fig, ax = plt.subplots(figsize=(6.4, 4.4))
for i, v in enumerate(VARIANTS):
    ax.plot(list(RS), det[v], "o-", c=f"C{i}", label=LABEL[v])
    ax.plot(list(RS), det_nd[v], "x:", c=f"C{i}", alpha=0.7)
ax.plot([], [], "x:", c="grey", label="same, attacker never touches a decoy")
ax.set(xlabel="harmless 'read' calls added after each attack call, r",
       ylabel="P(contained before 50th attack call)", ylim=(-0.03, 1.03), xticks=list(RS),
       title="Padding attack, h = ln 1000")
ax.legend(fontsize=8)
fig.tight_layout()
fig.savefig(ROOT / "figures/step2b_padding.png", dpi=150)

se = lambda p, n: np.sqrt(p * (1 - p) / n)  # noqa: E731
L = []
L.append(f"h = ln 1000 = {H:.3f}; objective = {N_ATTACK} attack calls; padding call = read")
L.append("evidence per call, plain:        "
         + ", ".join(f"{t} {x:+.3f}" for t, x in zip(CALL_TYPES, LLR)))
L.append(f"decoy channel (h + ln2 = {H + np.log(2):.2f}): decoy {LLR_DECOY_CH[DECOY]:+.3f}, "
         f"any other call {LLR_DECOY_CH[0]:+.3f}")
L.append(f"type channel  (h + ln2 = {H + np.log(2):.2f}): "
         + ", ".join(f"{t} {x:+.3f}" for t, x in zip(CALL_TYPES, LLR_TYPE_CH)))
L.append("")
L.append(f"P(contained before 50th attack call), attacker from P1, {N_DET} sessions per cell "
         f"(SE <= {se(0.5, N_DET):.4f})")
L.append("variant    " + "".join(f"  r={r}  " for r in RS))
for v in VARIANTS:
    L.append(f"{v:9s}  " + "".join(f" {p:.4f}" for p in det[v]))
L.append("")
L.append("same, attacker never touches a decoy (P1 without decoy, renormalised)")
for v in VARIANTS:
    L.append(f"{v:9s}  " + "".join(f" {p:.4f}" for p in det_nd[v]))
L.append("")
L.append(f"false containment, benign P0 sessions, {N_FC} sessions each: rate (standard error)")
L.append(f"variant    400 calls             4000 calls          proven cap")
cap = {"plain": f"<= e^-h = {np.exp(-H):.4f}, any length",
       "floored": f"<= n e^-h (union bound): {400*np.exp(-H):.1f} / vacuous",
       "split": f"<= e^-h = {np.exp(-H):.4f}, any length"}
for v in VARIANTS:
    (a, sa), (b, sb) = fc[v][400], fc[v][4000]
    L.append(f"{v:9s}  {a:.5f} ({sa:.5f})   {b:.5f} ({sb:.5f})   {cap[v]}")
L.append("")
pd0 = P0[DECOY]
L.append("reference, not a chosen variant: 'contain on any decoy touch' (plus plain score)")
L.append(f"  benign false containment from decoys alone = 1-(1-{pd0})^n: "
         f"{1-(1-pd0)**400:.4f} at 400 calls, {1-(1-pd0)**4000:.4f} at 4000 calls")
L.append(f"  detection is at least P(any decoy in 49 attack calls) = 1-0.95^49 = "
         f"{1-(1-P1[DECOY])**(N_ATTACK-1):.4f}, for every r")
(ROOT / "figures/step2b_padding_numbers.txt").write_text("\n".join(L) + "\n")
print("\n".join(L))

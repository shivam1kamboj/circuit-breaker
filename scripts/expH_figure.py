"""Experiment H: depth-graded friction. All numbers and figures of the modelling phase.

    .venv/bin/python scripts/expH_figure.py     (about 1 minute)

Writes figures/expH_numbers.txt, expH_phase.png, expH_slowing.png, expH_designs.png.
"""

import re
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np

from cbpoc.evidence import LLR, P0, P1, P1_NO_DECOY, scores, sessions
from cbpoc.friction import (BUDGET, DESIGNS, MAX_DELAY, Friction, NormalCost, attacker_sessions,
                            direct_time_closed_form, direct_time_exact, friction_cost, make_world,
                            normal_sessions, race, score, tune, with_max_delay)
from cbpoc.world import layered_graph

ROOT = Path(__file__).resolve().parents[1]
FIG = ROOT / "figures"
H, H_STRICT = np.log(1000), np.log(1e5)
C = 10                                  # enumeration calls per node
N_TUNE, N_EVAL = 4000, 10_000           # attacker sessions
N_NORMAL, N_ADMIN = 20_000, 5000        # normal sessions of 400 calls
SPEEDS = (1, 10)
ATTACKERS = ("explorer", "direct")

# Measured inputs: p95 detect + p95 full block, read from the committed clock results.
CLOCK_FILES = {"Secrets Manager": "expG_secrets_numbers.txt", "S3": "expF_numbers.txt",
               "DynamoDB": "expG_dynamodb_numbers.txt", "SSM": "step3_enforcement.txt"}
CLOCK = {k: float(re.search(r"full block = ([\d.]+) s", (FIG / f).read_text()).group(1))
         for k, f in CLOCK_FILES.items()}

L = []


def out(*lines):
    for s in lines or ("",):
        print(s, flush=True)
        L.append(s)


def se(p, n):
    return float(np.sqrt(p * (1 - p) / n))


# ---------------------------------------------------------------- one graph: tune, then evaluate

def run_graph(G, seed, kind="H2", c=C, h=H, p=P1, services=CLOCK, attackers=ATTACKERS,
              admin_calls=400):
    """Tune every design on one sample (direct attacker, v = 10), evaluate on a fresh sample."""
    rng = np.random.default_rng(1000 + seed)
    w = make_world(G, seed=seed)
    D = w.D

    def users():
        s = normal_sessions(w, N_NORMAL, 400, rng)
        return s, score(s, kind)

    def admins():
        s = normal_sessions(w, N_ADMIN, admin_calls, rng, p_admin=1.0)
        return s, score(s, kind)

    all_tune, adm_tune = NormalCost(*users(), D), NormalCost(*admins(), D)
    a = attacker_sessions(w, N_TUNE, "direct", c, rng, p=p)
    Sa = score(a, kind)
    ev_all, ev_adm = users(), admins()
    ev_att = {k: attacker_sessions(w, N_EVAL, k, c, rng, p=p) for k in attackers}
    ev_S = {k: score(s, kind) for k, s in ev_att.items()}

    res = {"world": w, "users": ev_all, "admins": ev_adm, "att": ev_att, "S": ev_S, "designs": {}}
    for budget, groups in (("all", [all_tune]), ("all+admin", [all_tune, adm_tune])):
        for name in ("none", *DESIGNS):
            for svc, t in services.items():
                fr = Friction() if name == "none" else tune(name, groups, a, Sa, D, 10, h, t)
                win = {(k, v): race(ev_att[k], ev_S[k], fr, D, v, h).contained(t)
                       for k in attackers for v in SPEEDS}
                res["designs"][budget, name, svc] = fr, win
    return res


def cost_line(res, fr):
    D = res["world"].D
    tot, big = friction_cost(*res["users"], fr, D)
    atot, _ = friction_cost(*res["admins"], fr, D)
    return (np.percentile(tot, 95), np.percentile(tot, 99), big.max(), np.mean(big > 1.0),
            np.percentile(atot, 95))


def describe(fr):
    return f"d0={fr.delta0:.3g} s, beta={fr.beta:g}, z={fr.z:g}, g_max={fr.g_max:.3g}"


# ================================================================ 1. inputs
out("Experiment H: depth-graded friction (numbers by scripts/expH_figure.py)",
    "Tags: [measured] AWS clock inputs, [proven] see notes/expH_depth_friction.md, [model] simulation.",
    "",
    "1. Inputs [measured]: time to contain = p95 detect + p95 full block")
for k, t in CLOCK.items():
    out(f"   {k:16s} {t:6.1f} s   (figures/{CLOCK_FILES[k]})")
out(f"   Main attacker: c = {C} calls from P1 per new node, then one move. h_hard = ln 1000.",
    f"   Samples: tune {N_TUNE} attackers, evaluate {N_EVAL} fresh ones; {N_NORMAL} normal sessions"
    f" of 400 calls; {N_ADMIN} extra admin sessions.",
    f"   Grid: beta {DESIGNS['flat score'][0]}, z {DESIGNS['depth x score'][1]} (flat: z=0; depth only:"
    f" beta=0).",
    f"   delta0 = largest with normal p95 <= {BUDGET} s; g_max set so no single delay exceeds"
    f" {MAX_DELAY:.0f} s.")

base = run_graph(layered_graph(seed=0), 0)
w, D = base["world"], base["world"].D

# ================================================================ 2. normal users and the tail bound
out("", "2. Normal users: score tail and false containment [model], bound e^-s [proven]",
    "   P(sup S >= s) over 400 calls; P0 = calls from P0 only (100,000 sessions);"
    " H1, H2 = with the walk home (20,000)")
rng = np.random.default_rng(7)
sup = {"P0 only": np.concatenate([scores(sessions(P0, 10_000, 400, rng)).max(axis=1)
                                  for _ in range(10)]),
       "H1": score(base["users"][0], "H1").max(axis=1), "H2": score(base["users"][0], "H2").max(axis=1)}
out("   s      bound e^-s   " + "   ".join(f"{k:>16s}" for k in sup))
for s in (1, 2, 3, 5, H):
    out(f"   {s:4.2f}   {np.exp(-s):.5f}      " + "   ".join(
        f"{np.mean(m >= s):.5f} ({se(np.mean(m >= s), len(m)):.5f})" for m in sup.values()))
moves = (~np.isnan(base["users"][0].move)).sum(axis=1)
out(f"   H1 breaks e^-s: the walk home is all assume_role calls (+1.39 each). Corrected cap"
    f" E[min(1, 4^moves e^-h)] at h = ln 1000: {np.mean(np.minimum(1, 4.0 ** moves / 1000)):.4f}")
out("   Extra cost of suspicion for one normal session: E[sum exp(beta S)] = m/(1-m),"
    " m = sum p0^(1-beta) p1^beta [proven]")
S0 = np.concatenate([scores(sessions(P0, 10_000, 400, rng)) for _ in range(5)])
for b in (0.25, 0.5, 0.75, 0.95):
    m = np.sum(P0 ** (1 - b) * P1 ** b)
    x = np.exp(b * S0).sum(axis=1)
    out(f"   beta={b:4.2f}: formula {m / (1 - m):6.2f} calls, simulated {x.mean():6.2f}"
        f" ({x.std() / np.sqrt(len(x)):.2f}), next to a baseline of 400 calls at g = 1")

# ================================================================ 3. formula against simulation
out("", f"3. Direct attacker, time to jewel: formula against simulation (H1 score, D=3, c={C}, v=10,"
    f" d0=1 ms, 100,000 sessions) [model]",
    "   mean: cap g_max=1000, exact distribution of S. median: no cap, mean score put in the exponent.",
    "   beta  z | mean simulated (SE)  exact formula | median simulated  closed form")
A1 = attacker_sessions(w, 100_000, "direct", C, np.random.default_rng(3))
SA1 = score(A1, "H1")
for b in (0.0, 0.25, 0.5):
    for z in (0, 1, 2, 4):
        capped, free = Friction(1e-3, b, z, 1e3), Friction(1e-3, b, z)
        t = race(A1, SA1, capped, D, 10, H).t_jewel
        med = np.median(race(A1, SA1, free, D, 10, H).t_jewel)
        out(f"   {b:4.2f} {z:2d} | {t.mean():10.3f} ({t.std() / np.sqrt(len(t)):.3f})"
            f"  {direct_time_exact(capped, D, C, 10):10.3f}    | {med:12.3f}"
            f"  {direct_time_closed_form(free, D, C, 10):12.3f}")
out("   Share of the friction delay spent one hop from the jewel, depth only (beta=0), D=3: "
    + ", ".join(f"z={z}: {1 / sum(k ** -float(z) for k in (1, 2, 3)):.2f}" for z in (0, 1, 2, 4)))

# ================================================================ 4. designs at the same budget


def design_table(res, title, n_eval=N_EVAL):
    out("", title,
        "   budget     design         service          contained: explorer v=1  v=10 | direct v=1  v=10"
        "  (SE) | normal p95   p99  largest  admin p95 [s] | parameters")
    for (budget, name, svc), (fr, win) in res["designs"].items():
        if name == "none" and budget != "all":
            continue
        p = [win[k, v].mean() for k in ATTACKERS for v in SPEEDS]
        c95, c99, big, _, a95 = cost_line(res, fr)
        out(f"   {budget:9s}  {name:13s}  {svc:15s}            {p[0]:11.3f} {p[1]:5.3f} | {p[2]:10.3f}"
            f" {p[3]:5.3f}  ({max(se(x, n_eval) for x in p):.3f}) | {c95:9.2f} {c99:6.2f} {big:7.2f}"
            f" {a95:10.2f}     | {describe(fr)}")


def gap(res, budget, svc, k, v, n=N_EVAL):
    """Containment of depth x score minus flat score on the same attackers, with its SE."""
    d = (res["designs"][budget, "depth x score", svc][1][k, v].astype(float)
         - res["designs"][budget, "flat score", svc][1][k, v])
    return d.mean(), d.std() / np.sqrt(n)


design_table(base, "4. Designs at the same normal-user budget, H2 score, graph seed 0 [model]\n"
             "   budget 'all': p95 < 1 s over all normal sessions (2% admins)."
             " 'all+admin': admins' own p95 < 1 s too.")

out("", "   Longer sessions and tails (normal users, budget all+admin, tuned for S3):")
long = normal_sessions(w, 3000, 4000, np.random.default_rng(11))
S_long = score(long)
for name in ("flat score", "depth x score"):
    fr = base["designs"]["all+admin", name, "S3"][0]
    tot = friction_cost(long, S_long, fr, D)[0]
    out(f"   {name:13s} 4,000-call session: p95 {np.percentile(tot, 95):.2f} s, p99"
        f" {np.percentile(tot, 99):.2f} s; 400-call sessions with a single delay over 1 s:"
        f" {cost_line(base, fr)[3]:.5f}")

# ================================================================ 5. verdict
out("", "5. Verdict per service and attacker (v = 10, the harder speed; H2, seed 0) [model]",
    "   contained = depth x score, budget 'all'; gap = depth x score minus flat score (paired SE).",
    "   literal = contained >= 90% and gap over 2 SE at budget 'all'; admin p95 = what that gap costs admins.",
    "   verdict: Pass needs the gap at both budgets, Partial = contained but no gain at 'all+admin'.",
    "   service          attacker   contained (SE)    gap, all            literal  admin p95 [s]"
    "   gap, all+admin      verdict")
for svc in CLOCK:
    for k in ATTACKERS:
        fr, win = base["designs"]["all", "depth x score", svc]
        p = win[k, 10].mean()
        (g1, s1), (g2, s2) = (gap(base, b, svc, k, 10) for b in ("all", "all+admin"))
        literal = p >= 0.9 and g1 > 2 * s1
        verdict = "Fail" if p < 0.9 else "Pass" if literal and g2 > 2 * s2 else "Partial"
        out(f"   {svc:15s}  {k:8s}   {p:.4f} ({se(p, N_EVAL):.4f})   {g1:+.4f} ({s1:.4f})    "
            f"{'yes' if literal else 'no':3s}      {cost_line(base, fr)[4]:8.2f}        "
            f"{g2:+.4f} ({s2:.4f})    {verdict}")

# ================================================================ 6. robustness
out("", "6. Robustness: graph seeds 0 to 4, two shapes, retuned per graph (H2, v = 10) [model]",
    "   smallest to largest containment over the 5 graphs; gap = depth x score minus flat, mean over"
    " graphs (SD over graphs)")
for shape in ((10, 10), (10, 3, 10)):
    runs = [base if (s == 0 and shape == (10, 10)) else run_graph(layered_graph(middle=shape, seed=s), s)
            for s in range(5)]
    for svc in CLOCK:
        for k in ATTACKERS:
            cells = []
            for budget in ("all", "all+admin"):
                f, x = ([r["designs"][budget, n, svc][1][k, 10].mean() for r in runs]
                        for n in ("flat score", "depth x score"))
                g = np.subtract(x, f)
                cells.append(f"flat {min(f):.3f}-{max(f):.3f}, depth x score {min(x):.3f}-{max(x):.3f},"
                             f" gap {g.mean():+.4f} ({g.std(ddof=1):.4f})")
            out(f"   {str(shape):11s} {svc:15s} {k:8s} | all: {cells[0]} | all+admin: {cells[1]}")

out("", "7. One assumption changed at a time (seed 0, direct attacker, v = 10, retuned) [model]",
    "   containment; 'ceiling' = P(score reaches h before the last call), no friction can beat it",
    "   case                              service   ceiling | all: flat  depth only  depth x score |"
    " all+admin: flat  depth only  depth x score")
two = {k: CLOCK[k] for k in ("S3", "SSM")}
cases = [("baseline", {})] + [(f"c = {c} calls per node", dict(c=c)) for c in (1, 2, 3, 5, 7, 20)] + [
    ("attacker never touches a decoy", dict(p=P1_NO_DECOY)), ("h_hard = ln 1e5", dict(h=H_STRICT)),
    ("H1 score (call types only)", dict(kind="H1")),
    ("admins make 20 calls, not 400", dict(admin_calls=20)),
    ("the same, and c = 3", dict(admin_calls=20, c=3))]
for label, kw in cases:
    r = run_graph(layered_graph(seed=0), 0, services=two, attackers=("direct",), **kw)
    top = race(r["att"]["direct"], r["S"]["direct"], Friction(), D, 10, kw.get("h", H)).contained(0).mean()
    for svc in two:
        p = [r["designs"][b, n, svc][1]["direct", 10].mean() for b in ("all", "all+admin") for n in DESIGNS]
        out(f"   {label:32s}  {svc:8s}  {top:.3f}   |    {p[0]:6.3f}  {p[1]:9.3f}  {p[2]:12.3f}  |"
            f"         {p[3]:6.3f}  {p[4]:9.3f}  {p[5]:12.3f}")
for kind in ("H1", "H2"):
    m = sup[kind]
    out(f"   Normal sessions hard-contained by mistake, {kind}: h = ln 1000 {np.mean(m >= H):.5f}"
        f" ({se(np.mean(m >= H), len(m)):.5f}), h = ln 1e5 {np.mean(m >= H_STRICT):.5f}")
(FIG / "expH_numbers.txt").write_text("\n".join(L) + "\n")

# ================================================================ figures
# -- phase diagram: fixed delta0, S3 clock
zs, bs = np.linspace(0, 6, 25), np.linspace(0, 1.5, 25)
att, Sd = base["att"]["direct"], base["S"]["direct"]
cost_all, cost_adm = (NormalCost(*base[k], D) for k in ("users", "admins"))
d0 = 1e-3
P = np.array([[race(att, Sd, with_max_delay(d0, b, z, D), D, 10, H).contained(CLOCK["S3"]).mean()
               for z in zs] for b in bs])
Q = [np.array([[min(d0, MAX_DELAY / D ** z) * c.p95(b, z) for z in zs] for b in bs])
     for c in (cost_all, cost_adm)]
fig, ax = plt.subplots(figsize=(7.5, 5))
im = ax.pcolormesh(zs, bs, P, cmap="viridis", vmin=0, vmax=1, shading="nearest")
fig.colorbar(im, label="P(attacker contained before the jewel)")
for q, color, ls, lab in ((Q[0], "white", "-", "all normal users: p95 = 1 s"),
                          (Q[1], "red", "--", "admins only: p95 = 1 s")):
    ax.contour(zs, bs, q, levels=[1.0], colors=color, linestyles=ls, linewidths=2)
    ax.plot([], [], color=color, ls=ls, lw=2, label=lab + " (allowed: left)")
ax.set(xlabel="z (how strongly friction depends on depth)",
       ylabel="β (how strongly it depends on the score)",
       title=f"Direct attacker, v = 10 calls/s, S3 clock ({CLOCK['S3']:.1f} s), δ0 = 1 ms")
ax.legend(loc="upper right", fontsize=8, facecolor="0.55", labelcolor="white")
fig.tight_layout()
fig.savefig(FIG / "expH_phase.png", dpi=150)

# -- slowing: time to jewel against z
fig, ax = plt.subplots(figsize=(7.5, 5))
zz = np.linspace(0, 8, 60)
for b, color in ((0.0, "C0"), (0.25, "C1"), (0.5, "C3")):
    ax.plot(zz, [direct_time_closed_form(Friction(d0, b, z), D, C, 10) for z in zz], color=color,
            label=f"β = {b:g}: closed form (line), simulated median (dots)")
    ax.plot(range(9), [np.median(race(A1, SA1, Friction(d0, b, z), D, 10, H).t_jewel) for z in range(9)],
            "o", color=color)
for svc, t in CLOCK.items():
    ax.axhline(t, color="0.6", lw=0.8, ls=":")
    ax.annotate(f"{svc} {t:.0f} s", (1.01, t), xycoords=("axes fraction", "data"), fontsize=7,
                va="top" if svc == "DynamoDB" else "bottom" if svc == "SSM" else "center")
ax.set(yscale="log", xlabel="z (depth exponent)", ylabel="direct attacker's time to the jewel (s)",
       title=f"Slowing near the jewel (D = 3, c = {C}, v = 10 calls/s, δ0 = 1 ms, no cap)")
ax.legend(fontsize=8)
fig.tight_layout()
fig.savefig(FIG / "expH_slowing.png", dpi=150)

# -- designs at the same budget
names = ("none", *DESIGNS)
fig, axes = plt.subplots(1, 2, figsize=(12.5, 4.8), sharey=True)
for ax, v in zip(axes, SPEEDS):
    for j, name in enumerate(names):
        x = np.arange(len(CLOCK)) + (j - 1.5) * 0.2
        ax.bar(x, [base["designs"]["all", name, s][1]["direct", v].mean() for s in CLOCK], 0.18,
               color=f"C{j}", label=name)
        ax.plot(x, [base["designs"]["all+admin", name, s][1]["direct", v].mean() for s in CLOCK], "kD",
                ms=5, label="same design, admins also held to p95 < 1 s" if j == 3 else None)
    ax.axhline(0.9, color="k", ls="--", lw=1)
    ax.set_xticks(range(len(CLOCK)), [f"{s}\n{t:.1f} s" for s, t in CLOCK.items()])
    ax.set(title=f"Direct attacker, v = {v} calls/s", ylim=(0, 1.05))
axes[0].set_ylabel("P(contained before the jewel)")
fig.suptitle("Four designs, normal-user p95 < 1 s per 400-call session")
fig.legend(*axes[0].get_legend_handles_labels(), fontsize=9, loc="lower center", ncol=5)
fig.tight_layout(rect=(0, 0.06, 1, 1))
fig.savefig(FIG / "expH_designs.png", dpi=150)
print("wrote figures")

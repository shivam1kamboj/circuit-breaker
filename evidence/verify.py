"""Recompute every headline claim of the Circuit Breaker PoC from the raw data in evidence/data,
and write the one-page evidence summary (evidence/README.md and evidence/index.html).

    python evidence/verify.py          (needs Python 3.10+ and numpy; reads only evidence/data)

This script is written separately from the code that produced the numbers, so it is a second,
independent computation. Each claim is printed with the value we state, the value recomputed here,
and OK or MISMATCH. The exit code is 1 if any claim does not match.

Raw data: copies of the repository's data/ files, with the AWS account number replaced by
000000000000 and the operator's sign-in ID by "operator". Nothing else was changed.
"""

from __future__ import annotations

import html
import json
import math
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
RUN1, RUN2 = "step4_auto_20261215-201847.json", "step4_auto_20261216-130712.json"
# Phase 2: twenty trials whose sessions carry no source identity. Two of them (CUTOFF) tested a
# "sign in again" variant of the deny that we rejected; the other eighteen use the strict deny (default).
PHASE2 = [f"step4_auto_202612{x}.json" for x in
          ("17-142816", "17-155350", "17-162635", "17-165558", "17-172614", "17-193312", "17-202639",
           "17-212040", "17-225630", "17-232808", "17-235731", "18-002645", "18-005512", "18-014633",
           "18-072157", "18-075117", "18-082117", "18-085107", "18-091633", "18-094109")]
MAX_GAP = 5.0  # s; checks run every 1 to 2 s, a longer gap is a stall of the laptop's network
CUTOFF = ("step4_auto_20261217-193312.json", "step4_auto_20261217-202639.json")
DIRECT = "step4_auto_20261217-221814.json"  # goes straight to the jewels, reads no decoy
RENEW_CUTOFF, RENEW_STRICT = "step4_auto_20261217-202639.json", "step4_auto_20261217-212040.json"


def load(name):
    return json.loads((DATA / name).read_text())


def p(x, q):
    return float(np.percentile(np.asarray(x, dtype=float), q))  # numpy's default (linear) percentile


# --- Step 4: the breaker on AWS ---------------------------------------------------------------
def breaker(name):
    """Times after the attacker's first decoy touch, from the raw call log and the checks."""
    a = load(name)
    calls, rows, t0 = a["calls"], a["polls"], a["t0"]
    ref = next(c["t"] for c in calls if c["kind"] == "decoy")
    out = {}
    acted = [r for r in a["detector"] if str(r.get("action", "")).startswith("contained")]
    out["deny"] = min(r["t_action"] for r in acted) - ref
    out["seen"] = min(r["t_lambda"] for r in a["detector"]) - ref
    cols = sorted({k for r in rows for k in r if k != "t"})
    for k in cols:
        series = [(t0 + r["t"] - ref, r[k]) for r in rows if k in r]
        if k.startswith("sib"):  # the legitimate side: count checks and refusals
            out[k + "_checks"] = len(series)
            out[k + "_refused"] = sum(1 for _, ok in series if ok is not True)
        else:  # the attacker side: full block = first refusal after the last allowed check
            last_ok = max((t for t, ok in series if ok is True), default=-math.inf)
            after = [t for t, ok in series if ok is False and t > last_ok]
            out[k + "_block"] = min(after) if after and series[-1][1] is False else None
    data_cols = [k for k in cols if not k.startswith("sib") and not k.endswith("_sts")]
    out["block"] = max(out[k + "_block"] for k in data_cols)
    t_block = ref + out["block"]
    ok_after = [c for c in calls if c["error"] is None and c["t"] > t_block]
    out["reads_after_block"] = sum(1 for c in ok_after if c["api"] != "AssumeRole")
    out["hops_after_block"] = sum(1 for c in ok_after if c["api"] == "AssumeRole")
    out["jewel_secret_reads"] = sum(1 for c in calls if c["error"] is None and c["kind"] == "jewel"
                                    and c["api"] == "GetSecretValue")
    out["jewel_secret_reads_after_block"] = sum(1 for c in ok_after if c["kind"] == "jewel"
                                                and c["api"] == "GetSecretValue")
    out["ok_before_block"] = sum(1 for c in calls if c["error"] is None and ref <= c["t"] <= t_block)
    out["late_reads"] = [(c["t"] - ref, c["api"], c["kind"]) for c in ok_after if c["api"] != "AssumeRole"]
    rel = a.get("release")
    if rel and rel.get("polls"):
        out["undo_first"] = min(t for t, ok in rel["polls"] if ok)
        out["undo_full"] = max((t for t, ok in rel["polls"] if not ok), default=0.0)
    return out


def renewing(name):
    """The attacker that opens a new session from the stolen one every 2 s: of the sessions opened
    after the deny was written, how many could read the jewel, and when the last such read worked."""
    a = load(name)
    ref = next(c["t"] for c in a["calls"] if c["kind"] == "decoy")
    deny = min(r["t_action"] for r in a["detector"] if str(r.get("action", "")).startswith("contained"))
    opened, worked, last = set(), set(), -math.inf
    for r in a["renew"]:
        for born, ok in r["reads"]:
            if a["t0"] + born > deny:
                opened.add(born)
                if ok is True:
                    worked.add(born)
            if ok is True:
                last = max(last, a["t0"] + r["t"] - ref)
    return {"opened": len(opened), "worked": len(worked), "last": last}


def direct(name):
    """The attacker that reads no decoy: did the breaker act, and what did the attacker get?"""
    a = load(name)
    start = a["calls"][0]["t"]
    jewel = [c["t"] - start for c in a["calls"]
             if c["kind"] == "jewel" and c["api"] != "AssumeRole" and c["error"] is None]
    attacker = [ok for r in a["polls"] for k, ok in r.items() if k != "t" and not k.startswith("sib")]
    sibling = [ok for r in a["polls"] for k, ok in r.items() if k.startswith("sib")]
    return {"decoys": sum(c["kind"] == "decoy" for c in a["calls"]),
            "denies": len(a["release"]["removed"]),  # what the undo step found to remove
            "jewel": len(jewel), "first": min(jewel), "last": max(jewel),
            "attacker": len(attacker), "attacker_refused": sum(ok is not True for ok in attacker),
            "watched": a["polls"][-1]["t"],
            "sibling": len(sibling), "sibling_refused": sum(ok is not True for ok in sibling)}


def sts_closed(name):
    """When STS first refused the stolen session, or None if a network stall next to that check
    (or the end of the watch) leaves the time unknown."""
    a = load(name)
    ref = next(c["t"] for c in a["calls"] if c["kind"] == "decoy") - a["t0"]
    rows = a["polls"]
    i = next((i for i, r in enumerate(rows) if r.get("stolen_sts") is False), None)
    if i is None or i + 1 >= len(rows) or any(r.get("stolen_sts") is True for r in rows[i:]):
        return None
    gaps = (rows[i]["t"] - rows[i - 1]["t"], rows[i + 1]["t"] - rows[i]["t"])
    return rows[i]["t"] - ref if max(gaps) <= MAX_GAP else None


def phase2():
    """The twenty Phase 2 trials together: p50, p95 and max. With n = 20 the p95 lies between the
    two largest values, so it is a rough number."""
    rs = {n: breaker(n) for n in PHASE2}
    sib = ("sibling_secretsmanager", "sibling_s3", "sibling_sts", "sibhop_secretsmanager")
    out = {"n": len(rs)}
    for k in ("deny", "stolen_secretsmanager_block", "stolen_s3_block", "hop_secretsmanager_block",
              "undo_first", "undo_full"):
        x = [r[k] for r in rs.values()]
        out[k] = (p(x, 50), p(x, 95), max(x))
    out["undo_fast"] = sum(r["undo_full"] < 100 for r in rs.values())
    out["checks"] = sum(r[k + "_checks"] for r in rs.values() for k in sib)
    out["refused"] = sum(r[k + "_refused"] for r in rs.values() for k in sib)
    sts = [t for t in map(sts_closed, rs) if t is not None]
    out["sts_n"], out["sts_min"], out["sts_max"] = len(sts), min(sts), max(sts)
    strict = [r for n, r in rs.items() if n not in CUTOFF]
    out["strict_block_max"] = max(r["block"] for r in strict)
    late = [x for r in strict for x in r["late_reads"]]
    out["strict_n"] = len(strict)
    out["strict_jewel_after"] = sum(kind == "jewel" for _, _, kind in late)
    out["strict_late"] = len(late)
    out["strict_late_ssm_decoy"] = sum(api == "GetParameter" and kind == "decoy" for _, api, kind in late)
    out["strict_late_last"] = max(t for t, _, _ in late)
    return out


# --- Undo (T-004): the target set on 2026-12-22, and what the recovery looks like -----------------
TARGET_FIRST, TARGET_FULL = 15.0, 390.0  # s after the removal: first call back; full recovery (6.5 min)
PLATEAU, LATE = (60.0, 300.0), 320.0     # s after the removal: during the slow part; after it


def undo_polls():
    """Per undo: [(s after removal, worked)], for the 20 breaker trials and for Exp. G (same service,
    a deny on one role only: no trust-policy deny, no hop denies)."""
    return ([load(n)["release"]["polls"] for n in PHASE2], [t["undo_polls"] for t in load("expG_secrets.json")])


def undo_one(polls):
    first = min(t for t, ok in polls if ok)
    full = max((t for t, ok in polls if not ok), default=0.0)
    good = [t for t, ok in polls if ok]
    return first, full, max(b - a for a, b in zip(good, good[1:]))  # longest wait between two calls that worked


def refused_share(trials, lo, hi=math.inf):
    """Percent of checks refused between lo and hi s after the removal, all trials together."""
    x = [ok for polls in trials for t, ok in polls if lo <= t < hi]
    return 100 * sum(not ok for ok in x) / len(x)


def undo_recovery():
    ours, g = undo_polls()
    rows, rows_g = [undo_one(x) for x in ours], [undo_one(x) for x in g]
    wait = [r[2] for r in rows]
    up = []  # how long the block was in place before it was removed
    for n in PHASE2:
        a = load(n)
        up.append(a["release"]["t"] - min(r["t_action"] for r in a["detector"]
                                          if str(r.get("action", "")).startswith("contained")))
    up_g = [t["block_polls"][-1][0] for t in load("expG_secrets.json")]
    return {"first_ok": sum(r[0] <= TARGET_FIRST for r in rows), "full_ok": sum(r[1] <= TARGET_FULL for r in rows),
            "g_full_ok": sum(r[1] <= TARGET_FULL for r in rows_g), "g_max": max(r[1] for r in rows_g),
            "wait_p95": p(wait, 95), "wait_max": max(wait), "g_wait_max": max(r[2] for r in rows_g),
            "up_min": min(up), "up_max": max(up), "g_up_max": max(up_g),
            "early": refused_share(ours, 60, 180), "mid": refused_share(ours, 180, 300),
            "late": refused_share(ours, LATE),
            "g_early": refused_share(g, 60, 180), "g_mid": refused_share(g, 180, 300)}


# --- Steps 3, D-G: the clock per service --------------------------------------------------------
def detection():
    sent, seen = load("step3_unique_sent.json"), load("step3_unique_seen.json")
    d = [r["t_lambda"] - sent[r["rid"]] for r in seen if r["rid"] in sent]
    return {"n_sent": len(sent), "n_seen": len(d), "p50": p(d, 50), "p95": p(d, 95), "max": max(d)}


def enforcement(name):
    """Full block = max(first refused check, last allowed check) after the deny; per trial."""
    full, undo = [], []
    for tr in load(name):
        bp = tr["block_polls"]
        first = min(t for t, ok in bp if not ok)
        last_ok = max((t for t, ok in bp if ok), default=0.0)
        full.append(max(first, last_ok))
        up = tr.get("undo_polls") or []
        undo.append(max((t for t, ok in up if not ok), default=0.0))
    return {"trials": len(full), "full_p95": p(full, 95), "undo_p50": p(undo, 50)}


# --- the claims -------------------------------------------------------------------------------
def claims():
    r1, r2, det = breaker(RUN1), breaker(RUN2), detection()
    clk = {"Secrets Manager": enforcement("expG_secrets.json"), "S3": enforcement("expF_iam_on_s3.json"),
           "DynamoDB": enforcement("expG_dynamodb.json"), "SSM": enforcement("step3_enforce_v3.json")}
    AWS, ARITH = "measured on AWS", "arithmetic"
    S1, S2 = f"data/{RUN1}", f"data/{RUN2}"
    c = []

    def add(group, text, stated, got, tol, kind, src):
        c.append(dict(group=group, text=text, stated=stated, got=got, tol=tol, kind=kind, src=src))

    g = "A. The breaker on AWS (Step 4): run 2, with the role-hop fix, one trial"
    add(g, "Detector wrote the block by itself (no human), s after the decoy read", 8.6, r2["deny"], 0.05, AWS, S2)
    add(g, "Stolen session fully blocked (Secrets Manager and S3), s", 16.1, r2["block"], 0.05, AWS, S2)
    add(g, "Session the attacker opened by switching roles, fully blocked, s", 16.1,
        r2["hop_secretsmanager_block"], 0.05, AWS, S2)
    for k, label in (("sibling_secretsmanager", "Secrets Manager"), ("sibling_s3", "S3"),
                     ("sibling_sts", "opening sessions (STS)"),
                     ("sibhop_secretsmanager", "its own role switch, Secrets Manager")):
        add(g, f"Colleague's session on the same role, {label}: checks", 217, r2[k + "_checks"], 0, AWS, S2)
        add(g, f"Colleague's session on the same role, {label}: refused", 0, r2[k + "_refused"], 0, AWS, S2)
    add(g, "Attacker reads that worked after the block", 0, r2["reads_after_block"], 0, AWS, S2)
    add(g, "Jewel-secret reads that worked (all before the block)", 2, r2["jewel_secret_reads"], 0, AWS, S2)
    add(g, "Jewel-secret reads that worked after the block", 0, r2["jewel_secret_reads_after_block"], 0, AWS, S2)
    add(g, "Attacker calls that worked between the decoy read and the block", 10, r2["ok_before_block"], 0, AWS, S2)
    add(g, "STS kept letting the stolen session open new sessions until, s", 290.3,
        r2["stolen_sts_block"], 0.05, AWS, S2)
    add(g, "Role switches that still worked after the block (each new session refused)", 10,
        r2["hops_after_block"], 0, AWS, S2)
    add(g, "Undo: first allowed call after the block is removed, s", 11.7, r2["undo_first"], 0.05, AWS, S2)
    add(g, "Undo: fully restored (Secrets Manager), s", 126.2, r2["undo_full"], 0.05, AWS, S2)

    g = "B. The breaker on AWS (Step 4): run 1, before the role-hop fix, one trial"
    add(g, "Detector wrote the block by itself, s after the decoy read", 6.4, r1["deny"], 0.05, AWS, S1)
    add(g, "Stolen session fully blocked (Secrets Manager and S3), s", 14.7, r1["block"], 0.05, AWS, S1)
    add(g, "Colleague's session, Secrets Manager: checks / refused", 85, r1["sibling_secretsmanager_checks"], 0, AWS, S1)
    add(g, "Colleague's session, Secrets Manager: refused", 0, r1["sibling_secretsmanager_refused"], 0, AWS, S1)
    add(g, "Colleague's session, S3: refused", 0, r1["sibling_s3_refused"], 0, AWS, S1)
    add(g, "The gap this run found: role switches that worked after the block", 6, r1["hops_after_block"], 0, AWS, S1)

    g = "A2. The breaker on AWS (Phase 2): twenty trials, sessions without source identity"
    q, rs, rc = phase2(), renewing(RENEW_STRICT), renewing(RENEW_CUTOFF)
    P = "step4_auto_2026121[78]-*.json (20 explorer files in data/)"
    add(g, "Trials", 20, q["n"], 0, AWS, P)
    for k, label, med, p95, top in (
            ("deny", "Detector wrote the block by itself, s after the decoy read", 6.3, 9.2, 10.9),
            ("stolen_secretsmanager_block", "Stolen session fully blocked, Secrets Manager, s", 12.0, 15.8, 16.2),
            ("stolen_s3_block", "Stolen session fully blocked, S3, s", 11.2, 14.7, 15.0),
            ("hop_secretsmanager_block", "Session opened earlier by a role switch, fully blocked, s", 12.7, 15.2, 17.2),
            ("undo_first", "Undo: first allowed call after the block is removed, s", 9.3, 11.2, 11.7),
            ("undo_full", "Undo: fully restored (Secrets Manager), s", 327.9, 380.8, 391.7)):
        add(g, f"{label}: p50 of 20", med, q[k][0], 0.05, AWS, P)
        add(g, f"{label}: p95 of 20", p95, q[k][1], 0.05, AWS, P)
        add(g, f"{label}: max of 20", top, q[k][2], 0.05, AWS, P)
    add(g, "Undo: trials fully restored in under 100 s (the other 18 took 310 s or more)", 2, q["undo_fast"], 0, AWS, P)
    add(g, "Colleague's session and its role switch: checks, all trials", 19812, q["checks"], 0, AWS, P)
    add(g, "Colleague's session and its role switch: refused, all trials", 0, q["refused"], 0, AWS, P)
    add(g, "Trials where the time STS stopped opening sessions is known (network stalls in the others)", 15,
        q["sts_n"], 0, AWS, P)
    add(g, "STS let the stolen session open new sessions until, s: min of 15", 280.0, q["sts_min"], 0.05, AWS, P)
    add(g, "STS let the stolen session open new sessions until, s: max of 15", 291.4, q["sts_max"], 0.05, AWS, P)
    add(g, "Trials with the strict block (our default)", 18, q["strict_n"], 0, AWS, P)
    add(g, "Strict block: everything the attacker held fully blocked (both services), s: max of 18", 17.2,
        q["strict_block_max"], 0.05, AWS, P)
    add(g, "Strict block: the scripted attacker's jewel reads that worked after the block, 18 trials", 0,
        q["strict_jewel_after"], 0, AWS, P)
    add(g, "Strict block: other reads that still worked after the block, 18 trials", 4, q["strict_late"], 0, AWS, P)
    add(g, "... of which decoys in Parameter Store (the slow service)", 4, q["strict_late_ssm_decoy"], 0, AWS, P)
    add(g, "... the latest of them, s", 71.4, q["strict_late_last"], 0.05, AWS, P)
    for r, what, opened, worked, last, f in (
            (rs, "strict block", 96, 2, 12.0, RENEW_STRICT),
            (rc, "rejected 'sign in again' block (this trial FAILED)", 105, 105, 295.6, RENEW_CUTOFF)):
        add(g, f"Attacker renewing every 2 s, {what}, one trial: sessions opened after the block was written",
            opened, r["opened"], 0, AWS, f"data/{f}")
        add(g, f"Attacker renewing every 2 s, {what}: how many of them read the jewel", worked, r["worked"], 0,
            AWS, f"data/{f}")
        add(g, f"Attacker renewing every 2 s, {what}: last jewel read that worked, s", last, r["last"], 0.05,
            AWS, f"data/{f}")

    g = "A3. The limit: an attacker that goes straight to the jewels and reads no decoy, one trial (NOT STOPPED)"
    d, D = direct(DIRECT), f"data/{DIRECT}"
    add(g, "Decoys the attacker touched", 0, d["decoys"], 0, AWS, D)
    add(g, "Blocks written by the breaker", 0, d["denies"], 0, AWS, D)
    add(g, "Jewel reads by the attacker that worked (all it tried)", 3, d["jewel"], 0, AWS, D)
    add(g, "First jewel read, s after the attacker's first call", 8.1, d["first"], 0.05, AWS, D)
    add(g, "Last jewel read, s after the attacker's first call", 11.6, d["last"], 0.05, AWS, D)
    add(g, "Checks of the stolen session and its role switch over 10 minutes", 2040, d["attacker"], 0, AWS, D)
    add(g, "... of which refused (its access stayed open)", 0, d["attacker_refused"], 0, AWS, D)
    add(g, "Colleague's session and its role switch: checks", 2040, d["sibling"], 0, AWS, D)
    add(g, "Colleague's session and its role switch: refused", 0, d["sibling_refused"], 0, AWS, D)

    u, UP, UG = undo_recovery(), P, "data/expG_secrets.json"
    g = "A4. Undo on Secrets Manager against the target (first call within 15 s, full recovery within 6.5 min)"
    add(g, "Trials of 20 with the first call back within 15 s", 20, u["first_ok"], 0, AWS, UP)
    add(g, "Trials of 20 fully restored within 390 s (one MISSED: 391.7 s)", 19, u["full_ok"], 0, AWS, UP)
    add(g, "Older runs (Exp. G) fully restored within 390 s, of 5 (two MISSED)", 3, u["g_full_ok"], 0, AWS, UG)
    add(g, "Older runs (Exp. G), slowest full recovery, s", 465.3, u["g_max"], 0.05, AWS, UG)
    add(g, "Checks refused 60 to 180 s after the removal, %, 20 trials together", 25.4, u["early"], 0.05, AWS, UP)
    add(g, "Checks refused 180 to 300 s after the removal, %", 25.7, u["mid"], 0.05, AWS, UP)
    add(g, "Checks refused later than 320 s after the removal, %", 0.5, u["late"], 0.05, AWS, UP)
    add(g, "Same service without a trust-policy deny (Exp. G): refused 60 to 180 s, %", 23.0, u["g_early"], 0.05, AWS, UG)
    add(g, "Same service without a trust-policy deny (Exp. G): refused 180 to 300 s, %", 3.9, u["g_mid"], 0.05, AWS, UG)
    add(g, "How long the block was up before the undo, s: shortest of 20", 482, u["up_min"], 0.5, AWS, UP)
    add(g, "How long the block was up before the undo, s: longest of 20", 719, u["up_max"], 0.5, AWS, UP)
    add(g, "How long the block was up before the undo in Exp. G, s: longest of 5", 129, u["g_up_max"], 0.5, AWS, UG)
    add(g, "After the first call back, longest wait for a call that works (about 3 tries/s), s: p95 of 20", 4.1,
        u["wait_p95"], 0.05, AWS, UP)
    add(g, "After the first call back, longest wait for a call that works, s: max of 20", 6.0, u["wait_max"], 0.05, AWS, UP)
    add(g, "The same in the older runs (Exp. G), s: max of 5", 17.2, u["g_wait_max"], 0.05, AWS, UG)

    g = "C. The clock: how fast AWS enforces a block, per service (5 trials each)"
    add(g, "Detection delay (API call to our detector), calls seen", 50, det["n_seen"], 0, AWS,
        "data/step3_unique_sent.json, data/step3_unique_seen.json")
    add(g, "Detection delay, p95, s", 13.4, det["p95"], 0.05, AWS, "data/step3_unique_seen.json")
    for svc, f, stated, undo in (("Secrets Manager", "expG_secrets.json", 22.3, 350.5),
                                 ("S3", "expF_iam_on_s3.json", 45.2, 31.0),
                                 ("DynamoDB", "expG_dynamodb.json", 313.9, 179.6),
                                 ("SSM", "step3_enforce_v3.json", 443.8, 468.8)):
        add(g, f"Time to contain, {svc}: p95 detect + p95 full block, s", stated,
            det["p95"] + clk[svc]["full_p95"], 0.1, AWS, f"data/{f}")
        add(g, f"Undo, {svc}: p50 time until the last refused call, s", undo, clk[svc]["undo_p50"], 0.1, AWS, f"data/{f}")

    return c


# Claims from the laptop model and the proof: not recomputed here (they need the repository's code),
# so the page says where they are and how to re-run them in the full repository.
MODEL = [
    ("False lockout of a normal session is at most e^-h per session (proof: Ville's inequality); "
     "simulation stays under it: 4.3e-04 against 1e-03 at h = ln 1000 (200,000 sessions of 400 calls)",
     "proof + laptop model", "notes/step2_evidence_and_race.md, figures/step2b_padding_numbers.txt",
     "pytest tests/test_evidence.py; python scripts/step2b_padding_figure.py"),
    ("A noisy attacker is flagged after 9.2 calls on average (p95 19) at h = ln 1000",
     "laptop model", "figures/step2_numbers.txt", "python scripts/step2_figure.py"),
]


FIGURES = [
    ("figures/phase2_p50_p95.png", "Phase 2: block and undo times in 20 AWS trials, p50 and p95 per service"),
    ("figures/undo_recovery.png", "Undo on Secrets Manager: share of calls still refused after the block is removed"),
    ("figures/step3_real_clock.png", "Step 3: detection delay on AWS and the race against the clock"),
    ("figures/expG_service_clock.png", "Exps. D to G: time to contain per AWS service"),
    ("figures/step2_evidence_race.png", "Step 2: the evidence score and its false-lockout cap (laptop model)"),
]
CONTENTS = [
    ("verify.py", "recomputes every claim in parts A to C from data/ and writes this page"),
    ("data/", "raw records of every AWS run (account number removed)"),
    ("figures/", "figures and the numbers files the experiments printed (step4_auto_explorer*.txt: the two breaker runs)"),
    ("notes/", "method and results of each experiment"),
]

NOT_CLAIMED = [
    "Protection from an attacker that never reads a decoy: the breaker does not act (part A3, one trial).",
    "A precise p95: with 20 trials (part A2) it lies between the two largest values. All ran in one region, on one "
    "account, over two days, with one scripted attacker at 1 call/s.",
    "That every undo ends within 6.5 minutes: 1 of 20 trials and 2 of 5 older runs took longer (part A4).",
    "Why the undo is slow: we measured the pattern, not the cause. It is slow without our trust-policy deny too, but "
    "ended about 100 s sooner there, so that deny is not ruled out as part of it (part A4).",
    "That real normal traffic matches our model of normal sessions (P0): no production data yet.",
    "Protection for IAM user keys (long-term keys): only role sessions are contained.",
    "Containment on roles made by IAM Identity Center: not tested yet.",
    "That Parameter Store is shut as fast as Secrets Manager: late reads got through in 4 of 18 trials."
    " It has no p95 here: the attacker reads it only now and then.",
    "That DynamoDB and SSM are protected fast: their blocks take 5 to 7 minutes.",
]


def fmt(x):
    if isinstance(x, float) and not x.is_integer():
        return f"{x:.2f}".rstrip("0").rstrip(".")
    return f"{int(x)}" if isinstance(x, (int, float)) else str(x)


def check(c):
    """Match if the recomputed value rounds to the stated one (either way at an exact half)."""
    return c["got"] is not None and abs(c["got"] - c["stated"]) <= c["tol"] * 1.01 + 1e-9


def write_pages(cs):
    n_ok = sum(check(c) for c in cs)
    md = ["# Circuit Breaker PoC: the evidence", "",
          "Every headline number below is recomputed from raw data in `data/` by `verify.py` "
          "(independent of the code that produced it). Run `python verify.py` to check them yourself.", "",
          f"**Result: {n_ok} of {len(cs)} claims recomputed and matched.**", ""]
    groups = list(dict.fromkeys(c["group"] for c in cs))
    for g in groups:
        md += [f"## {g}", "", "| Claim | Stated | Recomputed | Check | Source |", "|---|---|---|---|---|"]
        for c in cs:
            if c["group"] == g:
                md.append(f"| {c['text']} | {fmt(c['stated'])} | {fmt(c['got']) if c['got'] is not None else 'none'} "
                          f"| {'OK' if check(c) else 'MISMATCH'} | `{c['src']}` |")
        md.append("")
    md += ["## E. Claims from the laptop model and the proof (re-run with the repository)", "",
           "| Claim | Kind | Where | How to re-run |", "|---|---|---|---|"]
    md += [f"| {a} | {b} | `{s}` | `{r}` |" for a, b, s, r in MODEL]
    md += ["", "Commands in the last column run in the full repository, not in this folder."]
    md += ["", "## What we do not claim", ""] + [f"- {x}" for x in NOT_CLAIMED]
    md += ["", "## Figures", ""] + [f"![{c}]({f})  \n*{c}*" for f, c in FIGURES]
    md += ["", "## What is in this folder", ""] + [f"- `{f}`: {c}" for f, c in CONTENTS]
    md += ["", "## How the data was collected", "",
           "- AWS account: a personal test account, region us-east-2. The account number is replaced by "
           "000000000000 in these copies; nothing else was changed.",
           "- Step 4 runs: `scripts/run_aws_experiment.sh demo` (setup, warm-up, the breaker armed, the scripted "
           "attacker and a sibling session, undo, teardown, a check that nothing is left). Logs: "
           "`data/step4_demo_*.log` (runs 1 and 2). Method: `notes/step4_autocontain.md`.",
           "- Clock experiments (Step 3, Exps. D to G): a fresh role per trial, one call every 0.2 s until the "
           "block and the undo settle. Method: `notes/step3_real_clock.md`, `notes/expG_service_clock.md`.",
           "- Times are measured from the attacker's first decoy read (Step 4) or from the moment the block "
           "is written (clock experiments). p95 = numpy's linear percentile over the trials.", ""]
    (HERE / "README.md").write_text("\n".join(md))

    e = html.escape

    def link(src):
        """Source paths as links to the files published with this page."""
        out = []
        for part in src.replace(";", ",").split(","):
            path = part.strip().split(" ")[0]
            rest = part.strip()[len(path):]
            ok = path.endswith(".png") and (HERE / path).exists()
            out.append((f'<a href="{e(path)}"><code>{e(path)}</code></a>' if ok else f"<code>{e(path)}</code>")
                       + e(rest))
        return ", ".join(out)

    rows = []
    for g in groups:
        rows.append(f"<h2>{e(g)}</h2><table><tr><th>Claim</th><th>Stated</th><th>Recomputed</th>"
                    "<th>Check</th><th>Source</th></tr>")
        for c in cs:
            if c["group"] == g:
                ok = check(c)
                got = fmt(c["got"]) if c["got"] is not None else "none"
                rows.append(f"<tr><td>{e(c['text'])}</td><td class=n>{fmt(c['stated'])}</td><td class=n>{got}</td>"
                            f"<td class={'ok' if ok else 'bad'}>{'OK' if ok else 'MISMATCH'}</td>"
                            f"<td>{link(c['src'])}</td></tr>")
        rows.append("</table>")
    model = "".join(f"<tr><td>{e(a)}</td><td>{e(b)}</td><td><code>{e(s)}</code></td><td><code>{e(r)}</code></td></tr>"
                    for a, b, s, r in MODEL)
    notc = "".join(f"<li>{e(x)}</li>" for x in NOT_CLAIMED)
    figs = "".join(f'<figure><img src="{e(f)}" alt="{e(c)}" style="max-width:100%"><figcaption>{e(c)}</figcaption></figure>'
                   for f, c in FIGURES)
    folder = "".join(f"<li><code>{e(f)}</code>: {e(c)}</li>" for f, c in CONTENTS)
    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Circuit Breaker PoC: the evidence</title>
<style>
body{{font:15px/1.5 system-ui,-apple-system,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem;color:#1d1d1f}}
h1{{font-size:1.6rem;margin-bottom:.2rem}} h2{{font-size:1.1rem;margin-top:2rem}}
table{{border-collapse:collapse;width:100%;font-size:14px}} th,td{{border-bottom:1px solid #ddd;padding:.35rem .5rem;text-align:left;vertical-align:top}}
th{{background:#f5f5f7}} td.n{{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}}
td.ok{{color:#1a7f37;font-weight:600}} td.bad{{color:#c62828;font-weight:600}} code{{font-size:12px;color:#555}}
.box{{background:#f5f5f7;border-radius:8px;padding:.8rem 1rem;margin:1rem 0}}
@media (prefers-color-scheme:dark){{body{{background:#111;color:#eee}} th,.box{{background:#222}} td,th{{border-color:#333}} code{{color:#aaa}}}}
</style></head><body>
<h1>Circuit Breaker PoC: the evidence</h1>
<p>Automatic, reversible containment of a stolen AWS session: when a session touches a decoy, a block is
written for exactly that session (and the sessions it opened by switching roles), while other sessions of the
same role keep working.</p>
<div class=box><b>{n_ok} of {len(cs)} claims recomputed from raw data and matched.</b> The check script
<code>verify.py</code> is independent of the code that produced the numbers. To check yourself:
<code>python verify.py</code> (Python 3.10+, numpy) in the <code>evidence/</code> folder, which holds the
raw records (<code>data/</code>), the figures and the method notes. Paths below are relative to that folder.</div>
{''.join(rows)}
<h2>E. Claims from the laptop model and the proof (re-run with the repository)</h2>
<table><tr><th>Claim</th><th>Kind</th><th>Where</th><th>How to re-run</th></tr>{model}</table>
<p>Commands in the last column run in the full repository, not in this folder.</p>
<h2>What we do not claim</h2><ul>{notc}</ul>
<h2>Figures</h2>{figs}
<h2>What is in this folder</h2><ul>{folder}</ul>
<h2>How the data was collected</h2>
<ul><li>A personal AWS test account, region us-east-2. The account number is replaced by 000000000000 in the
data copies; nothing else was changed.</li>
<li>Step 4: <code>scripts/run_aws_experiment.sh demo</code>: setup, warm-up, breaker armed, a scripted attacker
and a sibling session checked every 1 to 2 s, undo, teardown, then a check that nothing is left.</li>
<li>Clock experiments (Step 3, Exps. D to G): a fresh role per trial; one call every 0.2 s until the block
and the undo settle.</li>
<li>Times: from the attacker's first decoy read (Step 4), or from the moment the block is written (clock).
p95 = numpy's linear percentile over the trials.</li></ul>
</body></html>
"""
    (HERE / "index.html").write_text(page)


def main(write=True):
    cs = claims()
    bad = 0
    for c in cs:
        ok = check(c)
        bad += not ok
        got = fmt(c["got"]) if c["got"] is not None else "none"
        print(f"{'OK      ' if ok else 'MISMATCH'} {c['text']}: stated {fmt(c['stated'])}, recomputed {got}")
    if write:
        write_pages(cs)
    print(f"\n{len(cs) - bad} of {len(cs)} claims match. Pages: {HERE / 'README.md'}, {HERE / 'index.html'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

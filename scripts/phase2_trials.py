"""Phase 2 step 3: combine the AWS trials run without source identity into one table.

Reads every data/step4_auto_*.json with "source_identity": false (run 3 onward), writes
figures/phase2_trials.txt. The p95 (linear percentile) is shown only for rows with a value in 20 or
more trials; with fewer it would be just the largest one.
"""

from __future__ import annotations

import json
import re
import statistics
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]


def chase_delays(a):
    """Seconds from each chased AssumeRole (its CloudTrail event time, 1 s resolution) to the deny."""
    out = []
    for h in a.get("hops", []):
        # only records that wrote a deny ("chased N" with N >= 1, or "re-chased 1"); "chased 0" means
        # the new session was already contained (the monitor's own STS probe) and nothing was written
        m = re.match(r"(re-)?chased (\d+)", str(h.get("action", "")))
        if m and int(m.group(2)) >= 1 and h.get("eventTime"):
            t = datetime.strptime(h["eventTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
            out.append(h["t_action"] - t)
    return out


def calls_after_decoy(a):
    c = a.get("calls", [])
    t0 = min((x["t"] for x in c if x.get("kind") == "decoy"), default=None)
    return t0, [x for x in c if t0 is not None and x["t"] >= t0]


def last_ok(a, pred):
    """Latest call after the first decoy read that matched pred and worked (None if none)."""
    t0, c = calls_after_decoy(a)
    ok = [x["t"] - t0 for x in c if pred(x) and not x.get("error")]
    return max(ok) if ok else None


def resign_last(a):
    g = a.get("resignin")
    if not g:
        return None
    return "none" if not any(not ok for _, ok in g["polls"]) else g["complete"]


def sts_closed(a):
    """STS's first refusal of the stolen session, or None if a laptop network stall (> 5 s between
    checks) next to it, or the end of the watch, leaves the time unknown."""
    t0, _ = calls_after_decoy(a)
    rows = a["polls"]
    i = next((i for i, r in enumerate(rows) if r.get("stolen_sts") is False), None)
    if i is None or i + 1 >= len(rows):
        return None
    if max(rows[i]["t"] - rows[i - 1]["t"], rows[i + 1]["t"] - rows[i]["t"]) > 5:
        return None
    return a["summary"].get("stolen_sts_full_block")


def trial(a):
    s, r = a["summary"], a.get("release", {})
    sib = sum(s.get(f"{g}_refused", 0) for g in
              ("sibling_secretsmanager", "sibling_s3", "sibling_sts", "sibhop_secretsmanager"))
    checks = sum(s.get(f"{g}_checks", 0) for g in
                 ("sibling_secretsmanager", "sibling_s3", "sibling_sts", "sibhop_secretsmanager"))
    cd = chase_delays(a)
    return {
        "pass": s["pass"],
        "deny written": s["deny_written"],
        "stolen blocked, Secrets Manager": s.get("stolen_secretsmanager_full_block"),
        "stolen blocked, S3": s.get("stolen_s3_full_block"),
        "earlier hop blocked, Secrets Manager": s.get("hop_secretsmanager_full_block"),
        "STS stops opening sessions": sts_closed(a),
        "chase: deny written after hop, median": statistics.median(cd) if cd else "none",
        "chase: deny written after hop, max": max(cd) if cd else "none",
        "jewel reads after decoy": s.get("jewel_reads_ok_after_decoy"),
        "last jewel read that worked": last_ok(
            a, lambda x: x.get("kind") == "jewel" and x.get("api") != "AssumeRole") or "none",
        "last Parameter Store read that worked": last_ok(
            a, lambda x: x.get("api") == "GetParameter" and x.get("via") == "stolen"),
        "sibling checks refused": f"{sib} of {checks}",
        "renewing: sessions after deny that read": (f"{s['renew']['tokens_usable']} of {s['renew']['tokens_after_deny']}"
                                                    if s.get("renew") else None),
        "renewing: last jewel read": (s.get("renew") or {}).get("last_read_ok"),
        "sign in again: new session works": (a.get("resignin") or {}).get("first_allow"),
        "sign in again: last refusal": resign_last(a),
        "sign in again: old creds still refused": (a.get("resignin") or {}).get("old_refused_after"),
        "undo: first allowed (after removal)": r.get("first_allow"),
        "undo: fully restored (after removal)": r.get("complete"),
    }


def runs():
    """(file name, trial) for every explorer trial without source identity, oldest first."""
    out = []
    for p in sorted((ROOT / "data").glob("step4_auto_*.json")):
        a = json.loads(p.read_text())
        # the explorer only: the direct attacker touches no decoy, so it has no block times
        if a.get("source_identity") is False and a["style"] == "explorer":
            out.append((p.name, trial(a)))
    return out


def main():
    rows = runs()
    # Trial 20261217-172614: the watcher thread died at 190 s on a laptop network timeout
    # (ReadTimeoutError, see data/step4_demo_20261217-171511.log), before STS honoured the deny,
    # so its STS row is n/a: not measured, not "never blocked".
    keys = list(rows[0][1]) if rows else []
    lines = [f"Phase 2 trials without source identity: n = {len(rows)} (AWS, us-east-2, explorer, 1 call/s)",
             "seconds after the first decoy read unless stated; " + ", ".join(n for n, _ in rows), ""]
    for k in keys:
        vals = [t[k] for _, t in rows]
        nums = [v for v in vals if isinstance(v, (int, float)) and not isinstance(v, bool)]
        cells = "  ".join("n/a" if v is None else (f"{v:6.1f}" if isinstance(v, float) else str(v)) for v in vals)
        p95 = f"  p95 {np.percentile(nums, 95):6.1f}" if len(nums) >= 20 else ""
        tail = (f"   median {statistics.median(nums):6.1f}{p95}  max {max(nums):6.1f}"
                if len(nums) == len(vals) and nums and k != "jewel reads after decoy" else "")
        lines.append(f"{k:38s} {cells}{tail}")
    lines += ["", "Sign in again: seconds after the new sign-in, ~10 min after the catch (trials from 2026-12-17 run 4 on;"
              " earlier trials had no cutoff and did not measure it)."]
    lines += ["STS n/a: not measured. A laptop network stall (40-62 s) sat next to the first refusal, or (20261217-172614)"
              " the watcher stopped at 190 s on a network timeout."]
    out = ROOT / "figures" / "phase2_trials.txt"
    out.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()

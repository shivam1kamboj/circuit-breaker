"""Step 3, second half: measure the real enforcement delay on AWS.

Version 3 (2026-11-21): a fresh role for every trial, so no policy is ever replaced.
Each trial:
  1. create a new role that may read one test parameter, wait until a session of it works;
  2. apply one inline deny scoped to that session (by session name) and poll every 0.2 s;
  3. "fully blocked" = every call refused for QUIET seconds after the first refusal;
     give up at CUTOFF seconds;
  4. undo: delete the deny, time the first allowed call and the last refused call
     (done once every call is allowed for QUIET seconds, or at CUTOFF);
  5. delete the role.
Every poll is stored, so the leak share (allowed / total after the first refusal) can be computed.

Raw data: data/step3_enforce_v3.json (earlier runs kept: step3_enforce.json, *_v1_*.json).

Usage (after `aws login --region us-east-2`):
    python aws/step3_enforcement.py setup        # create the test parameter
    python aws/step3_enforcement.py measure 5    # N trials, appends to the raw data
    python aws/step3_enforcement.py report       # summary -> figures/step3_enforcement.txt
    python aws/step3_enforcement.py teardown     # delete all test roles and the parameter
    python aws/step3_enforcement.py check        # list anything left over
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

REGION = "us-east-2"
PREFIX = "cbpoc-victim"
DENY = "cbpoc-session-deny"
PARAM = "/cbpoc/ping-0"
POLL, CUTOFF, QUIET = 0.2, 900.0, 60.0
DETECT_P95 = 13.4  # s, figures/step3_detection_unique.txt (write events, 2026-11-19)
ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data/step3_enforce_v3.json"

s = boto3.Session(region_name=REGION)


def account():
    return s.client("sts").get_caller_identity()["Account"]


def deny_session(name):
    """Deny everything, but only for the session with this name."""
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Deny", "Action": "*", "Resource": "*",
        "Condition": {"StringLike": {"aws:userid": f"*:{name}"}}}]})


def setup():
    s.client("ssm").put_parameter(Name=PARAM, Value="0", Type="String", Overwrite=True)
    print("setup done")


def create_role(role, acct):
    iam = s.client("iam")
    iam.create_role(RoleName=role, MaxSessionDuration=3600,
                    AssumeRolePolicyDocument=json.dumps({
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow",
                                       "Principal": {"AWS": f"arn:aws:iam::{acct}:root"},
                                       "Action": "sts:AssumeRole"}]}))
    iam.put_role_policy(RoleName=role, PolicyName="cbpoc-allow-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "ssm:GetParameter",
            "Resource": f"arn:aws:ssm:{REGION}:{acct}:parameter/cbpoc/*"}]}))


def delete_role(role):
    iam = s.client("iam")
    for p in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=p)
    iam.delete_role(RoleName=role)


def victim(role_arn, name):
    """SSM client acting as one session of the role (retries: a new role takes seconds)."""
    sts = s.client("sts")
    t0 = time.time()
    while True:
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=name,
                                DurationSeconds=3600)["Credentials"]
            break
        except ClientError:
            if time.time() - t0 > 120:
                raise
            time.sleep(2)
    return boto3.client("ssm", region_name=REGION, aws_access_key_id=c["AccessKeyId"],
                        aws_secret_access_key=c["SecretAccessKey"],
                        aws_session_token=c["SessionToken"])


def allowed(ssm):
    try:
        ssm.get_parameter(Name=PARAM)
        return True
    except ClientError as e:
        if e.response["Error"]["Code"] == "AccessDeniedException":
            return False
        raise


def watch(ssm, t0, want):
    """Poll until QUIET seconds of only `want` results after the first one, or CUTOFF.
    Returns the list of (seconds since t0, allowed) and whether it settled."""
    polls, t_first, t_last_other = [], None, None
    while True:
        now = time.time()
        if now - t0 > CUTOFF:
            return polls, False
        ok = allowed(ssm)
        polls.append((round(now - t0, 3), ok))
        if ok == want:
            t_first = t_first or now
        else:
            t_last_other = now
        if t_first and now - max(t_first, t_last_other or 0) > QUIET:
            return polls, True
        time.sleep(POLL)


def trial(i, acct):
    stamp = int(time.time())
    role, name = f"{PREFIX}-{stamp}-{i}", f"victim-{stamp}-{i}"
    iam = s.client("iam")
    create_role(role, acct)
    try:
        ssm = victim(f"arn:aws:iam::{acct}:role/{role}", name)
        t_ready = time.time()
        while not allowed(ssm):  # wait until the fresh session works
            if time.time() - t_ready > 120:
                raise RuntimeError("victim session never worked")
            time.sleep(1)
        warm = time.time() - t_ready

        t_apply = time.time()
        iam.put_role_policy(RoleName=role, PolicyName=DENY, PolicyDocument=deny_session(name))
        ack = time.time() - t_apply
        block, blocked = watch(ssm, t_apply, want=False)

        t_undo = time.time()
        iam.delete_role_policy(RoleName=role, PolicyName=DENY)
        undo, restored = watch(ssm, t_undo, want=True)
    finally:
        delete_role(role)
    return {"role": role, "session": name, "warmup": warm, "api_ack": ack,
            "blocked": blocked, "block_polls": block, "restored": restored, "undo_polls": undo}


def summarize(r):
    """Numbers for one trial, from its raw polls."""
    b, u = r["block_polls"], r["undo_polls"]
    first = next((t for t, ok in b if not ok), None)
    after = [ok for t, ok in b if first is not None and t >= first]
    last_allow = max((t for t, ok in b if ok), default=0.0)
    full = (max(first, last_allow) if r["blocked"] else None)
    u_first = next((t for t, ok in u if ok), None)
    u_last_refused = max((t for t, ok in u if not ok), default=0.0)
    return {"first_refusal": first, "full_block": full,
            "polls_after_deny": len(b), "allowed_after_deny": sum(ok for _, ok in b),
            "refused_after_deny": sum(not ok for _, ok in b),
            "polls_after_first": len(after), "allowed_after_first": sum(after),
            "leak_share": (sum(after) / len(after)) if after else None,
            "undo_first_allow": u_first,
            "undo_complete": u_last_refused if r["restored"] else None}


def measure(n=5):
    acct = account()
    data = json.loads(RAW.read_text()) if RAW.exists() else []
    for i in range(int(n)):
        r = trial(len(data), acct)
        data.append(r)
        RAW.write_text(json.dumps(data))  # save after each trial
        x = summarize(r)
        print(f"trial {len(data)}: first refusal {x['first_refusal']} s, full block "
              f"{x['full_block'] if r['blocked'] else f'not by {CUTOFF:.0f} s'}, leak share "
              f"{x['leak_share']}, undo first allow {x['undo_first_allow']} s, complete "
              f"{x['undo_complete']}", flush=True)
    report()


def pct(xs, cut=None, fmt=".1f"):
    """p50 and p95; censored values (None) count as `cut`, and the result is then a lower bound."""
    import numpy as np
    if cut is not None:
        xs = [cut if x is None else x for x in xs]
    xs = [x for x in xs if x is not None]
    if not xs:
        return "n/a"
    p50, p95 = np.percentile(xs, [50, 95])
    ge = lambda p: ("≥ " if cut is not None and p >= cut else "")
    return f"p50 {ge(p50)}{p50:{fmt}}, p95 {ge(p95)}{p95:{fmt}}"


def report():
    import numpy as np
    data = json.loads(RAW.read_text())
    xs = [summarize(r) for r in data]
    n = len(xs)
    cut = sum(not r["blocked"] for r in data)
    ucut = sum(not r["restored"] for r in data)
    full = [CUTOFF if x["full_block"] is None else x["full_block"] for x in xs]
    total95 = DETECT_P95 + float(np.percentile(full, 95))
    gate = "Go" if total95 <= 60 else ("Adjust" if total95 <= 600 else "Stop")
    lines = [
        "Step 3 enforcement v3: fresh role per trial, one session-scoped inline deny, never replaced",
        f"region {REGION}, test call ssm:GetParameter every {POLL} s, cutoff {CUTOFF:.0f} s, "
        f"quiet window {QUIET:.0f} s, {n} trials, {time.strftime('%Y-%m-%d %H:%M')}",
        f"first refusal (s):          {pct([x['first_refusal'] for x in xs])}",
        f"full block (s):             {pct([x['full_block'] for x in xs], CUTOFF)}  "
        f"(cut off at {CUTOFF:.0f} s: {cut}/{n})",
        f"leak share after 1st refusal: {pct([x['leak_share'] for x in xs], fmt='.3f')}  "
        f"(allowed/total: {sum(x['allowed_after_first'] for x in xs)}/"
        f"{sum(x['polls_after_first'] for x in xs)})",
        f"polls after deny: total {sum(x['polls_after_deny'] for x in xs)}, allowed "
        f"{sum(x['allowed_after_deny'] for x in xs)}, refused {sum(x['refused_after_deny'] for x in xs)}",
        f"undo, first allowed call (s):  {pct([x['undo_first_allow'] for x in xs])}",
        f"undo, last refused call (s):   {pct([x['undo_complete'] for x in xs], CUTOFF)}  "
        f"(not settled by {CUTOFF:.0f} s: {ucut}/{n})",
        f"Phase 1 gate: p95 detect {DETECT_P95} s + p95 full block = {total95:.1f} s -> {gate}",
        "per trial: first refusal | full block | leak share | undo first allow | undo complete",
    ]
    f = lambda v: "cut" if v is None else f"{v:.1f}"
    for x in xs:
        ls = "n/a" if x["leak_share"] is None else f"{x['leak_share']:.3f}"
        lines.append(f"  {f(x['first_refusal'])} | {f(x['full_block'])} | {ls} | "
                     f"{f(x['undo_first_allow'])} | {f(x['undo_complete'])}")
    (ROOT / "figures/step3_enforcement.txt").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


def leftovers():
    iam = s.client("iam")
    roles = [r["RoleName"] for p in iam.get_paginator("list_roles").paginate()
             for r in p["Roles"] if r["RoleName"].startswith(PREFIX)]
    params = [p["Name"] for p in s.client("ssm").describe_parameters(
        ParameterFilters=[{"Key": "Name", "Option": "BeginsWith", "Values": ["/cbpoc/"]}])["Parameters"]]
    return roles, params


def teardown():
    roles, params = leftovers()
    for r in roles:
        delete_role(r)
    if params:
        s.client("ssm").delete_parameters(Names=params)
    print(f"teardown: deleted roles {roles}, parameters {params}")


def check():
    roles, params = leftovers()
    print(f"left over: roles {roles}, parameters {params}")


if __name__ == "__main__":
    {"setup": setup, "measure": measure, "report": report,
     "teardown": teardown, "check": check}[sys.argv[1]](*sys.argv[2:])

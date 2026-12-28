"""Experiment D: kill switch on the resource (S3 bucket policy) instead of on the role (IAM inline deny).

Same design as aws/step3_enforcement.py v3, one change: where the deny lives.
Each trial:
  1. create a fresh role (may read s3://<bucket>/ping) and a fresh bucket with one tiny object;
     wait until a session of the role can read it;
  2. put a bucket policy that denies s3:GetObject to that one session (aws:userid = *:<session>);
     poll every POLL s;
  3. "fully blocked" = every call refused for QUIET s after the first refusal; give up at CUTOFF s;
  4. undo: delete the bucket policy; "undo complete" = last refused call, once every call is
     allowed for QUIET s (or CUTOFF);
  5. delete the object, the bucket and the role.
The role's own policy never changes. Every poll is saved.

Raw data: data/expD_resource_enforce.json

Usage (after `aws login --region us-east-2`):
    python aws/expD_resource_enforce.py measure 5   # N trials, appends to the raw data
    python aws/expD_resource_enforce.py report      # -> figures/expD_numbers.txt
    python aws/expD_resource_enforce.py teardown    # delete any test role or bucket left over
    python aws/expD_resource_enforce.py check       # list anything left over
Add --with-iam to any command for Exp. E (IAM inline deny + bucket policy together),
or --iam-only for Exp. F (IAM inline deny alone, no bucket policy; the control for D).
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

REGION = "us-east-2"
PREFIX = "cbpoc-expd"
KEY = "ping"
POLL, CUTOFF, QUIET = 0.2, 900.0, 120.0
DETECT_P95 = 13.4  # s, figures/step3_detection_unique.txt
ROOT = Path(__file__).resolve().parents[1]
# --with-iam (Exp. E): apply the Step 3 IAM inline session deny AND the bucket policy at t = 0;
# undo removes both. Separate raw data and numbers files.
# --iam-only (Exp. F): the IAM inline session deny alone, no bucket policy (same test call, S3).
IAM_ONLY = "--iam-only" in sys.argv
WITH_IAM = "--with-iam" in sys.argv or IAM_ONLY
BUCKET_DENY = not IAM_ONLY
EXP = "F" if IAM_ONLY else ("E" if WITH_IAM else "D")
RAW = ROOT / {"D": "data/expD_resource_enforce.json", "E": "data/expE_combined_enforce.json",
              "F": "data/expF_iam_on_s3.json"}[EXP]
NUMBERS = ROOT / f"figures/exp{EXP}_numbers.txt"
IAM_DENY = "cbpoc-session-deny"


def iam_deny_session(name):
    """Step 3 identity deny: everything, but only for the session with this name."""
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Deny", "Action": "*", "Resource": "*",
        "Condition": {"StringLike": {"aws:userid": f"*:{name}"}}}]})

s = boto3.Session(region_name=REGION)


def account():
    return s.client("sts").get_caller_identity()["Account"]


def deny_session(bucket, name):
    """Bucket policy: deny GetObject, only for the session with this name."""
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "cbpocKill", "Effect": "Deny", "Principal": "*", "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {"StringLike": {"aws:userid": f"*:{name}"}}}]})


def create(role, bucket, acct):
    s3 = s.client("s3")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": REGION})
    s3.put_object(Bucket=bucket, Key=KEY, Body=b"0")
    iam = s.client("iam")
    iam.create_role(RoleName=role, MaxSessionDuration=3600,
                    AssumeRolePolicyDocument=json.dumps({
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow",
                                       "Principal": {"AWS": f"arn:aws:iam::{acct}:root"},
                                       "Action": "sts:AssumeRole"}]}))
    iam.put_role_policy(RoleName=role, PolicyName="cbpoc-allow-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/*"}]}))


def delete_role(role):
    iam = s.client("iam")
    for p in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=p)
    iam.delete_role(RoleName=role)


def delete_bucket(bucket):
    s3 = s.client("s3")
    for p in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                for o in p.get("Versions", []) + p.get("DeleteMarkers", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def victim(role_arn, name):
    """S3 client acting as one session of the role (retries: a new role takes seconds)."""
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
    return boto3.client("s3", region_name=REGION, aws_access_key_id=c["AccessKeyId"],
                        aws_secret_access_key=c["SecretAccessKey"],
                        aws_session_token=c["SessionToken"])


def allowed(s3, bucket):
    try:
        s3.get_object(Bucket=bucket, Key=KEY)["Body"].read()
        return True
    except ClientError as e:
        if e.response["Error"]["Code"] in ("AccessDenied", "AccessDeniedException"):
            return False
        raise


def watch(s3, bucket, t0, want):
    """Poll until QUIET s of only `want` results after the first one, or CUTOFF."""
    polls, t_first, t_last_other = [], None, None
    while True:
        now = time.time()
        if now - t0 > CUTOFF:
            return polls, False
        ok = allowed(s3, bucket)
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
    role, bucket = f"{PREFIX}-{stamp}-{i}", f"{PREFIX}-{acct}-{stamp}-{i}"
    name = f"victim-{stamp}-{i}"
    s3a = s.client("s3")
    create(role, bucket, acct)
    try:
        s3v = victim(f"arn:aws:iam::{acct}:role/{role}", name)
        t_ready = time.time()
        while not allowed(s3v, bucket):  # wait until the fresh session works
            if time.time() - t_ready > 180:
                raise RuntimeError("victim session never worked")
            time.sleep(1)
        warm = time.time() - t_ready

        iam = s.client("iam")
        t_apply = time.time()
        if WITH_IAM:
            iam.put_role_policy(RoleName=role, PolicyName=IAM_DENY, PolicyDocument=iam_deny_session(name))
        if BUCKET_DENY:
            s3a.put_bucket_policy(Bucket=bucket, Policy=deny_session(bucket, name))
        ack = time.time() - t_apply
        block, blocked = watch(s3v, bucket, t_apply, want=False)

        t_undo = time.time()
        if WITH_IAM:
            iam.delete_role_policy(RoleName=role, PolicyName=IAM_DENY)
        if BUCKET_DENY:
            s3a.delete_bucket_policy(Bucket=bucket)
        undo, restored = watch(s3v, bucket, t_undo, want=True)
    finally:
        delete_bucket(bucket)
        delete_role(role)
    return {"role": role, "bucket": bucket, "session": name, "warmup": warm, "api_ack": ack,
            "blocked": blocked, "block_polls": block, "restored": restored, "undo_polls": undo}


def summarize(r):
    """Numbers for one trial, from its raw polls (same definitions as step3_enforcement.py)."""
    b, u = r["block_polls"], r["undo_polls"]
    first = next((t for t, ok in b if not ok), None)
    after = [ok for t, ok in b if first is not None and t >= first]
    last_allow = max((t for t, ok in b if ok), default=0.0)
    full = (max(first, last_allow) if r["blocked"] else None)
    u_first = next((t for t, ok in u if ok), None)
    u_last_refused = max((t for t, ok in u if not ok), default=0.0)
    ts = [0.0] + [t for t, _ in b]
    deff = sum(ok * (ts[i + 1] - ts[i]) for i, (_, ok) in enumerate(b))  # int p_allow dt
    return {"first_refusal": first, "full_block": full, "d_eff": deff,
            "polls_after_deny": len(b), "allowed_after_deny": sum(ok for _, ok in b),
            "polls_after_first": len(after), "allowed_after_first": sum(after),
            "leak_share": (sum(after) / len(after)) if after else None,
            "undo_first_allow": u_first,
            "undo_complete": u_last_refused if r["restored"] else None}


def measure(n=5):
    acct = account()
    data = json.loads(RAW.read_text()) if RAW.exists() else []
    for _ in range(int(n)):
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
        {"D": "Experiment D: S3 bucket-policy deny (on the resource), fresh role + bucket per trial",
         "E": "Experiment E: IAM inline session deny + S3 bucket-policy deny together, fresh role + bucket per trial",
         "F": "Experiment F: IAM inline session deny alone, tested on S3 (control for D), fresh role + bucket per trial",
         }[EXP],
        f"region {REGION}, test call s3:GetObject every {POLL} s, cutoff {CUTOFF:.0f} s, "
        f"quiet window {QUIET:.0f} s, {n} trials, {time.strftime('%Y-%m-%d %H:%M')}",
        f"first refusal (s):          {pct([x['first_refusal'] for x in xs])}",
        f"full block (s):             {pct([x['full_block'] for x in xs], CUTOFF)}  "
        f"(cut off at {CUTOFF:.0f} s: {cut}/{n})",
        f"leak share after 1st refusal: {pct([x['leak_share'] for x in xs], fmt='.3f')}  "
        f"(allowed/total: {sum(x['allowed_after_first'] for x in xs)}/"
        f"{sum(x['polls_after_first'] for x in xs)})",
        f"open time D_eff = int p_allow dt (s): {pct([x['d_eff'] for x in xs])}  "
        f"(IAM inline deny, Step 3 v3: mean 29.5 s, range 21.0-38.3; scripts/expD_figure.py)",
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
    NUMBERS.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


def leftovers():
    iam = s.client("iam")
    roles = [r["RoleName"] for p in iam.get_paginator("list_roles").paginate()
             for r in p["Roles"] if r["RoleName"].startswith(PREFIX)]
    buckets = [b["Name"] for b in s.client("s3").list_buckets()["Buckets"]
               if b["Name"].startswith(PREFIX)]
    return roles, buckets


def teardown():
    roles, buckets = leftovers()
    for r in roles:
        delete_role(r)
    for b in buckets:
        delete_bucket(b)
    print(f"teardown: deleted roles {roles}, buckets {buckets}")


def check():
    roles, buckets = leftovers()
    print(f"left over: roles {roles}, buckets {buckets}")


if __name__ == "__main__":
    {"measure": measure, "report": report,
     "teardown": teardown, "check": check}[sys.argv[1]](*[a for a in sys.argv[2:] if not a.startswith("--")])

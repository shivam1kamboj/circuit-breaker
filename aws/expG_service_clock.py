"""Experiment G: how fast does the same IAM session deny bite on other services?

Exp. F showed the service sets the clock (SSM: 8 s start + 7-min leak tail; S3: clean step at ~32 s).
Here: the same IAM inline session deny alone, timed on Secrets Manager (GetSecretValue) and
DynamoDB (GetItem). Design as in aws/step3_enforcement.py v3 / aws/expD_resource_enforce.py:
fresh role + fresh resource per trial, poll every POLL s, QUIET s quiet window, CUTOFF s cutoff,
undo = delete the deny. Every poll is saved.

Raw data: data/expG_<service>.json   Numbers: figures/expG_<service>_numbers.txt

Usage (after `aws login --region us-east-2`):
    python aws/expG_service_clock.py measure secrets 5
    python aws/expG_service_clock.py measure dynamodb 5
    python aws/expG_service_clock.py report secrets
    python aws/expG_service_clock.py teardown          # delete any test role, secret or table left over
    python aws/expG_service_clock.py check
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

sys.path.insert(0, str(Path(__file__).resolve().parent))
from expD_resource_enforce import iam_deny_session, pct, summarize  # noqa: E402

REGION = "us-east-2"
PREFIX = "cbpoc-expg"
IAM_DENY = "cbpoc-session-deny"
POLL, CUTOFF, QUIET = 0.2, 900.0, 120.0
DETECT_P95 = 13.4  # s, figures/step3_detection_unique.txt
ROOT = Path(__file__).resolve().parents[1]
DENIED = ("AccessDeniedException", "AccessDenied")

s = boto3.Session(region_name=REGION)


# ---- per-service resource, allow statement and test call -------------------------------------

def make_secret(name):
    arn = s.client("secretsmanager").create_secret(Name=name, SecretString="0")["ARN"]
    return arn, {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": arn}


def drop_secret(name):
    s.client("secretsmanager").delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True)


def call_secret(c, name):
    c.get_secret_value(SecretId=name)


def make_table(name):
    ddb = s.client("dynamodb")
    arn = ddb.create_table(TableName=name, BillingMode="PAY_PER_REQUEST",
                           AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}],
                           KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}])["TableDescription"]["TableArn"]
    ddb.get_waiter("table_exists").wait(TableName=name)
    ddb.put_item(TableName=name, Item={"k": {"S": "ping"}})
    return arn, {"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": arn}


def drop_table(name):
    s.client("dynamodb").delete_table(TableName=name)


def call_table(c, name):
    c.get_item(TableName=name, Key={"k": {"S": "ping"}})


SERVICES = {"secrets": ("secretsmanager", make_secret, drop_secret, call_secret),
            "dynamodb": ("dynamodb", make_table, drop_table, call_table)}


# ---- trial -------------------------------------------------------------------------------------

def create_role(role, acct, allow):
    iam = s.client("iam")
    iam.create_role(RoleName=role, MaxSessionDuration=3600,
                    AssumeRolePolicyDocument=json.dumps({
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow",
                                       "Principal": {"AWS": f"arn:aws:iam::{acct}:root"},
                                       "Action": "sts:AssumeRole"}]}))
    iam.put_role_policy(RoleName=role, PolicyName="cbpoc-allow-read",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [allow]}))


def delete_role(role):
    iam = s.client("iam")
    for p in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=p)
    iam.delete_role(RoleName=role)


def victim(client_name, role_arn, name):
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
    return boto3.client(client_name, region_name=REGION, aws_access_key_id=c["AccessKeyId"],
                        aws_secret_access_key=c["SecretAccessKey"],
                        aws_session_token=c["SessionToken"])


def allowed(call, c, res):
    try:
        call(c, res)
        return True
    except ClientError as e:
        if e.response["Error"]["Code"] in DENIED:
            return False
        raise


def watch(call, c, res, t0, want):
    polls, t_first, t_last_other = [], None, None
    while True:
        now = time.time()
        if now - t0 > CUTOFF:
            return polls, False
        ok = allowed(call, c, res)
        polls.append((round(now - t0, 3), ok))
        if ok == want:
            t_first = t_first or now
        else:
            t_last_other = now
        if t_first and now - max(t_first, t_last_other or 0) > QUIET:
            return polls, True
        time.sleep(POLL)


def trial(svc, i, acct):
    client_name, make, drop, call = SERVICES[svc]
    stamp = int(time.time())
    role, res, name = f"{PREFIX}-{svc}-{stamp}-{i}", f"{PREFIX}-{stamp}-{i}", f"victim-{stamp}-{i}"
    _, allow = make(res)
    try:
        create_role(role, acct, allow)
        c = victim(client_name, f"arn:aws:iam::{acct}:role/{role}", name)
        t_ready = time.time()
        while not allowed(call, c, res):
            if time.time() - t_ready > 180:
                raise RuntimeError("victim session never worked")
            time.sleep(1)
        warm = time.time() - t_ready

        iam = s.client("iam")
        t_apply = time.time()
        iam.put_role_policy(RoleName=role, PolicyName=IAM_DENY, PolicyDocument=iam_deny_session(name))
        ack = time.time() - t_apply
        block, blocked = watch(call, c, res, t_apply, want=False)

        t_undo = time.time()
        iam.delete_role_policy(RoleName=role, PolicyName=IAM_DENY)
        undo, restored = watch(call, c, res, t_undo, want=True)
    finally:
        try:
            delete_role(role)
        finally:
            drop(res)
    return {"service": svc, "role": role, "resource": res, "session": name, "warmup": warm,
            "api_ack": ack, "blocked": blocked, "block_polls": block,
            "restored": restored, "undo_polls": undo}


def raw(svc):
    return ROOT / f"data/expG_{svc}.json"


def measure(svc, n=5):
    acct = s.client("sts").get_caller_identity()["Account"]
    p = raw(svc)
    data = json.loads(p.read_text()) if p.exists() else []
    for _ in range(int(n)):
        r = trial(svc, len(data), acct)
        data.append(r)
        p.write_text(json.dumps(data))
        x = summarize(r)
        print(f"{svc} trial {len(data)}: first refusal {x['first_refusal']} s, full block "
              f"{x['full_block'] if r['blocked'] else f'not by {CUTOFF:.0f} s'}, leak share "
              f"{x['leak_share']}, undo complete {x['undo_complete']}", flush=True)
    report(svc)


def report(svc):
    import numpy as np
    data = json.loads(raw(svc).read_text())
    xs = [summarize(r) for r in data]
    n = len(xs)
    cut = sum(not r["blocked"] for r in data)
    ucut = sum(not r["restored"] for r in data)
    full = [CUTOFF if x["full_block"] is None else x["full_block"] for x in xs]
    total95 = DETECT_P95 + float(np.percentile(full, 95))
    gate = "Go" if total95 <= 60 else ("Adjust" if total95 <= 600 else "Stop")
    test = {"secrets": "secretsmanager:GetSecretValue", "dynamodb": "dynamodb:GetItem"}[svc]
    lines = [
        f"Experiment G: IAM inline session deny alone, timed on {svc}, fresh role + resource per trial",
        f"region {REGION}, test call {test} every {POLL} s, cutoff {CUTOFF:.0f} s, "
        f"quiet window {QUIET:.0f} s, {n} trials, {time.strftime('%Y-%m-%d %H:%M')}",
        f"first refusal (s):          {pct([x['first_refusal'] for x in xs])}",
        f"full block (s):             {pct([x['full_block'] for x in xs], CUTOFF)}  "
        f"(cut off at {CUTOFF:.0f} s: {cut}/{n})",
        f"leak share after 1st refusal: {pct([x['leak_share'] for x in xs], fmt='.3f')}  "
        f"(allowed/total: {sum(x['allowed_after_first'] for x in xs)}/"
        f"{sum(x['polls_after_first'] for x in xs)})",
        f"open time D_eff = int p_allow dt (s): {pct([x['d_eff'] for x in xs])}",
        f"undo, first allowed call (s):  {pct([x['undo_first_allow'] for x in xs])}",
        f"undo, last refused call (s):   {pct([x['undo_complete'] for x in xs], CUTOFF)}  "
        f"(not settled by {CUTOFF:.0f} s: {ucut}/{n})",
        f"Phase 1 gate: p95 detect {DETECT_P95} s + p95 full block = {total95:.1f} s -> {gate}",
        "per trial: first refusal | full block | leak share | open time | undo complete",
    ]
    f = lambda v: "cut" if v is None else f"{v:.1f}"
    for x in xs:
        ls = "n/a" if x["leak_share"] is None else f"{x['leak_share']:.3f}"
        lines.append(f"  {f(x['first_refusal'])} | {f(x['full_block'])} | {ls} | "
                     f"{x['d_eff']:.1f} | {f(x['undo_complete'])}")
    (ROOT / f"figures/expG_{svc}_numbers.txt").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


def leftovers():
    iam = s.client("iam")
    roles = [r["RoleName"] for p in iam.get_paginator("list_roles").paginate()
             for r in p["Roles"] if r["RoleName"].startswith(PREFIX)]
    secrets = [x["Name"] for p in s.client("secretsmanager").get_paginator("list_secrets").paginate()
               for x in p["SecretList"] if x["Name"].startswith(PREFIX)]
    tables = [t for p in s.client("dynamodb").get_paginator("list_tables").paginate()
              for t in p["TableNames"] if t.startswith(PREFIX)]
    return roles, secrets, tables


def teardown():
    roles, secrets, tables = leftovers()
    for r in roles:
        delete_role(r)
    for x in secrets:
        drop_secret(x)
    for t in tables:
        drop_table(t)
    print(f"teardown: deleted roles {roles}, secrets {secrets}, tables {tables}")


def check():
    roles, secrets, tables = leftovers()
    print(f"left over: roles {roles}, secrets {secrets}, tables {tables}")


if __name__ == "__main__":
    {"measure": measure, "report": report,
     "teardown": teardown, "check": check}[sys.argv[1]](*sys.argv[2:])

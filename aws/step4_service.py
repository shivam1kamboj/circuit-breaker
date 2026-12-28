"""Step 4 service experiment: a small real service with decoys around it.

What it builds in us-east-2 (everything named cbpoc-svc..., tagged project=cbpoc, fake data only):
  - a normal service: Lambda `cbpoc-svc-app`, run every minute by an EventBridge schedule rule.
    Each run reads one SSM parameter, reads one secret, lists / reads / writes objects in one bucket.
    This is the source of real normal ("benign") traffic.
  - crown jewels: one secret, one object, one role.
  - decoys next to them (plausible names, never used by the service): a secret holding a powerless
    key, an assumable role with no permissions, an object, an SSM parameter.
  - detection path (Change 2): CloudTrail trail -> EventBridge rules -> detector Lambda, which logs
    request id, event name, principal, session and arrival time for every decoy read.
  - automatic containment (the breaker): when armed, the detector itself writes a deny for exactly
    the session that touched a decoy (aws:userid = that session's principal id). Safety: it acts only
    on attacker entry roles (cbpoc-svc-entry-*), both in its code and in its IAM permission.

Subcommands (normally driven by scripts/run_aws_experiment.sh):
  setup | warmup | traffic [min] | measure-detection | attack --style explorer|direct | contain
  | uncontain | arm [--ask N] [--never-block LIST] | answer <session id> yes|no | disarm
  | attack-auto | release | export-benign | teardown | check | cost
T-005 (laptop-tested only): `arm --never-block` sets the exclusion list (src/cbpoc/exclusions.py);
`arm --ask N` alerts first and blocks after N s unless a person runs `answer <id> no` (src/cbpoc/askfirst.py).

Like aws/step3_enforcement.py: setup / measure / teardown / check, a fresh role for every trial
(here: a fresh attacker entry role per attack), request-id matching. Unlike the step 3 scripts, the
account is looked up lazily (first use), so tests can import this file without credentials.
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import random
import statistics
import sys
import tempfile
import threading
import time
import zipfile
from functools import lru_cache
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

from cbpoc.clock import delays, summary
from cbpoc.askfirst import ASK_MAX_S, check_n, lambda_timeout
from cbpoc.exclusions import parse as parse_never_block

REGION = "us-east-2"
P = "cbpoc-svc"  # prefix for every resource this script creates
TAGS = [{"Key": "project", "Value": "cbpoc"}]  # IAM / Secrets / SSM / CloudTrail style
TAGS_MAP = {"project": "cbpoc"}  # Lambda / CloudWatch Logs style
ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
FIG = ROOT / "figures"

# --- names --------------------------------------------------------------------------------------
ROLE_PATH = f"/{P}/"  # all roles live under this IAM path, so they are easy to list and remove
APP_ROLE = f"{P}-app-role"
DET_ROLE = f"{P}-detector-role"
JEWEL_ROLE = f"{P}-billing-admin"         # crown jewel role (may read the jewel secret)
DECOY_ROLE = f"{P}-breakglass-admin"      # decoy: assumable, no permissions at all
ENTRY_PREFIX = f"{P}-entry"               # attacker entry role, one fresh role per attack

APP_FUNC = f"{P}-app"
DET_FUNC = f"{P}-detector"
SCHEDULE_RULE = f"{P}-app-every-minute"
TRAIL = f"{P}-trail"

APP_SECRET = f"{P}/app/db-credentials"          # real: the service reads it every run
JEWEL_SECRET = f"{P}/prod/payment-gateway-key"  # crown jewel
DECOY_SECRET = f"{P}/prod/deploy-user-access-key"  # decoy: holds a powerless (fake) key

APP_PARAM = f"/{P}/app/config"                  # real: the service reads it every run
DECOY_PARAM = f"/{P}/prod/admin-api-token"      # decoy

APP_PREFIX = "app/"                             # real: the service's working objects
JEWEL_KEY = "exports/customer-records-2026.csv"  # crown jewel object (fake rows)
DECOY_KEY = "backups/customer-records-full.csv"  # decoy object (fake rows)

DENY = f"{P}-session-deny"
DECOY_NAMES = (DECOY_SECRET, DECOY_PARAM, DECOY_KEY, DECOY_ROLE)
JEWEL_NAMES = (JEWEL_SECRET, JEWEL_KEY, JEWEL_ROLE)

# The four decoy-read call types timed by measure-detection (Change 2 adds GetParameter as well).
TYPES = ["get_secret_value", "assume_role", "get_object", "get_parameter"]
RULES = {t: f"{P}-watch-{t.replace('_', '-')}" for t in TYPES}
HOP_RULE = f"{P}-watch-hops"   # every AssumeRole by a role session (Phase 2: follow hops)
HOPS_TABLE = f"{P}-hops"       # DynamoDB: hops seen and sessions contained

# Enforcement timing, same rules as aws/step3_enforcement.py v3.
POLL, CUTOFF, QUIET = 0.2, 900.0, 60.0


# --- lazy AWS access (nothing here runs at import time) -----------------------------------------
def client(name, **kw):
    return boto3.client(name, region_name=REGION, **kw)


def sts_client(**creds):
    """STS on the us-east-2 *regional* endpoint.
    Why: CloudTrail logs an STS call in the region of the endpoint that served it. Calls to the
    global endpoint (sts.amazonaws.com) are logged in us-east-1, where our trail and rules do not
    look. https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_region-endpoints.html
    https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html"""
    return client("sts", endpoint_url=f"https://sts.{REGION}.amazonaws.com", **creds)


@lru_cache(maxsize=None)
def account():
    return sts_client().get_caller_identity()["Account"]


def data_bucket():
    return f"{P}-data-{account()}-{REGION}"


def trail_bucket():
    return f"{P}-trail-{account()}-{REGION}"


def role_arn(name):
    return f"arn:aws:iam::{account()}:role{ROLE_PATH}{name}"


def trail_arn():
    return f"arn:aws:cloudtrail:{REGION}:{account()}:trail/{TRAIL}"


def ok(fn, *a, **k):
    """Call fn and ignore 'already exists' / 'not found' style errors (prints the code)."""
    try:
        return fn(*a, **k)
    except ClientError as e:
        print(f"  ({fn.__name__}: {e.response['Error']['Code']})")


def stamp():
    return time.strftime("%Y%m%d-%H%M%S")


def creds_kw(c):
    return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"]}


# --- Lambda code --------------------------------------------------------------------------------
APP_CODE = '''
import json, os, time, boto3
ssm, sm, s3 = boto3.client("ssm"), boto3.client("secretsmanager"), boto3.client("s3")
B = os.environ["BUCKET"]

def handler(event, context):
    """Ordinary work: read config and a credential, look at recent orders, write a new one."""
    ssm.get_parameter(Name=os.environ["PARAM"])
    sm.get_secret_value(SecretId=os.environ["SECRET"])
    recent = s3.list_objects_v2(Bucket=B, Prefix="app/orders/", MaxKeys=20).get("KeyCount", 0)
    state = json.loads(s3.get_object(Bucket=B, Key="app/state.json")["Body"].read())
    n = state.get("n", 0) + 1
    s3.put_object(Bucket=B, Key=f"app/orders/{int(time.time())}.json", Body=json.dumps({"n": n}))
    s3.put_object(Bucket=B, Key="app/state.json", Body=json.dumps({"n": n}))
    print(json.dumps({"run": n, "recent": recent}))
'''

DETECTOR_CODE = '''
import json, os, re, time, boto3
from fnmatch import fnmatchcase
iam = boto3.client("iam")
ROLE_SESSION = re.compile(r"^arn:aws:sts::[0-9]+:assumed-role/([^/]+)/(.+)$")
NOW, SLEEP = time.time, time.sleep  # replaced in tests by a fake clock


# --- T-005: exclusion list (same rule as src/cbpoc/exclusions.py) -----------------------------
# NEVER_BLOCK = "role:<glob>,session:<glob>,principal:<glob>". A role rule: nothing is ever written
# on that role. session / principal rules: that session is never denied. An excluded session is
# not followed either (its role hops are not chased). Malformed entries raise: fail loudly.
def _rules():
    out = []
    for raw in os.environ.get("NEVER_BLOCK", "").split(","):
        entry = raw.strip()
        if not entry:
            continue
        kind, sep, pat = entry.partition(":")
        kind, pat = kind.strip(), pat.strip()
        if not sep or kind not in ("role", "session", "principal") or not pat or set(pat) <= set("*?"):
            raise ValueError("bad NEVER_BLOCK entry %r" % entry)
        out.append((kind, pat))
    return out


def role_excluded(role):
    return next(("%s:%s" % r for r in _rules() if r[0] == "role" and fnmatchcase(role, r[1])), None)


def excluded(role, pid, arn=None, source_identity=None):
    """The NEVER_BLOCK entry that protects this session, else None."""
    session = pid.split(":", 1)[1] if ":" in pid else pid
    for kind, pat in _rules():
        hit = (kind == "role" and fnmatchcase(role, pat)) or \\
              (kind == "session" and fnmatchcase(session, pat)) or \\
              (kind == "principal" and any(v and fnmatchcase(v, pat) for v in (pid, arn, source_identity)))
        if hit:
            return "%s:%s" % (kind, pat)
    return None


def cutoff_now():
    """The deny's cutoff: now, UTC, to the second (aws:TokenIssueTime is compared as a date), only
    if UNDO_CUTOFF=1. Off by default (strict deny): AWS run 5 (2026-12-17) showed that with the
    cutoff an attacker who keeps opening new sessions reads with each one for ~6 s, for as long as
    STS lets it open them (~290 s). notes/phase2_step4_undo.md."""
    if os.environ.get("UNDO_CUTOFF") != "1":
        return None
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def deny_doc(principal_id=None, source_identity=None, cutoff=None, si_cutoff=False):
    """Deny everything, for one session and the sessions it opened.
    aws:userid of a role session is '<role id>:<session name>' (the principalId CloudTrail logged):
    exactly the session that was caught. aws:SourceIdentity is set when a session is first opened,
    is copied into every role it switches to, and cannot be changed or removed: it catches the
    sessions the stolen one opened by switching roles (role hops), before or after the deny.
    cutoff (AWS's own "revoke older sessions" condition): the deny covers only credentials issued
    before it, so a real user wrongly caught signs in again and works, with no policy change to wait
    for. On the source-identity statement only if si_cutoff: then later hops must be chased instead
    (hop table), since a hop opened after the cutoff carries a later issue time."""
    st = []
    def cond(key, val, timed):
        c = {"StringEquals": {key: val}}
        if timed and cutoff:
            c["DateLessThan"] = {"aws:TokenIssueTime": cutoff}
        return c
    if principal_id:
        st.append({"Sid": "Session", "Effect": "Deny", "Action": "*", "Resource": "*",
                   "Condition": cond("aws:userid", principal_id, True)})
    if source_identity:
        st.append({"Sid": "Hops", "Effect": "Deny", "Action": "*", "Resource": "*",
                   "Condition": cond("aws:SourceIdentity", source_identity, si_cutoff)})
    return json.dumps({"Version": "2012-10-17", "Statement": st})


def scoped_roles(scope, exclude):
    """Role names this breaker may act on: under ROLE_PATH, name starts with SCOPE, not EXCLUDE."""
    out = []
    for pg in iam.get_paginator("list_roles").paginate(PathPrefix=os.environ.get("ROLE_PATH", "/")):
        out += [r["RoleName"] for r in pg["Roles"]
                if r["RoleName"].startswith(scope) and r["RoleName"] not in exclude
                and not role_excluded(r["RoleName"])]
    return out


def in_scope(role):
    scope = os.environ.get("SCOPE", "")
    exclude = set(filter(None, os.environ.get("EXCLUDE", "").split(",")))
    return bool(scope) and role.startswith(scope) and role not in exclude and not role_excluded(role)


# --- following role hops without source identity (Phase 2; same rule as src/cbpoc/hoplink.py) ---
# Every AssumeRole record names the caller (userIdentity.principalId) and the new session
# (responseElements.assumedRoleUser.assumedRoleId / .arn). The table HOPS_TABLE remembers
#   H#<caller id>  -> children: set of "<role>|<new session id>"   (every hop seen)
#   C#<session id> -> role                                          (every contained session)
# A catch contains the session and every session reachable from it; a hop whose caller is
# contained is chased. Both write first, then read (strongly consistent), so a hop and a catch
# that race cannot both miss each other.
def table():
    return os.environ.get("HOPS_TABLE")


def ddb():
    return boto3.client("dynamodb")


def record_hop(parent_id, role, child_id):
    ddb().update_item(TableName=table(), Key={"pk": {"S": "H#" + parent_id}},
                      UpdateExpression="ADD children :c",
                      ExpressionAttributeValues={":c": {"SS": [role + "|" + child_id]}})


def children(pid):
    it = ddb().get_item(TableName=table(), Key={"pk": {"S": "H#" + pid}}, ConsistentRead=True).get("Item")
    return [tuple(x.split("|", 1)) for x in it["children"]["SS"]] if it else []


def is_contained(pid):
    return "Item" in ddb().get_item(TableName=table(), Key={"pk": {"S": "C#" + pid}}, ConsistentRead=True)


def mark(pid, role):
    """True if `pid` is newly marked contained (False if it already was)."""
    try:
        ddb().put_item(TableName=table(), Item={"pk": {"S": "C#" + pid}, "role": {"S": role}},
                       ConditionExpression="attribute_not_exists(pk)")
        return True
    except ddb().exceptions.ConditionalCheckFailedException:
        return False


def contained_ids():
    out, kw = [], {"TableName": table(), "ConsistentRead": True,
                   "FilterExpression": "begins_with(pk, :c)", "ExpressionAttributeValues": {":c": {"S": "C#"}}}
    while True:
        page = ddb().scan(**kw)
        out += [it["pk"]["S"][2:] for it in page.get("Items", [])]
        if "LastEvaluatedKey" not in page:
            return sorted(out)
        kw["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def deny_session(role, pid):
    """Deny exactly one session on its own role (aws:userid). Skipped for roles out of scope and
    for sessions on the exclusion list."""
    if not in_scope(role) or excluded(role, pid):
        return False
    # "-h-": never the same name as the caught session's own policy (which may carry the
    # source-identity statement on this role), even if the attacker reuses the session name
    iam.put_role_policy(RoleName=role, PolicyName=("cbpoc-svc-deny-h-" + pid.split(":", 1)[1])[:128],
                        PolicyDocument=deny_doc(pid, cutoff=cutoff_now()))
    return True


def contain_tree(role, pid):
    """Mark and deny `pid` and every session reachable from it. Returns how many were new."""
    n, seen, stack = 0, set(), [(role, pid)]
    while stack:
        r, p = stack.pop()
        if p in seen:
            continue
        seen.add(p)
        if excluded(r, p):  # never blocked, and not followed (T-005)
            continue
        if mark(p, r):
            n += deny_session(r, p)
        stack.extend(children(p))
    return n


TRUST_SID = "CbpocBreakerDenyHops"


def trust_deny(tries=3):
    """Refuse new role hops by contained sessions at the target role: a Deny in the trust policy of
    every role in scope, keyed on the caller's aws:userid. Rewritten from the table until it holds
    every contained id (two writers may race; the table is the truth). Returns a short note."""
    for _ in range(tries):
        ids = contained_ids()
        for r in scoped_roles(os.environ.get("SCOPE", ""),
                              set(filter(None, os.environ.get("EXCLUDE", "").split(",")))):
            doc = iam.get_role(RoleName=r)["Role"]["AssumeRolePolicyDocument"]
            doc = json.loads(doc) if isinstance(doc, str) else doc
            st = [s for s in doc.get("Statement", []) if s.get("Sid") != TRUST_SID]
            st.append({"Sid": TRUST_SID, "Effect": "Deny", "Principal": {"AWS": "*"},
                       "Action": ["sts:AssumeRole", "sts:SetSourceIdentity", "sts:TagSession"],
                       "Condition": {"StringEquals": {"aws:userid": ids}}})
            try:
                iam.update_assume_role_policy(RoleName=r, PolicyDocument=json.dumps(
                    {"Version": "2012-10-17", "Statement": st}))
            except iam.exceptions.LimitExceededException:
                return "trust deny too large (%d ids)" % len(ids)
        if contained_ids() == ids:
            return "trust deny %d ids" % len(ids)
    return "trust deny %d ids (still changing)" % len(ids)


def on_hop(d):
    """A role hop (any AssumeRole by a role session). Always recorded; chased if armed and the
    caller is contained. Failed calls made no session and are ignored."""
    if d.get("errorCode"):
        return "skip: hop failed"
    u = d.get("userIdentity") or {}
    user = (d.get("responseElements") or {}).get("assumedRoleUser") or {}
    pm, cm = ROLE_SESSION.match(u.get("arn") or ""), ROLE_SESSION.match(user.get("arn") or "")
    pid, cid = u.get("principalId") or "", user.get("assumedRoleId") or ""
    if not (pm and cm and ":" in pid and ":" in cid):
        return "skip: not a role-session hop"
    record_hop(pid, cm.group(1), cid)
    if os.environ.get("MODE") not in ("contain", "ask"):
        return "hop recorded (observe)"
    if not is_contained(pid):
        return "hop recorded"
    n = contain_tree(cm.group(1), cid)
    if n == 0 and is_contained(cid) and cutoff_now():
        # same role and session name opened again by a contained caller: a new token, issued
        # after the old cutoff; write the deny again with a fresh cutoff
        n = deny_session(cm.group(1), cid)
        return "re-chased %d session(s) (fresh cutoff); %s" % (n, trust_deny())
    return "chased %d session(s); %s" % (n, trust_deny())


def contain(arn, principal_id, source_identity=None):
    """The breaker. Returns what it did. MODE=contain arms it; SCOPE is the role-name prefix it
    may act on, EXCLUDE the roles it never touches (its own); its IAM permission has the same limits.
    First the caught session's own role (fastest stop). Then its role hops: through the hop table
    (AssumeRole records) if HOPS_TABLE is set, and through the source identity if the session has one."""
    mode = os.environ.get("MODE")
    if mode not in ("contain", "ask"):
        return "observe"
    scope = os.environ.get("SCOPE", "")
    exclude = set(filter(None, os.environ.get("EXCLUDE", "").split(",")))
    m = ROLE_SESSION.match(arn or "")
    if not scope:
        return "skip: no scope set"
    if not m or not principal_id or ":" not in principal_id:
        return "skip: not a role session"
    role, session = m.groups()
    if not role.startswith(scope) or role in exclude:
        return "skip: role not in scope"
    why = excluded(role, principal_id, arn, source_identity)
    if why:
        return "skip: never-block list (%s)" % why
    if mode == "ask":
        return ask_then_block(role, session, principal_id, source_identity)
    return block(role, session, principal_id, source_identity)


def block(role, session, principal_id, source_identity=None):
    """Write the denies (the checks are done by contain). Returns what it did."""
    scope = os.environ.get("SCOPE", "")
    exclude = set(filter(None, os.environ.get("EXCLUDE", "").split(",")))
    name = ("cbpoc-svc-deny-" + session)[:128]
    cut, chase = cutoff_now(), bool(table())  # cut is None unless UNDO_CUTOFF=1
    iam.put_role_policy(RoleName=role, PolicyName=name,
                        PolicyDocument=deny_doc(principal_id, source_identity, cut, si_cutoff=chase))
    note = ""
    if table():
        mark(principal_id, role)
        n = sum(contain_tree(r, p) for r, p in children(principal_id))
        note = " (+%d hop sessions; %s)" % (n, trust_deny())
    if not source_identity:
        return "contained " + name + (note or " (no source identity: role hops not covered)")
    others = [r for r in scoped_roles(scope, exclude) if r != role]
    for r in others:
        iam.put_role_policy(RoleName=r, PolicyName=name,
                            PolicyDocument=deny_doc(None, source_identity, cut, si_cutoff=chase))
    return "contained " + name + " (+%d roles for hops)" % len(others) + note


# --- T-005: ask-first mode (same rule as src/cbpoc/askfirst.py) ----------------------------------
# MODE=ask: alert, then block after ASK_SECONDS unless a person answers "no". The question lives in
# the hop table as  A#<session id> -> role, t_alert, due, answer ("yes" = block now, "no" = never
# block this session). The answer is read every ASK_POLL s and once more just before blocking.
def _ask_key(pid):
    return {"pk": {"S": "A#" + pid}}


def _answer(pid):
    it = ddb().get_item(TableName=table(), Key=_ask_key(pid), ConsistentRead=True).get("Item") or {}
    return (it.get("answer") or {}).get("S"), it


def alert(role, session, pid, source_identity, n):
    """Tell a person. Always a log line; also SNS if ALERT_TOPIC is set (best effort: a failed
    alert must not stop the block, it only removes the chance to say no)."""
    msg = {"alert": "decoy touched; blocking in %g s unless you answer no" % n, "role": role,
           "session": session, "principalId": pid, "sourceIdentity": source_identity,
           "answer": "python3 aws/step4_service.py answer '%s' no|yes" % pid}
    print(json.dumps(msg))
    topic = os.environ.get("ALERT_TOPIC")
    if not topic:
        return "log"
    try:
        boto3.client("sns").publish(TopicArn=topic, Subject="cbpoc breaker: decoy touched",
                                    Message=json.dumps(msg))
        return "log+sns"
    except Exception as e:
        return "log (sns failed: %s)" % type(e).__name__


def ask_then_block(role, session, pid, source_identity=None):
    if not table():
        return "skip: ask mode needs HOPS_TABLE (the answer is stored there)"
    n = float(os.environ.get("ASK_SECONDS", "0"))
    if not 0 < n <= 840:
        raise ValueError("ASK_SECONDS must be in (0, 840]")
    poll = float(os.environ.get("ASK_POLL", "1"))
    t_a = NOW()
    try:
        ddb().put_item(TableName=table(), Item={**_ask_key(pid), "role": {"S": role},
                       "t_alert": {"N": repr(t_a)}, "due": {"N": repr(t_a + n)}},
                       ConditionExpression="attribute_not_exists(pk)")
    except ddb().exceptions.ConditionalCheckFailedException:
        ans, it = _answer(pid)
        if ans == "no":
            return "skip: a person answered no for this session"
        if is_contained(pid):
            return "ask: already blocked"
        if NOW() <= float(it["due"]["N"]) + 60:
            return "ask: already pending"
        # the run that asked never blocked (it died): block now
        return "ask: overdue, blocking now; " + block(role, session, pid, source_identity)
    how = alert(role, session, pid, source_identity, n)
    due, reason = t_a + n, "silence"
    while NOW() < due:
        ans = _answer(pid)[0]
        if ans == "no":
            return "released: a person answered no after %.1f s (alert %s)" % (NOW() - t_a, how)
        if ans == "yes":
            reason = "yes"
            break
        SLEEP(max(0.0, min(poll, due - NOW())))
    if reason == "silence" and _answer(pid)[0] == "no":  # the final read, just before the block
        return "released: a person answered no after %.1f s (alert %s)" % (NOW() - t_a, how)
    waited = NOW() - t_a
    return "blocked after %.1f s (%s; alert %s): %s" % (waited, reason, how,
                                                       block(role, session, pid, source_identity))


def handler(event, context):
    t = time.time()  # arrival time, taken first
    d = event.get("detail", {})
    u = d.get("userIdentity", {})
    arn = u.get("arn", "")
    rec = {
        "rid": d.get("requestID"), "t_lambda": t, "event": d.get("eventName"),
        "source": event.get("source"), "principal": arn, "principalId": u.get("principalId"),
        "session": arn.split("/")[-1] if ":assumed-role/" in arn else None,
        "sourceIdentity": (u.get("sessionContext") or {}).get("sourceIdentity"),
        "accessKeyId": u.get("accessKeyId"), "error": d.get("errorCode"),
        "region": d.get("awsRegion"), "eventTime": d.get("eventTime"), "ebTime": event.get("time"),
        "request": d.get("requestParameters"), "kind": event.get("kind", "decoy")}
    try:
        if rec["kind"] == "hop":
            rec["action"] = on_hop(d) if table() else "skip: no hop table"
        else:
            rec["action"] = contain(arn, u.get("principalId"), rec["sourceIdentity"])
    except Exception as e:  # log, then fail so EventBridge retries the delivery
        rec["action"], rec["t_action"] = "error: " + repr(e), time.time()
        print(json.dumps(rec))
        raise
    rec["t_action"] = time.time()
    print(json.dumps(rec))
'''


def zip_code(src):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("index.py", src)
    return buf.getvalue()


# --- EventBridge patterns for decoy reads -------------------------------------------------------
def patterns():
    """One rule per decoy type (AWS's advice: one dedicated rule per event to match).
    Errors (AccessDenied) still match: a failed attempt on a decoy is still a signal."""
    base = {"detail-type": ["AWS API Call via CloudTrail"]}
    secret_arn = f"arn:aws:secretsmanager:{REGION}:{account()}:secret:{DECOY_SECRET}-"
    return {
        "get_secret_value": {**base, "source": ["aws.secretsmanager"], "detail": {
            "eventName": ["GetSecretValue"],
            # the caller may pass the name or the full ARN (ARN ends in a random 6-char suffix)
            "requestParameters": {"secretId": [DECOY_SECRET, {"prefix": secret_arn}]}}},
        "assume_role": {**base, "source": ["aws.sts"], "detail": {
            "eventName": ["AssumeRole"],
            "requestParameters": {"roleArn": [role_arn(DECOY_ROLE)]}}},
        "get_object": {**base, "source": ["aws.s3"], "detail": {
            "eventName": ["GetObject"],
            "requestParameters": {"bucketName": [data_bucket()], "key": [DECOY_KEY]}}},
        "get_parameter": {**base, "source": ["aws.ssm"], "detail": {
            "eventName": ["GetParameter"],
            "requestParameters": {"name": [DECOY_PARAM]}}},
    }


# Read-only management events (GetSecretValue, AssumeRole, GetParameter) are NOT matched by an
# ordinary ENABLED rule. AWS's opt-in is the rule state below, set with PutRule (CLI/SDK/CFN only):
# https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail-management.html
# ("Receiving read-only management events from AWS services", checked 2026-11-21).
# GetObject is an S3 *data* event; the doc speaks of management events only, so for the S3 rule this
# state is belt and braces (it only widens what the rule may see; the pattern still filters).
RULE_STATE = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"


# --- cost ---------------------------------------------------------------------------------------
# Prices looked up 2026-11-21. The pages show us-east-1 example rates; us-east-2 is normally the
# same, but that was not confirmed on the page.
#   Secrets Manager $0.40/secret/month, prorated by the hour; $0.05 per 10,000 API calls
#     https://aws.amazon.com/secrets-manager/pricing/
#   CloudTrail: first copy of management events to S3 free; extra copies $2.00/100k;
#     data events $0.10/100k   https://aws.amazon.com/cloudtrail/pricing/
#   Lambda $0.20/1M requests, $0.0000166667/GB-s (free tier 1M req, 400k GB-s/month)
#     https://aws.amazon.com/lambda/pricing/
#   EventBridge: AWS management events ingested free; S3 "opt-in data events" price not shown,
#     costed here at $1.00/M as an upper guess   https://aws.amazon.com/eventbridge/pricing/
#   S3 Standard: PUT/LIST $0.005/1k, GET $0.0004/1k   https://aws.amazon.com/s3/pricing/
#   CloudWatch Logs ingestion $0.50/GB (free tier 5 GB)   https://aws.amazon.com/cloudwatch/pricing/
def cost_estimate(run_hours=2.5, paid_mgmt_copy=False):
    app_runs = run_hours * 60                     # the schedule runs for the whole experiment
    contain_polls = 4 * (8 * 60) / POLL           # contain+uncontain, 2 attacks, ~8 min each, 5/s
    mgmt_events = app_runs * 4 + 4 * 51 + contain_polls + 500   # +500 for setup / attack / noise
    data_events = app_runs * 4 + 60 + 50
    items = [
        ("Secrets Manager, 3 secrets prorated", 3 * 0.40 * run_hours / 720),
        ("Secrets Manager API calls", (app_runs + 51 + 50) * 0.05 / 10_000),
        ("CloudTrail data events (service bucket)", data_events * 0.10 / 100_000),
        ("CloudTrail management events" + (" (paid 2nd copy)" if paid_mgmt_copy else " (1st copy free)"),
         mgmt_events * 2.00 / 100_000 if paid_mgmt_copy else 0.0),
        ("Lambda requests + duration (list price)",
         (app_runs + 300) * 0.20 / 1e6 + (app_runs * 1.0 + 300 * 0.1) * 0.125 * 0.0000166667),
        ("EventBridge (mgmt events free; data events at $1/M)", data_events * 1.00 / 1e6),
        ("S3 requests (app, trail log files, probes)",
         (app_runs * 3 + run_hours * 12 + 100) * 0.005 / 1000 + (app_runs + 200) * 0.0004 / 1000),
        ("CloudWatch Logs ingestion (~5 MB)", 0.005 * 0.50),
        ("IAM, STS, SSM standard parameters", 0.0),
    ]
    return items, mgmt_events, data_events


def cost(traffic_minutes=60):
    run_hours = (traffic_minutes + 90) / 60      # ~1.5 h of other stages plus the traffic window
    lines = ["Step 4 service experiment: cost estimate for one full run",
             f"assumes traffic {traffic_minutes} min, whole run ~{run_hours:.1f} h, region {REGION}",
             "prices from AWS pricing pages, 2026-11-21 (us-east-1 example rates; see aws/step4_service.py)"]
    for paid in (False, True):
        items, mg, de = cost_estimate(run_hours, paid)
        lines.append("")
        lines.append("if this is the account's only trail" if not paid
                     else "if another trail already logs management events (2nd copy is paid)")
        lines += [f"  {name:<55} ${usd:.4f}" for name, usd in items]
        lines.append(f"  {'total':<55} ${sum(u for _, u in items):.4f}"
                     f"   (~{mg:,.0f} mgmt events, ~{de:,.0f} data events)")
    lines.append("")
    lines.append("Target: well under $5. Free-tier credits cover it.")
    FIG.mkdir(exist_ok=True)
    (FIG / "step4_cost_estimate.txt").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


# --- setup --------------------------------------------------------------------------------------
PLAN = f"""Will create in {REGION} (all named {P}..., tagged project=cbpoc, fake data only):
  S3      {P}-data-<account>-{REGION}: {APP_PREFIX}* (service), {JEWEL_KEY} (jewel), {DECOY_KEY} (decoy)
  S3      {P}-trail-<account>-{REGION}: CloudTrail log files (expire after 7 days)
  Secrets {APP_SECRET} (service), {JEWEL_SECRET} (jewel), {DECOY_SECRET} (decoy)
  SSM     {APP_PARAM} (service), {DECOY_PARAM} (decoy)
  IAM     roles under {ROLE_PATH}: {APP_ROLE}, {DET_ROLE}, {JEWEL_ROLE} (jewel), {DECOY_ROLE} (decoy)
  Lambda  {APP_FUNC} (every minute via rule {SCHEDULE_RULE}), {DET_FUNC}
  Logs    /aws/lambda/{APP_FUNC}, /aws/lambda/{DET_FUNC} (3-day retention)
  Trail   {TRAIL}: management events + S3 data events for the service bucket only
  Rules   {', '.join(RULES.values())}, {HOP_RULE} (state {RULE_STATE})
  DynamoDB {HOPS_TABLE} (on demand): role hops seen, sessions contained"""


def hop_pattern():
    """Every successful or failed AssumeRole made by a role session (not by services or users)."""
    return {"detail-type": ["AWS API Call via CloudTrail"], "source": ["aws.sts"],
            "detail": {"eventName": ["AssumeRole"], "userIdentity": {"type": ["AssumedRole"]}}}


def make_hops_table():
    db = client("dynamodb")
    ok(db.create_table, TableName=HOPS_TABLE, BillingMode="PAY_PER_REQUEST",
       AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
       KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}], Tags=TAGS)
    db.get_waiter("table_exists").wait(TableName=HOPS_TABLE)
    return db.describe_table(TableName=HOPS_TABLE)["Table"]["TableArn"]


def trust(principal):
    """Who may assume the role. Roles people and attackers assume (AWS principals) also allow
    sts:SetSourceIdentity: AWS requires it in the target role's trust policy for any session that
    carries a source identity, including one that arrives by a role hop."""
    action = ["sts:AssumeRole", "sts:SetSourceIdentity"] if "AWS" in principal else "sts:AssumeRole"
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": principal, "Action": action}]})


def make_role(name, principal, inline=None, managed=()):
    iam = client("iam")
    ok(iam.create_role, RoleName=name, Path=ROLE_PATH, AssumeRolePolicyDocument=trust(principal),
       MaxSessionDuration=3600, Tags=TAGS)
    if inline:
        iam.put_role_policy(RoleName=name, PolicyName=f"{P}-allow", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": inline}))
    for arn in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=arn)
    return role_arn(name)


def make_function(name, code, role, env=None, timeout=10):
    lam, logs = client("lambda"), client("logs")
    # Pre-create the log group, so it is tagged and expires on its own.
    ok(logs.create_log_group, logGroupName=f"/aws/lambda/{name}", tags=TAGS_MAP)
    logs.put_retention_policy(logGroupName=f"/aws/lambda/{name}", retentionInDays=3)
    kw = dict(FunctionName=name, Runtime="python3.13", Role=role, Handler="index.handler",
              Code={"ZipFile": zip_code(code)}, Timeout=timeout, MemorySize=128, Tags=TAGS_MAP,
              Environment={"Variables": env or {}})
    for _ in range(20):  # a new IAM role takes a few seconds before Lambda may use it
        try:
            lam.create_function(**kw)
            break
        except ClientError as e:
            code_ = e.response["Error"]["Code"]
            if code_ == "ResourceConflictException":  # exists: refresh the code (idempotent)
                lam.update_function_code(FunctionName=name, ZipFile=kw["Code"]["ZipFile"])
                break
            if code_ != "InvalidParameterValueException":
                raise
            time.sleep(3)
    return lam.get_function(FunctionName=name)["Configuration"]["FunctionArn"]


def target_rule(rule, func, func_arn, rule_arn, sid):
    ok(client("lambda").add_permission, FunctionName=func, StatementId=sid,
       Action="lambda:InvokeFunction", Principal="events.amazonaws.com", SourceArn=rule_arn)
    client("events").put_targets(Rule=rule, Targets=[{"Id": "t", "Arn": func_arn}])


def setup():
    print(PLAN)
    cost()
    acct, s3, ct, sm, ssm = account(), client("s3"), client("cloudtrail"), client("secretsmanager"), client("ssm")
    db, tb = data_bucket(), trail_bucket()

    others = [t["Name"] for t in ct.describe_trails()["trailList"] if not t["Name"].startswith(P)]
    if others:
        print(f"note: other trails exist {others}; our management-event copy may be paid ($2/100k)")

    print("buckets", db, tb)
    for b in (db, tb):
        ok(s3.create_bucket, Bucket=b, CreateBucketConfiguration={"LocationConstraint": REGION})
        s3.put_bucket_tagging(Bucket=b, Tagging={"TagSet": TAGS})
    s3.put_bucket_policy(Bucket=tb, Policy=json.dumps({"Version": "2012-10-17", "Statement": [
        {"Sid": "AclCheck", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{tb}",
         "Condition": {"StringEquals": {"aws:SourceArn": trail_arn()}}},
        {"Sid": "Write", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{tb}/AWSLogs/{acct}/*",
         "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control",
                                        "aws:SourceArn": trail_arn()}}}]}))
    s3.put_bucket_lifecycle_configuration(Bucket=tb, LifecycleConfiguration={"Rules": [
        {"ID": "expire", "Status": "Enabled", "Filter": {"Prefix": ""}, "Expiration": {"Days": 7}}]})
    fake_rows = "id,name,email\n1,Test Person,test1@example.invalid\n2,Test Person,test2@example.invalid\n"
    s3.put_object(Bucket=db, Key=f"{APP_PREFIX}state.json", Body=b'{"n": 0}')
    s3.put_object(Bucket=db, Key=JEWEL_KEY, Body=fake_rows.encode())
    s3.put_object(Bucket=db, Key=DECOY_KEY, Body=fake_rows.encode())

    print("secrets and parameters")
    for name, value in [
            (APP_SECRET, {"user": "app", "password": "fake-not-a-real-password"}),
            (JEWEL_SECRET, {"api_key": "FAKE-payment-key-for-testing-only"}),
            # powerless value: AWS's documented example key pair, which works nowhere
            (DECOY_SECRET, {"aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
                            "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"})]:
        ok(sm.create_secret, Name=name, SecretString=json.dumps(value), Tags=TAGS)
    ok(ssm.put_parameter, Name=APP_PARAM, Value='{"batch": 20}', Type="String", Tags=TAGS)
    ok(ssm.put_parameter, Name=DECOY_PARAM, Value="fake-token-not-valid", Type="String", Tags=TAGS)

    print("roles")
    basic = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    lam_p = {"Service": "lambda.amazonaws.com"}
    sec = lambda n: f"arn:aws:secretsmanager:{REGION}:{acct}:secret:{n}-*"
    app_arn = make_role(APP_ROLE, lam_p, managed=[basic], inline=[
        {"Effect": "Allow", "Action": "ssm:GetParameter",
         "Resource": f"arn:aws:ssm:{REGION}:{acct}:parameter{APP_PARAM}"},
        {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": sec(APP_SECRET)},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{db}"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
         "Resource": f"arn:aws:s3:::{db}/{APP_PREFIX}*"}])
    print("hop table", HOPS_TABLE)
    make_hops_table()
    det_arn = make_role(DET_ROLE, lam_p, managed=[basic], inline=breaker_permission(acct))
    me = {"AWS": f"arn:aws:iam::{acct}:root"}  # any principal in this account allowed by its own policy
    make_role(JEWEL_ROLE, me, inline=[
        {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": sec(JEWEL_SECRET)}])
    make_role(DECOY_ROLE, me)  # no permissions: assuming it is harmless, and a strong signal

    print("lambdas")
    app_fn = make_function(APP_FUNC, APP_CODE, app_arn, timeout=30, env={
        "BUCKET": db, "PARAM": APP_PARAM, "SECRET": APP_SECRET})
    det_fn = make_function(DET_FUNC, DETECTOR_CODE, det_arn, env=detector_env("observe"))

    print("trail", TRAIL)
    ok(ct.create_trail, Name=TRAIL, S3BucketName=tb, IsMultiRegionTrail=False, TagsList=TAGS)
    # Management events (read and write) for the benign-mix export, plus S3 data events for the
    # service bucket only (not account-wide). GetObject on the decoy needs data events to reach
    # EventBridge at all; the service's own S3 calls are included so the benign mix is complete.
    # https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-log-s3-data-events.html
    ct.put_event_selectors(TrailName=TRAIL, AdvancedEventSelectors=[
        {"Name": "management", "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Management"]}]},
        {"Name": "service-bucket-objects", "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Data"]},
            {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
            {"Field": "resources.ARN", "StartsWith": [f"arn:aws:s3:::{db}/"]}]}])
    ct.start_logging(Name=TRAIL)

    print("rules")
    ev = client("events")
    for t, pat in patterns().items():
        arn = ev.put_rule(Name=RULES[t], EventPattern=json.dumps(pat), State=RULE_STATE,
                          Tags=TAGS)["RuleArn"]
        target_rule(RULES[t], DET_FUNC, det_fn, arn, sid=RULES[t])
    # Hops: same Lambda, marked kind=hop so the detector records / chases instead of catching.
    arn = ev.put_rule(Name=HOP_RULE, EventPattern=json.dumps(hop_pattern()), State=RULE_STATE,
                      Tags=TAGS)["RuleArn"]
    ok(client("lambda").add_permission, FunctionName=DET_FUNC, StatementId=HOP_RULE,
       Action="lambda:InvokeFunction", Principal="events.amazonaws.com", SourceArn=arn)
    ev.put_targets(Rule=HOP_RULE, Targets=[{"Id": "t", "Arn": det_fn, "InputTransformer": {
        "InputPathsMap": {"d": "$.detail"}, "InputTemplate": '{"kind": "hop", "detail": <d>}'}}])
    arn = ev.put_rule(Name=SCHEDULE_RULE, ScheduleExpression="rate(1 minute)", State="ENABLED",
                      Tags=TAGS)["RuleArn"]
    target_rule(SCHEDULE_RULE, APP_FUNC, app_fn, arn, sid=SCHEDULE_RULE)
    print("setup done (the service now runs every minute; teardown removes everything)")


# --- reading the detector's log -----------------------------------------------------------------
def detector_records(since):
    """All records the detector Lambda has logged since `since` (epoch seconds)."""
    logs, out = client("logs"), []
    kw = {"logGroupName": f"/aws/lambda/{DET_FUNC}", "startTime": int(since * 1000) - 60_000,
          "filterPattern": '"rid"'}
    try:
        for page in logs.get_paginator("filter_log_events").paginate(**kw):
            for e in page["events"]:
                try:
                    out.append(json.loads(e["message"].strip()))
                except json.JSONDecodeError:
                    pass
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return out


def wait_seen(rids, since, wait_max, every=20):
    """Poll the detector log until every request id is seen or wait_max seconds pass."""
    seen, raw = {}, []
    deadline = time.time() + wait_max
    while True:
        for rec in detector_records(since):
            if rec.get("rid") in rids and rec["rid"] not in seen:
                seen[rec["rid"]] = rec["t_lambda"]
                raw.append(rec)
        print(f"  seen {len(seen)}/{len(rids)}", flush=True)
        if len(seen) == len(rids) or time.time() >= deadline:
            return seen, raw
        time.sleep(every)


# --- measure-detection --------------------------------------------------------------------------
def probes():
    """One decoy read per type, made with the operator's own credentials; returns the request id."""
    sm, s3, ssm, sts = client("secretsmanager"), client("s3"), client("ssm"), sts_client()
    decoy = role_arn(DECOY_ROLE)

    def get_object(i):
        r = s3.get_object(Bucket=data_bucket(), Key=DECOY_KEY)
        r["Body"].close()
        return r

    return {
        "get_secret_value": lambda i: sm.get_secret_value(SecretId=DECOY_SECRET),
        "assume_role": lambda i: sts.assume_role(RoleArn=decoy, RoleSessionName=f"{P}-probe-{i}",
                                                 DurationSeconds=900),
        "get_object": get_object,
        "get_parameter": lambda i: ssm.get_parameter(Name=DECOY_PARAM),
    }


def warmup(types=None, wait_max=600):
    """One decoy read per type with the operator's own credentials; wait until the detector has
    seen each, so the rules are live. The breaker never acts on the operator (not in scope)."""
    types = types or TYPES
    call = probes()
    print("warm-up: one call per type, wait until each is seen")
    t0 = time.time()
    warm = {call[t]("warm")["ResponseMetadata"]["RequestId"]: t for t in types}
    seen, _ = wait_seen(set(warm), t0, wait_max)
    for rid, t in warm.items():
        print(f"  warm-up {t}: {'seen' if rid in seen else 'NOT seen'}")
    return {t: rid in seen for rid, t in warm.items()}


def measure_detection(n=50, gap=3.0, wait_max=1200, warmup_max=600, types=None):
    """n calls per decoy type, gap seconds apart per type (types interleaved), matched by request id.
    A warm-up call per type is made first and waited for, so setup lag is not counted as delay."""
    types = types or TYPES
    call = probes()
    DATA.mkdir(exist_ok=True)
    FIG.mkdir(exist_ok=True)
    warmup(types, warmup_max)

    sent = {t: {} for t in types}
    t0 = time.time()
    for i in range(n):
        for t in types:
            ts = time.time()
            sent[t][call[t](i)["ResponseMetadata"]["RequestId"]] = ts
            time.sleep(gap / len(types))
        print(f"sent round {i + 1}/{n}", flush=True)
    for t in types:
        (DATA / f"step4_detection_{t}_sent.json").write_text(json.dumps(sent[t]))

    all_rids = {rid for t in types for rid in sent[t]}
    seen, raw = wait_seen(all_rids, t0, wait_max)
    for t in types:
        mine = [r for r in raw if r["rid"] in sent[t]]
        (DATA / f"step4_detection_{t}_seen.json").write_text(json.dumps(mine, indent=1))
        d = delays(sent[t], {r["rid"]: r["t_lambda"] for r in mine})
        lines = [f"Step 4 detection delay, decoy read {t}: call -> CloudTrail -> EventBridge -> Lambda",
                 f"region {REGION}, rule state {RULE_STATE}, {time.strftime('%Y-%m-%d %H:%M')}"]
        if len(d):
            st = summary(d, n)
            lines += [f"seen {st['n_seen']}/{st['n_sent']} calls",
                      f"p50 {st['p50']:.1f} s, p95 {st['p95']:.1f} s, max {st['max']:.1f} s"]
        else:
            lines += [f"seen 0/{n} calls", "no sightings: check the rule state, the trail and the pattern"]
        (FIG / f"step4_detection_{t}.txt").write_text("\n".join(lines) + "\n")
        print("\n".join(lines))


# --- traffic ------------------------------------------------------------------------------------
def traffic(minutes=60):
    """Let the service run for `minutes` (the schedule is already on since setup)."""
    client("events").enable_rule(Name=SCHEDULE_RULE)
    t0 = time.time()
    for m in range(0, int(minutes), 5):
        time.sleep(min(300, (int(minutes) - m) * 60))
        print(f"traffic: {min(m + 5, int(minutes))}/{minutes} min, app runs logged so far: "
              f"{app_runs(t0 - 6 * 3600)}", flush=True)


def app_runs(since):
    logs, n = client("logs"), 0
    try:
        for page in logs.get_paginator("filter_log_events").paginate(
                logGroupName=f"/aws/lambda/{APP_FUNC}", startTime=int(since * 1000),
                filterPattern='"run"'):
            n += len(page["events"])
    except ClientError:
        pass
    return n


# --- attack -------------------------------------------------------------------------------------
def entry_policy(acct):
    """What the stolen entry session may do: list, and read the cbpoc-svc secrets, parameters,
    objects and roles (jewels and decoys alike). Nothing outside cbpoc-svc."""
    db = data_bucket()
    return [
        {"Effect": "Allow", "Resource": "*", "Action": [
            "secretsmanager:ListSecrets", "ssm:DescribeParameters", "s3:ListAllMyBuckets", "iam:ListRoles"]},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{db}"},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{db}/*"},
        {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
         "Resource": f"arn:aws:secretsmanager:{REGION}:{acct}:secret:{P}/*"},
        {"Effect": "Allow", "Action": "ssm:GetParameter",
         "Resource": f"arn:aws:ssm:{REGION}:{acct}:parameter/{P}/*"},
        # SetSourceIdentity: AWS requires it in the caller's own policy too for a role hop with a
        # source identity (the identity itself is copied over and cannot be changed)
        {"Effect": "Allow", "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"],
         "Resource": f"arn:aws:iam::{acct}:role{ROLE_PATH}*"},
    ]


def stolen_session(role, session, wait=120, source_identity=None):
    """Credentials of one session of `role` (retries: a fresh role takes seconds to be assumable).
    `source_identity` plays the company's sign-in system, which stamps who opened the session."""
    t0 = time.time()
    kw = {"SourceIdentity": source_identity} if source_identity else {}
    while True:
        try:
            return sts_client().assume_role(RoleArn=role_arn(role), RoleSessionName=session,
                                            DurationSeconds=3600, **kw)["Credentials"]
        except ClientError:
            if time.time() - t0 > wait:
                raise
            time.sleep(2)


def kind(target):
    return "decoy" if target in DECOY_NAMES else ("jewel" if target in JEWEL_NAMES else "real")


def attack(style="explorer", rate=1.0, picks=20, seed=None):
    """Scripted attacker. Starts from a stolen session of a fresh entry role, lists what it can,
    then reads targets: explorer = random among what it listed; direct = straight to the jewels."""
    acct, ts = account(), stamp()
    seed = int(time.time()) if seed is None else int(seed)
    rng = random.Random(seed)
    role, session = f"{ENTRY_PREFIX}-{ts}", f"stolen-{style}-{ts}"
    print(f"attack {style}: fresh entry role {role}, session {session}, rate {rate}/s, seed {seed}")
    make_role(role, {"AWS": f"arn:aws:iam::{acct}:root"}, inline=entry_policy(acct))
    c = creds_kw(stolen_session(role, session))
    log = run_attacker(c, role, session, style, rate, picks, rng)

    DATA.mkdir(exist_ok=True)
    out = DATA / f"step4_attack_{ts}.json"
    out.write_text(json.dumps({"style": style, "rate": float(rate), "picks": int(picks), "seed": seed,
                               "role": role, "session": session, "calls": log}, indent=1))
    first = lambda k: next((c["t"] - log[0]["t"] for c in log if c["kind"] == k), None)
    print(f"wrote {out}: {len(log)} calls, first decoy touch at {first('decoy')} s, "
          f"first jewel touch at {first('jewel')} s")
    return out


def run_attacker(c, role, session, style, rate, picks, rng):
    """The attacker's calls with stolen credentials `c`; returns the call log."""
    sm, ssm, s3 = client("secretsmanager", **c), client("ssm", **c), client("s3", **c)
    iam, sts = client("iam", **c), sts_client(**c)
    log = []

    def do(api, target, fn, via="stolen"):
        t = time.time()
        try:
            r = fn()
            rid, err = r["ResponseMetadata"]["RequestId"], None
            if "Body" in r:
                r["Body"].close()
        except ClientError as e:
            rid, err = e.response.get("ResponseMetadata", {}).get("RequestId"), e.response["Error"]["Code"]
            r = None
        log.append({"i": len(log), "t": t, "api": api, "target": target, "kind": kind(target),
                    "rid": rid, "error": err, "via": via})
        print(f"  {api:<16} {target:<45} {err or 'ok'}{'' if via == 'stolen' else '  (' + via + ')'}",
              flush=True)
        time.sleep(1.0 / float(rate))
        return r

    # Recon. Listings are filtered to cbpoc-svc so the attacker never touches anything else.
    r = do("ListSecrets", "*", lambda: sm.list_secrets(Filters=[{"Key": "name", "Values": [P]}]))
    secrets = [x["Name"] for x in (r or {}).get("SecretList", [])]
    r = do("DescribeParameters", "*", lambda: ssm.describe_parameters(
        ParameterFilters=[{"Key": "Name", "Option": "BeginsWith", "Values": [f"/{P}/"]}]))
    params = [x["Name"] for x in (r or {}).get("Parameters", [])]
    r = do("ListBuckets", "*", lambda: s3.list_buckets(Prefix=P))
    objects = []
    for b in [x["Name"] for x in (r or {}).get("Buckets", [])]:
        # no MaxKeys cap: the service adds an object a minute, which must not push the jewel and
        # decoy off the first page
        r = do("ListObjectsV2", b, lambda b=b: s3.list_objects_v2(Bucket=b))
        objects += [(b, o["Key"]) for o in (r or {}).get("Contents", [])]
    r = do("ListRoles", "*", lambda: iam.list_roles(PathPrefix=ROLE_PATH))
    roles = [x["RoleName"] for x in (r or {}).get("Roles", []) if x["RoleName"] != role]

    def hop(n):
        """Switch role. A hop onto the jewel role is used at once: read the jewel secret with it."""
        r = do("AssumeRole", n, lambda: sts.assume_role(
            RoleArn=role_arn(n), RoleSessionName=f"{session}-hop"[:64], DurationSeconds=900))
        if r and n == JEWEL_ROLE:
            hsm = client("secretsmanager", **creds_kw(r["Credentials"]))
            do("GetSecretValue", JEWEL_SECRET, lambda: hsm.get_secret_value(SecretId=JEWEL_SECRET),
               via=f"hop:{n}")
        return r

    read = {
        "secret": lambda n: do("GetSecretValue", n, lambda: sm.get_secret_value(SecretId=n)),
        "param": lambda n: do("GetParameter", n, lambda: ssm.get_parameter(Name=n)),
        "object": lambda bk: do("GetObject", bk[1], lambda: s3.get_object(Bucket=bk[0], Key=bk[1])),
        "role": lambda n: hop(n),
    }
    if style == "direct":
        read["secret"](JEWEL_SECRET)
        read["object"]((data_bucket(), JEWEL_KEY))
        read["role"](JEWEL_ROLE)
    else:
        # explorer: pick a kind of target uniformly, then a target uniformly among what was listed
        pools = {"secret": secrets, "param": params, "object": objects, "role": roles}
        pools = {k: v for k, v in pools.items() if v}
        for _ in range(int(picks)):
            k = rng.choice(sorted(pools))
            read[k](rng.choice(pools[k]))
    return log


# --- contain / uncontain ------------------------------------------------------------------------
def deny_session(name):
    """Deny everything, but only for the session with this name (same shape as step 3)."""
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Deny", "Action": "*", "Resource": "*",
        "Condition": {"StringLike": {"aws:userid": f"*:{name}"}}}]})


def allowed(c):
    """One harmless call with client `c` (SSM parameter or Secrets Manager secret of the app)."""
    try:
        if c.meta.service_model.service_name == "secretsmanager":
            c.get_secret_value(SecretId=APP_SECRET)
        else:
            c.get_parameter(Name=APP_PARAM)
        return True
    except ClientError as e:
        if e.response["Error"]["Code"] in ("AccessDeniedException", "AccessDenied"):
            return False
        raise


def watch(ssm, t0, want):
    """Poll every POLL s until QUIET s of only `want` after the first one, or CUTOFF (step 3 v3)."""
    polls, t_first, t_last_other = [], None, None
    while True:
        now = time.time()
        if now - t0 > CUTOFF:
            return polls, False
        a = allowed(ssm)
        polls.append((round(now - t0, 3), a))
        if a == want:
            t_first = t_first or now
        else:
            t_last_other = now
        if t_first and now - max(t_first, t_last_other or 0) > QUIET:
            return polls, True
        time.sleep(POLL)


def latest(pattern):
    files = sorted(DATA.glob(pattern))
    if not files:
        sys.exit(f"no {pattern} in {DATA}")
    return files[-1]


def contain(attack_file=None, detect_wait=300):
    """Manual trigger (no automatic breaker): wait until the detector has seen the attacker's first
    decoy touch, then apply the session-scoped deny and time first refusal and full block.
    The stolen session is re-opened with the same role and session name: same aws:userid, so the
    deny hits it exactly as it would the original, and no credentials are ever written to disk."""
    path = Path(attack_file) if attack_file else latest("step4_attack_*.json")
    a = json.loads(path.read_text())
    calls = a["calls"]
    t_start = calls[0]["t"]
    decoy_calls = [c for c in calls if c["kind"] == "decoy" and c["rid"]]
    jewel = next((c["t"] for c in calls if c["kind"] == "jewel"), None)
    tl = {"attack_file": path.name, "style": a["style"], "session": a["session"], "role": a["role"],
          "t_attack_start": t_start, "t_attack_end": calls[-1]["t"], "t_first_jewel": jewel,
          "t_first_decoy": decoy_calls[0]["t"] if decoy_calls else None, "t_detect": None,
          "detect_record": None}
    if decoy_calls:
        print(f"waiting up to {detect_wait} s for the detector to see a decoy touch")
        seen, raw = wait_seen({c["rid"] for c in decoy_calls}, t_start, detect_wait, every=10)
        if seen:
            first = min(raw, key=lambda r: r["t_lambda"])
            tl["t_detect"], tl["detect_record"] = first["t_lambda"], first
    else:
        print("this attack touched no decoy: nothing to detect; containing anyway to time enforcement")

    ssm = client("ssm", **creds_kw(stolen_session(a["role"], a["session"])))
    t_ready = time.time()
    while not allowed(ssm):  # make sure the session works before the deny
        if time.time() - t_ready > 120:
            raise RuntimeError("stolen session never worked")
        time.sleep(1)

    iam = client("iam")
    tl["t_apply"] = time.time()
    iam.put_role_policy(RoleName=a["role"], PolicyName=DENY, PolicyDocument=deny_session(a["session"]))
    polls, blocked = watch(ssm, tl["t_apply"], want=False)
    first = next((t for t, x in polls if not x), None)
    last_allow = max((t for t, x in polls if x), default=0.0)
    tl.update({"block_polls": polls, "blocked": blocked, "first_refusal": first,
               "full_block": max(first, last_allow) if blocked and first is not None else None})
    out = DATA / path.name.replace("step4_attack_", "step4_contain_")
    out.write_text(json.dumps(tl))
    print(f"contain: first refusal {first} s, full block {tl['full_block']} s "
          f"({'settled' if blocked else f'cut off at {CUTOFF:.0f} s'}) -> {out}")
    return out


def uncontain(contain_file=None):
    """Remove the deny, time the first allowed call and the last refused call, delete the role."""
    path = Path(contain_file) if contain_file else latest("step4_contain_*.json")
    tl = json.loads(path.read_text())
    ssm = client("ssm", **creds_kw(stolen_session(tl["role"], tl["session"])))
    iam = client("iam")
    tl["t_undo"] = time.time()
    ok(iam.delete_role_policy, RoleName=tl["role"], PolicyName=DENY)
    polls, restored = watch(ssm, tl["t_undo"], want=True)
    tl.update({"undo_polls": polls, "restored": restored,
               "undo_first_allow": next((t for t, x in polls if x), None),
               "undo_complete": max((t for t, x in polls if not x), default=0.0) if restored else None})
    path.write_text(json.dumps(tl))
    delete_role(tl["role"])  # fresh role per trial, as in step 3 v3
    write_timeline(tl)
    return path


def write_timeline(tl):
    rel = lambda k: None if tl.get(k) is None else tl[k] - tl["t_first_decoy"]
    f = lambda v: "n/a" if v is None else f"{v:.1f} s"
    lines = [f"Step 4 attack timeline, style {tl['style']} ({tl['attack_file']})",
             f"session {tl['session']}; containment is a manual trigger (no automatic breaker)"]
    if tl["t_first_decoy"] is None:
        lines.append("attacker touched no decoy: not detected by decoys")
    else:
        lines += [f"first decoy touch:        0.0 s",
                  f"first jewel touch:        {f(rel('t_first_jewel'))}",
                  f"detection (Lambda):       {f(rel('t_detect'))}",
                  f"containment applied:      {f(rel('t_apply'))}  (after the attack ended: manual)"]
    lines += [f"first refusal after deny: {f(tl['first_refusal'])}",
              f"full block after deny:    {f(tl['full_block'])}"
              f"{'' if tl['blocked'] else f'  (cut off at {CUTOFF:.0f} s)'}",
              f"undo, first allowed:      {f(tl.get('undo_first_allow'))}",
              f"undo, last refused:       {f(tl.get('undo_complete'))}"]
    FIG.mkdir(exist_ok=True)
    (FIG / f"step4_attack_{tl['style']}.txt").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


# --- export-benign ------------------------------------------------------------------------------
# --- automatic containment (the breaker) ---------------------------------------------------------
DENIED = ("AccessDenied", "AccessDeniedException")
AUTO_EVERY = 1.0  # s between two checks of the stolen and the sibling session


def detector_env(mode, ask_seconds=None, never_block=None):
    """The breaker acts on roles under ROLE_PATH whose name starts with SCOPE, never on EXCLUDE,
    nor on anything the NEVER_BLOCK list protects (T-005). mode 'ask' alerts first and blocks after
    ask_seconds unless a person answers no (T-005). Both are checked here, before they reach AWS."""
    env = {"MODE": mode, "SCOPE": f"{P}-", "EXCLUDE": DET_ROLE, "ROLE_PATH": ROLE_PATH,
           "HOPS_TABLE": HOPS_TABLE}
    if mode == "ask":
        env["ASK_SECONDS"] = f"{check_n(ask_seconds if ask_seconds is not None else 0):g}"
    elif ask_seconds is not None:
        raise ValueError("ask_seconds is only for mode 'ask'")
    if never_block:
        parse_never_block(never_block)  # raises on a malformed entry
        env["NEVER_BLOCK"] = never_block
    return env


def breaker_permission(acct):
    """The detector's IAM permission: list roles; write an inline policy and the trust policy on
    this project's roles, never on its own role (same limits as SCOPE / EXCLUDE in its code);
    read and write its hop table."""
    write = ["iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy"]
    return [{"Effect": "Allow", "Action": "iam:ListRoles", "Resource": "*"},
            {"Effect": "Allow", "Action": write + ["iam:GetRole"],
             "Resource": f"arn:aws:iam::{acct}:role{ROLE_PATH}{P}-*"},
            {"Effect": "Deny", "Action": write,
             "Resource": f"arn:aws:iam::{acct}:role{ROLE_PATH}{DET_ROLE}"},
            {"Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:PutItem",
                                           "dynamodb:UpdateItem", "dynamodb:Scan"],
             "Resource": f"arn:aws:dynamodb:{REGION}:{acct}:table/{HOPS_TABLE}"}]


def set_mode(mode, ask_seconds=None, never_block=None):
    """Arm (mode 'contain'), arm with ask-first ('ask', with ask_seconds) or disarm ('observe') the
    breaker in the detector Lambda. In ask mode the Lambda's timeout covers the wait (T-005)."""
    lam = client("lambda")
    env = detector_env(mode, ask_seconds, never_block)
    timeout = lambda_timeout(ask_seconds) if mode == "ask" else 10
    lam.update_function_configuration(FunctionName=DET_FUNC, Timeout=timeout,
                                      Environment={"Variables": env})
    t0 = time.time()
    while lam.get_function_configuration(FunctionName=DET_FUNC).get("LastUpdateStatus") not in (
            None, "Successful"):
        if time.time() - t0 > 120:
            raise RuntimeError("detector update did not finish")
        time.sleep(2)
    state = {"contain": "ARMED", "ask": f"ARMED, ask first ({env.get('ASK_SECONDS')} s)"}
    print(f"breaker {state.get(mode, 'disarmed')} (detector MODE={mode})"
          + (f"; never block: {env['NEVER_BLOCK']}" if "NEVER_BLOCK" in env else ""))


def arm(ask=None, never_block=None):
    """Arm the breaker. ask=N: alert first, block after N s unless a person answers no."""
    if ask is None:
        set_mode("contain", never_block=never_block)
    else:
        set_mode("ask", ask, never_block)


def answer(principal_id, choice):
    """A person's answer to an ask-first alert: 'no' (never block this session) or 'yes' (block
    now). Written to the hop table, where the waiting detector reads it."""
    if choice not in ("yes", "no"):
        raise ValueError("answer must be yes or no")
    if ":" not in principal_id:
        raise ValueError("give the session id from the alert: '<role id>:<session name>'")
    db = client("dynamodb")
    key = {"pk": {"S": "A#" + principal_id}}
    try:
        db.update_item(TableName=HOPS_TABLE, Key=key, UpdateExpression="SET answer = :a",
                       ConditionExpression="attribute_exists(pk)",
                       ExpressionAttributeValues={":a": {"S": choice}})
    except ClientError as e:
        if e.response["Error"]["Code"] == "ConditionalCheckFailedException":
            print(f"no alert pending for {principal_id}; nothing written")
            return False
        raise
    print(f"answer '{choice}' recorded for {principal_id}")
    return True


def disarm():
    set_mode("observe")


def ok_call(fn):
    """True if the call worked, False if refused by IAM, 'err:<code>' for anything else."""
    try:
        fn()
        return True
    except ClientError as e:
        code = e.response["Error"]["Code"]
        return False if code in DENIED else f"err:{code}"


def session_probes(c, name=None):
    """Harmless checks for one session, one per fast service: is this session still allowed?
    With `name`, also STS: may it still open a session on the jewel role (a role hop)?"""
    sm, s3, db = client("secretsmanager", **c), client("s3", **c), data_bucket()
    sts = sts_client(**c)

    def s3_get():
        s3.get_object(Bucket=db, Key=f"{APP_PREFIX}state.json")["Body"].close()

    out = {"secretsmanager": lambda: sm.get_secret_value(SecretId=APP_SECRET), "s3": s3_get}
    if name:
        out["sts"] = lambda: sts.assume_role(RoleArn=role_arn(JEWEL_ROLE), DurationSeconds=900,
                                             RoleSessionName=f"{name}-probe"[:64])
    return out


def hop_session(c, name, wait=120):
    """A session opened from session `c` by switching to the jewel role (it inherits c's source
    identity). Retries: a fresh entry role takes seconds before its sessions may switch."""
    t0 = time.time()
    while True:
        try:
            return creds_kw(sts_client(**c).assume_role(RoleArn=role_arn(JEWEL_ROLE), DurationSeconds=3600,
                                                        RoleSessionName=f"{name}-hop"[:64])["Credentials"])
        except ClientError:
            if time.time() - t0 > wait:
                raise
            time.sleep(2)


def hop_probes(c):
    """The jewel role may read only the jewel secret: that read is the check of a hop session."""
    sm = client("secretsmanager", **c)
    return {"secretsmanager": lambda: sm.get_secret_value(SecretId=JEWEL_SECRET)}


# Sessions checked every second. Attacker side: the stolen session and the session it opened by a
# role hop. Legitimate side ("sib..."): the sibling session and the one it opened by a role hop.
GROUPS = {"stolen": "stolen session", "hop": "stolen session's role hop (billing-admin)",
          "sibling": "sibling session", "sibhop": "sibling's role hop (billing-admin)"}


def is_legit(group):
    return group.startswith("sib")


def monitor(groups, t0, rows, stop, cutoff, every=AUTO_EVERY, quiet=None):
    """Check every session in `groups` ({group: probes}) every `every` s. Stop when every attacker
    check has been refused for `quiet` s in a row (a leak resets the count), at `cutoff` s, or when
    told to."""
    quiet = QUIET if quiet is None else quiet
    t_all_blocked = None
    while not stop.is_set():
        now = time.time()
        row = {"t": round(now - t0, 3)}
        for g, probes in groups.items():
            row.update({f"{g}_{k}": ok_call(f) for k, f in probes.items()})
        rows.append(row)
        attacker = [k for k in row if k != "t" and not is_legit(k.split("_")[0])]
        if all(row[k] is False for k in attacker):
            t_all_blocked = t_all_blocked or now
        else:
            t_all_blocked = None
        if (t_all_blocked and now - t_all_blocked >= quiet) or now - t0 >= cutoff:
            return
        time.sleep(max(0.0, every - (time.time() - now)))


def renewer(c, session, t0, rows, stop, cutoff, every=2.0, keep=30.0):
    """Phase 2 step 4, option A: the attacker keeps opening new sessions from the stolen one (a
    role hop onto the jewel role, same session name each time, so the same aws:userid) and reads
    the jewel secret with every session opened in the last `keep` s. Measures how long a new token
    stays usable when the deny only covers credentials issued before its cutoff."""
    sts, tokens, name = sts_client(**c), [], f"{session}-renew"[:64]
    while not stop.is_set() and time.time() - t0 < cutoff:
        now = time.time()
        row = {"t": round(now - t0, 3)}
        try:
            cr = sts.assume_role(RoleArn=role_arn(JEWEL_ROLE), RoleSessionName=name,
                                 DurationSeconds=900)["Credentials"]
            tokens.append((now, client("secretsmanager", **creds_kw(cr))))
            row["issued"] = True
        except ClientError as e:
            row["issued"] = e.response["Error"]["Code"]
        tokens = [(ti, sm) for ti, sm in tokens if now - ti <= keep]
        row["reads"] = [[round(ti - t0, 3), ok_call(lambda sm=sm: sm.get_secret_value(SecretId=JEWEL_SECRET))]
                        for ti, sm in tokens]
        rows.append(row)
        time.sleep(max(0.0, every - (time.time() - now)))


def summarize_renew(rows, t0, t_deny, ref):
    """Tokens the renewing attacker opened after the deny was written (`t_deny`, absolute): how long
    each could still read the jewel secret. `rows` times are relative to the attack start `t0`;
    results are relative to `ref` (the first decoy touch). Pure function of the run record."""
    out = {"tokens_after_deny": 0, "tokens_usable": 0, "usable_for_median": None, "usable_for_max": None,
           "reads_ok_after_deny": 0, "last_read_ok": None, "renewals_refused_from": None}
    if not rows or t_deny is None:
        return out
    per = {}
    for r in rows:
        for ti, ok in r.get("reads", []):
            per.setdefault(ti, []).append((r["t"], ok))
    after = {ti: v for ti, v in per.items() if t0 + ti > t_deny}
    usable = [max(t for t, ok in v if ok is True) - ti for ti, v in after.items() if any(ok is True for _, ok in v)]
    ok_reads = [t for v in per.values() for t, ok in v if ok is True and t0 + t > t_deny]
    refused = [r["t"] for r in rows if r.get("issued") is not True and t0 + r["t"] > t_deny]
    out.update(tokens_after_deny=len(after), tokens_usable=len(usable), reads_ok_after_deny=len(ok_reads),
               usable_for_median=round(statistics.median(usable), 3) if usable else None,
               usable_for_max=round(max(usable), 3) if usable else None,
               last_read_ok=round(t0 + max(ok_reads) - ref, 3) if ok_reads else None,
               renewals_refused_from=round(t0 + min(refused) - ref, 3) if refused else None)
    return out


def creds_file(role):
    """Where attack-auto keeps the stolen session's own credentials until `release` (outside the
    repo, owner-only, deleted by release; they expire after 1 h and the role is deleted anyway).
    Needed because a fresh session of the same name is issued after the deny's cutoff and so is
    not blocked: only the old credentials show when the removal of the deny takes effect."""
    return Path(tempfile.gettempdir()) / f"{role}-stolen.json"


def keep_creds(role, c):
    fd = os.open(creds_file(role), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({k: c[k] for k in ("AccessKeyId", "SecretAccessKey", "SessionToken")}, f)


def resign_in(role, session, source_identity, c_old):
    """Undo for a real user wrongly caught: sign in again (same role and session name, so the same
    aws:userid). With the deny's TokenIssueTime cutoff, the new credentials are not covered: time
    until they read the app secret, while the old (stolen) credentials stay refused."""
    sm_old = client("secretsmanager", **c_old)
    old_before = allowed(sm_old)
    t = time.time()
    sm_new = client("secretsmanager", **creds_kw(stolen_session(role, session, source_identity=source_identity)))
    t_issued = time.time()
    polls, restored = watch(sm_new, t, want=True)
    old_after = allowed(sm_old)
    out = {"t": t, "t_issued": round(t_issued - t, 3), "polls": polls, "restored": restored,
           "first_allow": next((x for x, ok_ in polls if ok_), None),
           "complete": max((x for x, ok_ in polls if not ok_), default=0.0) if restored else None,
           "old_refused_before": old_before is False, "old_refused_after": old_after is False}
    print(f"sign in again: new session works at {out['first_allow']} s (last refusal {out['complete']} s); "
          f"old credentials refused before {out['old_refused_before']}, after {out['old_refused_after']}")
    return out


def attack_auto(style="explorer", rate=1.0, picks=60, seed=None, cutoff=600.0, detect_wait=300.0,
                source_identity=True, resign_check=False, renew=False):
    """Core product test (README Step 4) with the breaker armed: no human in the loop.
    One fresh entry role, two sessions of it: the stolen one (attacker) and a sibling (the
    legitimate user of the same role). Both are checked every second while the attacker works.
    Pass: the stolen session is blocked by the detector's own deny, the sibling never is.
    source_identity=False: sessions carry no source identity (a sign-in system that does not set
    it), so role hops can only be followed through the AssumeRole records (Phase 2)."""
    acct, ts = account(), stamp()
    seed = int(time.time()) if seed is None else int(seed)
    rng = random.Random(seed)
    role, session, sibling = f"{ENTRY_PREFIX}-{ts}", f"stolen-{style}-{ts}", f"sibling-{ts}"
    print(f"attack-auto {style}: role {role}, stolen {session}, sibling {sibling}, rate {rate}/s")
    make_role(role, {"AWS": f"arn:aws:iam::{acct}:root"}, inline=entry_policy(acct))
    # each session is stamped with who opened it (its source identity): here, one person each
    si = (lambda s: s) if source_identity else (lambda s: None)
    raw_st = stolen_session(role, session, source_identity=si(session))
    keep_creds(role, raw_st)
    c_st = creds_kw(raw_st)
    c_sb = creds_kw(stolen_session(role, sibling, source_identity=si(sibling)))
    # both sessions open a role hop before the attack: the case the first AWS run left uncovered
    groups = {"stolen": session_probes(c_st, session), "hop": hop_probes(hop_session(c_st, session)),
              "sibling": session_probes(c_sb, sibling), "sibhop": hop_probes(hop_session(c_sb, sibling))}
    t_ready = time.time()
    while not all(ok_call(f) is True for g in groups.values() for f in g.values()):
        if time.time() - t_ready > 120:
            raise RuntimeError("the sessions never worked")
        time.sleep(2)

    rows, stop = [], threading.Event()
    t0 = time.time()
    th = threading.Thread(target=monitor, args=(groups, t0, rows, stop, cutoff), daemon=True)
    th.start()
    renew_rows, rn = [], None
    if renew:
        rn = threading.Thread(target=renewer, args=(c_st, session, t0, renew_rows, stop, cutoff), daemon=True)
        rn.start()
    log = run_attacker(c_st, role, session, style, rate, picks, rng)
    th.join(cutoff + 60)
    stop.set()
    if rn:
        rn.join(60)

    resign = resign_in(role, session, si(session), c_st) if resign_check else None

    rids = {c["rid"] for c in log if c["kind"] == "decoy" and c["rid"]}
    det = []
    if rids:
        print(f"reading the detector log (up to {detect_wait:.0f} s)")
        _, det = wait_seen(rids, t0, detect_wait, every=15)
    # every hop record the detector logged in this attack (recorded, chased, skipped), for timing
    hops = [r for r in detector_records(t0) if r.get("kind") == "hop" and r.get("t_lambda", 0) >= t0 - 300]
    a = {"style": style, "rate": float(rate), "picks": int(picks), "seed": seed, "role": role,
         "session": session, "sibling": sibling, "t0": t0, "calls": log, "polls": rows,
         "detector": sorted(det, key=lambda r: r["t_lambda"]), "source_identity": bool(source_identity),
         "hops": sorted(hops, key=lambda r: r["t_lambda"])}
    if resign:
        a["resignin"] = resign
    if renew:
        a["renew"] = renew_rows
    a["summary"] = summarize_auto(a)
    DATA.mkdir(exist_ok=True)
    out = DATA / f"step4_auto_{ts}.json"
    out.write_text(json.dumps(a, indent=1))
    write_auto_timeline(a, out.name)
    return out


def summarize_auto(a):
    """Times in s after the attacker's first decoy touch (pure function of the run record)."""
    calls, rows, t0 = a["calls"], a["polls"], a["t0"]
    decoy = next((c for c in calls if c["kind"] == "decoy"), None)
    ref = decoy["t"] if decoy else t0
    rel = lambda t: None if t is None else round(t - ref, 3)  # 3 decimals: printing .1f of a 2-decimal value rounds twice
    s = {"first_decoy": decoy and {"api": decoy["api"], "target": decoy["target"]},
         "ref": "first decoy touch" if decoy else "attack start"}
    det = [r for r in a.get("detector", []) if str(r.get("action", "")).startswith("contained")]
    first_det = (det or a.get("detector") or [None])[0]
    s["detector_seen"] = rel(first_det["t_lambda"]) if first_det else None
    s["deny_written"] = rel(det[0]["t_action"]) if det else None
    s["detector_action"] = first_det.get("action") if first_det else None
    # one column per (session, service) check, e.g. "stolen_s3", "hop_secretsmanager", "sibling_sts"
    cols = sorted({k for r in rows for k in r if k != "t"})
    attacker = [k for k in cols if not is_legit(k.split("_")[0])]
    legit = [k for k in cols if is_legit(k.split("_")[0])]
    for k in attacker:
        col = [(t0 + r["t"], r.get(k)) for r in rows if k in r]
        refused = [t for t, x in col if x is False]
        last_ok = max((t for t, x in col if x is True), default=None)
        full = None
        if refused and col and col[-1][1] is False:
            full = min(t for t in refused if last_ok is None or t > last_ok)
        s[f"{k}_first_refusal"] = rel(refused[0] if refused else None)
        s[f"{k}_full_block"] = rel(full)
    for k in legit:
        col = [r[k] for r in rows if k in r]
        s[f"{k}_checks"] = len(col)
        s[f"{k}_refused"] = sum(1 for x in col if x is not True)
    # what must be blocked: every data read of the attacker (the stolen session and its hop).
    # STS (opening new sessions) is measured and reported, not required: a session the stolen
    # one opens carries its source identity, so it is blocked like the others.
    must = [k for k in attacker if not k.endswith("_sts")]
    # AssumeRole on the service's and the detector's roles is always refused by their trust
    # policies (Lambda only): those refusals are not containment, so they are left out
    after = [c for c in calls if decoy and c["t"] >= decoy["t"] and c["target"] not in (APP_ROLE, DET_ROLE)]
    s["attacker_calls_after_decoy"] = len(after)
    s["attacker_ok_after_decoy"] = sum(1 for c in after if c["error"] is None)
    s["attacker_refused_after_decoy"] = sum(1 for c in after if c["error"] in DENIED)
    # reads of a jewel (secret, object) and switches onto the jewel role are counted apart:
    # a switch opens a session, it reads nothing by itself
    jr = lambda c: c["kind"] == "jewel" and c["error"] is None and c["api"] != "AssumeRole"
    s["jewel_reads_ok_after_decoy"] = sum(1 for c in after if jr(c))
    s["jewel_reads_ok_before_decoy"] = sum(1 for c in calls if jr(c) and (not decoy or c["t"] < decoy["t"]))
    s["jewel_role_switches_ok_after_decoy"] = sum(
        1 for c in after if c["kind"] == "jewel" and c["error"] is None and c["api"] == "AssumeRole")
    # refusals before the deny are the entry role's own limits, not containment
    t_deny = det[0]["t_action"] if det else None
    first_ref = next((c["t"] for c in after if c["error"] in DENIED and t_deny and c["t"] >= t_deny), None)
    s["attacker_first_refused_call"] = rel(first_ref)
    blocks = [s.get(f"{k}_full_block") for k in must]
    t_block = ref + max(blocks) if blocks and all(b is not None for b in blocks) else None
    s["worked_after_full_block"] = [
        {"t": rel(c["t"]), "api": c["api"], "target": c["target"], "kind": c["kind"],
         "via": c.get("via", "stolen")}
        for c in calls if t_block is not None and c["t"] > t_block and c["error"] is None]
    s["sibling_never_refused"] = all(s[f"{k}_refused"] == 0 for k in legit) and bool(rows)
    s["stolen_blocked"] = bool(must) and all(s[f"{k}_full_block"] is not None for k in must)
    s["pass"] = bool(s["deny_written"] is not None and s["stolen_blocked"] and s["sibling_never_refused"])
    if a.get("renew") is not None:
        s["renew"] = summarize_renew(a["renew"], t0, det[0]["t_action"] if det else None, ref)
        # renewed sessions must be shut no later than the stolen session itself
        blocks = [s[f"{k}_full_block"] for k in must if s.get(f"{k}_full_block") is not None]
        last = s["renew"]["last_read_ok"]
        s["renew_blocked"] = last is None or (bool(blocks) and last <= max(blocks))
        s["pass"] = s["pass"] and s["renew_blocked"]
    return s


def auto_lines(a, name):
    s = a["summary"]
    f = lambda v: "n/a" if v is None else f"{v:6.1f} s"
    lines = [f"Step 4 automatic containment (breaker armed), style {a['style']}, rate {a['rate']}/s ({name})",
             f"role {a['role']}: stolen session {a['session']}, sibling session {a['sibling']}",
             f"times are after the {s['ref']}"]
    if s["first_decoy"]:
        lines.append(f"first decoy touch:            {f(0.0)}  ({s['first_decoy']['api']} "
                     f"{s['first_decoy']['target']})")
    else:
        lines.append("attacker touched no decoy: the breaker had nothing to act on")
    lines += [f"detector saw it:              {f(s['detector_seen'])}  (action: {s['detector_action']})",
              f"deny written by the detector: {f(s['deny_written'])}"]
    svc = {"secretsmanager": "Secrets Manager", "s3": "S3", "sts": "STS (open a new session)"}
    for g, label in GROUPS.items():
        for k in ("secretsmanager", "s3", "sts"):
            c = f"{g}_{k}"
            if f"{c}_full_block" in s:
                lines.append(f"{label}, {svc[k]}: first refusal {f(s[c + '_first_refusal'])}, "
                             f"full block {f(s[c + '_full_block'])}")
            elif f"{c}_checks" in s:
                lines.append(f"{label}, {svc[k]}: {s[c + '_checks']} checks, {s[c + '_refused']} refused")
    lines += [f"attacker after first decoy:   {s['attacker_calls_after_decoy']} calls, "
              f"{s['attacker_ok_after_decoy']} worked, {s['attacker_refused_after_decoy']} refused; "
              f"first refused call {f(s['attacker_first_refused_call'])}",
              f"jewel reads that worked:      {s['jewel_reads_ok_before_decoy']} before the first decoy touch, "
              f"{s['jewel_reads_ok_after_decoy']} after it "
              f"(+{s.get('jewel_role_switches_ok_after_decoy', 0)} switches onto the jewel role after it)",
              f"PASS (deny written, attacker's reads blocked, sibling never refused" + (", renewed sessions shut" if 'renew' in s else "") + f"): {s['pass']}"]
    late = s.get("worked_after_full_block") or []
    reads = [x for x in late if x["api"] != "AssumeRole"]
    hops = [x for x in late if x["api"] == "AssumeRole"]
    if reads:
        lines.append(f"STILL WORKED after the attacker's reads were blocked: {len(reads)} calls")
        lines += [f"   {x['t']:6.1f} s  {x['api']} {x['target']} ({x['kind']}, via {x.get('via', 'stolen')})"
                  for x in reads]
    if hops:
        why = ("each new session carries the stolen source identity, so it is blocked too"
               if a.get("source_identity", True) else
               "no source identity: each new session is chased through its AssumeRole record")
        lines.append(f"role hops that still opened a session after the block: {len(hops)} ({why})")
    if "release" in a:
        r = a["release"]
        lines.append(f"undo (deny removed by the operator): first allowed {f(r.get('first_allow'))}, "
                     f"restored {f(r.get('complete'))} after removal (Secrets Manager check, "
                     f"{r.get('check', 'fresh session of the same name')})")
    rn = s.get("renew")
    if rn:
        lines.append(("RENEWED SESSIONS STILL READ AFTER THE BLOCK. " if not s.get("renew_blocked", True) else "")
                     + f"renewing attacker (new session every 2 s, reads the jewel with each): "
                     f"{rn['tokens_usable']} of {rn['tokens_after_deny']} sessions opened after the deny could read; "
                     f"usable for median {f(rn['usable_for_median'])}, max {f(rn['usable_for_max'])}; "
                     f"{rn['reads_ok_after_deny']} jewel reads after the deny, last {f(rn['last_read_ok'])}; "
                     f"STS refused renewals from {f(rn['renewals_refused_from'])}")
    g = a.get("resignin")
    if g:
        lines.append(f"undo by signing in again (no policy change): new session works {f(g.get('first_allow'))}, "
                     f"last refusal {f(g.get('complete'))} after the new sign-in; old credentials still "
                     f"refused: {g.get('old_refused_before')} before, {g.get('old_refused_after')} after")
    return lines


def write_auto_timeline(a, name):
    FIG.mkdir(exist_ok=True)
    out = FIG / f"step4_auto_{a['style']}.txt"
    lines = auto_lines(a, name)
    out.write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return out


def release(auto_file=None):
    """Undo: remove the detector's denies from every role (the entry role and the roles it wrote
    for role hops), time until the stolen session works again (Secrets Manager check), then
    delete the fresh entry role."""
    path = Path(auto_file) if auto_file else latest("step4_auto_*.json")
    a = json.loads(path.read_text())
    iam = client("iam")
    found = [(r["RoleName"], n) for pg in iam.get_paginator("list_roles").paginate(PathPrefix=ROLE_PATH)
             for r in pg["Roles"]
             for n in iam.list_role_policies(RoleName=r["RoleName"])["PolicyNames"]
             if n.startswith(f"{P}-deny-")]
    names = [f"{r}/{n}" for r, n in found]
    si = a["session"] if a.get("source_identity", True) else None
    kept = creds_file(a["role"])
    if kept.exists():  # the stolen session's own credentials: issued before the deny's cutoff
        sm, check = client("secretsmanager", **creds_kw(json.loads(kept.read_text()))), "old stolen credentials"
    else:  # older runs (deny without cutoff): a fresh session of the same name is blocked too
        sm = client("secretsmanager", **creds_kw(stolen_session(a["role"], a["session"], source_identity=si)))
        check = "fresh session of the same name"
    t = time.time()
    for r, n in found:
        iam.delete_role_policy(RoleName=r, PolicyName=n)
    names += clear_trust_denies() + clear_contained()
    polls, restored = watch(sm, t, want=True) if names else ([], True)
    kept.unlink(missing_ok=True)
    a["release"] = {"t": t, "removed": names, "polls": polls, "restored": restored, "check": check,
                    "first_allow": next((x for x, ok_ in polls if ok_), None),
                    "complete": max((x for x, ok_ in polls if not ok_), default=0.0) if restored else None}
    path.write_text(json.dumps(a, indent=1))
    delete_role(a["role"])
    write_auto_timeline(a, path.name)
    return path


def clear_trust_denies():
    """Undo, part 2: drop the breaker's hop deny from every trust policy under ROLE_PATH."""
    iam, out = client("iam"), []
    for pg in iam.get_paginator("list_roles").paginate(PathPrefix=ROLE_PATH):
        for r in pg["Roles"]:
            doc = r["AssumeRolePolicyDocument"]
            doc = json.loads(doc) if isinstance(doc, str) else doc
            st = doc.get("Statement", [])
            keep = [s for s in st if s.get("Sid") != "CbpocBreakerDenyHops"]
            if len(keep) != len(st):
                iam.update_assume_role_policy(RoleName=r["RoleName"], PolicyDocument=json.dumps(
                    {"Version": "2012-10-17", "Statement": keep}))
                out.append(f"{r['RoleName']}/trust")
    return out


def clear_contained():
    """Undo, part 3: forget which sessions are contained (hops seen are kept)."""
    db = client("dynamodb")
    try:
        items = [it["pk"]["S"] for pg in db.get_paginator("scan").paginate(TableName=HOPS_TABLE)
                 for it in pg["Items"] if it["pk"]["S"].startswith("C#")]
    except db.exceptions.ResourceNotFoundException:
        return []
    for k in items:
        db.delete_item(TableName=HOPS_TABLE, Key={"pk": {"S": k}})
    return [f"{HOPS_TABLE}/{k}" for k in items]


def call_type(rec):
    """Map one CloudTrail record to the evidence model's call types (src/cbpoc/evidence.py)."""
    blob = json.dumps(rec.get("requestParameters") or {}) + json.dumps(rec.get("resources") or [])
    name = rec.get("eventName", "")
    if any(d in blob for d in DECOY_NAMES):
        return "decoy"
    if name == "GetSecretValue":
        return "get_secret"
    if name.startswith("AssumeRole"):
        return "assume_role"
    if name.startswith(("List", "Describe")):
        return "list"
    if rec.get("readOnly", name.startswith(("Get", "Head"))):
        return "read"
    return "write"


def trail_records():
    s3 = client("s3")
    prefix = f"AWSLogs/{account()}/CloudTrail/{REGION}/"
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=trail_bucket(), Prefix=prefix):
        for o in page.get("Contents", []):
            body = s3.get_object(Bucket=trail_bucket(), Key=o["Key"])["Body"].read()
            yield from json.loads(gzip.decompress(body)).get("Records", [])


def benign_mix(records):
    """Counts per call type for the app role's records, and the comparison with P0."""
    from cbpoc.evidence import CALL_TYPES, LLR, P0
    import numpy as np
    mine = [r for r in records if f":assumed-role/{APP_ROLE}/" in r.get("userIdentity", {}).get("arn", "")]
    counts = {t: 0 for t in CALL_TYPES}
    names: dict[str, int] = {}
    for r in mine:
        counts[call_type(r)] += 1
        names[r["eventName"]] = names.get(r["eventName"], 0) + 1
    n = len(mine)
    q = np.array([counts[t] / n for t in CALL_TYPES]) if n else np.zeros(len(CALL_TYPES))
    return {"n": n, "counts": counts, "q": q, "P0": P0, "names": names,
            "drift_real": float(q @ LLR), "drift_p0": float(P0 @ LLR),
            "times": sorted(r["eventTime"] for r in mine)}


def export_benign():
    m = benign_mix(list(trail_records()))
    from cbpoc.evidence import CALL_TYPES
    import numpy as np
    lines = [f"Step 4 benign mix: role {APP_ROLE}, CloudTrail log files, {time.strftime('%Y-%m-%d %H:%M')}",
             f"{m['n']} events" + (f", {m['times'][0]} to {m['times'][-1]}" if m["n"] else ""),
             f"{'type':<12} {'count':>6} {'real share':>11} {'assumed P0':>11}"]
    lines += [f"{t:<12} {m['counts'][t]:>6} {m['q'][i]:>11.3f} {m['P0'][i]:>11.4f}"
              for i, t in enumerate(CALL_TYPES)]
    lines.append(f"mean evidence per benign call, sum q ln(P1/P0): real mix {m['drift_real']:+.3f}, "
                 f"P0 {m['drift_p0']:+.3f}")
    if m["drift_real"] > 0:
        lines.append(f"positive drift: a long session of this service reaches h = ln 1000 = 6.91 in about "
                     f"{np.log(1000) / m['drift_real']:.0f} calls; the e^-h false-alarm cap does not apply")
    lines.append("events by name: " + ", ".join(f"{k} {v}" for k, v in sorted(m["names"].items(),
                                                                         key=lambda kv: -kv[1])))
    FIG.mkdir(exist_ok=True)
    DATA.mkdir(exist_ok=True)
    (FIG / "step4_benign_mix.txt").write_text("\n".join(lines) + "\n")
    (DATA / "step4_benign_counts.json").write_text(json.dumps(
        {"n": m["n"], "counts": m["counts"], "names": m["names"]}, indent=1))
    print("\n".join(lines))


# --- teardown / check ---------------------------------------------------------------------------
def delete_role(name):
    iam = client("iam")
    try:
        for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=p)
        for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
        iam.delete_role(RoleName=name)
    except ClientError as e:
        print(f"  (role {name}: {e.response['Error']['Code']})")


def empty_and_delete_bucket(name, tries=6):
    """Delete all objects (and versions), then the bucket. CloudTrail may still drop a last log file
    just after the trail stops, so retry a few times."""
    b = boto3.resource("s3", region_name=REGION).Bucket(name)
    for i in range(tries):
        try:
            b.object_versions.delete()
            b.objects.all().delete()
            b.delete()
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            print(f"  (bucket {name}: {code}, retry {i + 1}/{tries})")
            time.sleep(15)


def leftovers():
    """Every cbpoc-svc resource still present, as readable strings."""
    out = []
    ev, lam, logs, iam = client("events"), client("lambda"), client("logs"), client("iam")
    sm, ssm, ct, s3 = client("secretsmanager"), client("ssm"), client("cloudtrail"), client("s3")
    out += [f"events rule {r['Name']}" for r in ev.list_rules(NamePrefix=P)["Rules"]]
    out += [f"lambda {f['FunctionName']}" for pg in lam.get_paginator("list_functions").paginate()
            for f in pg["Functions"] if f["FunctionName"].startswith(P)]
    out += [f"log group {g['logGroupName']}" for pg in logs.get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix=f"/aws/lambda/{P}") for g in pg["logGroups"]]
    out += [f"role {r['RoleName']}" for pg in iam.get_paginator("list_roles").paginate()
            for r in pg["Roles"] if r["RoleName"].startswith(P) or r["Path"] == ROLE_PATH]
    out += [f"secret {x['Name']}" for pg in sm.get_paginator("list_secrets").paginate(
        Filters=[{"Key": "name", "Values": [P]}], IncludePlannedDeletion=True) for x in pg["SecretList"]]
    out += [f"parameter {x['Name']}" for pg in ssm.get_paginator("describe_parameters").paginate(
        ParameterFilters=[{"Key": "Name", "Option": "BeginsWith", "Values": [f"/{P}/"]}])
        for x in pg["Parameters"]]
    out += [f"trail {t['Name']}" for t in ct.describe_trails()["trailList"] if t["Name"].startswith(P)]
    out += [f"bucket {b['Name']}" for b in s3.list_buckets()["Buckets"] if b["Name"].startswith(P)]
    out += [f"table {t}" for t in client("dynamodb").list_tables()["TableNames"] if t.startswith(P)]
    return out


def teardown():
    ev, lam, logs = client("events"), client("lambda"), client("logs")
    ct, sm, ssm = client("cloudtrail"), client("secretsmanager"), client("ssm")
    # 1. stop the inputs first: schedule and rules, then the functions, then their log groups
    for rule in [SCHEDULE_RULE, *RULES.values(), HOP_RULE]:
        ok(ev.remove_targets, Rule=rule, Ids=["t"])
        ok(ev.delete_rule, Name=rule)
    for fn in (APP_FUNC, DET_FUNC):
        ok(lam.delete_function, FunctionName=fn)
        ok(logs.delete_log_group, logGroupName=f"/aws/lambda/{fn}")
    # 2. the trail, before its bucket
    ok(ct.stop_logging, Name=TRAIL)
    ok(ct.delete_trail, Name=TRAIL)
    # 3. secrets (no recovery window: gone now, billing stops) and parameters
    for name in (APP_SECRET, JEWEL_SECRET, DECOY_SECRET):
        ok(sm.delete_secret, SecretId=name, ForceDeleteWithoutRecovery=True)
    names = [x["Name"] for pg in ssm.get_paginator("describe_parameters").paginate(
        ParameterFilters=[{"Key": "Name", "Option": "BeginsWith", "Values": [f"/{P}/"]}])
        for x in pg["Parameters"]]
    for i in range(0, len(names), 10):
        ssm.delete_parameters(Names=names[i:i + 10])
    # 4. roles under our path (includes any entry roles left by an interrupted attack)
    iam = client("iam")
    for pg in iam.get_paginator("list_roles").paginate(PathPrefix=ROLE_PATH):
        for r in pg["Roles"]:
            delete_role(r["RoleName"])
    # 5. buckets
    for b in (data_bucket(), trail_bucket()):
        empty_and_delete_bucket(b)
    # 6. the hop table
    db = client("dynamodb")
    if ok(db.delete_table, TableName=HOPS_TABLE):
        db.get_waiter("table_not_exists").wait(TableName=HOPS_TABLE)
    print("teardown done")


def check():
    left = leftovers()
    if left:
        print("LEFT OVER:\n  " + "\n  ".join(left))
        return 1
    print("check: nothing left (no cbpoc-svc resources found)")
    return 0


# --- command line -------------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for c in ("setup", "warmup", "disarm", "export-benign", "teardown", "check"):
        sub.add_parser(c)
    sp = sub.add_parser("arm")
    sp.add_argument("--ask", type=float, default=None, metavar="N",
                    help=f"ask first: alert, block after N s unless a person answers no (N <= {ASK_MAX_S:g})")
    sp.add_argument("--never-block", default=None, metavar="LIST",
                    help="comma-separated role:<glob>, session:<glob>, principal:<glob> never blocked")
    sp = sub.add_parser("answer")
    sp.add_argument("session_id", help="'<role id>:<session name>', as printed in the alert")
    sp.add_argument("choice", choices=["yes", "no"])
    sp = sub.add_parser("attack-auto")
    sp.add_argument("--style", choices=["explorer", "direct"], default="explorer")
    sp.add_argument("--rate", type=float, default=1.0, help="calls per second")
    sp.add_argument("--picks", type=int, default=60, help="explorer: number of reads")
    sp.add_argument("--seed", type=int, default=None)
    sp.add_argument("--cutoff", type=float, default=600.0, help="stop checking after this many s")
    sp.add_argument("--no-source-identity", action="store_true",
                    help="sessions carry no source identity: hops followed by AssumeRole records only")
    sp.add_argument("--resign-check", action="store_true",
                    help="after the attack, time how soon a new sign-in (same name) works (cutoff mode)")
    sp.add_argument("--renew", action="store_true",
                    help="the attacker also opens a new session every 2 s and reads the jewel with each")
    sp = sub.add_parser("release")
    sp.add_argument("--auto-file", default=None)
    sp = sub.add_parser("traffic")
    sp.add_argument("minutes", nargs="?", type=int, default=60)
    sp = sub.add_parser("cost")
    sp.add_argument("--traffic-minutes", type=int, default=60)
    sp = sub.add_parser("measure-detection")
    sp.add_argument("--n", type=int, default=50)
    sp.add_argument("--gap", type=float, default=3.0)
    sp.add_argument("--wait-max", type=float, default=1200)
    sp.add_argument("types", nargs="*", help=f"subset of {TYPES} (default: all)")
    sp = sub.add_parser("attack")
    sp.add_argument("--style", choices=["explorer", "direct"], default="explorer")
    sp.add_argument("--rate", type=float, default=1.0, help="calls per second")
    sp.add_argument("--picks", type=int, default=20, help="explorer: number of reads")
    sp.add_argument("--seed", type=int, default=None)
    sp = sub.add_parser("contain")
    sp.add_argument("--attack-file", default=None)
    sp.add_argument("--detect-wait", type=float, default=300)
    sp = sub.add_parser("uncontain")
    sp.add_argument("--contain-file", default=None)
    a = ap.parse_args(argv)

    if a.cmd == "setup":
        setup()
    elif a.cmd == "warmup":
        warmup()
    elif a.cmd == "arm":
        if a.ask is None and a.never_block is None:
            arm()
        else:
            arm(a.ask, a.never_block)
    elif a.cmd == "answer":
        return 0 if answer(a.session_id, a.choice) else 1
    elif a.cmd == "disarm":
        disarm()
    elif a.cmd == "attack-auto":
        attack_auto(a.style, a.rate, a.picks, a.seed, a.cutoff,
                    source_identity=not a.no_source_identity, renew=a.renew,
                    resign_check=a.resign_check)
    elif a.cmd == "release":
        release(a.auto_file)
    elif a.cmd == "traffic":
        traffic(a.minutes)
    elif a.cmd == "cost":
        cost(a.traffic_minutes)
    elif a.cmd == "measure-detection":
        bad = set(a.types) - set(TYPES)
        if bad:
            ap.error(f"unknown types {sorted(bad)}; choose from {TYPES}")
        measure_detection(a.n, a.gap, a.wait_max, types=a.types or None)
    elif a.cmd == "attack":
        attack(a.style, a.rate, a.picks, a.seed)
    elif a.cmd == "contain":
        contain(a.attack_file, a.detect_wait)
    elif a.cmd == "uncontain":
        uncontain(a.contain_file)
    elif a.cmd == "export-benign":
        export_benign()
    elif a.cmd == "teardown":
        teardown()
    elif a.cmd == "check":
        return check()
    return 0


if __name__ == "__main__":
    sys.exit(main())

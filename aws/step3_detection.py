"""Step 3, first half: measure the real detection delay on AWS.

Path timed: API call -> CloudTrail -> EventBridge rule -> Lambda.
Test call: SSM PutParameter on /cbpoc/ping (a harmless regional write).
Delay = time the Lambda runs - time the call was sent, matched by request id.

Usage (after `aws login --region us-east-2`):
    python aws/step3_detection.py setup      # create trail, bucket, role, Lambda, rule
    python aws/step3_detection.py measure same     # 50 writes to one parameter
    python aws/step3_detection.py measure unique   # 50 writes, each to its own parameter
    python aws/step3_detection.py teardown   # delete everything setup created
"""

from __future__ import annotations

import io
import json
import sys
import time
import zipfile
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

from cbpoc.clock import delays, summary

REGION = "us-east-2"
NAME = "cbpoc"
TRAIL = f"{NAME}-trail"
ROLE = f"{NAME}-detector-role"
FUNC = f"{NAME}-detector"
RULE = f"{NAME}-ping-rule"
PARAM = f"/{NAME}/ping"
ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"

LAMBDA_CODE = '''
import json, time
def handler(event, context):
    d = event.get("detail", {})
    print(json.dumps({"rid": d.get("requestID"), "t_lambda": time.time(),
                      "eventTime": d.get("eventTime"), "ebTime": event.get("time")}))
'''

PATTERN = {
    "source": ["aws.ssm"],
    "detail-type": ["AWS API Call via CloudTrail"],
    "detail": {"eventName": ["PutParameter"],
               "requestParameters": {"name": [{"prefix": PARAM}]}},
}

s = boto3.Session(region_name=REGION)
ACCOUNT = s.client("sts").get_caller_identity()["Account"]
BUCKET = f"{NAME}-trail-{ACCOUNT}-{REGION}"
TRAIL_ARN = f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/{TRAIL}"


def ok(fn, *a, **k):
    """Call fn and ignore 'already exists' / 'not found' style errors."""
    try:
        return fn(*a, **k)
    except ClientError as e:
        code = e.response["Error"]["Code"]
        print(f"  ({fn.__name__}: {code})")


def setup():
    s3, ct = s.client("s3"), s.client("cloudtrail")
    iam, lam, ev = s.client("iam"), s.client("lambda"), s.client("events")

    print("bucket", BUCKET)
    ok(s3.create_bucket, Bucket=BUCKET,
       CreateBucketConfiguration={"LocationConstraint": REGION})
    s3.put_bucket_policy(Bucket=BUCKET, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AclCheck", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:GetBucketAcl", "Resource": f"arn:aws:s3:::{BUCKET}",
             "Condition": {"StringEquals": {"aws:SourceArn": TRAIL_ARN}}},
            {"Sid": "Write", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{BUCKET}/AWSLogs/{ACCOUNT}/*",
             "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control",
                                            "aws:SourceArn": TRAIL_ARN}}},
        ]}))
    s3.put_bucket_lifecycle_configuration(Bucket=BUCKET, LifecycleConfiguration={
        "Rules": [{"ID": "expire", "Status": "Enabled", "Filter": {"Prefix": ""},
                   "Expiration": {"Days": 7}}]})

    print("trail", TRAIL)
    ok(ct.create_trail, Name=TRAIL, S3BucketName=BUCKET, IsMultiRegionTrail=False)
    ct.start_logging(Name=TRAIL)

    print("role", ROLE)
    ok(iam.create_role, RoleName=ROLE, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}))
    iam.attach_role_policy(RoleName=ROLE, PolicyArn=(
        "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"))
    role_arn = iam.get_role(RoleName=ROLE)["Role"]["Arn"]

    print("lambda", FUNC)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("index.py", LAMBDA_CODE)
    for attempt in range(10):  # a new IAM role takes a few seconds to be usable
        try:
            lam.create_function(FunctionName=FUNC, Runtime="python3.13", Role=role_arn,
                                Handler="index.handler", Code={"ZipFile": buf.getvalue()},
                                Timeout=10, MemorySize=128)
            break
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code == "ResourceConflictException":
                print("  (function exists)")
                break
            if code != "InvalidParameterValueException":
                raise
            time.sleep(3)
    func_arn = lam.get_function(FunctionName=FUNC)["Configuration"]["FunctionArn"]

    print("rule", RULE)
    rule_arn = ev.put_rule(Name=RULE, EventPattern=json.dumps(PATTERN), State="ENABLED")["RuleArn"]
    ok(lam.add_permission, FunctionName=FUNC, StatementId="eventbridge",
       Action="lambda:InvokeFunction", Principal="events.amazonaws.com", SourceArn=rule_arn)
    ev.put_targets(Rule=RULE, Targets=[{"Id": "detector", "Arn": func_arn}])
    print("setup done")


def measure(mode="same", n=50, gap=3.0, wait_max=1200):
    """mode "same": every call writes PARAM. mode "unique": call i writes PARAM-i."""
    ssm, logs = s.client("ssm"), s.client("logs")
    DATA.mkdir(exist_ok=True)
    sent: dict[str, float] = {}
    t0 = time.time()
    for i in range(n):
        t = time.time()
        name = PARAM if mode == "same" else f"{PARAM}-{i}"
        r = ssm.put_parameter(Name=name, Value=str(i), Type="String", Overwrite=True)
        sent[r["ResponseMetadata"]["RequestId"]] = t
        print(f"sent {i + 1}/{n}", flush=True)
        time.sleep(gap)
    (DATA / f"step3_{mode}_sent.json").write_text(json.dumps(sent))

    seen: dict[str, float] = {}
    raw = []
    deadline = time.time() + wait_max
    while time.time() < deadline:
        kw = {"logGroupName": f"/aws/lambda/{FUNC}", "startTime": int(t0 * 1000) - 60_000,
              "filterPattern": '"rid"'}
        try:
            for page in logs.get_paginator("filter_log_events").paginate(**kw):
                for e in page["events"]:
                    rec = json.loads(e["message"].strip())
                    if rec["rid"] in sent and rec["rid"] not in seen:
                        seen[rec["rid"]] = rec["t_lambda"]
                        raw.append(rec)
        except ClientError as e:
            if e.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        print(f"seen {len(seen)}/{n}", flush=True)
        if len(seen) == n:
            break
        time.sleep(20)
    (DATA / f"step3_{mode}_seen.json").write_text(json.dumps(raw, indent=1))

    d = delays(sent, seen)
    if not len(d):
        print("no sightings: check the rule and that the trail is logging")
        return
    st = summary(d, n)
    lines = ["Step 3 detection delay: API call -> CloudTrail -> EventBridge -> Lambda",
             f"region {REGION}, ssm:PutParameter, mode {mode}, {time.strftime('%Y-%m-%d %H:%M')}",
             f"seen {st['n_seen']}/{st['n_sent']} calls",
             f"p50 {st['p50']:.1f} s, p95 {st['p95']:.1f} s, max {st['max']:.1f} s"]
    (ROOT / f"figures/step3_detection_{mode}.txt").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


def teardown():
    s3, ct = s.client("s3"), s.client("cloudtrail")
    iam, lam, ev = s.client("iam"), s.client("lambda"), s.client("events")
    ssm, logs = s.client("ssm"), s.client("logs")
    ok(ev.remove_targets, Rule=RULE, Ids=["detector"])
    ok(ev.delete_rule, Name=RULE)
    ok(lam.delete_function, FunctionName=FUNC)
    ok(logs.delete_log_group, logGroupName=f"/aws/lambda/{FUNC}")
    ok(iam.detach_role_policy, RoleName=ROLE, PolicyArn=(
        "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"))
    ok(iam.delete_role, RoleName=ROLE)
    ok(ct.stop_logging, Name=TRAIL)
    ok(ct.delete_trail, Name=TRAIL)
    try:
        b = s.resource("s3").Bucket(BUCKET)
        b.object_versions.delete()
        b.objects.all().delete()
        b.delete()
    except ClientError as e:
        print(f"  (bucket: {e.response['Error']['Code']})")
    names = [p["Name"] for page in ssm.get_paginator("describe_parameters").paginate(
        ParameterFilters=[{"Key": "Name", "Option": "BeginsWith", "Values": [PARAM]}])
        for p in page["Parameters"]]
    for i in range(0, len(names), 10):
        ssm.delete_parameters(Names=names[i:i + 10])
    print("teardown done")


if __name__ == "__main__":
    {"setup": setup, "measure": measure, "teardown": teardown}[sys.argv[1]](*sys.argv[2:])

"""Offline checks of aws/step4_service.py under moto (a local fake of the AWS APIs).

What moto can check: every API call is well formed, setup creates what it says, check finds it,
teardown removes all of it, the attacker / probe / benign-export code paths run end to end.
What moto cannot check (tests below are skipped with the reason): that CloudTrail events actually
reach EventBridge, the read-only opt-in, S3 data events, the STS region, IAM deny timing.
No test here contacts AWS: moto intercepts every call and the credentials are fake.
"""

from __future__ import annotations

import gzip
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("moto", reason="moto not installed (uv pip install -r requirements-dev.txt)")
from moto import mock_aws  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "aws" / "step4_service.py"


def load():
    spec = importlib.util.spec_from_file_location("step4_service", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def offline_env(tmp_path):
    """Environment with fake credentials and no access to the user's AWS config."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")}
    env.update({"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                "AWS_SESSION_TOKEN": "testing", "AWS_DEFAULT_REGION": "us-east-2",
                "AWS_CONFIG_FILE": str(tmp_path / "none"),
                "AWS_SHARED_CREDENTIALS_FILE": str(tmp_path / "none"),
                "AWS_EC2_METADATA_DISABLED": "true"})
    return env


@pytest.fixture
def svc(tmp_path, monkeypatch):
    for k in [k for k in os.environ if k.startswith("AWS_")]:
        monkeypatch.delenv(k)
    for k, v in offline_env(tmp_path).items():
        if k.startswith("AWS_"):
            monkeypatch.setenv(k, v)
    # load AWS-managed policies (AWSLambdaBasicExecutionRole), which moto skips by default
    with mock_aws(config={"iam": {"load_aws_managed_policies": True}}):
        mod = load()
        mod.DATA, mod.FIG = tmp_path / "data", tmp_path / "figures"  # never write into the repo
        mod.account.cache_clear()
        yield mod


def test_import_without_credentials(tmp_path):
    """Importing must not touch AWS (the account is looked up lazily)."""
    env = offline_env(tmp_path)
    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        env.pop(k)
    code = ("import importlib.util as u; s = u.spec_from_file_location('m', %r); "
            "m = u.module_from_spec(s); s.loader.exec_module(m); "
            "assert m.account.cache_info().currsize == 0; print('ok')" % str(SCRIPT))
    r = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True,
                       cwd=ROOT, timeout=60)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "ok"


def test_setup_check_teardown_check(svc, capsys):
    svc.setup()
    left = svc.leftovers()
    kinds = [x.split()[0] for x in left]
    assert kinds.count("lambda") == 2
    assert kinds.count("role") == 4
    assert kinds.count("secret") == 3
    assert kinds.count("parameter") == 2
    assert kinds.count("bucket") == 2
    assert kinds.count("trail") == 1
    assert kinds.count("events") == 6  # 4 decoy rules + the hop rule + the schedule
    assert kinds.count("table") == 1   # the hop table
    assert kinds.count("log") == 2
    assert svc.check() == 1

    # everything is tagged project=cbpoc and named cbpoc-svc...
    import boto3
    iam = boto3.client("iam", region_name="us-east-2")
    for r in iam.list_roles(PathPrefix=svc.ROLE_PATH)["Roles"]:
        assert r["RoleName"].startswith("cbpoc-svc")
        tags = iam.list_role_tags(RoleName=r["RoleName"])["Tags"]
        assert {"Key": "project", "Value": "cbpoc"} in tags
    # the decoy role has no permissions at all
    assert iam.list_role_policies(RoleName=svc.DECOY_ROLE)["PolicyNames"] == []
    assert iam.list_attached_role_policies(RoleName=svc.DECOY_ROLE)["AttachedPolicies"] == []
    # decoy rules carry the read-only opt-in state (moto stores it; it cannot test delivery)
    ev = boto3.client("events", region_name="us-east-2")
    for rule in svc.RULES.values():
        assert ev.describe_rule(Name=rule)["State"] == svc.RULE_STATE
    # data events only for the service bucket
    ct = boto3.client("cloudtrail", region_name="us-east-2")
    sel = ct.get_event_selectors(TrailName=svc.TRAIL)["AdvancedEventSelectors"]
    data = [s for s in sel if {"Field": "eventCategory", "Equals": ["Data"]} in s["FieldSelectors"]]
    assert len(data) == 1
    arns = [f for f in data[0]["FieldSelectors"] if f["Field"] == "resources.ARN"][0]["StartsWith"]
    assert arns == [f"arn:aws:s3:::{svc.data_bucket()}/"]
    # no resource name says "decoy"
    assert not any("decoy" in n.lower() for n in svc.DECOY_NAMES)

    svc.setup()  # idempotent: a second setup must not fail
    svc.teardown()
    assert svc.leftovers() == []
    assert svc.check() == 0


def test_measure_detection_sends_and_writes(svc):
    svc.setup()
    svc.measure_detection(n=2, gap=0, wait_max=0, warmup_max=0)
    for t in svc.TYPES:
        sent = json.loads((svc.DATA / f"step4_detection_{t}_sent.json").read_text())
        assert len(sent) == 2 and all(isinstance(v, float) for v in sent.values())
        txt = (svc.FIG / f"step4_detection_{t}.txt").read_text()
        assert "seen 0/2" in txt  # moto delivers nothing to the detector
    svc.teardown()


def test_attack_contain_uncontain_paths(svc, monkeypatch):
    """Runs the attacker and the contain / uncontain code. moto does not enforce IAM, so the deny
    never bites here: this checks the plumbing and file formats, not the timing."""
    svc.setup()
    monkeypatch.setattr(svc, "POLL", 0.01)
    monkeypatch.setattr(svc, "CUTOFF", 0.5)
    monkeypatch.setattr(svc, "QUIET", 0.1)
    for style in ("explorer", "direct"):
        path = svc.attack(style=style, rate=1000, picks=15, seed=1)
        a = json.loads(path.read_text())
        apis = [c["api"] for c in a["calls"]]
        assert apis[:3] == ["ListSecrets", "DescribeParameters", "ListBuckets"]
        assert all(c["rid"] for c in a["calls"])
        if style == "direct":
            assert {c["target"] for c in a["calls"] if c["kind"] == "jewel"} == set(svc.JEWEL_NAMES)
            assert not any(c["kind"] == "decoy" for c in a["calls"])
        cpath = svc.contain(str(path), detect_wait=0)
        tl = json.loads(cpath.read_text())
        assert tl["blocked"] is False and tl["first_refusal"] is None  # moto: deny not enforced
        svc.uncontain(str(cpath))
        tl = json.loads(cpath.read_text())
        assert tl["restored"] is True
        assert (svc.FIG / f"step4_attack_{style}.txt").exists()
        assert not any(r.startswith(f"role {a['role']}") for r in svc.leftovers())  # fresh role gone
    svc.teardown()
    assert svc.leftovers() == []


def test_export_benign_from_trail_files(svc):
    svc.setup()
    acct = svc.account()
    app = f"arn:aws:sts::{acct}:assumed-role/{svc.APP_ROLE}/{svc.APP_FUNC}"
    other = f"arn:aws:sts::{acct}:assumed-role/someone/else"
    rec = lambda name, arn, ro, req=None: {"eventName": name, "readOnly": ro, "eventTime": "t",
                                          "userIdentity": {"arn": arn}, "requestParameters": req}
    records = [rec("GetParameter", app, True), rec("GetSecretValue", app, True),
               rec("ListObjects", app, True), rec("GetObject", app, True),
               rec("PutObject", app, False), rec("PutObject", app, False),
               rec("CreateLogStream", app, False), rec("GetSecretValue", other, True)]
    import boto3
    boto3.client("s3", region_name="us-east-2").put_object(
        Bucket=svc.trail_bucket(), Key=f"AWSLogs/{acct}/CloudTrail/us-east-2/2026/11/21/x.json.gz",
        Body=gzip.compress(json.dumps({"Records": records}).encode()))
    svc.export_benign()
    counts = json.loads((svc.DATA / "step4_benign_counts.json").read_text())
    assert counts["n"] == 7
    assert counts["counts"] == {"read": 2, "write": 3, "list": 1, "assume_role": 0,
                                "get_secret": 1, "decoy": 0}
    assert "assumed P0" in (svc.FIG / "step4_benign_mix.txt").read_text()
    svc.teardown()


def test_call_type_mapping():
    svc = load()
    r = lambda name, ro=True, req=None: {"eventName": name, "readOnly": ro, "requestParameters": req}
    assert svc.call_type(r("GetSecretValue", req={"secretId": svc.APP_SECRET})) == "get_secret"
    assert svc.call_type(r("GetSecretValue", req={"secretId": svc.DECOY_SECRET})) == "decoy"
    assert svc.call_type(r("GetObject", req={"key": svc.DECOY_KEY})) == "decoy"
    assert svc.call_type(r("AssumeRole", ro=False)) == "assume_role"
    assert svc.call_type(r("ListObjects")) == "list"
    assert svc.call_type(r("DescribeParameters")) == "list"
    assert svc.call_type(r("GetParameter")) == "read"
    assert svc.call_type(r("PutObject", ro=False)) == "write"


def test_deny_policy_shape_matches_step3():
    svc = load()
    doc = json.loads(svc.deny_session("stolen-x"))
    st = doc["Statement"][0]
    assert st["Effect"] == "Deny" and st["Action"] == "*" and st["Resource"] == "*"
    assert st["Condition"] == {"StringLike": {"aws:userid": "*:stolen-x"}}


def test_patterns_match_sample_cloudtrail_events(svc):
    """The decoy patterns match a sample CloudTrail event for the decoy and not for the jewel or the
    service's own resource. Uses moto's EventBridge pattern matcher (moto has no TestEventPattern);
    it is a re-implementation, so this checks our logic, not AWS's matcher."""
    events_models = pytest.importorskip("moto.events.models", reason="moto events module missing")
    if not hasattr(events_models, "EventPattern"):
        pytest.skip("this moto version has no EventPattern matcher")
    acct = svc.account()
    pats = svc.patterns()

    def event(source, name, req):
        return {"id": "1", "detail-type": "AWS API Call via CloudTrail", "source": source,
                "account": acct, "time": "2026-11-21T00:00:00Z", "region": "us-east-2",
                "resources": [], "detail": {"eventName": name, "requestParameters": req}}

    secret_arn = f"arn:aws:secretsmanager:us-east-2:{acct}:secret:{svc.DECOY_SECRET}-AbCdEf"
    jewel_arn = f"arn:aws:secretsmanager:us-east-2:{acct}:secret:{svc.JEWEL_SECRET}-AbCdEf"
    cases = [
        ("get_secret_value", "aws.secretsmanager", "GetSecretValue", {"secretId": svc.DECOY_SECRET}, True),
        ("get_secret_value", "aws.secretsmanager", "GetSecretValue", {"secretId": secret_arn}, True),
        ("get_secret_value", "aws.secretsmanager", "GetSecretValue", {"secretId": jewel_arn}, False),
        ("get_secret_value", "aws.secretsmanager", "GetSecretValue", {"secretId": svc.APP_SECRET}, False),
        ("assume_role", "aws.sts", "AssumeRole", {"roleArn": svc.role_arn(svc.DECOY_ROLE)}, True),
        ("assume_role", "aws.sts", "AssumeRole", {"roleArn": svc.role_arn(svc.JEWEL_ROLE)}, False),
        ("get_object", "aws.s3", "GetObject", {"bucketName": svc.data_bucket(), "key": svc.DECOY_KEY}, True),
        ("get_object", "aws.s3", "GetObject", {"bucketName": svc.data_bucket(), "key": svc.JEWEL_KEY}, False),
        ("get_object", "aws.s3", "PutObject", {"bucketName": svc.data_bucket(), "key": svc.DECOY_KEY}, False),
        ("get_parameter", "aws.ssm", "GetParameter", {"name": svc.DECOY_PARAM}, True),
        ("get_parameter", "aws.ssm", "GetParameter", {"name": svc.APP_PARAM}, False),
    ]
    for t, source, name, req, want in cases:
        matcher = events_models.EventPattern(json.dumps(pats[t]), pats[t])
        assert matcher.matches_event(event(source, name, req)) is want, (t, name, req)


def test_command_line_dispatch(monkeypatch):
    """Every subcommand parses and reaches the right function (functions replaced by stubs)."""
    svc = load()
    calls = []
    for fn in ("setup", "traffic", "cost", "measure_detection", "attack", "contain", "uncontain",
               "export_benign", "teardown"):
        monkeypatch.setattr(svc, fn, lambda *a, _fn=fn, **k: calls.append((_fn, a)))
    monkeypatch.setattr(svc, "check", lambda: 1)
    assert svc.main(["setup"]) == 0
    svc.main(["traffic", "5"])
    svc.main(["measure-detection"])
    svc.main(["measure-detection", "get_object"])
    svc.main(["attack", "--style", "direct", "--rate", "2"])
    svc.main(["contain"])
    svc.main(["uncontain"])
    svc.main(["export-benign"])
    svc.main(["teardown"])
    svc.main(["cost", "--traffic-minutes", "30"])
    assert svc.main(["check"]) == 1  # check's exit code is passed through
    assert calls == [("setup", ()), ("traffic", (5,)), ("measure_detection", (50, 3.0, 1200.0)),
                     ("measure_detection", (50, 3.0, 1200.0)), ("attack", ("direct", 2.0, 20, None)),
                     ("contain", (None, 300.0)), ("uncontain", (None,)), ("export_benign", ()),
                     ("teardown", ()), ("cost", (30,))]
    with pytest.raises(SystemExit):
        svc.main(["measure-detection", "not_a_type"])


def run_wrapper(tmp_path, mode):
    """Run a copy of the wrapper in a scratch tree, so the real .run_mode is never used
    and no .venv exists there: even if the guard failed, nothing could reach AWS."""
    (tmp_path / "scripts").mkdir()
    shutil.copy(ROOT / "scripts" / "run_aws_experiment.sh", tmp_path / "scripts")
    if mode is not None:
        (tmp_path / ".run_mode").write_text(mode + "\n")
    return subprocess.run(["bash", str(tmp_path / "scripts" / "run_aws_experiment.sh"), "check"],
                          capture_output=True, text=True, timeout=30, env=offline_env(tmp_path))


@pytest.mark.parametrize("mode", [None, "laptop", "awsx"])
def test_wrapper_refuses_unless_run_mode_is_aws(tmp_path, mode):
    r = run_wrapper(tmp_path, mode)
    assert r.returncode != 0
    assert "refusing" in (r.stdout + r.stderr).lower()
    assert not (tmp_path / "data").exists()  # refused before doing anything


@pytest.mark.skip(reason="moto stores the rule state ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS "
                  "but does not deliver CloudTrail events to EventBridge; only a live run shows "
                  "that decoy reads reach the detector")
def test_read_only_management_events_reach_detector():
    pass


@pytest.mark.skip(reason="moto does not emit S3 data events from a trail; only a live run shows "
                  "GetObject on the decoy reaching EventBridge")
def test_s3_data_events_reach_detector():
    pass


@pytest.mark.skip(reason="moto does not model which region CloudTrail logs an STS call in; the "
                  "script uses the us-east-2 regional endpoint as the AWS docs require")
def test_assume_role_logged_in_us_east_2():
    pass


@pytest.mark.skip(reason="moto does not enforce IAM policies, so deny / undo timing can only be "
                  "measured on AWS")
def test_session_deny_timing():
    pass

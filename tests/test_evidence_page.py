"""The evidence page: every headline claim in evidence/ must match its recomputation from the raw
data in evidence/data (evidence/verify.py), and the data copies must not hold an account number."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location("evidence_verify", ROOT / "evidence" / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_every_evidence_claim_matches_the_raw_data():
    v = load()
    bad = [c["text"] for c in v.claims() if not v.check(c)]
    assert bad == []


def test_evidence_data_has_no_account_number():
    arn = re.compile(r"arn:aws:(iam|sts)::(\d{12}):")
    for f in (ROOT / "evidence" / "data").iterdir():
        assert {m.group(2) for m in arn.finditer(f.read_text())} <= {"000000000000"}, f.name


def test_evidence_data_has_no_operator_sign_in_id():
    """Session names we chose are fine; a UUID after a role ID is the operator's sign-in ID."""
    uid = re.compile(r"A(?:ROA|IDA)[A-Z0-9]{17}:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
    for f in (ROOT / "evidence" / "data").iterdir():
        assert not uid.search(f.read_text()), f.name


def test_evidence_folder_is_self_contained():
    v = load()
    for f, _ in v.FIGURES:
        assert (ROOT / "evidence" / f).exists(), f
    for c in v.claims():
        for src in c["src"].replace(";", ",").split(","):
            src = src.strip().split(" ")[0]
            if src.startswith(("data/", "figures/")):
                assert (ROOT / "evidence" / src).exists(), src

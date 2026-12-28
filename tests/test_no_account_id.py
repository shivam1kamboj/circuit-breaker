"""Tests for scripts/check_no_account_id.py (T-011)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location("check_no_account_id", ROOT / "scripts" / "check_no_account_id.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_allows_masked_zeroes():
    m = load()
    txt = (
        'arn:aws:sts::000000000000:assumed-role/cbpoc-svc-entry/s1 '
        'cbpoc-svc-jewel-000000000000-us-east-2'
    )
    assert m.find_leaks_in_text(txt) == 0


def test_catches_non_zero_arn_and_bucket(tmp_path):
    m = load()
    fake = "123456" + "789012"
    (tmp_path / "a.json").write_text(f'{{"arn": "arn:aws:iam::{fake}:role/test"}}')
    (tmp_path / "b.log").write_text(f"bucket cbpoc-svc-jewel-{fake}-us-east-2\n")
    (tmp_path / "ok.txt").write_text("arn:aws:iam::000000000000:role/ok\n")
    total, bad = m.check_root(tmp_path)
    assert total == 3
    assert dict(bad) == {"a.json": 1, "b.log": 1}


def test_repo_has_no_leaked_account_id():
    m = load()
    total, bad = m.check_root(ROOT)
    assert total > 0
    assert bad == []

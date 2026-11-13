"""Tests run against the synthetic sample evidence: python -m pytest -q"""
import json
from pathlib import Path

import openpyxl
import pytest

from iam_audit.checks import Auditor
from iam_audit.loaders import load_config, load_evidence
from iam_audit.report import build, clean

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "sample_data" / "2026_Q4"


@pytest.fixture(scope="module")
def audit():
    cfg = load_config(ROOT / "config" / "audit_config.yaml")
    return Auditor(load_evidence(EVID, cfg), cfg).run(), cfg


def f(aud, fid):
    return next(x for x in aud.findings if x.id == fid)


def ids(aud, fid):
    return {i.identity for i in f(aud, fid).open_items}


def test_root_without_mfa_detected(audit):
    aud, _ = audit
    assert ids(aud, "A-ROOT-MFA") == {"root (777788889999)"}


def test_inactive_root_keys_still_count(audit):
    aud, _ = audit
    assert "root (123456789012)" in ids(aud, "A-ROOT-KEYS")


def test_leaver_with_console_access_is_flagged(audit):
    aud, _ = audit
    assert "mdelacroix" in ids(aud, "A-UNKNOWN-USER")
    assert "mdelacroix@orbitwell.example" in ids(aud, "E-HR")


def test_name_alias_matches_hr(audit):
    aud, _ = audit   # "Bill Okafor" in the IdP is "William Okafor" in HR
    assert "bokafor@orbitwell.example" not in ids(aud, "E-HR")


def test_expired_contract_flagged(audit):
    aud, _ = audit
    assert ids(aud, "E-CONTRACTOR") == {"icalder@orbitwell.example"}


def test_key_creation_split_people_vs_automation(audit):
    aud, _ = audit
    assert all(not i.startswith("svc-") for i in ids(aud, "A-KEY-CREATE"))
    assert ids(aud, "A-KEY-CREATE-AUTO") == {"svc-deploy-pipeline"}


def test_denied_key_creation_is_not_a_finding(audit):
    aud, _ = audit
    assert "rquimby" not in ids(aud, "A-KEY-CREATE")


def test_accepted_exception_is_applied(audit):
    aud, _ = audit
    assert "breakglass-01@orbitwell.example" not in ids(aud, "E-MFA-ADMIN")
    assert any(i.accepted for i in f(aud, "E-MFA-ADMIN").items)


def test_generic_admin_without_mfa_policy(audit):
    aud, _ = audit
    assert "tenant-admin@orbitwell.example" in ids(aud, "E-MFA-ADMIN")


def test_report_has_no_dashes_and_links(audit, tmp_path):
    aud, cfg = audit
    out = build(aud, cfg, tmp_path / "r.xlsx", EVID)
    wb = openpyxl.load_workbook(out)
    assert {"Summary", "Findings", "Results by Control", "Evidence Log"} <= set(wb.sheetnames)
    for ws in wb:
        for row in ws.iter_rows():
            for c in row:
                if isinstance(c.value, str):
                    assert "\u2014" not in c.value and "\u2013" not in c.value, (ws.title, c.coordinate)
    assert str(wb["Findings"]["A1"].value).startswith("=HYPERLINK")


def test_clean_replaces_dashes():
    assert clean("a \u2014 b") == "a, b" and clean("\u2014") == "N/A"

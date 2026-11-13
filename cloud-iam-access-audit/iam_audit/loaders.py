"""Load the audit configuration and the evidence files for one quarter."""
from __future__ import annotations

import csv, hashlib, json, re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path

import yaml


def load_config(path: str | Path) -> dict:
    cfg = yaml.safe_load(Path(path).read_text())
    a = cfg["audit"]
    a["audit_date"] = datetime.combine(_to_date(a["audit_date"]), datetime.min.time(), tzinfo=timezone.utc).replace(hour=23, minute=59)
    for ex in cfg.get("accepted_exceptions", []) or []:
        ex["expires"] = _to_date(ex["expires"])
    cfg["approved_admins"] = [x.lower() for x in cfg.get("approved_admins", [])]
    return cfg


def _to_date(v) -> date:
    return v if isinstance(v, date) else date.fromisoformat(str(v))


def parse_ts(s: str | None) -> datetime | None:
    """Parse AWS ISO timestamps and Graph PowerShell 'M/D/YYYY h:mm:ss AM' strings (UTC)."""
    if not s or s in ("N/A", "no_information", "not_supported"):
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        pass
    for fmt in ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _csv(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def _cloudtrail(path: Path) -> list[dict]:
    """Read a CloudTrail Event history export: console CSV or `aws cloudtrail lookup-events` JSON."""
    if path.suffix.lower() == ".csv":
        return _csv(path)
    rows = []
    for e in json.loads(path.read_text(encoding="utf-8-sig")).get("Events", []):
        detail = json.loads(e.get("CloudTrailEvent") or "{}")
        rows.append({"User name": e.get("Username", ""), "Event time": str(e.get("EventTime", "")), "Event name": e.get("EventName", ""),
                     "Error code": detail.get("errorCode", ""),
                     "Resources": json.dumps([{"resourceType": r.get("ResourceType"), "resourceName": r.get("ResourceName")} for r in e.get("Resources", [])])})
    return rows


def _one(folder: Path, pattern: str) -> Path | None:
    hits = sorted(folder.glob(pattern))
    return hits[-1] if hits else None


@dataclass
class AwsAccount:
    name: str
    id: str
    role: str
    purpose: str
    cred_report: list[dict] = field(default_factory=list)
    root_events: list[dict] = field(default_factory=list)
    key_events: list[dict] = field(default_factory=list)
    password_policy: dict | None = None
    trails: list[dict] | None = None
    missing: list[str] = field(default_factory=list)


@dataclass
class Evidence:
    folder: Path
    entra_users: list[dict]
    mfa_groups: dict[str, list[dict]]
    ca_policies: list[dict]
    mfa_registration: dict[str, dict]
    admin_roles: list[dict]
    hr_roster: list[dict]
    hr_terminations: list[dict]
    aws: list[AwsAccount]
    files: list[Path]


def load_evidence(folder: str | Path, cfg: dict) -> Evidence:
    folder = Path(folder)
    groups = {}
    for p in folder.glob("mfa-group-*.csv"):
        gid = re.match(r"mfa-group-([0-9a-f-]{36})_", p.name).group(1)
        groups[gid] = _csv(p)
    pol_path = _one(folder, "ca-policies-all_*.json")
    pol = json.loads(pol_path.read_text(encoding="utf-8-sig")) if pol_path else []
    if isinstance(pol, dict):
        pol = [pol]
    reg_path = _one(folder, "entra-mfa-registration_*.csv")
    term_path = _one(folder, "hr-terminations_*.csv")
    accounts = []
    for a in cfg["aws_accounts"]:
        acct = AwsAccount(a["name"], str(a["id"]), a["role"], a.get("purpose", ""))
        for attr, pat, loader in [
            ("cred_report", f"cred-report-{acct.id}_*.csv", _csv),
            ("root_events", f"cloudtrail-root_{acct.id}_*.*", _cloudtrail),
            ("key_events", f"cloudtrail-createaccesskey_{acct.id}_*.*", _cloudtrail),
            ("password_policy", f"iam-password-policy_{acct.id}_*.json", lambda p: json.loads(p.read_text()).get("PasswordPolicy")),
            ("trails", f"cloudtrail-trails_{acct.id}_*.json", lambda p: json.loads(p.read_text()).get("trailList", [])),
        ]:
            p = _one(folder, pat)
            if p:
                setattr(acct, attr, loader(p))
            else:
                acct.missing.append(pat.split("_")[0])
        accounts.append(acct)
    return Evidence(
        folder=folder,
        entra_users=_csv(_one(folder, "entra-users_*.csv")),
        mfa_groups=groups,
        ca_policies=pol,
        mfa_registration={r["Id"]: r for r in _csv(reg_path)} if reg_path else {},
        admin_roles=_csv(_one(folder, "entra-admin-roles_*.csv")),
        hr_roster=_csv(_one(folder, "hr-roster_*.csv")),
        hr_terminations=_csv(term_path) if term_path else [],
        aws=accounts,
        files=sorted(p for p in folder.iterdir() if p.is_file()),
    )


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

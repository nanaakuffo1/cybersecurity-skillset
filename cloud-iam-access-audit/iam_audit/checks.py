"""Audit checks. Each check returns zero or more Finding objects plus per-target statuses.

Status values: Pass, Fail, Needs Review, Pending, N/A.  Severity: High, Medium, Low.
"""
from __future__ import annotations

import json, re
from dataclasses import dataclass, field

from .loaders import Evidence, parse_ts

ENTRA = "Entra ID"

# The 13 audit criteria (plus one logging observation) and their control mapping.
CRITERIA = [
    ("1", "MFA for all users", "Every enabled user who can sign in is required to use MFA by policy", "CC6.1", "IA-2, IA-2(1), IA-2(2)"),
    ("2", "Root account protected", "Root MFA on; no root access keys", "CC6.1", "IA-2(1), AC-6"),
    ("3", "No recent root use", "No root activity in the look-back window", "CC6.1", "AC-2, AC-6"),
    ("4", "Inactive users", "No enabled account inactive beyond the threshold", "CC6.2", "AC-2(3)"),
    ("5", "Inactive access keys", "No active key unused beyond the threshold", "CC6.2", "AC-2(3), IA-5"),
    ("6", "Key rotation", "No active key older than the maximum age", "CC6.1", "IA-5"),
    ("7", "Long-lived key creation blocked", "No new IAM access keys created by people", "CC6.1, CC6.3", "IA-5, AC-6"),
    ("8", "Password policy", "IAM / IdP password policy meets the configured standard", "CC6.1", "IA-5(1)"),
    ("9", "Least privilege / admin access", "Privileged roles held only by approved people; no generic admins", "CC6.3", "AC-6, AC-6(5)"),
    ("10", "Terminated users", "Every enabled identity maps to a current employee or approved contractor", "CC6.2", "PS-4, AC-2"),
    ("11", "Accounts have owners", "Service and shared accounts have a named owner", "CC6.2", "AC-2"),
    ("12", "Central identity", "People sign in through the identity provider, not standalone IAM users", "CC6.1, CC6.2", "AC-2, IA-2"),
    ("13", "Auditor independence", "Auditor uses read-only access; other access disclosed", "CC6.3", "AC-6"),
    ("obs", "CloudTrail logging (observation)", "A logging trail exists and is recording", "CC7.2", "AU-2, AU-11"),
]
CRIT = {c[0]: c for c in CRITERIA}


@dataclass
class Item:
    target: str
    identity: str
    detail: str
    accepted: str = ""          # reason, when covered by an accepted exception


@dataclass
class Finding:
    id: str
    platform: str               # Entra ID | AWS
    area: str
    check: str
    status: str
    severity: str
    title: str
    recommendation: str
    evidence: str
    items: list[Item] = field(default_factory=list)

    @property
    def soc2(self): return CRIT[self.check][3]

    @property
    def nist(self): return CRIT[self.check][4]

    @property
    def open_items(self): return [i for i in self.items if not i.accepted]


class Auditor:
    def __init__(self, ev: Evidence, cfg: dict):
        self.ev, self.cfg = ev, cfg
        a = cfg["audit"]
        self.now, self.inact, self.keymax = a["audit_date"], a["inactivity_days"], a["key_max_age_days"]
        self.lookback = a.get("cloudtrail_lookback_days", 90)
        self.company = a["company"]
        self.findings: list[Finding] = []
        self.matrix: dict[tuple[str, str], str] = {}     # (check, target) -> status
        self.exceptions_used: list[dict] = []
        self.targets = [ENTRA] + [x.name for x in ev.aws]

    # ---------------------------------------------------------------- helpers
    def days(self, ts):
        t = parse_ts(ts) if isinstance(ts, str) else ts
        return None if t is None else (self.now - t).days

    def accepted(self, identity: str, check_id: str) -> str:
        for ex in self.cfg.get("accepted_exceptions") or []:
            checks = ex["check"] if isinstance(ex["check"], list) else [ex["check"]]
            if ex["identity"].lower() == identity.lower() and check_id in checks:
                status = "active" if ex["expires"] >= self.now.date() else "EXPIRED"
                self.exceptions_used.append({**ex, "matched_check": check_id, "status": status})
                return f"Accepted exception (owner {ex['owner']}, expires {ex['expires']}): {ex['reason']}" if status == "active" else ""
        return ""

    def add(self, f: Finding, targets_checked: list[str]):
        for it in f.items:
            if not it.accepted:
                it.accepted = self.accepted(it.identity, f.id)
        if not f.open_items and f.status in ("Fail", "Needs Review"):
            f.status, f.severity = "Pass", "N/A"
            f.title = "No exceptions found: " + f.title[0].lower() + f.title[1:]
        self.findings.append(f)
        rank = {"N/A": 0, "Pass": 1, "Pending": 2, "Needs Review": 3, "Fail": 4}
        hit = {i.target for i in f.open_items}
        for t in targets_checked:
            s = f.status if (t in hit or not f.items) else "Pass"
            if f.status == "Pending": s = "Pending"
            cur = self.matrix.get((f.check, t), "N/A")
            if rank[s] > rank[cur]: self.matrix[(f.check, t)] = s

    @staticmethod
    def norm(s): return re.sub(r"[^a-z]", "", (s or "").lower())

    # ---------------------------------------------------------------- Entra
    def entra_people(self):
        return [u for u in self.ev.entra_users if u["UserType"] == "Member" and u["CompanyName"] == self.company]

    def mfa_covered_ids(self):
        covered = set()
        for p in self.ev.ca_policies:
            c, g = p.get("Conditions", {}), p.get("GrantControls") or {}
            if p.get("State") != "enabled" or "mfa" not in (g.get("BuiltInControls") or []): continue
            if "All" not in (c.get("Applications", {}).get("IncludeApplications") or []): continue
            u = c.get("Users", {})
            ids = set(u.get("IncludeUsers") or [])
            if "All" in ids: ids = {x["Id"] for x in self.ev.entra_users}
            for gid in u.get("IncludeGroups") or []:
                ids |= {m["Id"] for m in self.ev.mfa_groups.get(gid, [])}
            covered |= ids - set(u.get("ExcludeUsers") or [])
        return covered

    def last_signin(self, u):
        ts = [parse_ts(u.get("lastSignIn")), parse_ts(u.get("lastNonInteractiveSignIn"))]
        ts = [t for t in ts if t]
        return max(ts) if ts else None

    def hr_index(self):
        aliases = {k.lower(): v.lower() for k, v in (self.cfg.get("name_aliases") or {}).items()}
        rows = []
        for r in self.ev.hr_roster:
            rows.append(dict(first=self.norm(r.get("LEGAL FIRST NAME")), last=self.norm(r.get("LEGAL LAST NAME")), row=r))
        terms = {(self.norm(r["LEGAL FIRST NAME"]), self.norm(r["LEGAL LAST NAME"])): r["TERMINATION DATE"] for r in self.ev.hr_terminations}
        def match(display):
            parts = re.sub(r"[.,]", " ", display).split()
            if len(parts) < 2: return None, None
            f, l = self.norm(parts[0]), self.norm(parts[-1])
            for r in rows:
                if r["last"] == l and (r["first"] == f or r["first"] == aliases.get(f, f)):
                    return "exact", r["row"]
            cand = [r for r in rows if r["last"] == l]
            if len(cand) == 1: return "last-name only", cand[0]["row"]
            return None, terms.get((f, l))
        return match

    def run_entra(self):
        T = [ENTRA]
        users = self.ev.entra_users
        byupn = {u["UserPrincipalName"].lower(): u for u in users}
        covered = self.mfa_covered_ids()
        priv = [r for r in self.ev.admin_roles if r["role"] in ("Global Administrator", "Privileged Role Administrator",
                                                                 "Security Administrator", "User Administrator", "Exchange Administrator")]
        # check 1: privileged accounts outside MFA policy
        f = Finding("E-MFA-ADMIN", ENTRA, "MFA", "1", "Fail", "High",
                    "Privileged role holders not required to use MFA by any Conditional Access policy that covers all apps.",
                    "Bring every admin under an all-apps MFA policy; document any break-glass account as an accepted exception.",
                    "ca-policies-all, mfa-group-*, entra-admin-roles")
        seen = set()
        for r in priv:
            u = byupn.get(r["upn"].lower())
            if u and u["AccountEnabled"] == "True" and u["Id"] not in covered and r["upn"] not in seen:
                seen.add(r["upn"])
                f.items.append(Item(ENTRA, r["upn"], f"{r['role']}; last sign-in {self.fmt(self.last_signin(u))}"))
        self.add(f, T)
        f = Finding("E-MFA-USERS", ENTRA, "MFA", "1", "Fail", "Medium",
                    "Enabled employee or contractor accounts not covered by the all-users MFA policy.",
                    "Scope the MFA policy to All users with documented exclusions instead of hand-maintained groups.",
                    "ca-policies-all, mfa-group-*")
        f.items = [Item(ENTRA, u["UserPrincipalName"], u["JobTitle"]) for u in self.entra_people()
                   if u["AccountEnabled"] == "True" and u["Id"] not in covered]
        self.add(f, T)
        f = Finding("E-MFA-GUESTS", ENTRA, "MFA", "1", "Needs Review", "Medium",
                    "Guest accounts are not covered by any MFA policy.", "Add a Conditional Access MFA policy for guests.",
                    "ca-policies-all")
        f.items = [Item(ENTRA, u["UserPrincipalName"].split("#EXT#")[0], "guest") for u in users
                   if u["UserType"] == "Guest" and u["AccountEnabled"] == "True" and u["Id"] not in covered]
        self.add(f, T)
        # check 4: inactivity
        f = Finding("E-INACTIVE", ENTRA, "Inactive accounts", "4", "Fail", "Medium",
                    f"Enabled member accounts with no sign-in for {self.inact}+ days.",
                    "Disable, or document an owner and business need.", "entra-users")
        g = Finding("E-NEVER", ENTRA, "Inactive accounts", "4", "Needs Review", "Low",
                    f"Enabled member accounts that have never signed in and are older than {self.inact} days (rooms, shared mailboxes, service accounts).",
                    "Block sign-in on resource and shared mailboxes; delete obsolete service accounts.", "entra-users")
        for u in users:
            if u["UserType"] != "Member" or u["AccountEnabled"] != "True": continue
            last = self.last_signin(u); created = self.days(u["CreatedDateTime"]) or 0
            if last and self.days(last) > self.inact:
                f.items.append(Item(ENTRA, u["UserPrincipalName"], f"{u['DisplayName']}; last sign-in {self.fmt(last)} ({self.days(last)} days)"))
            elif not last and created > self.inact:
                g.items.append(Item(ENTRA, u["UserPrincipalName"], f"{u['DisplayName']}; created {self.fmt(parse_ts(u['CreatedDateTime']))}, never signed in"))
        self.add(f, T); self.add(g, T)
        f = Finding("E-GUESTS", ENTRA, "Inactive accounts", "4", "Fail", "Medium",
                    f"Stale guest accounts (inactive {self.inact}+ days, or invited {self.inact}+ days ago and never signed in).",
                    "Remove stale guests and run periodic Entra access reviews.", "entra-users")
        for u in users:
            if u["UserType"] != "Guest" or u["AccountEnabled"] != "True": continue
            last = self.last_signin(u)
            if (last and self.days(last) > self.inact) or (not last and (self.days(u["CreatedDateTime"]) or 0) > self.inact):
                f.items.append(Item(ENTRA, u["UserPrincipalName"].split("#EXT#")[0], f"last sign-in {self.fmt(last) if last else 'never'}"))
        self.add(f, T)
        # check 9: admins
        f = Finding("E-ADMINS", ENTRA, "Least privilege", "9", "Fail", "High",
                    "Privileged role holders that are not on the approved admin list (including generic or shared admin accounts).",
                    "Remove unapproved roles; replace generic admins with named accounts plus documented break-glass.",
                    "entra-admin-roles, config approved_admins")
        for r in priv:
            u = byupn.get(r["upn"].lower())
            if u and u["AccountEnabled"] == "True" and r["upn"].lower() not in self.cfg["approved_admins"]:
                f.items.append(Item(ENTRA, r["upn"], f"{r['role']}; last sign-in {self.fmt(self.last_signin(u))}"))
        self.add(f, T)
        f = Finding("E-DISABLED-ROLES", ENTRA, "Least privilege", "9", "Fail", "Low",
                    "Disabled accounts still assigned directory roles.", "Remove role assignments as part of offboarding.",
                    "entra-admin-roles, entra-users")
        f.items = [Item(ENTRA, r["upn"], r["role"]) for r in self.ev.admin_roles
                   if byupn.get(r["upn"].lower(), {}).get("AccountEnabled") == "False"]
        self.add(f, T)
        # check 10: HR reconciliation
        match = self.hr_index()
        f = Finding("E-HR", ENTRA, "Terminated users", "10", "Fail", "High",
                    "Enabled accounts for people who are not current employees or contractors on the HR roster.",
                    "Disable immediately; confirm termination dates with HR; add IdP disable to the offboarding SLA.",
                    "entra-users, hr-roster, hr-terminations")
        g = Finding("E-HR-MATCH", ENTRA, "Terminated users", "10", "Needs Review", "Low",
                    "Accounts matched to HR by last name only (preferred names or name changes).",
                    "HR to confirm identity; record the legal name or employee ID in the IdP.", "entra-users, hr-roster")
        h = Finding("E-CONTRACTOR", ENTRA, "Terminated users", "10", "Fail", "Medium",
                    "Contractor accounts still enabled after the contract end date on the HR roster.",
                    "Disable; require sponsors to extend contracts before end date.", "entra-users, hr-roster")
        for u in self.entra_people():
            if u["AccountEnabled"] != "True": continue
            kind, row = match(u["DisplayName"])
            if kind == "exact":
                end = row.get("CONTRACT END DATE")
                if end and parse_ts(end + "T00:00:00Z") and self.days(end + "T00:00:00Z") > 0:
                    h.items.append(Item(ENTRA, u["UserPrincipalName"], f"contract ended {end}; sponsor {row.get('SPONSOR')}"))
            elif kind == "last-name only":
                g.items.append(Item(ENTRA, u["UserPrincipalName"], f"{u['DisplayName']} vs HR {row['LEGAL FIRST NAME']} {row['LEGAL LAST NAME']}"))
            else:
                td = row if isinstance(row, str) else None
                f.items.append(Item(ENTRA, u["UserPrincipalName"], f"{u['DisplayName']}: not on roster" + (f"; terminated {td}" if td else "")))
        for x in (f, g, h): self.add(x, T)
        # check 8 placeholder for IdP password settings (collected as screenshots in practice)
        self.add(Finding("E-PWPOLICY", ENTRA, "Password policy", "8", "Pending", "N/A",
                         "IdP password settings and on-prem directory password policy are collected as screenshots; review manually.",
                         "Attach screenshots and compare to the password standard.", "manual"), T)

    # ---------------------------------------------------------------- AWS
    def run_aws(self):
        accts = self.ev.aws
        T = [a.name for a in accts]
        entra_by_alias = {}
        for u in self.ev.entra_users:
            upn = u["UserPrincipalName"].lower()
            entra_by_alias[upn] = u; entra_by_alias[upn.split("@")[0]] = u
        term = {(self.norm(r["LEGAL FIRST NAME"]), self.norm(r["LEGAL LAST NAME"])) for r in self.ev.hr_terminations}
        match = self.hr_index()

        def F(id_, area, chk, st, sev, title, rec, evd): return Finding(id_, "AWS", area, chk, st, sev, title, rec, evd)
        root_mfa = F("A-ROOT-MFA", "Root account", "2", "Fail", "High", "Root user without MFA.", "Enable phishing-resistant MFA on root; vault the credentials.", "cred-report")
        root_keys = F("A-ROOT-KEYS", "Root account", "2", "Fail", "Low", "Root access keys exist (active or inactive).", "Delete all root access keys.", "cred-report")
        root_use = F("A-ROOT-USE", "Root account", "3", "Fail", "Medium", f"Root activity in the last {self.lookback} days.", "Confirm each use was an approved emergency; restrict with SCP / centralized root access.", "cloudtrail-root, cred-report")
        con_mfa = F("A-CONSOLE-MFA", "MFA", "1", "Fail", "High", "IAM users with a console password and no MFA.", "Remove console passwords (preferred) or enforce MFA.", "cred-report")
        inactive = F("A-INACTIVE", "Inactive accounts", "4", "Fail", "Medium", f"IAM users with no activity for {self.inact}+ days, or never used.", "Delete unused users; document owners for any kept.", "cred-report")
        keyage = F("A-KEY-AGE", "Key rotation", "6", "Fail", "Medium", f"Active access keys older than {self.keymax} days.", "Rotate, or replace with roles / OIDC federation.", "cred-report")
        keyunused = F("A-KEY-UNUSED", "Inactive keys", "5", "Fail", "Medium", f"Active access keys unused for {self.inact}+ days (or never used).", "Deactivate and delete.", "cred-report")
        keycreate = F("A-KEY-CREATE", "Key creation", "7", "Fail", "High", "Long-lived access keys created by people during the look-back window.", "Enforce an SCP denying iam:CreateAccessKey except approved automation; review and remove the new keys.", "cloudtrail-createaccesskey")
        keyauto = F("A-KEY-CREATE-AUTO", "Key creation", "7", "Needs Review", "Medium", "Access keys created by automation; confirm approval and why a role could not be used.", "Prefer role-based federation for pipelines.", "cloudtrail-createaccesskey")
        unknown = F("A-UNKNOWN-USER", "Terminated users", "10", "Fail", "High", "Console IAM users that do not match a current person in the identity provider or HR roster (leavers or unknown people).", "Disable immediately and identify the owner.", "cred-report, entra-users, hr-roster")
        central = F("A-CENTRAL", "Central identity", "12", "Needs Review", "High", "People signing in with standalone IAM users instead of SSO; IdP offboarding does not remove this access.", "Migrate to IAM Identity Center; add IAM users to the offboarding checklist until then.", "cred-report")
        pwp = F("A-PWPOLICY", "Password policy", "8", "Fail", "Medium", "IAM account password policy weaker than the configured standard.", "Apply the standard policy (or remove all console passwords).", "iam-password-policy")
        logging = F("A-LOGGING", "Logging (observation)", "obs", "Needs Review", "High", "Accounts with no CloudTrail trail, or a trail that is not logging.", "Create an organization-wide multi-region trail to a central, encrypted archive.", "cloudtrail-trails")
        std = self.cfg["password_standard"]
        for a in accts:
            for r in a.cred_report:
                if r["user"] == "<root_account>":
                    if r["mfa_active"] != "true": root_mfa.items.append(Item(a.name, f"root ({a.id})", "MFA not active"))
                    k = [n for n in "12" if r[f"access_key_{n}_last_rotated"] not in ("N/A", "")]
                    if k: root_keys.items.append(Item(a.name, f"root ({a.id})", f"{len(k)} root key(s), active: {sum(r[f'access_key_{n}_active']=='true' for n in k)}"))
                    d = self.days(r["password_last_used"])
                    if d is not None and d <= self.lookback: root_use.items.append(Item(a.name, f"root ({a.id})", f"root password last used {d} days ago"))
                    continue
                u = r["user"]; pw = r["password_enabled"] == "true"
                keys = [dict(age=self.days(r[f"access_key_{n}_last_rotated"]), used=self.days(r[f"access_key_{n}_last_used_date"]))
                        for n in "12" if r[f"access_key_{n}_active"] == "true"]
                acts = [x for x in (self.days(r["password_last_used"]), *(k["used"] for k in keys)) if x is not None]
                created = self.days(r["user_creation_time"]) or 0
                last = min(acts) if acts else None
                if pw and r["mfa_active"] != "true": con_mfa.items.append(Item(a.name, u, f"password last used {r['password_last_used'][:10]}"))
                if (last is None and created > self.inact) or (last is not None and last > self.inact):
                    inactive.items.append(Item(a.name, u, f"last activity {'never' if last is None else str(last) + ' days ago'}"))
                old = [k for k in keys if k["age"] > self.keymax]
                if old: keyage.items.append(Item(a.name, u, f"oldest key {max(k['age'] for k in old)} days"))
                un = [k for k in old if k["used"] is None or k["used"] > self.inact]
                if un: keyunused.items.append(Item(a.name, u, f"{len(un)} unused key(s)"))
                if pw:
                    central.items.append(Item(a.name, u, "console password"))
                    e = entra_by_alias.get(u.lower())
                    kind, _ = match(e["DisplayName"]) if e else (None, None)
                    if not e or e["AccountEnabled"] != "True" or kind is None:
                        why = "no IdP account" if not e else ("disabled in IdP" if e["AccountEnabled"] != "True" else "not on HR roster")
                        if e and (self.norm(e["DisplayName"].split()[0]), self.norm(e["DisplayName"].split()[-1])) in term: why += " (on termination list)"
                        unknown.items.append(Item(a.name, u, f"{why}; password last used {r['password_last_used'][:10]}"))
            for ev in a.key_events:
                try:
                    res = json.loads(ev.get("Resources") or "[]")
                except ValueError:
                    res = []
                tgt = next((r.get("resourceName") for r in res if r.get("resourceType") == "AWS::IAM::User"), "-")
                if ev.get("Error code"):
                    continue
                item = Item(a.name, ev["User name"], f"{ev['Event time']} created key for {tgt}")
                (keyauto if ev["User name"].startswith("svc-") else keycreate).items.append(item)
            for ev in a.root_events:
                root_use.items.append(Item(a.name, f"root ({a.id})", f"{ev['Event name']} at {ev['Event time']}"))
            p = a.password_policy
            consoles = any(r["password_enabled"] == "true" for r in a.cred_report if r["user"] != "<root_account>")
            if p is None:
                pwp.items.append(Item(a.name, a.id, "AWS default policy (min 8, never expires)" + ("" if consoles else "; no IAM console users")))
            else:
                gaps = []
                if p.get("MinimumPasswordLength", 0) < std["min_length"]: gaps.append(f"min length {p.get('MinimumPasswordLength')}")
                for k_, s_ in (("RequireSymbols", "require_symbols"), ("RequireNumbers", "require_numbers"),
                               ("RequireUppercaseCharacters", "require_uppercase"), ("RequireLowercaseCharacters", "require_lowercase")):
                    if std.get(s_) and not p.get(k_): gaps.append(f"{k_} off")
                if std.get("max_age_days") and (not p.get("ExpirePasswords") or p.get("MaxPasswordAge", 9999) > std["max_age_days"]): gaps.append("expiry")
                if p.get("PasswordReusePrevention", 0) < std.get("reuse_prevention", 0): gaps.append("reuse prevention")
                if gaps: pwp.items.append(Item(a.name, a.id, ", ".join(gaps)))
            if a.trails is not None:
                logging_ok = [t for t in a.trails if t.get("Status", {}).get("IsLogging")]
                if not a.trails: logging.items.append(Item(a.name, a.id, "no trail"))
                elif not logging_ok: logging.items.append(Item(a.name, a.id, "trail exists but is not logging"))
        for f in (root_mfa, root_keys, root_use, con_mfa, unknown, inactive, keyage, keyunused, keycreate, keyauto, central, pwp, logging):
            self.add(f, T)
        self.add(Finding("A-ADMINS", "AWS", "Least privilege", "9", "Pending", "N/A",
                         "Identity Center permission sets and admin holders require the Identity Center role report and approved admin list.",
                         "Export permission-set assignments and compare to approved_admins.", "identity-center-roles (not provided)"), T)
        self.add(Finding("A-OWNERS", "AWS", "Account management", "11", "Pending", "N/A",
                         "Owners of service IAM users must be confirmed by account administrators.", "Record owner and purpose for every service user.", "manual"), T)
        self.add(Finding("X-INDEPENDENCE", ENTRA, "Independence", "13", "Pending", "N/A",
                         "Auditor access is disclosed manually in the report.", "Use read-only roles for testing.", "manual"), self.targets)

    def run(self):
        self.run_entra(); self.run_aws()
        order = {"Fail": 0, "Needs Review": 1, "Pending": 2, "Pass": 3}
        sev = {"High": 0, "Medium": 1, "Low": 2, "N/A": 3}
        self.findings.sort(key=lambda f: (order[f.status], sev[f.severity], f.id))
        return self

    @staticmethod
    def fmt(t): return t.strftime("%Y-%m-%d") if t else "never"

"""Generate a fully synthetic evidence set for the fictional company "Orbitwell Analytics".

Nothing here comes from a real organization. Names are invented, the domain uses the reserved
.example TLD, and AWS account IDs follow the AWS documentation example pattern.

The data deliberately plants the kinds of issues a quarterly IAM access review is meant to catch
(inactive users, old access keys, root without MFA, leavers who still have access, and so on), so
the analysis and report can be demonstrated end to end.

Usage:  python sample_data/generate_sample_data.py   (writes sample_data/2026_Q4/)
"""
import csv, json, random, uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

random.seed(42)
OUT = Path(__file__).parent / "2026_Q4"
OUT.mkdir(parents=True, exist_ok=True)
NOW = datetime(2026, 11, 10, 16, 0, tzinfo=timezone.utc)
DOM = "orbitwell.example"
TENANT = "orbitwell.onmicrosoft.example"
ACCTS = {"prod": "111122223333", "legacy": "444455556666", "shared": "123456789012", "dev": "777788889999"}

def ago(days, hours=0):
    return NOW - timedelta(days=days, hours=hours)
def iso(d):
    return d.strftime("%Y-%m-%dT%H:%M:%SZ") if d else "N/A"
def ms(d):  # Graph PowerShell CSV date style
    return d.strftime("%-m/%-d/%Y %-I:%M:%S %p") if d else ""
def gid():
    return str(uuid.UUID(int=random.getrandbits(128)))

FIRST = ["Avery", "Jordan", "Riley", "Casey", "Quinn", "Reese", "Rowan", "Skyler", "Emerson", "Finley",
         "Harper", "Hayden", "Kendall", "Logan", "Marlow", "Peyton", "Sawyer", "Tatum", "Blair", "Dakota", "Ellis",
         "Lennon", "Micah", "Oakley", "Remy", "Sage", "Wren"]
LAST = ["Abernathy", "Bellweather", "Calloway", "Draxler", "Eastwick", "Fairbanks", "Galloway", "Hollister", "Iverson",
        "Jessup", "Kingsley", "Lockwood", "Merriweather", "Northcott", "Oakhurst", "Pemberton", "Quimby", "Ravensworth",
        "Stanhope", "Thistlewood", "Upton", "Vandermeer", "Whitlock", "Yarborough", "Zellweger", "Ashdown", "Brightwater",
        "Coldwell", "Dunmore", "Elsworth"]
TITLES = ["Software Engineer", "Senior Software Engineer", "Data Engineer", "Product Manager", "Site Reliability Engineer",
          "QA Engineer", "Client Success Lead", "Implementation Consultant", "Account Executive", "Data Analyst"]

people = []          # employees (source of truth for HR roster)
used = set()
while len(people) < 60:
    f, l = random.choice(FIRST), random.choice(LAST)
    if (f, l) in used: continue
    used.add((f, l))
    people.append(dict(first=f, last=l, upn=f"{f[0].lower()}{l.lower()}@{DOM}", title=random.choice(TITLES),
                       hire=ago(random.randint(100, 2500)).date(), last_signin=ago(random.randint(0, 6), random.randint(0, 20))))
# named, planted people
SPECIAL = [
    dict(first="Ada", last="Lovelace", upn=f"ada.lovelace@{DOM}", title="Director of Cloud Operations"),
    dict(first="Grace", last="Hopper", upn=f"grace.hopper@{DOM}", title="Senior Systems Administrator"),
    dict(first="Bill", last="Okafor", upn=f"bokafor@{DOM}", title="Regional Sales Director", hr_first="William"),   # alias match
    dict(first="Nina", last="Castellanos", upn=f"ncastellanos@{DOM}", title="Data Analyst", stale=140),            # inactive employee
    dict(first="Theo", last="Marchetti", upn=f"tmarchetti@{DOM}", title="Software Engineer", stale=220),           # inactive employee
]
for s in SPECIAL:
    s.update(hire=ago(1500).date(), last_signin=ago(s.get("stale", 1)))
    people.append(s)

leavers = [  # enabled in the IdP but NOT on the HR roster -> terminated-user finding
    dict(first="Marcus", last="Delacroix", upn=f"mdelacroix@{DOM}", title="Account Executive", last_signin=ago(35)),
    dict(first="Priya", last="Ramaswamy", upn=f"pramaswamy@{DOM}", title="QA Engineer", last_signin=ago(12)),
]
disabled = [  # correctly disabled leavers; one still holds an admin role
    dict(first="Owen", last="Brightman", upn=f"obrightman@{DOM}", title="Systems Engineer", last_signin=ago(20)),
    dict(first="Lena", last="Fairweather", upn=f"lfairweather@{DOM}", title="Product Manager", last_signin=ago(48)),
]
contractors = [
    dict(first="Jules", last="Harrow", upn=f"jharrow@{DOM}", sponsor="Ada Lovelace", end=(NOW + timedelta(days=60)).date(), last_signin=ago(1)),
    dict(first="Rory", last="Penhallow", upn=f"rpenhallow@{DOM}", sponsor="Grace Hopper", end=(NOW + timedelta(days=120)).date(), last_signin=ago(2)),
    dict(first="Iris", last="Calder", upn=f"icalder@{DOM}", sponsor="Ada Lovelace", end=(NOW - timedelta(days=25)).date(), last_signin=ago(3)),  # past end date
]

# ---------------------------------------------------------------- Entra users
users = []
def add_user(name, upn, utype="Member", enabled=True, created=None, last=None, sync=True, company="Orbitwell Analytics",
             title="", etype=""):
    u = dict(Id=gid(), DisplayName=name, UserPrincipalName=upn, UserType=utype, AccountEnabled=str(enabled),
             CreatedDateTime=ms(created or ago(900)), EmployeeId="", EmployeeType=etype, JobTitle=title, Department="",
             CompanyName=company, OnPremisesSyncEnabled="True" if sync else "",
             lastSignIn=ms(last), lastNonInteractiveSignIn=ms(last))
    users.append(u); return u

for p in people + leavers:
    p["u"] = add_user(f"{p['first']} {p['last']}", p["upn"], last=p["last_signin"], title=p["title"])
for p in disabled:
    p["u"] = add_user(f"{p['first']} {p['last']}", p["upn"], enabled=False, last=p["last_signin"], title=p["title"])
for c in contractors:
    c["u"] = add_user(f"{c['first']} {c['last']}", c["upn"], last=c["last_signin"], title="Contractor", etype="Contractor",
                      created=ago(150))
admins = {
    "tenant-admin": add_user("Shared Tenant Admin", f"tenant-admin@{DOM}", last=ago(3), company="", sync=True),        # generic GA, no MFA policy
    "legacy-admin": add_user("Legacy Admin", f"legacy-admin@{DOM}", last=ago(400), company=""),          # dormant generic GA
    "breakglass": add_user("Break Glass 01", f"breakglass-01@{DOM}", last=ago(200), company="", sync=False),  # accepted exception
}
pentest = add_user("Security Assessment Vendor", f"assessment.vendor@{DOM}", last=ago(150), title="External security assessment")
rooms = [add_user(n, f"{n.lower().replace(' ', '')}@{DOM}", last=None, sync=False, company="", created=ago(700))
         for n in ["Boardroom", "Focus Room 1", "Focus Room 2", "Training Room", "Front Desk", "Billing Mailbox"]]
add_user("Help Desk Mailbox (shared)", f"helpdesk@{DOM}", last=ago(2), sync=False, company="")  # shared mailbox that signs in
sync_acct = add_user("On-Premises Directory Synchronization Service Account", f"Sync_DC01_1a2b3c@{TENANT}", last=None,
                     sync=False, company="", created=ago(2000))
guests = []
for i, (alias, dom, days) in enumerate([("j.wells", "partneruni.example", 5), ("m.ortiz", "partneruni.example", 40),
                                        ("k.ng", "vendorco.example", 150), ("t.osei", "vendorco.example", None),
                                        ("r.blum", "college.example", 300), ("s.ivers", "gmail.example", None),
                                        ("a.kahn", "college.example", 20), ("p.lund", "consultco.example", None)]):
    created = ago(30) if i == 7 else ago(200)
    guests.append(add_user(alias, f"{alias.replace('.', '_')}_{dom}#EXT#@{TENANT}", utype="Guest", last=ago(days) if days else None,
                           sync=False, company="", created=created))

with open(OUT / "entra-users_2026-11-06.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(users[0].keys()), quoting=csv.QUOTE_ALL); w.writeheader(); w.writerows(users)

# ---------------------------------------------------------------- MFA policy groups, registration, CA policies
g_users, g_admins = gid(), gid()
mfa_members = [p["u"] for p in people + leavers + contractors if p["upn"] not in (f"tmarchetti@{DOM}",)]  # one employee missed
mfa_members = [u for u in mfa_members if u["UserPrincipalName"] != people[7]["upn"]]                      # and another
for g, name, members in [(g_users, "MFA Users", mfa_members),
                         (g_admins, "MFA Admins", [people[-5]["u"], people[-4]["u"]])]:
    with open(OUT / f"mfa-group-{g}_2026-11-06.csv", "w", newline="") as f:
        w = csv.writer(f, quoting=csv.QUOTE_ALL); w.writerow(["group", "Id", "upn", "type"])
        for u in members: w.writerow([name, u["Id"], u["UserPrincipalName"], "#microsoft.graph.user"])
pol = [
    {"DisplayName": "Require MFA for All Users", "State": "enabled",
     "Conditions": {"Users": {"IncludeGroups": [g_users, g_admins], "ExcludeUsers": []}, "Applications": {"IncludeApplications": ["All"]},
                    "ClientAppTypes": ["all"]}, "GrantControls": {"BuiltInControls": ["mfa"]}},
    {"DisplayName": "Microsoft-managed: MFA for admins accessing Microsoft Admin Portals", "State": "enabled",
     "Conditions": {"Users": {"IncludeRoles": ["62e90394-69f5-4237-9190-012177145e10"],
                              "ExcludeUsers": [admins["tenant-admin"]["Id"], admins["breakglass"]["Id"]]},
                    "Applications": {"IncludeApplications": ["MicrosoftAdminPortals"]}, "ClientAppTypes": ["all"]},
     "GrantControls": {"BuiltInControls": ["mfa"]}},
]
json.dump(pol, open(OUT / "ca-policies-all_2026-11-06.json", "w"), indent=2)
with open(OUT / "entra-mfa-registration_2026-11-06.csv", "w", newline="") as f:
    w = csv.writer(f, quoting=csv.QUOTE_ALL); w.writerow(["Id", "UserPrincipalName", "UserType", "IsAdmin", "IsMfaRegistered"])
    for u in users:
        reg = u["UserType"] == "Member" and u["CompanyName"] and u["UserPrincipalName"] not in (f"tmarchetti@{DOM}",)
        if u is admins["tenant-admin"]: reg = True
        w.writerow([u["Id"], u["UserPrincipalName"], u["UserType"].lower(), "False", str(bool(reg))])
roles = [("Global Administrator", f"ada.lovelace@{DOM}"), ("Global Administrator", f"grace.hopper@{DOM}"),
         ("Global Administrator", f"tenant-admin@{DOM}"), ("Global Administrator", f"legacy-admin@{DOM}"),
         ("Global Administrator", f"breakglass-01@{DOM}"), ("Security Administrator", f"ada.lovelace@{DOM}"),
         ("User Administrator", people[3]["upn"]), ("Exchange Administrator", people[9]["upn"]),
         ("Compliance Administrator", f"lfairweather@{DOM}"),   # disabled user still holding a role
         ("Security Reader", f"grace.hopper@{DOM}")]
by_upn = {u["UserPrincipalName"]: u for u in users}
with open(OUT / "entra-admin-roles_2026-11-06.csv", "w", newline="") as f:
    w = csv.writer(f, quoting=csv.QUOTE_ALL); w.writerow(["role", "Id", "upn"])
    for r, upn in roles: w.writerow([r, by_upn[upn]["Id"], upn])

# ---------------------------------------------------------------- HR roster (no emails, as most HR exports)
with open(OUT / "hr-roster_2026-11-06.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["LEGAL LAST NAME", "LEGAL FIRST NAME", "JOB TITLE", "WORKER TYPE", "POSITION STATUS",
                                   "HIRE DATE", "CONTRACT END DATE", "SPONSOR"])
    for p in people:
        w.writerow([p["last"], p.get("hr_first", p["first"]), p["title"], "Employee", "Active", p["hire"], "", ""])
    for c in contractors:
        w.writerow([c["last"], c["first"], "Contractor", "Contractor", "Active", "", c["end"], c["sponsor"]])
    w.writerow(["Underwood", "Calla", "Data Analyst", "Employee", "Future", (NOW + timedelta(days=6)).date(), "", ""])
with open(OUT / "hr-terminations_2026-11-06.csv", "w", newline="") as f:
    w = csv.writer(f); w.writerow(["LEGAL LAST NAME", "LEGAL FIRST NAME", "TERMINATION DATE"])
    w.writerow(["Brightman", "Owen", ago(22).date()]); w.writerow(["Fairweather", "Lena", ago(50).date()])
    w.writerow(["Delacroix", "Marcus", ago(40).date()])

# ---------------------------------------------------------------- AWS credential reports
HDR = ["user", "arn", "user_creation_time", "password_enabled", "password_last_used", "password_last_changed",
       "password_next_rotation", "mfa_active", "access_key_1_active", "access_key_1_last_rotated", "access_key_1_last_used_date",
       "access_key_1_last_used_region", "access_key_1_last_used_service", "access_key_2_active", "access_key_2_last_rotated",
       "access_key_2_last_used_date", "access_key_2_last_used_region", "access_key_2_last_used_service", "cert_1_active",
       "cert_1_last_rotated", "cert_2_active", "cert_2_last_rotated"]
def iam_row(acct, user, created, pw=None, mfa=False, k1=None, k2=None, root=False):
    """pw = days since password used (or 'never'); k1/k2 = (active, age_days, used_days_or_None)."""
    arn = f"arn:aws:iam::{acct}:root" if root else f"arn:aws:iam::{acct}:user/{user}"
    pe = pw is not None
    row = [user, arn, iso(ago(created)), str(pe).lower(),
           ("no_information" if pw == "never" else iso(ago(pw))) if pe else "N/A",
           iso(ago(min(created, 60))) if pe else "N/A", "not_supported" if root else ("N/A" if not pe else iso(ago(-30))),
           str(mfa).lower()]
    for k in (k1, k2):
        if k:
            act, age, used = k
            row += [str(act).lower(), iso(ago(age)), iso(ago(used)) if used is not None else "N/A",
                    "us-east-1" if used is not None else "N/A", "s3" if used is not None else "N/A"]
        else:
            row += ["false", "N/A", "N/A", "N/A", "N/A"]
    return row + ["false", "N/A", "false", "N/A"]
def write_cred(key, rows):
    with open(OUT / f"cred-report-{ACCTS[key]}_2026-11-10.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(HDR); w.writerows(rows)

R = random.randint   # all ages below are randomized within ranges so nothing mirrors a real environment
a = ACCTS["prod"]
prod = [iam_row(a, "<root_account>", R(2000, 2600), pw=R(200, 500), mfa=True, root=True),
        iam_row(a, "svc-reporting-export", R(700, 900), k1=(True, R(300, 500), 0)),
        iam_row(a, "svc-media-upload", R(400, 600), k1=(True, R(350, 450), 0)),
        iam_row(a, "svc-metrics-forwarder", R(1700, 2100), k1=(True, R(500, 700), 0)),
        iam_row(a, "svc-partner-feed-a", R(1200, 1500), k1=(True, R(450, 550), R(100, 130))),
        iam_row(a, "svc-partner-feed-b", R(1100, 1300), k1=(True, R(450, 550), R(300, 400))),
        iam_row(a, "svc-backup-verifier", R(1800, 2000), k1=(False, R(1700, 1800), R(1500, 1600))),
        iam_row(a, "svc-cache-reader", R(1600, 1700), k1=(False, R(1500, 1600), R(1200, 1300))),
        iam_row(a, "svc-deploy-pipeline", R(2200, 2500), k1=(True, R(150, 200), 0)),
        iam_row(a, "grace.hopper@orbitwell.example", R(1500, 1700), k2=(True, 85, 10)),
        iam_row(a, "tmarchetti@orbitwell.example", R(800, 1000), k1=(True, R(700, 800), R(180, 230))),
        iam_row(a, "data-sync-tool-prod", 1, k1=(True, 1, 0))]
for i in range(6):
    prod.append(iam_row(a, f"svc-batch-worker-{i+1:02d}", R(400, 1500),
                        k1=(True, random.choice([300, 410, 560, 690]), random.choice([0, 0, 0, 200, 330, None]))))
write_cred("prod", prod)

a = ACCTS["legacy"]
legacy = [iam_row(a, "<root_account>", R(2000, 2400), pw=R(1500, 1900), mfa=True, root=True)]
for p in random.sample(people[:60], 14):
    legacy.append(iam_row(a, p["upn"].split("@")[0], R(600, 1600), pw=R(0, 60), mfa=True,
                          k1=(True, R(100, 1500), R(0, 40)) if random.random() < 0.6 else None))
legacy += [iam_row(a, "ncastellanos", R(900, 1200), pw=140, mfa=True),
           iam_row(a, "ops-shared-console", R(1300, 1600), pw="never", mfa=False, k1=(True, R(1200, 1500), R(10, 30))),  # console w/o MFA
           iam_row(a, "jdoe-contractor", R(600, 900), pw=R(50, 80), mfa=True),                                        # not in IdP / HR
           iam_row(a, "mdelacroix", R(800, 1100), pw=R(30, 45), mfa=True)]                                            # leaver still active
write_cred("legacy", legacy)

a = ACCTS["shared"]
shared = [iam_row(a, "<root_account>", R(3000, 3300), pw=40, mfa=True, k1=(False, R(2900, 3000), None), root=True),
          iam_row(a, "svc-image-registry", R(500, 700), k1=(True, R(500, 600), R(100, 140))),
          iam_row(a, "svc-notification-sender", R(1400, 1600), k1=(True, R(1300, 1400), 0)),
          iam_row(a, "svc-file-drop", R(1800, 2000), k1=(True, R(1700, 1800), 0)),
          iam_row(a, "analytics-demo-viewer", R(1900, 2100), pw=R(1700, 1900), mfa=False),
          iam_row(a, "svc-legacy-setup", R(2100, 2300), k1=(True, R(2000, 2100), R(1900, 2000))),
          iam_row(a, "svc-deploy-pipeline", R(2200, 2500), k1=(True, R(150, 200), 7))]
write_cred("shared", shared)

a = ACCTS["dev"]
dev = [iam_row(a, "<root_account>", R(1500, 2000), pw="never", mfa=False, root=True),
       iam_row(a, "sandbox-test-1", R(1200, 1400), k1=(True, R(1100, 1200), R(1000, 1100))),
       iam_row(a, "sandbox-test-2", R(1200, 1400), k1=(True, R(1100, 1200), None)),
       iam_row(a, "tf-dev-environment", R(700, 900), k1=(True, R(600, 700), R(600, 700))),
       iam_row(a, "svc-deploy-pipeline", R(2200, 2500), k1=(True, R(150, 200), 0)),
       iam_row(a, "svc-ci-authorizer", 10, k1=(True, 10, 9)),
       iam_row(a, "data-sync-tool-dev", 60, k1=(True, 60, 1), k2=(True, 1, None))]
write_cred("dev", dev)

# ---------------------------------------------------------------- CloudTrail (us-east-1) lookups, console CSV format
CT = ["User name", "AWS access key", "Event time", "Event source", "Event name", "AWS region", "Source IP address", "User agent",
      "Error code", "Resources", "Request ID", "Event ID", "Read-only", "Event type", "Recipient Account Id", "Event category"]
def ct_rows(key, events):
    for ev in events:
        yield [ev["by"], "ASIAEXAMPLE" + gid()[:9].upper().replace("-", ""), iso(ev["t"]), ev["src"], ev["name"], "us-east-1",
               "203.0.113.10", "Mozilla/5.0", ev.get("err", ""),
               json.dumps([{"resourceType": "AWS::IAM::User", "resourceName": ev.get("target", "")}]) if ev.get("target") else "[]",
               gid(), gid(), "false", "AwsApiCall", ACCTS[key], "Management"]
keys_created = {
    "prod": [dict(by=people[0]["upn"], t=ago(1, 2), src="iam.amazonaws.com", name="CreateAccessKey", target="data-sync-tool-prod"),
             dict(by="grace.hopper@orbitwell.example", t=ago(85), src="iam.amazonaws.com", name="CreateAccessKey", target="grace.hopper@orbitwell.example")],
    "legacy": [dict(by="rquimby", t=ago(19), src="iam.amazonaws.com", name="CreateAccessKey", err="AccessDenied")],
    "shared": [],
    "dev": [dict(by="svc-deploy-pipeline", t=ago(10), src="iam.amazonaws.com", name="CreateAccessKey", target="svc-ci-authorizer"),
            dict(by=people[0]["upn"], t=ago(1, 1), src="iam.amazonaws.com", name="CreateAccessKey", target="data-sync-tool-dev")],
}
root_events = {"prod": [], "legacy": [], "shared": [dict(by="root", t=ago(40), src="signin.amazonaws.com", name="ConsoleLogin")], "dev": []}
for key in ACCTS:
    for kind, evs in (("createaccesskey", keys_created[key]), ("root", root_events[key])):
        with open(OUT / f"cloudtrail-{kind}_{ACCTS[key]}_2026-11-10.csv", "w", newline="") as f:
            w = csv.writer(f); w.writerow(CT); w.writerows(ct_rows(key, evs))

# ---------------------------------------------------------------- Password policy + trails (CLI JSON shapes)
good = {"PasswordPolicy": {"MinimumPasswordLength": 14, "RequireSymbols": True, "RequireNumbers": True, "RequireUppercaseCharacters": True,
                           "RequireLowercaseCharacters": True, "AllowUsersToChangePassword": True, "ExpirePasswords": True,
                           "MaxPasswordAge": 90, "PasswordReusePrevention": 24}}
pp = {"prod": good, "legacy": good, "shared": good, "dev": {"PasswordPolicy": None, "Note": "NoSuchEntity: AWS default policy in effect"}}
trails = {"prod": [("org-audit-trail", True, True)], "legacy": [], "shared": [("everything", True, True)], "dev": [("dev-s3-monitor", False, False)]}
for key, acct in ACCTS.items():
    json.dump(pp[key], open(OUT / f"iam-password-policy_{acct}_2026-11-10.json", "w"), indent=2)
    json.dump({"trailList": [{"Name": n, "IsMultiRegionTrail": mr, "IsOrganizationTrail": False, "HomeRegion": "us-east-1",
                              "Status": {"IsLogging": lg}} for n, mr, lg in trails[key]]},
              open(OUT / f"cloudtrail-trails_{acct}_2026-11-10.json", "w"), indent=2)
print(f"Synthetic evidence written to {OUT} ({len(list(OUT.iterdir()))} files)")

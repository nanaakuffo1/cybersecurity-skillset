# Cloud IAM Access Audit (Entra ID + AWS)

A repeatable quarterly **user access review** for a company that uses Microsoft Entra ID as its identity
provider and AWS across multiple accounts. Evidence collection stays manual or semi-manual (read-only), and
everything after that is automated: one command turns a folder of evidence into an auditor-ready Excel report
mapped to **SOC 2 (CC6.1, CC6.2, CC6.3)** and **NIST SP 800-53 (AC-2, AC-6, IA-2, IA-5, PS-4)**.

> **All data in this repository is synthetic.** "Orbitwell Analytics", every person, the `.example` domains
> and the AWS account IDs (AWS documentation-style examples) are fictional. The project is based on an audit
> approach I designed and ran in practice; no real organization's data, findings or identities are included.

![Dashboard](docs/img/dashboard.png)

## What it checks

| Area | Examples of what gets flagged |
|---|---|
| MFA | Admins outside all-apps MFA policies, users missing from MFA groups, IAM console users without MFA |
| Root account | Root without MFA, leftover root access keys, root activity in the last 90 days |
| Inactivity | Users and access keys unused for 90+ days, stale guests, never-used accounts |
| Key hygiene | Keys older than 90 days, long-lived keys created this quarter (people vs. automation) |
| Leavers | Enabled IdP accounts and AWS IAM users with no match on the HR roster, expired contractors |
| Least privilege | Privileged roles not on the approved admin list, generic admin accounts, roles left on disabled users |
| Central identity | People using standalone IAM users instead of SSO |
| Password policy | IAM policy compared with the configured standard |
| Logging (observation) | Accounts with no CloudTrail trail or a trail that is not logging |

Full criteria, control mapping and lessons learned: [docs/methodology.md](docs/methodology.md).

## The report

- **Summary dashboard:** status tiles, severity strip (High red, Medium yellow, Low grey), top risks, contents.
- **Results by Control:** every check against the IdP and each AWS account; each status links to its finding.
- **Findings:** status, severity, affected identities, SOC 2 / NIST mapping, recommendation, and yellow
  Owner / Due date / Jira / Response columns for the remediation conversation.
- **Affected Identities**, **Exceptions** (the accepted-exception allowlist and whether it applied),
  **Criteria & Controls**, and an **Evidence Log** with clickable file links and SHA-256 hashes.

![Results by control](docs/img/results_by_control.png)

A generated example is in [`reports/sample/`](reports/sample/).

## Quick start

```bash
pip install -r requirements.txt
python sample_data/generate_sample_data.py          # rebuild the synthetic evidence (optional)
python -m iam_audit --evidence sample_data/2026_Q4 \
                    --config config/audit_config.yaml \
                    --out reports/sample/Sample_IAM_Access_Audit_Report.xlsx
python -m pytest -q
```

## Using it for a real audit

1. Copy `config/audit_config.yaml`, set the company, accounts, thresholds, password standard, approved
   admins, name aliases and accepted exceptions.
2. Collect evidence into one folder per quarter:
   - Entra: `collection/Export-EntraEvidence.ps1` (Microsoft Graph, read-only scopes).
   - AWS: `collection/collect_aws_evidence.sh <sso-profile> <folder>` per account, or the console equivalents
     (credential report, CloudTrail Event history in **us-east-1**, trails, password policy).
   - HR: roster with worker type, sponsor and contract end date, plus terminations.
3. Run `python -m iam_audit --evidence <folder> --config <your config>`.
4. Keep real evidence and reports out of version control (see `.gitignore`).

## Repository layout

```
collection/   Read-only evidence collection scripts (PowerShell for Entra, AWS CLI for AWS)
config/       Audit configuration: scope, thresholds, password standard, approved admins, exceptions
iam_audit/    Loaders, checks and the Excel report builder
sample_data/  Synthetic evidence generator and a generated 2026_Q4 evidence set
reports/      Sample output
docs/         Methodology, control mapping, screenshots
tests/        Tests against the synthetic evidence
```

## Skills demonstrated

Identity and access governance, SOC 2 and NIST 800-53 control testing, Microsoft Entra ID (Conditional
Access, Graph PowerShell), AWS IAM / Identity Center / CloudTrail, audit evidence handling, Python automation
and reporting.

## License

MIT

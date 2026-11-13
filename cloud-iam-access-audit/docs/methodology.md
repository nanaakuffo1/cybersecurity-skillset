# Methodology

## Scope

A quarterly user access review of a company that uses **Microsoft Entra ID** as its identity provider and
**AWS** (IAM Identity Center plus standalone IAM users) across several accounts. Testing uses read-only access
only: Microsoft Graph read scopes, and the AWS `SecurityAudit` or `ReadOnlyAccess` permission sets.

## Process

1. **Scope.** List in-scope AWS accounts and the read-only role available in each (screenshot of the access portal).
2. **Collect evidence.** Run `collection/Export-EntraEvidence.ps1`, then for each AWS account download the
   credential report, CloudTrail lookups (root, CreateAccessKey, CreateUser), the trails list and the IAM
   password policy (`collection/collect_aws_evidence.sh` or the console). Request the HR roster with
   contractors, sponsors and end dates, plus the quarter's terminations.
3. **Log evidence.** Every file goes into one quarter folder with a consistent name; the report records a
   SHA-256 hash for each so evidence can be shown to be unchanged.
4. **Test.** `python -m iam_audit` runs the checks below and builds the Excel report.
5. **Review with owners.** Findings go to account owners for responses in the report (yellow columns); open
   questions (approved admin list, unknown users, exceptions) are resolved before sign-off.
6. **Remediate and retest.** Fails become tickets with an owner and due date; the next quarter retests them.

## Criteria and control mapping

| # | Check | Pass criterion | SOC 2 | NIST SP 800-53 Rev. 5 |
|---|---|---|---|---|
| 1 | MFA for all users | Every enabled user who can sign in is required to use MFA by policy | CC6.1 | IA-2, IA-2(1), IA-2(2) |
| 2 | Root account protected | Root MFA on; no root access keys | CC6.1 | IA-2(1), AC-6 |
| 3 | No recent root use | No root activity in the look-back window | CC6.1 | AC-2, AC-6 |
| 4 | Inactive users | No enabled account inactive beyond the threshold (90 days) | CC6.2 | AC-2(3) |
| 5 | Inactive access keys | No active key unused beyond the threshold | CC6.2 | AC-2(3), IA-5 |
| 6 | Key rotation | No active key older than 90 days | CC6.1 | IA-5 |
| 7 | Long-lived key creation blocked | No new IAM access keys created by people | CC6.1, CC6.3 | IA-5, AC-6 |
| 8 | Password policy | Policy meets the configured standard | CC6.1 | IA-5(1) |
| 9 | Least privilege / admin access | Privileged roles held only by approved people | CC6.3 | AC-6, AC-6(5) |
| 10 | Terminated users | Every enabled identity maps to a current employee or approved contractor | CC6.2 | PS-4, AC-2 |
| 11 | Accounts have owners | Service and shared accounts have a named owner | CC6.2 | AC-2 |
| 12 | Central identity | People sign in through the IdP, not standalone IAM users | CC6.1, CC6.2 | AC-2, IA-2 |
| 13 | Auditor independence | Auditor uses read-only access; other access disclosed | CC6.3 | AC-6 |
| obs | CloudTrail logging | A trail exists and is recording | CC7.2 | AU-2, AU-11 |

Control descriptions are paraphrased; cite the official AICPA and NIST text in formal reports.

## Status and severity

- **Pass**: criterion met. **Fail**: not met. **Needs Review**: exception that needs an owner's explanation or
  missing input. **Pending**: evidence not yet available.
- **Severity** (High / Medium / Low) reflects exploitability and blast radius, e.g. root without MFA or a
  leaver with console access is High; an unused room mailbox is Low.
- **Accepted exceptions** (allowlist) live in the config with an owner, reason and expiry date. Matching
  identities are reported as Accepted, and count again once the exception expires.

## Lessons learned (things that trip up a first audit)

- **CloudTrail is regional.** Root sign-ins and IAM API calls (CreateUser, CreateAccessKey) are recorded in
  **us-east-1**. A lookup run in another region returns nothing and proves nothing.
- **Event history only keeps 90 days.** Pull CloudTrail lookups early in the quarter's fieldwork, and check
  that an organization-wide trail exists for anything older.
- **An empty result is still evidence.** Screenshot it with the account, region and filter visible.
- **"Users can't create keys" is a claim, not evidence.** Test it with CloudTrail. In practice, admin
  permission sets often bypass the intended block.
- **Entra last sign-in includes failed attempts.** Activity on a disabled account may just be blocked tries.
- **HR rosters rarely include emails.** Match on names with an alias table, and send last-name-only matches
  back to HR for confirmation instead of guessing.
- **Standalone IAM users sit outside the IdP.** Disabling someone in Entra does not remove their IAM user or
  access keys, so offboarding has to cover both until IAM users are retired.
- **Version your HR inputs.** Save each roster with a date in the file name so earlier versions remain evidence.

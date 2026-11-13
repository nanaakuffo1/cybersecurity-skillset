<#
.SYNOPSIS
  Read-only export of Microsoft Entra ID evidence for a quarterly IAM access review.

.DESCRIPTION
  Writes CSV/JSON files named the way iam_audit expects:
    entra-users_<date>.csv, entra-mfa-registration_<date>.csv, entra-admin-roles_<date>.csv,
    ca-policies-all_<date>.json, mfa-group-<groupId>_<date>.csv (one per group targeted by MFA policies)

  Uses delegated, read-only Microsoft Graph scopes. Nothing is changed in the tenant.

.NOTES
  Prerequisites (one time):
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Install-Module PowerShellGet -Scope CurrentUser -Force -AllowClobber      # then reopen PowerShell
    Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Groups, `
      Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Identity.DirectoryManagement, Microsoft.Graph.Reports -Scope CurrentUser
  If scripts are blocked (execution policy "Restricted"), allow them for this window only:
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
  signInActivity requires Entra ID P1 and the AuditLog.Read.All scope.

.EXAMPLE
  .\Export-EntraEvidence.ps1 -OutputFolder "..\evidence\2026_Q4"
#>
param(
  [Parameter(Mandatory = $true)][string]$OutputFolder
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $OutputFolder | Out-Null
Set-Location $OutputFolder
$d = Get-Date -Format yyyy-MM-dd

$scopes = 'User.Read.All','AuditLog.Read.All','Group.Read.All','Directory.Read.All','Policy.Read.All','UserAuthenticationMethod.Read.All'
Connect-MgGraph -Scopes $scopes -NoWelcome

# Warn if the session carries write scopes consented earlier for the Graph CLI app (worth noting in the audit)
$write = (Get-MgContext).Scopes | Where-Object { $_ -match 'ReadWrite|FullControl' }
if ($write) { Write-Warning "Session also holds write scopes (tenant consent): $($write -join ', '). This script only reads." }

# 1. Users with sign-in activity
Get-MgUser -All -Property id,displayName,userPrincipalName,userType,accountEnabled,createdDateTime,signInActivity,employeeId,employeeType,jobTitle,department,companyName,onPremisesSyncEnabled |
  Select-Object id,displayName,userPrincipalName,userType,accountEnabled,createdDateTime,employeeId,employeeType,jobTitle,department,companyName,onPremisesSyncEnabled,
    @{n='lastSignIn';e={$_.SignInActivity.LastSignInDateTime}},
    @{n='lastNonInteractiveSignIn';e={$_.SignInActivity.LastNonInteractiveSignInDateTime}} |
  Export-Csv "entra-users_$d.csv" -NoTypeInformation -Encoding utf8
$u = Import-Csv "entra-users_$d.csv"
Write-Host "$($u.Count) users; $(($u | Where-Object lastSignIn).Count) with lastSignIn (0 means AuditLog.Read.All or P1 is missing)"

# 2. MFA registration (flatten array columns so they survive CSV export)
Get-MgReportAuthenticationMethodUserRegistrationDetail -All |
  Select-Object Id,UserPrincipalName,UserType,IsAdmin,IsMfaRegistered,IsMfaCapable,@{n='MethodsRegistered';e={$_.MethodsRegistered -join ';'}} |
  Export-Csv "entra-mfa-registration_$d.csv" -NoTypeInformation -Encoding utf8

# 3. Conditional Access policies (UTF-8 JSON) and members of every group they target
$policies = Get-MgIdentityConditionalAccessPolicy -All
$policies | ConvertTo-Json -Depth 10 | Out-File "ca-policies-all_$d.json" -Encoding utf8
$groupIds = $policies | ForEach-Object { $_.Conditions.Users.IncludeGroups } | Sort-Object -Unique
foreach ($g in $groupIds) {
  $name = (Get-MgGroup -GroupId $g).DisplayName
  Get-MgGroupMember -GroupId $g -All |
    Select-Object @{n='group';e={$name}},id,@{n='upn';e={$_.AdditionalProperties.userPrincipalName}},@{n='type';e={$_.AdditionalProperties.'@odata.type'}} |
    Export-Csv "mfa-group-${g}_$d.csv" -NoTypeInformation -Encoding utf8
}

# 4. Active directory role assignments
Get-MgDirectoryRole -All | ForEach-Object {
  $r = $_.DisplayName
  Get-MgDirectoryRoleMember -DirectoryRoleId $_.Id -All |
    Select-Object @{n='role';e={$r}},id,@{n='upn';e={$_.AdditionalProperties.userPrincipalName}}
} | Export-Csv "entra-admin-roles_$d.csv" -NoTypeInformation -Encoding utf8

Get-ChildItem "*_$d.*" | Select-Object Name, Length
Disconnect-MgGraph | Out-Null
Write-Host "Done. Session disconnected."

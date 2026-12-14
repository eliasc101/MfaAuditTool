# MFA Audit Tool

Version 1.0.0 · 2026-12-14 · Author: Elias Karam

**Academic project — lab use only.**

A PowerShell tool that audits and enforces multi-factor authentication (MFA) in
a Microsoft 365 tenant. It has three modes:

| Mode | What it does | Changes anything? |
|---|---|---|
| `Report` | Shows each user's real MFA status, looking at per-user MFA, Security Defaults and Conditional Access together. | No (read-only) |
| `EnforceUser` | Sets per-user MFA for **one** user. Also the restore tool. | One user |
| `EnforceAll` | Sets per-user MFA to Enforced for every in-scope user who is not protected yet and not excluded. | Many users, after a typed confirmation |

Each user gets exactly one of four verdicts:

| Verdict | Meaning |
|---|---|
| **Protected** | MFA is enforced AND the user has an MFA method registered. |
| **Enforced, not registered** | MFA is enforced, but the user has no MFA method yet (they will be asked to register at next sign-in). |
| **Registered, not enforced** | The user has an MFA method, but nothing makes them use it. |
| **Unprotected** | Neither. |

> **Lab first.** This tool was built for an isolated lab tenant with fictional
> users. Run it in a lab before any real tenant. Changing MFA in a production
> tenant needs an approved change request first.
>
> **Interactive admin-workstation tool. It is NOT for RMM deployment** or
> scheduled tasks: it signs in as you and asks you to confirm on screen.

---

## Contents

- [Files](#files)
- [Prerequisites](#prerequisites)
- [Admin roles needed](#admin-roles-needed)
- [Graph permissions (scopes)](#graph-permissions-scopes)
- [How to run each mode](#how-to-run-each-mode)
- [How the tool decides](#how-the-tool-decides)
- [Safety features](#safety-features)
- [Output files](#output-files)
- [Restore procedure](#restore-procedure)
- [Exit codes](#exit-codes)
- [Running the tests](#running-the-tests)
- [Known limitations](#known-limitations)

---

## Files

| File | Purpose |
|---|---|
| `Invoke-MfaAuditTool.ps1` | The script you run. Checks the parameters and starts the module. Full help: `Get-Help .\Invoke-MfaAuditTool.ps1 -Full`. |
| `MfaAuditTool.psm1` | All the logic. Must stay in the same folder as the script. |
| `tests/MfaAuditTool.Tests.ps1` | Pester 5 tests (run against a fake tenant, never a real one). |
| `samples/exclusions.sample.csv` | Example exclusion list (fictional accounts). |

## Prerequisites

- **PowerShell 7.2 or later** (`pwsh`). Windows PowerShell 5.1 is not supported.
- **Microsoft.Graph.Authentication**, the only module the tool needs:

  ```powershell
  Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
  ```

- An admin account with the right **active** directory roles (next section).
- The first run in a tenant may show a consent screen for the
  "Microsoft Graph Command Line Tools" app. A Global Administrator must accept
  it for the permissions listed below.
- Output goes to `.\MfaAuditTool-Output` in the folder you run the tool from.
  Use `-OutputPath` for any other folder you can write to; it is created if
  missing.

The tool stores **no** credentials, secrets, tokens or certificates. Sign-in is
delegated and interactive (browser, or `-UseDeviceCode`), the token lives only in
the current PowerShell process (`-ContextScope Process`), and the tool always
runs `Disconnect-MgGraph` at the end, even after an error.

## Admin roles needed

Roles must be **active** (activate PIM-eligible roles first). The tool checks
them **before it reads any user data**; if they are not enough it stops, and
nothing is read or changed.

| Mode | Roles (any one row) |
|---|---|
| `Report` | Global Reader<br>Global Administrator |
| `EnforceUser`, `EnforceAll` | Global Administrator<br>Authentication Policy Administrator **and** Global Reader |

Extra rule: a target user who holds **any** admin (directory) role is only
changed when you are a Global Administrator. Otherwise that user is skipped with
a message.

Why these roles (Microsoft Learn):

- Global Reader is the only role that can read everything the report needs
  (authentication methods, per-user MFA state, Conditional Access, role
  assignments). Security Reader cannot read methods or per-user MFA.
- "Authentication Policy Administrator is the least privileged role supported"
  for changing per-user MFA
  ([Update authentication method states](https://learn.microsoft.com/graph/api/authentication-update?view=graph-rest-beta)).
  Authentication Administrator and Privileged Authentication Administrator
  **cannot** manage per-user MFA
  ([built-in roles](https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference)).
  Authentication Policy Administrator cannot read methods or Conditional Access,
  so it is paired with Global Reader.

Role template IDs used (checked against the
[built-in roles page](https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference)):

| Role | Template ID |
|---|---|
| Global Administrator | `62e90394-69f5-4237-9190-012177145e10` |
| Global Reader | `f2ef992c-3afb-46b9-b7cf-a126ee74c451` |
| Authentication Policy Administrator | `0526716b-113d-4c15-b2c8-68e3c22b9f80` |

## Graph permissions (scopes)

Delegated scopes asked for at sign-in. Each is the least-privileged permission
Microsoft Learn lists for the call that needs it. `Report` asks for read scopes
only. The list lives in one place: `$Script:Scopes` in `MfaAuditTool.psm1`.

| Scope | Modes | Used for | Microsoft Learn |
|---|---|---|---|
| `User.Read` | all | Tenant ID and domains; your own roles | [List organization](https://learn.microsoft.com/graph/api/organization-list?view=graph-rest-1.0), [List memberOf](https://learn.microsoft.com/graph/api/user-list-memberof?view=graph-rest-1.0) |
| `User.Read.All` | all | List users / get one user (`User.ReadBasic.All` lacks `accountEnabled` and `userType`) | [List users](https://learn.microsoft.com/graph/api/user-list?view=graph-rest-1.0), [Get user](https://learn.microsoft.com/graph/api/user-get?view=graph-rest-1.0) |
| `UserAuthenticationMethod.Read.All` | all | Each user's registered methods | [List methods](https://learn.microsoft.com/graph/api/authentication-list-methods?view=graph-rest-1.0) |
| `Policy.Read.All` | all | Per-user MFA state (beta), Security Defaults, Conditional Access | [Get method states](https://learn.microsoft.com/graph/api/authentication-get?view=graph-rest-beta), [Security Defaults](https://learn.microsoft.com/graph/api/identitysecuritydefaultsenforcementpolicy-get?view=graph-rest-1.0), [List CA policies](https://learn.microsoft.com/graph/api/conditionalaccessroot-list-policies?view=graph-rest-1.0) |
| `GroupMember.Read.All` | all | Is the user in a group a CA policy targets? | [checkMemberGroups](https://learn.microsoft.com/graph/api/directoryobject-checkmembergroups?view=graph-rest-1.0) |
| `RoleManagement.Read.Directory` | all | Does the user hold a role a CA policy targets, or any admin role? | [List roleAssignments](https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignments?view=graph-rest-1.0) |
| `Policy.ReadWrite.AuthenticationMethod` | `EnforceUser`, `EnforceAll` | Change per-user MFA (beta) | [Update method states](https://learn.microsoft.com/graph/api/authentication-update?view=graph-rest-beta) |

No permission is marked TODO-VERIFY: all were checked on Microsoft Learn on 2026-12-14.

## How to run each mode

Run from the tool folder in PowerShell 7. Use `-UseDeviceCode` on any mode to
sign in with a code instead of a browser window.

### 1. Report (read-only, start here)

```powershell
.\Invoke-MfaAuditTool.ps1 -Mode Report -TenantId contoso-lab.onmicrosoft.com

# Mark excluded accounts as out of scope in the report
.\Invoke-MfaAuditTool.ps1 -Mode Report -TenantId contoso-lab.onmicrosoft.com -ExclusionListPath .\exclusions.csv
```

### 2. EnforceUser (one user)

```powershell
# Dry run: shows what would change, changes nothing
.\Invoke-MfaAuditTool.ps1 -Mode EnforceUser -TenantId contoso-lab.onmicrosoft.com -UserPrincipalName adele@contoso-lab.onmicrosoft.com -WhatIf

# Set Adele to Enforced (the default -TargetState), then read it back to verify
.\Invoke-MfaAuditTool.ps1 -Mode EnforceUser -TenantId contoso-lab.onmicrosoft.com -UserPrincipalName adele@contoso-lab.onmicrosoft.com

# Enabled instead of Enforced
.\Invoke-MfaAuditTool.ps1 -Mode EnforceUser -TenantId contoso-lab.onmicrosoft.com -UserPrincipalName adele@contoso-lab.onmicrosoft.com -TargetState Enabled
```

`-TargetState Disabled` exists only to restore a user (see
[Restore procedure](#restore-procedure)) and prints a warning.

### 3. EnforceAll (every in-scope user who needs it)

`-ExclusionListPath` is **required**. An empty list (header only) is allowed, but
the tool warns you clearly.

```powershell
# Always do a dry run first: lists the targets, writes WhatIf-<RunId>.csv, changes nothing
.\Invoke-MfaAuditTool.ps1 -Mode EnforceAll -TenantId contoso-lab.onmicrosoft.com -ExclusionListPath .\exclusions.csv -WhatIf

# The real run: shows the targets, then asks you to TYPE the tenant's default domain
.\Invoke-MfaAuditTool.ps1 -Mode EnforceAll -TenantId contoso-lab.onmicrosoft.com -ExclusionListPath .\exclusions.csv
```

At the prompt, type the default domain (for example
`contoso-lab.onmicrosoft.com`; letter case does not matter). Anything else
cancels the run with no change. There is **no `-Force`**: this question can
never be skipped, and a non-interactive session cannot answer it.

What EnforceAll does, in order:

1. Role check, exclusion list check (warns about entries that match no user),
   full data collection, `MfaReport.csv` and `Summary.txt`.
2. Stops if Security Defaults is on.
3. Targets = in-scope users whose per-user MFA is `disabled`. The guard skips
   users targeted by a Conditional Access MFA policy (Full or Partial) and, if
   you are not a Global Administrator, users who hold an admin role. Skips are
   logged.
4. Shows the targets as a table.
5. With `-WhatIf`: writes `WhatIf-<RunId>.csv` and stops.
6. Asks for the typed confirmation.
7. Saves `Snapshot-<RunId>.csv`, then changes each user (one failure does not
   stop the others).
8. Reads the tenant again: `MfaReport-After.csv`, `Summary-After.txt`, and
   checks every change.

### Exclusion list

A CSV with exactly these columns (see `samples\exclusions.sample.csv`):

```csv
UserPrincipalName,Reason
breakglass01@contoso-lab.onmicrosoft.com,Emergency access
svc-sync@contoso-lab.onmicrosoft.com,Directory sync
```

- A missing column, or a blank or malformed UPN, stops the run (nothing is read or changed).
- A blank reason or a duplicate UPN is allowed, with a warning.
- UPNs are matched without regard to letter case.
- Excluded users are reported as out of scope (`Excluded: <reason>`) and are
  **never** changed by any mode. EnforceUser refuses them by name.

## How the tool decides

### In scope

A user is **in scope** when the account is enabled AND `userType` is `Member`
AND the user is not on the exclusion list. Everyone is still reported; the
`InScope` and `OutOfScopeReason` columns say why a user is out of scope
(`Disabled`, `Guest`, `Excluded: <reason>`).

### MFA methods

Only these six method types count as MFA (`IsRegistered`). The list is one
setting, `$Script:MfaCapableMethodTypes`, in `MfaAuditTool.psm1`:

Microsoft Authenticator, Phone, FIDO2 security key / passkey, Software OATH
token, Windows Hello for Business, Platform credential (macOS).

Password, email (password reset only) and Temporary Access Pass do **not** count.

### Conditional Access coverage

A Conditional Access policy **requires MFA** when its state is `enabled`
(report-only does not count) AND its grant controls include `mfa` or an
authentication strength. Microsoft-managed policies (names starting with
`Microsoft-managed:`) are flagged `[Microsoft-managed]` in the report.

A policy **targets** a user when `includeUsers` is `All` or the user's ID, or
the user is in an included group (checked with `checkMemberGroups`, up to 20
groups per call, transitive), or holds an included role (active role
assignments). Excluded users, groups and roles always win.

`CaCoverage` per user:

| Value | Meaning |
|---|---|
| `Full` | At least one targeting policy covers **all cloud apps** with **no narrowing condition**. |
| `Partial` | Only narrowed policies target the user. |
| `None` | No MFA policy targets the user. |

Narrowing conditions (any one makes a policy Partial): selected apps only, user
actions only (e.g. registering security info), excluded apps, an app filter,
locations, device platforms, client app types other than "all", user / sign-in /
insider risk, authentication flows, a device filter, or MFA being one of several
grant controls joined by **OR** (e.g. "MFA *or* compliant device").

`includeGuestsOrExternalUsers` is **not** evaluated: the tool enforces members
only, and guests are reported as out of scope.

### Verdict

`EnforcedBy` lists what enforces MFA for the user: `PerUser` (per-user MFA is
`enabled` or `enforced`), `SecurityDefaults` (Security Defaults on),
`ConditionalAccess` (CaCoverage `Full`). If it is not empty, MFA is enforced.
The verdict then follows the table at the top. Partial coverage does **not**
count as enforced, and sets `ReviewFlag` to `Partial CA coverage - manual review`.
The verdict logic is a pure function (`Get-MfaVerdict`), tested on its own.

## Safety features

- **Role check** before any data is read (TC-13).
- **Wrong-tenant check**: the signed-in tenant must match the tenant from
  `GET /organization`, and `-TenantId` must be that tenant's ID or one of its
  verified domains. Otherwise the tool stops.
- **Guard** (both enforce modes): no per-user MFA is set to Enabled/Enforced
  when Security Defaults is on, or when a Conditional Access MFA policy targets
  the user (Full or Partial). A restore to Disabled is allowed in those cases,
  with a warning.
- **Exclusions** are never changed, in any mode.
- **Admin-role targets** are only changed by a Global Administrator.
- **-WhatIf** works in every mode; logs and reports are still written.
- **Snapshot before every change**, and every outcome goes to `ChangeLog.csv`.
- **Typed confirmation** for EnforceAll; no `-Force`.
- **Read back after every change** (EnforceUser) or a full after-check (EnforceAll).
- Nothing is changed unless the role check, wrong-tenant check, guard and
  exclusion checks have all passed.

## Output files

Everything goes under `-OutputPath` (default `.\MfaAuditTool-Output`, in the
folder you run the tool from; the full path is shown at the end of every run):

```text
MfaAuditTool-Output\
  contoso-lab.onmicrosoft.com\          <- tenant's default domain
    ChangeLog.csv                       <- every change decision, all runs (appended)
    20261214-153012\                    <- one folder per run (RunId = yyyyMMdd-HHmmss)
      RunLog.txt                        <- every step of the run, timestamped
      MfaReport.csv                     <- one row per user
      Summary.txt                       <- counts, verdicts and coverage
      Snapshot-20261214-153012.csv      <- state before changes (enforce modes)
      WhatIf-20261214-153012.csv        <- EnforceAll -WhatIf: who would change
      MfaReport-After.csv               <- EnforceAll: the tenant after the changes
      Summary-After.txt                 <- EnforceAll: the summary after the changes
  _NoTenant\<RunId>\RunLog.txt          <- runs that stopped before the tenant was verified
```

`MfaAuditTool-Output/` is listed in `.gitignore`, so lab reports are never
committed to this repository.

**MfaReport.csv** columns, in order:
`UserPrincipalName, DisplayName, UserId, AccountEnabled, UserType, InScope,
OutOfScopeReason, PerUserMfaState, MfaMethods, IsRegistered, SecurityDefaults,
CaCoverage, CaPolicies, EnforcedBy, Verdict, ReviewFlag`

**Snapshot-&lt;RunId&gt;.csv** columns:
`Timestamp, RunId, TenantId, UserPrincipalName, UserId, PerUserMfaState, Verdict`

**ChangeLog.csv** columns:
`TimestampUtc (ISO 8601, e.g. 2026-12-14T15:30:12Z), RunId, Operator, TenantId,
TenantDomain, Mode, UserPrincipalName, UserId, OldState, NewState, Result, Message`
where `Result` is `Success`, `Failed`, `Skipped` or `WhatIf`.

## Restore procedure

Every enforce run saves `Snapshot-<RunId>.csv` **before** it changes anything.
To put a user back (TC-16):

1. Open the snapshot in the run folder and find the user's row.
2. Run EnforceUser with `-TargetState` set to the `PerUserMfaState` in that row:

   ```powershell
   # The snapshot says PerUserMfaState = disabled
   .\Invoke-MfaAuditTool.ps1 -Mode EnforceUser -TenantId contoso-lab.onmicrosoft.com -UserPrincipalName adele@contoso-lab.onmicrosoft.com -TargetState Disabled
   ```

3. Check the result in the run's `RunLog.txt` and in `ChangeLog.csv`.

To restore everyone from an EnforceAll run, repeat step 2 for each row of that
run's snapshot. Exclusions and the admin-role rule still apply to restores.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success, no change needed, `-WhatIf` run, or nothing to do. |
| `1` | Stopped by a check before any change: parameters, sign-in, missing consent, wrong tenant, roles, exclusion, guard, unknown user, typed confirmation. |
| `2` | At least one change failed or could not be verified (partial enforcement). |

## Running the tests

The tests never touch a real tenant: every Graph call, the sign-in,
`Read-Host` and `Start-Sleep` are mocked, and a fake tenant lives in memory.
They need Pester 5 and Microsoft.Graph.Authentication (loaded so the mocks are
checked against the real cmdlets).

```powershell
Install-Module Pester -MinimumVersion 5.0 -Scope CurrentUser -SkipPublisherCheck
Install-Module PSScriptAnalyzer -Scope CurrentUser

# From the root of this repository
Invoke-Pester -Path .\tests -Output Detailed
Invoke-ScriptAnalyzer -Path . -Recurse
```

Test names start with their test-case ID (TC-01 to TC-16); the index is in the
help at the top of `tests\MfaAuditTool.Tests.ps1`.

## Known limitations

- **Beta endpoint.** Per-user MFA is read and changed through the Microsoft
  Graph **beta** endpoint `/users/{id}/authentication/requirements`. Microsoft
  can change beta APIs without notice.
- **Partial CA is a heuristic.** The tool does not simulate sign-ins. Any
  narrowing condition makes coverage Partial, even when it may cover the user in
  practice. Partial users are flagged for manual review and are never enforced.
- **Sequential calls.** Each user needs several Graph calls, one after another
  (no batching). Large tenants take a while; Graph throttling (429/503/504) is
  retried (Retry-After, else 2, 4, 8, 16, 16 s; at most 5 retries). The Graph SDK
  also has its own retry layer underneath.
- **Roles seen.** Your roles are read from `/me/memberOf` and users' roles from
  active role assignments by `principalId`: roles that come only through a group,
  and PIM-eligible (not activated) roles, are not seen.
- **Guests.** `includeGuestsOrExternalUsers` in Conditional Access is not
  evaluated; guests are out of scope and never enforced.
- **All or nothing reads.** Any error while reading the tenant stops the run, so
  decisions are never made on half-read data.
- **Per-user MFA only.** The tool enforces with per-user MFA. It does not create
  or change Conditional Access policies or Security Defaults.

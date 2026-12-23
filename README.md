# MFA Audit Tool

Version 1.1.2 · 2026-12-23 · Author: Elias Karam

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
| **Protected** | MFA is enforced AND the user has an MFA method registered that they can use. |
| **Enforced, not registered** | MFA is enforced, but the user has no MFA method they can use yet (they will be asked to register at next sign-in). |
| **Registered, not enforced** | The user has an MFA method they can use, but nothing makes them use it. |
| **Unprotected** | Neither. |

"Registered" counts only methods that the tenant's authentication methods
policy lets the user use (version 1.1.0); see
[What "registered" means](#what-registered-means-isregistered).

> **Lab first.** This tool was built for an isolated lab tenant with fictional
> users. Run it in a lab before any real tenant. Changing MFA in a production
> tenant needs an approved change request first.
>
> **Interactive admin-workstation tool. It is NOT for RMM deployment** or
> scheduled tasks: it signs in as you and asks you to confirm on screen.
>
> To build the lab tenant, see [Lab setup](#lab-setup).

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
- [Lab setup](#lab-setup)
- [Running the tests](#running-the-tests)
- [Known limitations](#known-limitations)
- [Known issues](#known-issues)
- [Changelog](#changelog)

---

## Files

| File | Purpose |
|---|---|
| `Invoke-MfaAuditTool.ps1` | The script you run. Checks the parameters and starts the module. Full help: `Get-Help .\Invoke-MfaAuditTool.ps1 -Full`. |
| `MfaAuditTool.psm1` | All the logic. Must stay in the same folder as the script. |
| `tests/MfaAuditTool.Tests.ps1` | Pester 5 tests (run against a fake tenant, never a real one). |
| `samples/exclusions.sample.csv` | Example exclusion list (fictional accounts). |
| `lab/Initialize-MfaLab.ps1` | Lab harness: seeds an empty lab tenant. See [Lab setup](#lab-setup). |
| `lab/Reset-MfaLab.ps1` | Lab harness: brings the lab back to its table and switches scenarios. |
| `lab/MfaLab.psm1` | Lab harness logic. Must stay in the same folder as the two lab scripts. |
| `lab/tests/MfaLab.Tests.ps1` | Pester 5 tests for the lab harness, including end-to-end runs of the tool against a fake lab tenant. |
| `lab/output/` | Created by the first lab run: credentials, the lab exclusion list and logs. Kept out of Git. |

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
| `Policy.Read.All` | all | Per-user MFA state (beta), Security Defaults, Conditional Access, the authentication methods policy | [Get method states](https://learn.microsoft.com/graph/api/authentication-get?view=graph-rest-beta), [Security Defaults](https://learn.microsoft.com/graph/api/identitysecuritydefaultsenforcementpolicy-get?view=graph-rest-1.0), [List CA policies](https://learn.microsoft.com/graph/api/conditionalaccessroot-list-policies?view=graph-rest-1.0), [Get authenticationMethodsPolicy](https://learn.microsoft.com/graph/api/authenticationmethodspolicy-get?view=graph-rest-1.0) |
| `GroupMember.Read.All` | all | Is the user in a group a CA policy or an authentication method setting targets? | [checkMemberGroups](https://learn.microsoft.com/graph/api/directoryobject-checkmembergroups?view=graph-rest-1.0) |
| `RoleManagement.Read.Directory` | all | Does the user hold a role a CA policy targets, or any admin role? | [List roleAssignments](https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignments?view=graph-rest-1.0) |
| `Policy.ReadWrite.AuthenticationMethod` | `EnforceUser`, `EnforceAll` | Change per-user MFA (beta) | [Update method states](https://learn.microsoft.com/graph/api/authentication-update?view=graph-rest-beta) |

No permission is marked TODO-VERIFY: all were checked on Microsoft Learn on
2026-12-14, and the authentication methods policy read on 2026-12-16.

Version 1.1.0 adds **no scope**. It reads
`GET /policies/authenticationMethodsPolicy`, whose page lists
`Policy.Read.AuthenticationMethod` as least privileged and
"`Policy.ReadWrite.AuthenticationMethod`, `Policy.Read.All`" as higher. The tool
already holds `Policy.Read.All` for the reads above, so it uses that rather than
asking for one more scope. The same page lists Global Reader and Authentication
Policy Administrator as supported roles, so the roles above do not change.

Version 1.1.1 adds **no scope** either. It also reads
`GET /policies/authenticationMethodsPolicy?$select=policyMigrationState` (the
same v1.0 call, asking for the migration state by name; see
[Migration state](#migration-state)), which needs the same permission.

## How to run each mode

Run from the tool folder in PowerShell 7. Use `-UseDeviceCode` on any mode to
sign in with a code instead of a browser window. The message with the code
("To sign in, use a web browser to open the page https://microsoft.com/devicelogin
and enter the code ... to authenticate.") is shown on screen; it is not written
to `RunLog.txt`. Version 1.1.1 and earlier did not show it (see
[Known issues](#known-issues)).

### 1. Report (read-only, start here)

```powershell
.\Invoke-MfaAuditTool.ps1 -Mode Report -TenantId contoso-lab.onmicrosoft.com

# Mark excluded accounts as out of scope in the report
.\Invoke-MfaAuditTool.ps1 -Mode Report -TenantId contoso-lab.onmicrosoft.com -ExclusionListPath .\exclusions.csv
```

### 2. EnforceUser (one user)

`-ExclusionListPath` is **required** (version 1.1.1), for every `-TargetState`,
restores included. Without it the tool stops before sign-in with exit code 1
and reads or changes nothing. A user on the list is refused by name.

```powershell
# Dry run: shows what would change, changes nothing
.\Invoke-MfaAuditTool.ps1 -Mode EnforceUser -TenantId contoso-lab.onmicrosoft.com -UserPrincipalName adele@contoso-lab.onmicrosoft.com -ExclusionListPath .\exclusions.csv -WhatIf

# Set Adele to Enforced (the default -TargetState), then read it back to verify
.\Invoke-MfaAuditTool.ps1 -Mode EnforceUser -TenantId contoso-lab.onmicrosoft.com -UserPrincipalName adele@contoso-lab.onmicrosoft.com -ExclusionListPath .\exclusions.csv

# Enabled instead of Enforced
.\Invoke-MfaAuditTool.ps1 -Mode EnforceUser -TenantId contoso-lab.onmicrosoft.com -UserPrincipalName adele@contoso-lab.onmicrosoft.com -ExclusionListPath .\exclusions.csv -TargetState Enabled
```

`-TargetState Disabled` exists only to restore a user (see
[Restore procedure](#restore-procedure)) and prints a warning. It needs the
exclusion list too.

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

**Required** for `EnforceUser` (restores included) and `EnforceAll`; optional
for `Report`. Without it, an enforce run stops before sign-in (exit code 1).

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

Only these six method types count as MFA. The list is one setting,
`$Script:MfaCapableMethodTypes`, in `MfaAuditTool.psm1`:

Microsoft Authenticator, Phone, FIDO2 security key / passkey, Software OATH
token, Windows Hello for Business, Platform credential (macOS).

Password, email (password reset only) and Temporary Access Pass do **not** count.

### What "registered" means (IsRegistered)

`IsRegistered` is `True` when the user has registered at least one MFA method
**that the tenant's authentication methods policy lets them use**. A method
the user registered but the policy disables (Entra lists it under "Non-usable
authentication methods – Disabled by policy") does not count.

The tool reads the policy once per tenant read (`Report`; the read before the
change in `EnforceUser`; the before and after reads of `EnforceAll`) with
`GET /policies/authenticationMethodsPolicy`, whose method settings are
"Automatically expanded on GET"
([authenticationMethodsPolicy](https://learn.microsoft.com/graph/api/resources/authenticationmethodspolicy?view=graph-rest-1.0)).
If that read fails, or returns no method settings, the run stops (exit code 1):
the tool never guesses.

A method setting allows a user when all three hold:

1. its `state` is `enabled`;
2. its `includeTargets` has `all_users`, the user, or a group the user is in
   (checked with `checkMemberGroups`, the same lookup as for Conditional Access);
3. its `excludeTargets` has none of these (exclusion always wins).

Which setting governs which method:

| Registered method | Counts when this setting allows the user |
|---|---|
| Microsoft Authenticator | Microsoft Authenticator |
| FIDO2 security key / passkey | Passkey (FIDO2) |
| Software OATH token | Third-party software OATH tokens ("If users register Microsoft Authenticator only for OTP code using the I want to use a different authenticator app wizard, it's needed to enable Third-party software OATH tokens policy", [How to migrate MFA and SSPR policy settings](https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-methods-manage)) |
| Phone, `phoneType` mobile | SMS **or** Voice call |
| Phone, `phoneType` alternateMobile | SMS **or** Voice call; ReviewFlag when only SMS allows it |
| Phone, `phoneType` office | Voice call |
| Windows Hello for Business, Platform credential (macOS) | Always: the policy has no setting for them, so it cannot turn them off |

The tool **never silently under- or over-reports**. When it cannot tell whether
a method is usable, it counts the method and flags the user, with a warning in
`RunLog.txt`:

| ReviewFlag | When |
|---|---|
| `Unknown authentication method type – check method usability manually` | A method type the tool does not map (today: external authentication methods, QR code + PIN, resource account key, and any type Microsoft adds later), or a phone with an unknown `phoneType`. |
| `Method setting missing from the authentication methods policy – check method usability manually` | The policy has no setting for a mapped method. |
| `Alternate mobile phone counted through SMS only – check method usability manually` | An alternate mobile phone counts only because SMS allows it. |
| `Authentication methods policy migration incomplete – check method usability manually` | Graph reports `policyMigrationState` as `preMigration` or `migrationInProgress`, and the user's verdict depends on a method the policy disables (no usable method, at least one disabled one). Until the migration is complete "legacy policies are respected", so the legacy MFA and SSPR policies may still allow that method. Never set when the state is unknown (see below). |

#### Migration state

`policyMigrationState` is a documented property of the v1.0
[authenticationMethodsPolicy](https://learn.microsoft.com/graph/api/resources/authenticationmethodspolicy?view=graph-rest-1.0)
resource, but in the lab Graph did not return it in the full
`GET /policies/authenticationMethodsPolicy` reply. Version 1.1.1 therefore also
asks for it by name, with v1.0 (beta is not needed):
`GET /policies/authenticationMethodsPolicy?$select=policyMigrationState`. The
value of that read is used; if it has none, the value of the full reply; if
neither has one, the state is **unknown**.

| Graph returns | RunLog.txt (INFO) | WARNING and ReviewFlag | Summary.txt |
|---|---|---|---|
| `preMigration`, `migrationInProgress` | `Authentication methods policy migration state: preMigration` (or `migrationInProgress`) | Yes, as before | the value, plus the WARNING |
| `migrationComplete` | `Authentication methods policy migration state: migrationComplete` | No | the value |
| no value (property missing or `null`) | `Authentication methods policy migration state: unknown` | No | `unknown` |
| any other value, such as `unknownFutureValue` ("Evolvable enumeration sentinel value. Do not use.") | `Authentication methods policy migration state: unknown (Graph returned 'unknownFutureValue')` | No | the same text |

`RunLog.txt` also records (as DETAIL) which read the value came from. The
get page says the call "doesn't support any optional query parameters", yet its
example reply suggests `$select`; if Graph refuses the explicit read with HTTP
400, the tool logs that (DETAIL) and goes on with the full reply. Any other
error on either read stops the run, as for every read.

**Observed in the lab on 2026-12-22** (run `20261222-182513`): Graph v1.0
refused `GET policies/authenticationMethodsPolicy?$select=policyMigrationState`
with HTTP 400 "Query option 'Select' is not allowed", and the full reply had no
`policyMigrationState`. The tool logged the state as `unknown`, with no WARNING
and no ReviewFlag, as designed. So in that tenant neither read returns the
state; check it in the Entra admin center (see
[Known limitations](#known-limitations)).

The tool only changes what "registered" means. The verdict rules, the guard,
the exclusion and admin-role rules and the EnforceAll target selection are as
before (target selection does not look at `IsRegistered`).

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
`ReviewFlag` can hold several flags, joined with `; `: the CA flag first, then
the method flags above.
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
- **Exclusions** are never changed, in any mode. Both enforce modes require
  `-ExclusionListPath` (EnforceUser since 1.1.1, restores included); without
  it the run stops before sign-in with exit code 1, so a break-glass account
  cannot be changed because the list was left out.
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
OutOfScopeReason, PerUserMfaState, MfaMethods, UsableMfaMethods,
UnusableMfaMethods, IsRegistered, SecurityDefaults, CaCoverage, CaPolicies,
EnforcedBy, Verdict, ReviewFlag`

| Column | Holds |
|---|---|
| `MfaMethods` | Every MFA method the user registered, usable or not (as in 1.0.0), e.g. `Phone, Microsoft Authenticator`. |
| `UsableMfaMethods` (1.1.0) | The methods that count toward `IsRegistered`. Phones show their type, e.g. `Phone (mobile)`. |
| `UnusableMfaMethods` (1.1.0) | The methods the authentication methods policy disables for this user. |
| `IsRegistered` | `True` when `UsableMfaMethods` is not empty. |

**Summary.txt** ends with an **AUTHENTICATION METHODS POLICY** block: the
policy's migration state (`unknown` when Graph returns none; see
[Migration state](#migration-state)), the number of users whose only registered
MFA methods are disabled by policy (all users and in scope), and the number of
users with a method-usability ReviewFlag. It adds a warning when Graph reports
the migration as not complete (`preMigration`, `migrationInProgress`), and, from
2027-02-01, when users can use only a phone for MFA (see
[Known limitations](#known-limitations)).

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
2. Run EnforceUser with `-TargetState` set to the `PerUserMfaState` in that row,
   and with your exclusion list (`-ExclusionListPath` is required for every
   EnforceUser run, restores included). Try `-WhatIf` first:

   ```powershell
   # The snapshot says PerUserMfaState = disabled
   .\Invoke-MfaAuditTool.ps1 -Mode EnforceUser -TenantId contoso-lab.onmicrosoft.com -UserPrincipalName adele@contoso-lab.onmicrosoft.com -TargetState Disabled -ExclusionListPath .\exclusions.csv -WhatIf
   .\Invoke-MfaAuditTool.ps1 -Mode EnforceUser -TenantId contoso-lab.onmicrosoft.com -UserPrincipalName adele@contoso-lab.onmicrosoft.com -TargetState Disabled -ExclusionListPath .\exclusions.csv
   ```

3. Check the result in the run's `RunLog.txt` and in `ChangeLog.csv`.

To restore everyone from an EnforceAll run, repeat step 2 for each row of that
run's snapshot. Exclusions and the admin-role rule still apply to restores: a
user on the exclusion list is refused, also for `-TargetState Disabled`.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success, no change needed, `-WhatIf` run, or nothing to do. |
| `1` | Stopped by a check before any change: parameters (including a missing `-ExclusionListPath` for EnforceUser or EnforceAll, checked before sign-in), sign-in, missing consent, wrong tenant, roles, exclusion, guard, unknown user, typed confirmation. |
| `2` | At least one change failed or could not be verified (partial enforcement). |

## Lab setup

Lab harness 1.1.1 · 2026-12-23. Two scripts in `lab\` seed and reset an
isolated Microsoft 365 **lab** tenant (Business Premium trial, fictional users
only) for testing this tool. They are a test harness, separate from the tool,
and follow the same rules: PowerShell 7.2+, Microsoft.Graph.Authentication only,
every Graph call through `Invoke-MgGraphRequest`, delegated interactive sign-in
with `-ContextScope Process`, nothing stored, `Disconnect-MgGraph` at the end.

> **Lab tenant only.** Both scripts stop unless the signed-in tenant's initial
> domain is the one you give and the tenant has at most 50 users, and they only
> ever change objects they tagged. Never point them at a real tenant.

### 1. Get a lab tenant

1. Sign up for a **Microsoft 365 Business Premium** free trial with a new
   organization: on the Microsoft 365 Products site, select Business Premium,
   then **Try free for 1 month**, and follow the steps
   ([Try or buy a Microsoft 365 for business subscription](https://learn.microsoft.com/microsoft-365/commerce/try-or-buy-microsoft-365)).
   You don't need an existing Microsoft account.
2. The organization name you choose becomes the **initial domain**, for example
   `CascadeRidgeLab.onmicrosoft.com`. Use fictional names and data only.
3. The account you create is the tenant's **Global Administrator**. The scripts
   sign in with it; the tables below call it `labadmin`. Security Defaults is on
   in a new tenant, so this account registers Microsoft Authenticator at its
   first sign-in ([Security defaults](https://learn.microsoft.com/entra/fundamentals/security-defaults)).
4. A trial-only tenant lasts 30 days. At the end of the trial the subscription
   renews to a paid annual subscription by default, unless you turn off
   recurring billing (Microsoft 365 admin center, **Billing > Your products**).

### 2. Prerequisites

- PowerShell 7.2 or later and Microsoft.Graph.Authentication (see
  [Prerequisites](#prerequisites)).
- Sign in as the trial's Global Administrator (**active**). The first run shows
  a consent screen for "Microsoft Graph Command Line Tools" with the
  [12 scopes below](#lab-graph-permissions-scopes); accept it.
- Run the commands from the root of this repository.

### 3. Seed the lab (Initialize)

```powershell
# Dry run first: signs in, runs every safety check, shows every change, changes nothing
.\lab\Initialize-MfaLab.ps1 -LabTenantDomain CascadeRidgeLab.onmicrosoft.com -WhatIf

# The real run: shows the same list, then asks you to TYPE the lab domain
.\lab\Initialize-MfaLab.ps1 -LabTenantDomain CascadeRidgeLab.onmicrosoft.com
```

On a new trial the ConditionalAccess scenario (the default) plans **38
changes**: Security Defaults OFF, 16 users, 2 per-user MFA states, 3 phones, 4
role assignments, 3 groups, 5 group members, SMS in the authentication methods
policy, the LAB-Office named location and 2 Conditional Access policies. The two
tenant-wide changes (Security Defaults and SMS) are each shown behind a loud
banner first. With `-Scenario SecurityDefaults` it plans 34 (Security Defaults
stays on; no named location or policy; SMS is set the same way). Type the lab domain to go ahead; anything else cancels with
no change. Initialize refuses to run when lab objects already exist: use Reset.

What it creates (UPN `<name>@<lab domain>`; companyName `MfaLabSeed`; a random
24-character password; `forceChangePasswordNextSignIn = false`; per-user MFA
Disabled unless listed; roles are permanent active assignments):

| User | Set up as |
|---|---|
| `lab.protected` | Per-user MFA Enforced, phone +1 2065550101, member of LAB-SMS-Methods |
| `lab.enabled.noreg` | Per-user MFA Enabled, no methods |
| `lab.registered` | Phone +1 2065550102, member of LAB-SMS-Methods |
| `lab.unprotected1`, `lab.unprotected2` | No methods |
| `lab.ca.full` | Member of LAB-CA-MFA-Full, phone +1 2065550103, member of LAB-SMS-Methods |
| `lab.ca.partial` | Member of LAB-CA-MFA-Partial, no methods |
| `lab.roleholder` | Helpdesk Administrator, no methods |
| `lab.disabled` | Sign-in blocked (`accountEnabled = false`) |
| `breakglass01` | Excluded from both lab policies; exclusion list |
| `svc-scanner`, `svc-sync`, `frontdesk-shared`, `conf-room-a` | Exclusion list |
| `op.reader` | Global Reader (operator for Report) |
| `op.policyadmin` | Authentication Policy Administrator + Global Reader (operator for EnforceUser / EnforceAll) |

Phones are fictional numbers from +1 206 555-0100 to 0199.
ConditionalAccess scenario: Security Defaults OFF; named location **LAB-Office**
(IP range `203.0.113.0/24`, not trusted); two **enabled** policies, each for its
group, all cloud apps, all client apps, grant **Require MFA**, excluding
`breakglass01`. **LAB-CA-MFA-Partial** also excludes LAB-Office, a narrowing
condition, so the tool rates it Partial.
SecurityDefaults scenario: Security Defaults ON and no LAB- policy.
Both scenarios: SMS in the authentication methods policy is enabled for the
group **LAB-SMS-Methods** only (next section).

#### SMS in the authentication methods policy

A new tenant has SMS and Voice call **disabled** in its authentication methods
policy. A phone method the lab adds would then be listed in Entra under
"Non-usable authentication methods – Disabled by policy": registered, but not
usable. So the lab turns SMS on for the users that have a phone, and nothing
else:

- **LAB-SMS-Methods** (security group): exactly `lab.protected`,
  `lab.registered` and `lab.ca.full`.
- **SMS** (Authentication methods > Policies > SMS): **enabled**, target
  **LAB-SMS-Methods only**, **Enable first factor sign-in** not selected
  (`isUsableForSignIn = false`: SMS is an MFA method, not a way to sign in
  without a password), no exclusions.
- Voice call and every other method (Microsoft Authenticator, FIDO2, ...) are
  never changed. Voice would not help anyway: "Phone call verification isn't
  available for Microsoft Entra tenants with trial subscriptions"
  ([Authentication methods in Microsoft Entra ID - Voice call](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-phone-options)).

The change is made through Graph in two steps, each read back (up to 3 reads,
10 seconds apart): first the target (LAB-SMS-Methods only, no exclusions) while
SMS keeps its current state, then the state (enabled). If the target does not
read back exactly, the run stops **before SMS is turned on** (exit code 2). This
check exists because the
[Update smsAuthenticationMethodConfiguration](https://learn.microsoft.com/graph/api/smsauthenticationmethodconfiguration-update?view=graph-rest-1.0)
page (v1.0 and beta, checked 2026-12-16) lists only `excludeTargets`, `state`
and `telecomProviderSettings` as properties to update, not `includeTargets`;
the FIDO2, Microsoft Authenticator and Temporary Access Pass update pages do
list it. This is the one **TODO-VERIFY** note in the lab code
(`lab\MfaLab.psm1`, the `SetSmsMethod` step); the read-back is what proves the
result.

**Confirm it in the Microsoft Entra admin center** after Initialize (or a Reset
that changed SMS): Entra ID > Authentication methods > Policies > **SMS**. On
**Enable and Target**, SMS is enabled and the target shows **only
LAB-SMS-Methods**, and Enable first factor sign-in is not selected.

**If the SMS change fails** (Graph refuses it, or the read-back does not match),
the script prints these steps (worded as on
[Authentication methods in Microsoft Entra ID - SMS](https://learn.microsoft.com/entra/identity/authentication/howto-authentication-sms-signin)),
signed in as at least an Authentication Policy Administrator:

1. Browse to Entra ID > Authentication methods > Policies.
2. From the list of available authentication methods, select SMS.
3. Select Enable.
4. Under Target, choose Select users and add only the group LAB-SMS-Methods.
   Remove any other target (All users included).
5. Don't select Enable first factor sign-in.
6. Select Save.
7. Check that Enable and Target shows only LAB-SMS-Methods.
8. Run `Reset-MfaLab.ps1 -WhatIf`: it should no longer list an SMS change. If it
   still does, that line shows what differs (for example an exclusion; the lab
   wants none).

**Both scenarios keep the same SMS setting.** Security Defaults does not change
the authentication methods policy; under it, users "are required to register for
and use multifactor authentication using the Microsoft Authenticator app using
notifications" (or an OATH TOTP app), and Learn warns "Don't disable methods for
your organization if you're using security defaults"
([Security defaults](https://learn.microsoft.com/entra/fundamentals/security-defaults)).
The lab only enables SMS for one group and disables nothing. Keeping the same
setting means switching scenarios changes only Security Defaults and the
Conditional Access policies, so the two verdict columns below compare like with
like.

**Retirement of Microsoft-provided SMS and voice.** Microsoft-provided SMS and
voice authentication is retired on **February 1, 2027** for all users except
Global Administrators and external users (July 1, 2027 for those). After that,
users whose only MFA method is SMS or voice must register a passkey at sign-in,
unless a telephony provider is configured
([Passkeys by default and retirement of Microsoft-provided SMS and voice authentication](https://learn.microsoft.com/entra/identity/authentication/concept-sms-voice-retirement)).
This lab's trial expires on **2027-01-14**, before that date, so the expected
verdict table below holds for the whole life of the lab. A lab built later
needs another method for these three users.

**Passkeys.** Since September 1, 2026, "users enabled for SMS or voice in the
Microsoft Entra Authentication Methods Policy (AMP), or in legacy MFA settings,
are automatically enabled for passkeys in AMP", and as a one-time change the
registration campaign is set to Microsoft managed (same page). Microsoft may
therefore change the Passkey (FIDO2) configuration and the registration
campaign in the lab. The harness never touches, reports or reverts them, and
the lab users never sign in, so the campaign does not affect the verdicts.

### 4. Run the tool against the lab

Sign in as `op.reader`; its password is in `lab\output\LabCredentials.csv`. Use
`-UseDeviceCode` and a private browser window, so the browser does not reuse the
admin's session.

```powershell
.\Invoke-MfaAuditTool.ps1 -Mode Report -TenantId CascadeRidgeLab.onmicrosoft.com -ExclusionListPath .\lab\output\exclusions.lab.csv -UseDeviceCode
```

Expected verdicts in `MfaReport.csv`:

| User | ConditionalAccess scenario | SecurityDefaults scenario |
|---|---|---|
| `lab.protected` | Protected | Protected |
| `lab.enabled.noreg` | Enforced, not registered | Enforced, not registered |
| `lab.registered` | Registered, not enforced | Protected |
| `lab.unprotected1`, `lab.unprotected2` | Unprotected | Enforced, not registered |
| `lab.ca.full` | Protected (CaCoverage Full) | Protected |
| `lab.ca.partial` | Unprotected, ReviewFlag `Partial CA coverage - manual review` | Enforced, not registered |
| `lab.roleholder` | Unprotected | Enforced, not registered |
| `lab.disabled` | Out of scope (`Disabled`) | Out of scope (`Disabled`) |
| `breakglass01`, `svc-scanner`, `svc-sync`, `frontdesk-shared`, `conf-room-a` | Out of scope (`Excluded: <reason>`) | Out of scope (`Excluded: <reason>`) |
| `op.reader`, `op.policyadmin` | Unprotected ¹ | Enforced, not registered ¹ |
| `labadmin` (the trial's Global Administrator) | Registered, not enforced ² | Protected ² |

1. The operators have no MFA method until you register one. Under Security
   Defaults, users must register at sign-in (the 14-day grace period was removed
   on July 29, 2024), so an operator that has signed in reads **Protected** in
   the SecurityDefaults scenario and **Registered, not enforced** in the
   ConditionalAccess scenario. Reset never deletes the operators' methods.
2. Assumes `labadmin` registered Microsoft Authenticator at its first sign-in
   (step 1.3).

The table assumes SMS is on for LAB-SMS-Methods (harness 1.1.0, see
[SMS in the authentication methods policy](#sms-in-the-authentication-methods-policy)).
Tool 1.1.0 counts a phone only when the policy lets the user use it. In a lab
built with harness 1.0.0, SMS is still off, so until you run
`Reset-MfaLab.ps1` the Report shows `lab.protected` and `lab.ca.full` as
**Enforced, not registered** and `lab.registered` as **Unprotected**, each with
`UnusableMfaMethods` = `Phone (mobile)`. If Graph reports the tenant's
`policyMigrationState` as `preMigration` or `migrationInProgress` (shown in
`Summary.txt`), those three also carry the ReviewFlag
`Authentication methods policy migration incomplete – check method usability manually`.
When Graph returns no migration state, `Summary.txt` shows `unknown` and no
user gets that flag (tool 1.1.1; see [Migration state](#migration-state)).
After `Reset-MfaLab.ps1 -WhatIf` (it lists the SMS change) and
`Reset-MfaLab.ps1`, the Report matches the table.

Other enabled Conditional Access policies change these verdicts. Initialize and
Reset warn about every enabled policy that is not a lab policy, and never change
it. With Security Defaults off, Microsoft can add
[Microsoft-managed policies](https://learn.microsoft.com/entra/identity/conditional-access/managed-policies)
in Report-only state (no effect on the verdicts) and turn them on no less than 30
days later.

#### Expected EnforceAll -WhatIf result (ConditionalAccess scenario, as `op.policyadmin`)

```powershell
.\Invoke-MfaAuditTool.ps1 -Mode EnforceAll -TenantId CascadeRidgeLab.onmicrosoft.com -ExclusionListPath .\lab\output\exclusions.lab.csv -UseDeviceCode -WhatIf
```

- `WhatIf-<RunId>.csv` contains exactly `lab.registered`, `lab.unprotected1`,
  `lab.unprotected2`.
- Skipped (admin-role rule, operator is not Global Administrator):
  `lab.roleholder`, `op.reader`, `op.policyadmin`, `labadmin`.
- Skipped (CA guard): `lab.ca.full`, `lab.ca.partial`.
- Not listed (out of scope): `breakglass01`, `svc-scanner`, `svc-sync`,
  `frontdesk-shared`, `conf-room-a`, `lab.disabled`.
- Not listed (per-user MFA already Enabled or Enforced): `lab.protected`,
  `lab.enabled.noreg`.

The run adds 3 rows with Result `WhatIf` and 6 with Result `Skipped` to
`ChangeLog.csv`.
Nothing changes, and the exit code is 0. In the SecurityDefaults scenario,
EnforceAll stops before choosing targets because Security Defaults is on (exit
code 1). That is by design.

### 5. Reset the lab and switch scenarios

```powershell
# Back to the lab table in the ConditionalAccess scenario (the default)
.\lab\Reset-MfaLab.ps1 -LabTenantDomain CascadeRidgeLab.onmicrosoft.com -WhatIf
.\lab\Reset-MfaLab.ps1 -LabTenantDomain CascadeRidgeLab.onmicrosoft.com

# TC-05: switch to Security Defaults (deletes the LAB- policies, then turns Security Defaults ON)
.\lab\Reset-MfaLab.ps1 -LabTenantDomain CascadeRidgeLab.onmicrosoft.com -Scenario SecurityDefaults

# And back (turns Security Defaults OFF, then re-creates the LAB- policies)
.\lab\Reset-MfaLab.ps1 -LabTenantDomain CascadeRidgeLab.onmicrosoft.com -Scenario ConditionalAccess
```

Reset does not remember the scenario: without `-Scenario` it uses
ConditionalAccess, so pass `-Scenario SecurityDefaults` every time to stay in
that scenario. Reset changes **tagged objects only** (plus the SMS setting and
the membership of non-lab members in LAB-SMS-Methods, below) and is safe to run
again: a second run right after the first says "Nothing to change" and asks
nothing.

- Re-creates missing lab users (new password, written to `LabCredentials.csv`)
  and groups; in the ConditionalAccess scenario also the named location and
  the policies.
- Sets every lab user's per-user MFA state and sign-in back to the table.
- Deletes every method that is not in the table and adds the table's phone.
  Passwords are never touched. `op.reader` and `op.policyadmin` are skipped, so
  MFA you registered to sign in as them stays.
- A lab user keeps exactly its table roles.
- Lab groups: adds missing table members and removes other lab users. In
  LAB-CA-MFA-Full and LAB-CA-MFA-Partial, a member that is **not** a lab user
  (for example an admin you added by hand) is reported and never removed.
- **LAB-SMS-Methods is the one exception:** every member that is not a lab user
  is removed too, each as its own planned change, because membership of this
  group turns SMS on for an account. Only the membership is removed, never the
  account. If the signed-in admin is a member, the run stops (exit code 1) and
  changes nothing: remove it from the group yourself.
- SMS in the authentication methods policy: set back to enabled for
  LAB-SMS-Methods only, Enable first factor sign-in off, no exclusions (both
  scenarios; see [SMS in the authentication methods policy](#sms-in-the-authentication-methods-policy)).
- ConditionalAccess: sets LAB-Office back to its range. A lab policy that differs
  from its definition is deleted and re-created. Duplicates and any other LAB-
  policy are deleted.
- SecurityDefaults: deletes every LAB- policy, then turns Security Defaults on.
  The groups and the named location stay.
- Reported only, never changed: tagged users not in the table, groups or
  locations with duplicate names, untagged members of LAB-CA-MFA-Full and
  LAB-CA-MFA-Partial, and enabled policies that are not lab policies.

### Lab safety features

Nothing is changed before all of these pass:

1. `-LabTenantDomain` is mandatory and must be a `<name>.onmicrosoft.com` domain.
2. After sign-in, the tenant's **initial** domain must be `-LabTenantDomain`
   (letter case ignored, as in DNS), and the sign-in's tenant ID must be that
   organization. Otherwise the script stops and names the real initial domain.
3. Stops if the tenant has **more than 50 users** (a real tenant would).
4. Stops unless the signed-in admin holds Global Administrator (active).
5. Stops if a lab UPN belongs to the signed-in admin or to a user that is not
   tagged.
6. Initialize only: stops if lab objects already exist.
7. Reset only: stops if the signed-in admin is a member of LAB-SMS-Methods.
8. Shows every planned change, with a loud banner before Security Defaults is
   turned off or on and before SMS is changed (with its before → after
   setting). `-WhatIf` stops here. Otherwise you must **type the lab domain**;
   anything else cancels. There is no `-Force`.
9. Changes run in order and stop at the first failure (exit code 2). Run Reset
   to finish. SMS is turned on only after its target read back as
   LAB-SMS-Methods only.

**Tagging.** Users created by the lab get companyName `MfaLabSeed`; groups,
the named location and policies get the name prefix `LAB-`. Only tagged objects
are ever modified or deleted, with one exception: a member of LAB-SMS-Methods
that is not a lab user loses that membership (never the account itself), because
the group decides who can use SMS. The signed-in admin is never changed, even if
tagged. The tenant-wide changes are Security Defaults (only when the scenario
needs it) and SMS in the authentication methods policy (for LAB-SMS-Methods
only); no other authentication method is changed.

### Lab Graph permissions (scopes)

Delegated scopes, all asked for at sign-in (Initialize and Reset ask for the
same list). Each is the least-privileged permission Microsoft Learn lists for
the calls that need it, checked on 2026-12-15 (the SMS calls on 2026-12-16).
The list lives in one place: `$Script:Scopes` in `lab\MfaLab.psm1`. Lab harness
1.1.0 adds no scope, and 1.1.1 neither.

| Scope | Used for | Microsoft Learn |
|---|---|---|
| `User.Read` | Tenant ID and domains, the signed-in admin, the admin's roles | [List organization](https://learn.microsoft.com/graph/api/organization-list?view=graph-rest-1.0), [Get user](https://learn.microsoft.com/graph/api/user-get?view=graph-rest-1.0), [List memberOf](https://learn.microsoft.com/graph/api/user-list-memberof?view=graph-rest-1.0) |
| `User.Read.All` | List users (companyName, accountEnabled) | [List users](https://learn.microsoft.com/graph/api/user-list?view=graph-rest-1.0) |
| `User.Create` | Create users | [Create user](https://learn.microsoft.com/graph/api/user-post-users?view=graph-rest-1.0) |
| `User.EnableDisableAccount.All` | Block or allow sign-in (with `User.Read.All`, the least-privileged pair for `accountEnabled`) | [Update user](https://learn.microsoft.com/graph/api/user-update?view=graph-rest-1.0) |
| `UserAuthenticationMethod.ReadWrite.All` | List methods, add phones, delete methods | [List methods](https://learn.microsoft.com/graph/api/authentication-list-methods?view=graph-rest-1.0), [Add phone](https://learn.microsoft.com/graph/api/authentication-post-phonemethods?view=graph-rest-1.0), [Delete phone](https://learn.microsoft.com/graph/api/phoneauthenticationmethod-delete?view=graph-rest-1.0) (and the other method types' delete pages) |
| `Policy.Read.All` | Read per-user MFA (beta), Security Defaults, CA policies, named locations, the authentication methods policy (see below) | [Get method states](https://learn.microsoft.com/graph/api/authentication-get?view=graph-rest-beta), [Security Defaults](https://learn.microsoft.com/graph/api/identitysecuritydefaultsenforcementpolicy-get?view=graph-rest-1.0), [List CA policies](https://learn.microsoft.com/graph/api/conditionalaccessroot-list-policies?view=graph-rest-1.0), [List named locations](https://learn.microsoft.com/graph/api/conditionalaccessroot-list-namedlocations?view=graph-rest-1.0), [Get authenticationMethodsPolicy](https://learn.microsoft.com/graph/api/authenticationmethodspolicy-get?view=graph-rest-1.0) |
| `Policy.ReadWrite.AuthenticationMethod` | Set per-user MFA (beta); set SMS in the authentication methods policy | [Update method states](https://learn.microsoft.com/graph/api/authentication-update?view=graph-rest-beta), [Update smsAuthenticationMethodConfiguration](https://learn.microsoft.com/graph/api/smsauthenticationmethodconfiguration-update?view=graph-rest-1.0) |
| `Group.ReadWrite.All` | Create and list the lab groups | [Create group](https://learn.microsoft.com/graph/api/group-post-groups?view=graph-rest-1.0), [List groups](https://learn.microsoft.com/graph/api/group-list?view=graph-rest-1.0) |
| `GroupMember.ReadWrite.All` | List, add and remove group members | [List members](https://learn.microsoft.com/graph/api/group-list-members?view=graph-rest-1.0), [Add member](https://learn.microsoft.com/graph/api/group-post-members?view=graph-rest-1.0), [Remove member](https://learn.microsoft.com/graph/api/group-delete-members?view=graph-rest-1.0) |
| `Policy.ReadWrite.ConditionalAccess` | Create and delete CA policies; create and update the named location; Security Defaults (see below) | [Create CA policy](https://learn.microsoft.com/graph/api/conditionalaccessroot-post-policies?view=graph-rest-1.0), [Delete CA policy](https://learn.microsoft.com/graph/api/conditionalaccesspolicy-delete?view=graph-rest-1.0), [Create named location](https://learn.microsoft.com/graph/api/conditionalaccessroot-post-namedlocations?view=graph-rest-1.0), [Update named location](https://learn.microsoft.com/graph/api/ipnamedlocation-update?view=graph-rest-1.0) |
| `Policy.ReadWrite.SecurityDefaults` | Turn Security Defaults off or on (see below) | [Update Security Defaults](https://learn.microsoft.com/graph/api/identitysecuritydefaultsenforcementpolicy-update?view=graph-rest-1.0), [Permissions reference](https://learn.microsoft.com/graph/permissions-reference) |
| `RoleManagement.ReadWrite.Directory` | List, add and remove role assignments | [Create role assignment](https://learn.microsoft.com/graph/api/rbacapplication-post-roleassignments?view=graph-rest-1.0), [Delete role assignment](https://learn.microsoft.com/graph/api/unifiedroleassignment-delete?view=graph-rest-1.0) |

**Why two scopes for Security Defaults.** The
[Update Security Defaults](https://learn.microsoft.com/graph/api/identitysecuritydefaultsenforcementpolicy-update?view=graph-rest-1.0)
page lists `Policy.Read.All` as least privileged and "`Policy.Read.All` and
`Policy.ReadWrite.ConditionalAccess`" as higher. The
[permissions reference](https://learn.microsoft.com/graph/permissions-reference)
also has `Policy.ReadWrite.SecurityDefaults` ("Read and write your
organization's security defaults policy"), which that page does not list. Both
are asked for up front, so turning Security Defaults off or on works whichever
one Graph checks, and no second consent is needed in the middle of a run.

**Reading the authentication methods policy.** The
[Get authenticationMethodsPolicy](https://learn.microsoft.com/graph/api/authenticationmethodspolicy-get?view=graph-rest-1.0)
page lists `Policy.Read.AuthenticationMethod` as least privileged and
"`Policy.ReadWrite.AuthenticationMethod`, `Policy.Read.All`" as higher. The lab
already asks for both of those for other calls, so it adds no scope for this
read. Changing SMS needs `Policy.ReadWrite.AuthenticationMethod` (least
privileged on the update page).

**Why not `UserAuthMethod-Phone.ReadWrite`.** The add-phone page lists it as
least privileged, but it covers only the signed-in user's own phone methods. The
lab adds phones to other users, and also lists and deletes their other methods,
so it uses `UserAuthenticationMethod.ReadWrite.All`.

No scope is marked TODO-VERIFY. One API detail is: the SMS target change (see
[SMS in the authentication methods policy](#sms-in-the-authentication-methods-policy)).

Role template IDs (checked against the
[built-in roles page](https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference)):

| Role | Template ID | Used for |
|---|---|---|
| Global Administrator | `62e90394-69f5-4237-9190-012177145e10` | The signed-in admin must hold it |
| Global Reader | `f2ef992c-3afb-46b9-b7cf-a126ee74c451` | `op.reader`, `op.policyadmin` |
| Authentication Policy Administrator | `0526716b-113d-4c15-b2c8-68e3c22b9f80` | `op.policyadmin` |
| Helpdesk Administrator | `729827e3-9c14-49f7-bb1b-9608f156bbb8` | `lab.roleholder` |

### Lab output files

Everything goes to `lab\output\`, which `.gitignore` keeps out of Git:

| File | Contents |
|---|---|
| `LabCredentials.csv` | `UserPrincipalName, Password, SetOnUtc` for every user the lab created or re-created. **Plain text.** |
| `exclusions.lab.csv` | The exclusion list for the tool's `-ExclusionListPath`: `breakglass01`, `svc-scanner`, `svc-sync`, `frontdesk-shared`, `conf-room-a`. Written on every run, `-WhatIf` included. |
| `InitializeLog.txt`, `ResetLog.txt` | Every step of every run, timestamped and appended. No passwords, no device codes. |

> **Delete `lab\output\LabCredentials.csv` when the project ends.** It holds the
> lab users' passwords in plain text. Every run ends with this reminder while
> the file exists.

### Lab exit codes

| Code | Meaning |
|---|---|
| `0` | Done, nothing to change, or a `-WhatIf` run. |
| `1` | Stopped by a check, or cancelled at the typed confirmation. Nothing was changed. |
| `2` | A change failed. The changes before it were made; run Reset to finish. When the failed change is SMS, the run also prints the admin center steps, and SMS was not turned on unless it already was. |

## Running the tests

The tests never touch a real tenant: every Graph call, the sign-in,
`Read-Host` and `Start-Sleep` are mocked, and a fake tenant lives in memory.
They need Pester 5 and Microsoft.Graph.Authentication (loaded so the mocks are
checked against the real cmdlets).

```powershell
Install-Module Pester -MinimumVersion 5.0 -Scope CurrentUser -SkipPublisherCheck
Install-Module PSScriptAnalyzer -Scope CurrentUser

# From the root of this repository: the tool's tests and the lab harness tests
Invoke-Pester -Path .\tests, .\lab\tests -Output Detailed
Invoke-ScriptAnalyzer -Path . -Recurse
```

Test names start with their test-case ID (TC-01 to TC-16); the index is in the
help at the top of `tests\MfaAuditTool.Tests.ps1`.

The lab tests run Initialize and Reset against a fake lab tenant, then run the
tool's Report and EnforceAll `-WhatIf` against it as `op.reader` and
`op.policyadmin`, and check the expected verdicts and the EnforceAll result in
[Lab setup](#lab-setup). One lab test turns SMS off again (as in a lab built
before harness 1.1.0), checks the three verdicts the tool then gives, runs
Reset and checks the table again.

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

Method usability (`IsRegistered`, version 1.1.0) follows the authentication
methods policy's enable, include and exclude settings only:

- **Nested groups.** A member of a nested group counts as a member
  (`checkMemberGroups` is transitive). The Microsoft Learn pages this was
  checked against do not say whether nested groups count for a method's
  targets. If a method targets a group that holds other groups, check in the
  Entra admin center.
- **Microsoft Authenticator mode.** An Authenticator target's
  `authenticationMode` "Determines which types of notifications can be used for
  sign-in" (`any`, `deviceBasedPush` (passwordless only), `push`;
  [microsoftAuthenticatorAuthenticationMethodTarget](https://learn.microsoft.com/graph/api/resources/microsoftauthenticatorauthenticationmethodtarget?view=graph-rest-1.0)).
  The tool counts a registered Authenticator the setting allows, whatever the
  mode.
- **Method settings beyond on/off.** FIDO2 key restrictions (allowed or blocked
  AAGUIDs), passkey profiles, the Microsoft Authenticator OTP switch and other
  per-method options are not checked.
- **Office phones.** The Voice call setting's `isOfficePhoneAllowed` is about
  registering office phones ("true if users can register office phones"), so
  the tool does not use it: an office phone counts when Voice call allows the
  user.
- **Voice call in trials.** "Phone call verification isn't available for
  Microsoft Entra tenants with trial subscriptions"
  ([Voice call](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-phone-options)).
  In a trial, a phone that counts only through Voice call may not work.
- **Methods v1.0 does not list.** The tool reads methods from v1.0, which
  "only returns methods supported on this API version". Hardware OATH tokens and
  certificates (X.509) have settings in the policy but are not in v1.0's list of
  user methods, so they never count.
- **Security Defaults.** Under Security Defaults users register "Microsoft
  Authenticator app using notifications" (or an OATH TOTP app), and Learn says
  "Don't disable methods for your organization if you're using security
  defaults" ([Security defaults](https://learn.microsoft.com/entra/fundamentals/security-defaults)).
  The tool applies the policy the same way with or without Security Defaults.
- **Legacy policies.** Until `policyMigrationState` is `migrationComplete`, the
  legacy MFA and SSPR policies may allow a method this policy disables. The
  tool does not read the legacy policies; when Graph reports `preMigration` or
  `migrationInProgress` it flags the users whose verdict depends on such a
  method and says so in `Summary.txt`.
- **Unknown migration state.** When Graph returns no `policyMigrationState`
  (or a value the tool does not know), the tool cannot tell whether the legacy
  policies still apply. It logs the state as `unknown` and neither warns nor
  flags; method usability then follows the authentication methods policy alone.
  Check the state in the Entra admin center ("open the Authentication methods
  policy and click Manage migration",
  [Manage authentication methods](https://learn.microsoft.com/entra/identity/authentication/concept-authentication-methods-manage)).
  In the lab on 2026-12-22 (run `20261222-182513`) this happened: Graph v1.0
  refused `$select` on this call with HTTP 400 "Query option 'Select' is not
  allowed" and its full reply had no `policyMigrationState`, so the tool logged
  `unknown`. Why Graph leaves the property out is not known.
- **SMS and voice retirement.** Microsoft-provided SMS and voice authentication
  is retired on **2027-02-01** (2027-07-01 for Global Administrators and
  external users); after that, users whose only MFA method is SMS or voice must
  register a passkey at sign-in, unless a telephony provider is configured
  ([Passkeys by default and retirement of Microsoft-provided SMS and voice authentication](https://learn.microsoft.com/entra/identity/authentication/concept-sms-voice-retirement)).
  The tool still counts a phone the policy allows. From 2027-02-01,
  `Summary.txt` warns with the number of users whose usable MFA methods are
  phones only.

## Known issues

- **Device code hidden in earlier versions (fixed in tool 1.1.2 and lab
  harness 1.1.1).** With `-UseDeviceCode`, tool versions 1.0.0 to 1.1.1 and lab
  harness versions 1.0.0 to 1.1.0 never showed the device code message, so
  there was no code to enter and the sign-in timed out (observed in the lab on
  2026-12-22, run `20261222-182109`: after 120 s). `Connect-MgGraph` writes that
  message to the output stream (`microsoftgraph/msgraph-sdk-powershell` issue
  #2798), and those versions discarded the output (`$null = Connect-MgGraph
  ...`). Tool 1.1.2 and harness 1.1.1 send it to the console with `Out-Host`;
  it is still not written to `RunLog.txt` or the lab logs. With an older
  version, sign in without `-UseDeviceCode` (browser window).

## Changelog

### 1.1.2 · 2026-12-23

- **Device code shown on screen (FF-4).** With `-UseDeviceCode`, the device
  code message from `Connect-MgGraph` now reaches the console (piped to
  `Out-Host` instead of discarded), so the sign-in no longer times out. It is
  not written to `RunLog.txt`, and the sign-in step still returns nothing to
  the run. See [Known issues](#known-issues).
- Docs: the migration-state section and the module's header note now record
  the lab observation of 2026-12-22 (HTTP 400 on the `$select` read, no
  `policyMigrationState` in the full reply, state logged as `unknown`). The
  FF-2 logic is unchanged.
- No other change: same scopes, verdict rules, guard, admin-role rule and
  EnforceAll target selection.

### 1.1.1 · 2026-12-22

- **Authentication methods policy migration state (FF-2).** The tool asks for
  `policyMigrationState` by name (v1.0,
  `GET /policies/authenticationMethodsPolicy?$select=policyMigrationState`) as
  well as reading the full policy. A value Graph returns is logged; for
  `preMigration` and `migrationInProgress` the WARNING and the migration
  ReviewFlag work as before. When the value is missing or null, the run logs
  INFO `Authentication methods policy migration state: unknown`, with no
  WARNING and no ReviewFlag (1.1.0 logged "migration state (not given)",
  warned, and flagged users). See [Migration state](#migration-state).
- **Exclusion list required for EnforceUser (FF-3).** `-ExclusionListPath` is
  now mandatory for `-Mode EnforceUser` too, restores (`-TargetState Disabled`
  or `Enabled`) included. It is checked with the other parameters, before
  sign-in: without it the run stops with exit code 1 and reads or changes
  nothing. `Report` may still run without a list.
- Verdict rules, the Conditional Access / Security Defaults guard, the
  admin-role rule and EnforceAll target selection are unchanged. No new Graph
  scope.

### 1.1.0 · 2026-12-16

- `IsRegistered` counts only MFA methods the authentication methods policy lets
  the user use; new `UsableMfaMethods` and `UnusableMfaMethods` columns, method
  usability ReviewFlags, and an AUTHENTICATION METHODS POLICY block in
  `Summary.txt`.

### 1.0.0 · 2026-12-14

- First release: the `Report`, `EnforceUser` and `EnforceAll` modes.

### Lab harness 1.1.1 · 2026-12-23

- **Device code shown on screen (FF-4).** Same fix as tool 1.1.2:
  `Initialize-MfaLab.ps1` and `Reset-MfaLab.ps1` with `-UseDeviceCode` now
  show the device code message (piped to `Out-Host`); it is not written to
  `InitializeLog.txt` or `ResetLog.txt`. Nothing else changed.

### Lab harness 1.1.0 · 2026-12-16

- SMS turned on in the authentication methods policy for LAB-SMS-Methods only,
  so the lab table matches tool 1.1.0.

### Lab harness 1.0.0 · 2026-12-15

- First release: `Initialize-MfaLab.ps1` and `Reset-MfaLab.ps1`.

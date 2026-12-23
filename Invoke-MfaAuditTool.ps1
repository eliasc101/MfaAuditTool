<#
.SYNOPSIS
    MFA Audit Tool
    Version 1.1.2
    2026-12-23
    Author: Elias Karam
    Academic project — lab use only.

    Invoke-MfaAuditTool.ps1 - Reports every user's effective MFA status in one
    Microsoft 365 tenant, and sets per-user MFA for one user or for all
    unprotected users, with safety checks.

.DESCRIPTION
    WHAT IT DOES
    A user's sign-in can be made to require MFA in three ways: per-user MFA,
    Security Defaults, or Conditional Access. This tool checks all three for every
    user, checks which MFA methods each user has registered, and gives every user
    exactly one verdict:

        Protected                  MFA is enforced AND the user has an MFA method
                                   they can use.
        Enforced, not registered   MFA is enforced, but the user has no MFA method
                                   they can use (they will be asked to register one).
        Registered, not enforced   The user has an MFA method they can use, but
                                   nothing makes them use it.
        Unprotected                Neither.

    "Enforced" means: per-user MFA is Enabled or Enforced, OR Security Defaults is
    on, OR an enabled Conditional Access policy that requires MFA fully covers the
    user (all cloud apps, no narrowing conditions). A policy that covers the user
    only partly sets CaCoverage = Partial and the ReviewFlag column asks for a
    manual review; Partial does not count as enforced.

    MFA methods that count: Microsoft Authenticator, phone (SMS/voice), FIDO2
    security key / passkey, software OATH (authenticator app code), Windows Hello
    for Business, platform credential (macOS Platform SSO). Password, email (only
    usable for password reset) and Temporary Access Pass do NOT count.

    "Registered" (IsRegistered) means: the user has registered at least one of
    those methods AND the tenant's authentication methods policy lets the user use
    it (the method is enabled, the user is in its targets - all users or a group
    they are in - and not in its exclusions). A phone counts when SMS or Voice
    call allows the user (an office phone: Voice call only). Windows Hello for
    Business and platform credential have no setting in that policy and always
    count. A method type the tool does not know is counted, with a warning and a
    ReviewFlag, so the report never silently under- or over-reports.
    MfaReport.csv shows every registered method (MfaMethods), the ones that count
    (UsableMfaMethods) and the ones the policy disables (UnusableMfaMethods).

    THE THREE MODES
        Report       Read-only. Writes the report for every user. Asks only for
                     read permissions and makes no change.
        EnforceUser  Sets per-user MFA for ONE user (-UserPrincipalName) to
                     -TargetState (default Enforced). Also used to restore a user
                     (see RESTORE below). Requires -ExclusionListPath.
        EnforceAll   Sets per-user MFA to Enforced for every in-scope user who is not
                     already protected by per-user MFA, Security Defaults or
                     Conditional Access, and who is not on the exclusion list.
                     Requires -ExclusionListPath.
                     Shows the list first, then asks you to type the tenant's
                     default domain to confirm. That confirmation cannot be skipped.

    "In scope" = account enabled AND a member (not a guest) AND not on the
    exclusion list. Everyone is reported; InScope and OutOfScopeReason say why a
    user is out of scope.

    ADMIN ROLES NEEDED (active roles; activate PIM-eligible roles first)
        Report       Global Reader, or Global Administrator.
        EnforceUser  Global Administrator, or Authentication Policy Administrator
        EnforceAll   AND Global Reader (both active).
                     Microsoft documents Authentication Policy Administrator as the
                     least-privileged role that can change per-user MFA;
                     Authentication Administrator and Privileged Authentication
                     Administrator cannot. Global Reader is needed for the reads.
        A user who holds ANY admin role is only changed when you are a Global
        Administrator; otherwise that user is skipped with a message.
        The roles are checked before any user data is read. If they are not
        enough, the tool stops and nothing is read or changed.

    GRAPH PERMISSIONS (delegated, asked for at sign-in)
        Report       User.Read, User.Read.All, UserAuthenticationMethod.Read.All,
                     Policy.Read.All, GroupMember.Read.All,
                     RoleManagement.Read.Directory
                     (Policy.Read.All also reads the authentication methods
                     policy.)
        EnforceUser  The same, plus Policy.ReadWrite.AuthenticationMethod
        EnforceAll   (the permission for changing per-user MFA).
        The Microsoft Learn page behind each permission is listed in
        MfaAuditTool.psm1 ($Script:Scopes). The first run in a tenant may need a
        Global Administrator to consent to these for the "Microsoft Graph Command
        Line Tools" app.

    SAFETY
      - Lab first. Use this tool in a lab tenant before any production tenant.
        Changing MFA in a production tenant needs an approved change request first.
      - Interactive admin-workstation tool. It signs in as you (interactive or
        device code) and asks questions on screen. It is NOT for RMM deployment or
        unattended runs.
      - No stored credentials. No passwords, secrets, certificates or tokens are
        stored. The sign-in token stays in this PowerShell window's memory only,
        and the tool always disconnects from Microsoft Graph at the end.
      - Wrong-tenant protection. After sign-in the tool checks that the tenant
        you are signed in to is the one given in -TenantId, and stops if not.
      - Guard. Per-user MFA must not be combined with Security Defaults or stacked
        on Conditional Access. When turning per-user MFA on (Enabled/Enforced):
          * If Security Defaults is on, nothing is changed.
          * A user targeted by any enabled Conditional Access policy that requires
            MFA (full or partial coverage) is skipped with a warning.
        Restoring a user to Disabled is allowed in both cases, with a warning.
      - Exclusions. Users on the exclusion list (-ExclusionListPath) are never
        changed. EnforceUser and EnforceAll both require an exclusion list
        (break-glass and service accounts belong on it), EnforceUser also for a
        restore (-TargetState Disabled or Enabled). Without it the tool stops
        before sign-in with exit code 1 and reads or changes nothing.
        EnforceUser refuses an excluded user. An empty list is allowed, with a
        warning. Report may run without a list.
      - Snapshot first. Before any change, the current state of every user about to
        be changed is saved to Snapshot-<RunId>.csv. Every change (and skip) is
        appended to ChangeLog.csv.
      - Exit codes: 0 = success, no change needed, or -WhatIf run.
                    1 = stopped by a check or an error before any change.
                    2 = at least one change failed or could not be verified.

    HOW TO TEST SAFELY
        1. Run Report first and read MfaReport.csv and Summary.txt.
        2. Run EnforceUser or EnforceAll with -WhatIf first: it shows exactly what
           would change and changes nothing.
        3. Test EnforceUser on one test user before ever running EnforceAll.

    RESTORE (undo a change)
        Every EnforceUser / EnforceAll run that changes something writes
        Snapshot-<RunId>.csv first, with each user's PerUserMfaState BEFORE the
        change. To restore a user, run EnforceUser with -TargetState set to the
        PerUserMfaState in the snapshot (disabled -> Disabled, enabled -> Enabled,
        enforced -> Enforced), and with -ExclusionListPath (required, as for every
        EnforceUser run). Do this for each user to restore; try -WhatIf first.
        A restore to Disabled prints a warning: it is meant only for restoring a
        user from a snapshot.

    OUTPUT (all under -OutputPath, default .\MfaAuditTool-Output)
        <default-domain>\ChangeLog.csv                 every change, all runs
        <default-domain>\<RunId>\RunLog.txt            every step and warning
        <default-domain>\<RunId>\MfaReport.csv         one row per user
        <default-domain>\<RunId>\Summary.txt           totals and coverage %
        <default-domain>\<RunId>\Snapshot-<RunId>.csv  before a change (modes 2/3)
        <default-domain>\<RunId>\WhatIf-<RunId>.csv    EnforceAll -WhatIf only
        <default-domain>\<RunId>\MfaReport-After.csv   EnforceAll, after changes
        <default-domain>\<RunId>\Summary-After.txt     EnforceAll, after changes
    The RunId is the run's start time, yyyyMMdd-HHmmss. Logs and reports are
    written on -WhatIf runs too.

.PARAMETER Mode
    Report, EnforceUser or EnforceAll. See THE THREE MODES above.

.PARAMETER TenantId
    The tenant to work in: its tenant ID (GUID) or one of its verified domains
    (for example contoso-lab.onmicrosoft.com). The tool stops if the sign-in ends
    up in any other tenant.

.PARAMETER UserPrincipalName
    EnforceUser only (required there): the one user to change.

.PARAMETER TargetState
    EnforceUser only: Enabled, Enforced (default) or Disabled. Disabled exists ONLY
    to restore a user to the state saved in a snapshot, and prints a warning.

.PARAMETER ExclusionListPath
    CSV file with the columns UserPrincipalName,Reason. Users on it are reported
    as out of scope and are never changed. REQUIRED for EnforceUser (restores
    included) and EnforceAll; optional for Report. See
    samples\exclusions.sample.csv.

.PARAMETER OutputPath
    Root folder for all output: any folder you can write to. It is created if it
    does not exist. Default .\MfaAuditTool-Output, a folder in the current folder
    (the tool shows the full path at the end of every run).

.PARAMETER UseDeviceCode
    Sign in with a device code (enter a code at https://microsoft.com/devicelogin
    on any device) instead of a browser window. The message with the code is
    shown on screen, not written to RunLog.txt. (Version 1.1.1 and earlier did
    not show it, so the sign-in timed out.)

.EXAMPLE
    .\Invoke-MfaAuditTool.ps1 -Mode Report -TenantId contoso-lab.onmicrosoft.com
    Read-only report of every user. Start here.

.EXAMPLE
    .\Invoke-MfaAuditTool.ps1 -Mode Report -TenantId contoso-lab.onmicrosoft.com -ExclusionListPath .\exclusions.csv -UseDeviceCode
    Report, marking the users on the exclusion list as out of scope. Signs in with
    a device code.

.EXAMPLE
    .\Invoke-MfaAuditTool.ps1 -Mode EnforceUser -TenantId contoso-lab.onmicrosoft.com -UserPrincipalName adele@contoso-lab.onmicrosoft.com -ExclusionListPath .\exclusions.csv -WhatIf
    Dry run for one user: shows what would change and changes nothing.

.EXAMPLE
    .\Invoke-MfaAuditTool.ps1 -Mode EnforceUser -TenantId contoso-lab.onmicrosoft.com -UserPrincipalName adele@contoso-lab.onmicrosoft.com -ExclusionListPath .\exclusions.csv
    Sets per-user MFA for Adele to Enforced, then reads it back to verify.

.EXAMPLE
    .\Invoke-MfaAuditTool.ps1 -Mode EnforceUser -TenantId contoso-lab.onmicrosoft.com -UserPrincipalName adele@contoso-lab.onmicrosoft.com -TargetState Disabled -ExclusionListPath .\exclusions.csv
    RESTORE: sets Adele back to Disabled, because her row in Snapshot-<RunId>.csv
    says PerUserMfaState = disabled.

.EXAMPLE
    .\Invoke-MfaAuditTool.ps1 -Mode EnforceAll -TenantId contoso-lab.onmicrosoft.com -ExclusionListPath .\exclusions.csv -WhatIf
    Dry run for everyone: lists every user that would be set to Enforced, writes
    WhatIf-<RunId>.csv, and changes nothing.

.EXAMPLE
    .\Invoke-MfaAuditTool.ps1 -Mode EnforceAll -TenantId contoso-lab.onmicrosoft.com -ExclusionListPath .\exclusions.csv
    Sets per-user MFA to Enforced for every in-scope user who is not protected and
    not excluded, after you type the tenant's default domain to confirm.

.NOTES
    Requires : PowerShell 7.2 or later
               Microsoft.Graph.Authentication (the only module needed):
                   Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
    Files    : MfaAuditTool.psm1 must be in the same folder as this script.
    Graph    : Per-user MFA is read and changed through the Microsoft Graph BETA
               endpoint /users/{id}/authentication/requirements (not yet in v1.0).
    Help     : README.md in this folder.
#>

#Requires -Version 7.2
#Requires -Modules Microsoft.Graph.Authentication

[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Report', 'EnforceUser', 'EnforceAll')]
    [string]$Mode,

    # A tenant ID (GUID) or a domain name such as contoso-lab.onmicrosoft.com.
    [Parameter(Mandatory)]
    [ValidatePattern('^([0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}|([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,})$',
        ErrorMessage = '"{0}" is not a tenant ID (GUID) or a domain name.')]
    [string]$TenantId,

    [ValidatePattern('^[^@\s]+@[^@\s]+\.[^@\s]+$', ErrorMessage = '"{0}" is not a user principal name (name@domain).')]
    [string]$UserPrincipalName,

    [ValidateSet('Enabled', 'Enforced', 'Disabled')]
    [string]$TargetState = 'Enforced',

    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf }, ErrorMessage = 'Exclusion list not found: {0}')]
    [string]$ExclusionListPath,

    # Any folder you can write to. A relative path is based on the current folder.
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath = '.\MfaAuditTool-Output',

    [switch]$UseDeviceCode
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# All the work is done by the module next to this script.
Import-Module -Name (Join-Path -Path $PSScriptRoot -ChildPath 'MfaAuditTool.psm1') -Force

# Turn a relative -OutputPath (such as the default .\MfaAuditTool-Output) into a
# full path based on the current folder, so every message shows the real location.
$fullOutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)

# Pass the parameters on. -WhatIf (and -Confirm) are passed explicitly because a
# script's -WhatIf does not reach into a module on its own.
$runParams = @{
    Mode          = $Mode
    TenantId      = $TenantId
    OutputPath    = $fullOutputPath
    UseDeviceCode = $UseDeviceCode
    WhatIf        = $WhatIfPreference
}
if ($PSBoundParameters.ContainsKey('UserPrincipalName')) { $runParams.UserPrincipalName = $UserPrincipalName }
if ($PSBoundParameters.ContainsKey('TargetState')) { $runParams.TargetState = $TargetState }
if ($PSBoundParameters.ContainsKey('ExclusionListPath')) { $runParams.ExclusionListPath = (Resolve-Path -LiteralPath $ExclusionListPath).Path }
if ($PSBoundParameters.ContainsKey('Confirm')) { $runParams.Confirm = $PSBoundParameters['Confirm'] }

$exitCode = Invoke-MfaAuditToolRun @runParams
exit $exitCode

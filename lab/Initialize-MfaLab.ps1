<#
.SYNOPSIS
    MFA Audit Tool — Lab harness
    Version 1.1.1
    2026-12-23
    Author: Elias Karam
    Academic project — lab use only.

    Initialize-MfaLab.ps1 - Seeds an EMPTY, isolated Microsoft 365 lab tenant
    (Business Premium trial, fictional users only) with the users, groups, named
    location, Conditional Access policies and SMS method setting the MFA Audit
    Tool is tested against.

.DESCRIPTION
    A test harness for the MFA Audit Tool, separate from the tool itself. Run it
    ONCE in a new lab tenant. To bring an existing lab back to the table later,
    use Reset-MfaLab.ps1 (Initialize refuses to run when lab objects exist).

    WHAT IT CREATES (UPN = <prefix>@<lab domain>, all fictional)
        lab.protected       per-user MFA Enforced, phone +1 2065550101     TC-01
        lab.enabled.noreg   per-user MFA Enabled, no methods               TC-02
        lab.registered      per-user Disabled, phone +1 2065550102         TC-03
        lab.unprotected1/2  per-user Disabled, no methods        TC-04, Mode 2/3 targets
        lab.ca.full         member of LAB-CA-MFA-Full, phone +1 2065550103
        lab.ca.partial      member of LAB-CA-MFA-Partial, no methods
        lab.roleholder      Helpdesk Administrator, no methods
        lab.disabled        sign-in blocked (accountEnabled = false)
        breakglass01        excluded from both lab CA policies
        svc-scanner, svc-sync, frontdesk-shared, conf-room-a   (exclusion list)
        op.reader           Global Reader (Mode 1 operator; TC-13)
        op.policyadmin      Authentication Policy Administrator + Global Reader
                            (Modes 2/3 operator)
    Every user: per-user MFA Disabled unless listed otherwise, companyName =
    MfaLabSeed, a random 24-character password, forceChangePasswordNextSignIn =
    false. Roles are permanent ACTIVE assignments (not PIM).
    Groups LAB-CA-MFA-Full, LAB-CA-MFA-Partial and LAB-SMS-Methods (security
    groups). LAB-SMS-Methods holds the three users with a phone: lab.protected,
    lab.registered and lab.ca.full.
    SMS in the authentication methods policy (both scenarios): a new tenant has
    SMS disabled, so those phones would be "Disabled by policy". The lab sets SMS
    to enabled for LAB-SMS-Methods ONLY, "Enable first factor sign-in" off
    (isUsableForSignIn false), no exclusions. Two changes, each read back: first
    the target (SMS still off), then the state. If the target does not read back
    as planned, the run stops BEFORE SMS is turned on (exit 2) and prints the
    admin center steps to do it by hand. No other authentication method (Voice,
    Microsoft Authenticator, ...) is ever changed.
    Scenario ConditionalAccess (default): Security Defaults OFF; IP named location
    LAB-Office (203.0.113.0/24, not trusted); two ENABLED policies, each for its
    group, all cloud apps, require MFA, excluding breakglass01. LAB-CA-MFA-Partial
    also excludes the LAB-Office location (a narrowing condition: Partial).
    Scenario SecurityDefaults: Security Defaults ON and no LAB- CA policy.

    FILES (in lab\output, which .gitignore keeps out of Git)
        LabCredentials.csv   UPN and password of every user created. PLAIN TEXT:
                             delete it when the project ends.
        exclusions.lab.csv   for the tool's -ExclusionListPath: breakglass01,
                             svc-scanner, svc-sync, frontdesk-shared, conf-room-a.
        InitializeLog.txt    every step of every run (appended; no passwords).

    SAFETY (nothing is changed before all of these pass)
        1. -LabTenantDomain must be a <name>.onmicrosoft.com domain.
        2. Delegated interactive sign-in (or -UseDeviceCode), token kept in this
           PowerShell process only (-ContextScope Process). No credential, secret,
           token or certificate is stored. Disconnect-MgGraph always runs at the end.
        3. Stops unless the signed-in tenant's INITIAL domain is -LabTenantDomain
           (letter case ignored) and the sign-in's tenant ID is that organization.
        4. Stops if the tenant has more than 50 users (a real tenant would).
        5. Stops unless the signed-in admin holds Global Administrator (active).
        6. Stops if a lab UPN belongs to the signed-in admin or an untagged user.
        7. Stops if lab objects already exist (use Reset-MfaLab.ps1).
        8. Shows every planned change (a loud banner before Security Defaults is
           turned off or on, and before SMS is changed, with its before -> after
           setting). -WhatIf stops here. Otherwise you must TYPE the lab domain;
           anything else cancels with no change. There is no -Force.
        9. Changes are made in order and the run stops at the first failure.
    Only tagged objects are ever changed: users with companyName MfaLabSeed and
    groups, named locations and CA policies whose name starts with "LAB-". The
    signed-in admin is never changed. The tenant-wide changes are Security
    Defaults (only when the scenario needs it) and SMS in the authentication
    methods policy (for LAB-SMS-Methods only).

    DELEGATED GRAPH SCOPES (least privileged, checked on Microsoft Learn 2026-12-15;
    the SMS calls checked 2026-12-16)
        User.Read                               tenant, signed-in admin, admin's roles
        User.Read.All                           list users (companyName, accountEnabled)
        User.Create                             create users
        User.EnableDisableAccount.All           block/allow sign-in (Reset)
        UserAuthenticationMethod.ReadWrite.All  list, add (phone) and delete methods
        Policy.Read.All                         read per-user MFA, Security Defaults,
                                                CA policies, named locations, the
                                                authentication methods policy
        Policy.ReadWrite.AuthenticationMethod   set per-user MFA (beta endpoint);
                                                set SMS in the methods policy
        Group.ReadWrite.All                     create and list groups
        GroupMember.ReadWrite.All               list, add and remove group members
        Policy.ReadWrite.ConditionalAccess      CA policies, named location, and
                                                Security Defaults (see below)
        Policy.ReadWrite.SecurityDefaults       Security Defaults (see below)
        RoleManagement.ReadWrite.Directory      list, add and remove role assignments
    Security Defaults has two scopes on purpose: its API page lists
    Policy.Read.All, then "Policy.Read.All and Policy.ReadWrite.ConditionalAccess";
    the permissions reference also has Policy.ReadWrite.SecurityDefaults, which
    the API page does not list. Both are asked for so the change works either way.
    UserAuthenticationMethod.ReadWrite.All: the add-phone page lists
    UserAuthMethod-Phone.ReadWrite first, but that one covers only the signed-in
    user's own phone methods, and the lab adds them to other users.
    Authentication methods policy: the GET page lists
    Policy.Read.AuthenticationMethod as least privileged, and
    "Policy.ReadWrite.AuthenticationMethod, Policy.Read.All" as higher. Both of
    those are asked for anyway (see above), so no scope is added for SMS.

.PARAMETER LabTenantDomain
    The lab tenant's INITIAL domain, for example CascadeRidgeLab.onmicrosoft.com.
    The run stops unless the signed-in tenant's initial domain is this one.

.PARAMETER Scenario
    ConditionalAccess (default) or SecurityDefaults. See DESCRIPTION.

.PARAMETER UseDeviceCode
    Sign in with a device code (https://microsoft.com/devicelogin) instead of a
    browser window. The message with the code is shown on screen, not written
    to InitializeLog.txt. (Harness 1.1.0 and earlier did not show it, so the
    sign-in timed out.)

.EXAMPLE
    .\lab\Initialize-MfaLab.ps1 -LabTenantDomain CascadeRidgeLab.onmicrosoft.com -WhatIf
    Dry run: signs in, runs every safety check, shows every change it would make,
    and changes nothing.

.EXAMPLE
    .\lab\Initialize-MfaLab.ps1 -LabTenantDomain CascadeRidgeLab.onmicrosoft.com
    Seeds the lab (ConditionalAccess scenario) after you type the lab domain.

.EXAMPLE
    .\lab\Initialize-MfaLab.ps1 -LabTenantDomain CascadeRidgeLab.onmicrosoft.com -Scenario SecurityDefaults
    Seeds the lab with Security Defaults ON and no lab CA policies.

.NOTES
    Requires : PowerShell 7.2 or later
               Microsoft.Graph.Authentication (the only module needed)
    Sign in  : as the trial's Global Administrator. The first run shows a consent
               screen for "Microsoft Graph Command Line Tools"; accept it for the
               scopes above.
    Files    : MfaLab.psm1 must be in the same folder as this script.
    Exit     : 0 = done, nothing to change, or -WhatIf. 1 = stopped by a check or
               cancelled; nothing changed. 2 = a change failed; run Reset-MfaLab.ps1.
    Help     : README.md, section "Lab setup".
#>

#Requires -Version 7.2
#Requires -Modules Microsoft.Graph.Authentication

[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.onmicrosoft\.com$',
        ErrorMessage = '"{0}" is not an initial domain such as mfalab123.onmicrosoft.com.')]
    [string]$LabTenantDomain,

    [ValidateSet('ConditionalAccess', 'SecurityDefaults')]
    [string]$Scenario = 'ConditionalAccess',

    [switch]$UseDeviceCode
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module -Name (Join-Path -Path $PSScriptRoot -ChildPath 'MfaLab.psm1') -Force

# -WhatIf is passed on explicitly: a script's -WhatIf does not reach into a module.
$runParams = @{
    Action          = 'Initialize'
    LabTenantDomain = $LabTenantDomain
    Scenario        = $Scenario
    OutputPath      = (Join-Path -Path $PSScriptRoot -ChildPath 'output')
    UseDeviceCode   = $UseDeviceCode
    WhatIf          = $WhatIfPreference
}
$exitCode = Invoke-MfaLabRun @runParams
exit $exitCode

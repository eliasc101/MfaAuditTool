<#
.SYNOPSIS
    MFA Audit Tool — Lab harness
    Version 1.1.1
    2026-12-23
    Author: Elias Karam
    Academic project — lab use only.

    Reset-MfaLab.ps1 - Brings the isolated Microsoft 365 lab tenant back to the
    lab table: every tagged user's per-user MFA state, methods, roles and group
    membership, the lab groups, named location and Conditional Access policies,
    SMS in the authentication methods policy, and the chosen scenario. Safe to
    run again and again.

.DESCRIPTION
    A test harness for the MFA Audit Tool, separate from the tool itself. Run it
    before a test session (or between test cases) to undo what the tool, or you,
    changed in the lab. It is idempotent: a second run right after the first
    shows "Nothing to change".

    WHAT IT DOES (tagged objects only; see Initialize-MfaLab.ps1 for the table)
        - Re-creates missing lab users (new random password, written to
          LabCredentials.csv), groups, the named location and the policies.
        - Sets every lab user's per-user MFA state and sign-in (accountEnabled)
          back to the table.
        - Methods: deletes every method that is not in the table and adds the
          table's phone when it is missing or different. Password methods are
          never touched; a method type the lab cannot delete is reported. The
          operator accounts op.reader and op.policyadmin are skipped, so MFA you
          registered to sign in as them stays.
        - Roles: a lab user keeps exactly its table roles; any other role
          assignment of a lab user is removed.
        - Groups LAB-CA-MFA-Full and LAB-CA-MFA-Partial: missing table members are
          added and other LAB users are removed. A member that is NOT a lab user
          is only reported, never removed.
        - Group LAB-SMS-Methods: exactly the lab users with a phone (lab.protected,
          lab.registered, lab.ca.full). Other lab users are removed, and so is
          every member that is NOT a lab user, each as its own planned change:
          the ONE exception to "untagged objects are only reported", because
          membership of this group turns SMS on for an account. Only the
          membership is removed, never the account. If the signed-in admin is a
          member, the run stops (exit 1) and changes nothing.
        - SMS in the authentication methods policy (both scenarios): set back to
          enabled for LAB-SMS-Methods only, "Enable first factor sign-in" off, no
          exclusions. The target is changed first and read back, then the state
          (read back too); a target that does not read back stops the run
          before SMS is turned on, and the admin center steps are printed. No
          other authentication method is ever changed.
        - Scenario ConditionalAccess (default): Security Defaults OFF; LAB-Office
          set back to 203.0.113.0/24, not trusted; each lab policy that differs
          from its definition is deleted and re-created; duplicates and other
          LAB- policies are deleted.
        - Scenario SecurityDefaults: every LAB- policy is deleted, then Security
          Defaults is turned ON. The groups and the named location stay.
        - Writes exclusions.lab.csv and appends every step to ResetLog.txt
          (lab\output; no passwords in the log).
    Warnings (reported, nothing changed): tagged users not in the table, groups or
    locations with duplicate names, untagged members in LAB-CA-MFA-Full and
    LAB-CA-MFA-Partial, CA policies that are not lab policies but are ON.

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
        7. Stops if the signed-in admin is a member of LAB-SMS-Methods.
        8. Shows every planned change (a loud banner before Security Defaults is
           turned off or on, and before SMS is changed, with its before -> after
           setting). -WhatIf stops here. Otherwise you must TYPE the lab domain;
           anything else cancels with no change. There is no -Force.
        9. Changes are made in order and the run stops at the first failure; run
           Reset again to finish.
    Only tagged objects are ever changed: users with companyName MfaLabSeed and
    groups, named locations and CA policies whose name starts with "LAB-" (plus
    the membership of non-lab members in LAB-SMS-Methods, see above). The
    signed-in admin is never changed, even if tagged. The tenant-wide changes are
    Security Defaults (only when the scenario needs it) and SMS in the
    authentication methods policy (for LAB-SMS-Methods only).

    DELEGATED GRAPH SCOPES (least privileged, checked on Microsoft Learn 2026-12-15;
    the SMS calls checked 2026-12-16)
        User.Read                               tenant, signed-in admin, admin's roles
        User.Read.All                           list users (companyName, accountEnabled)
        User.Create                             re-create missing users
        User.EnableDisableAccount.All           block/allow sign-in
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
    user's own phone methods, and the lab changes other users.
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
    to ResetLog.txt. (Harness 1.1.0 and earlier did not show it, so the sign-in
    timed out.)

.EXAMPLE
    .\lab\Reset-MfaLab.ps1 -LabTenantDomain CascadeRidgeLab.onmicrosoft.com -WhatIf
    Shows what is different from the lab table, and changes nothing. Right after
    a Reset, this says "Nothing to change".

.EXAMPLE
    .\lab\Reset-MfaLab.ps1 -LabTenantDomain CascadeRidgeLab.onmicrosoft.com
    Puts the lab back to the table (ConditionalAccess scenario) after you type
    the lab domain.

.EXAMPLE
    .\lab\Reset-MfaLab.ps1 -LabTenantDomain CascadeRidgeLab.onmicrosoft.com -Scenario SecurityDefaults
    Switches the lab to the SecurityDefaults scenario (TC-05): deletes the lab CA
    policies, then turns Security Defaults on.

.NOTES
    Requires : PowerShell 7.2 or later
               Microsoft.Graph.Authentication (the only module needed)
    Sign in  : as the trial's Global Administrator.
    Files    : MfaLab.psm1 must be in the same folder as this script.
    Exit     : 0 = done, nothing to change, or -WhatIf. 1 = stopped by a check or
               cancelled; nothing changed. 2 = a change failed; run Reset again.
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
    Action          = 'Reset'
    LabTenantDomain = $LabTenantDomain
    Scenario        = $Scenario
    OutputPath      = (Join-Path -Path $PSScriptRoot -ChildPath 'output')
    UseDeviceCode   = $UseDeviceCode
    WhatIf          = $WhatIfPreference
}
$exitCode = Invoke-MfaLabRun @runParams
exit $exitCode

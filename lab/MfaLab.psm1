<#
.SYNOPSIS
    MFA Audit Tool — Lab harness
    Version 1.1.1
    2026-12-23
    Author: Elias Karam
    Academic project — lab use only.

    MfaLab.psm1 - Shared code of Initialize-MfaLab.ps1 and Reset-MfaLab.ps1, the
    scripts that seed and reset the isolated lab tenant the MFA Audit Tool is
    tested in. Not meant to be run on its own.

.DESCRIPTION
    This module is a test harness for the tool, separate from it: it does not use
    or change the tool's own files.

    How the file is laid out (search for the "=====" banners):

        SETTINGS          Tag, limits, scopes, role IDs, the lab table, the lab's
                          groups, SMS method setting, named location and
                          Conditional Access policies.
        SMALL HELPERS     Safe reading of nested Graph data, phone numbers, passwords.
        RUN STATE, LOG    Output folder, ResetLog.txt / InitializeLog.txt, console.
        MICROSOFT GRAPH   The single Graph wrapper (paging, retries, errors).
        SAFETY CHECKS     Pure checks: initial domain, user count, admin role, tag
                          filter, UPN conflicts, typed confirmation.
        DESIRED STATE     Pure: the lab table with UPNs, policy and location bodies,
                          policy comparison.
        PLANNING          Pure: compares the tenant with the lab table and lists
                          every change needed, in a safe order.
        DATA COLLECTION   Graph reads.
        CHANGES           The only code that writes to the tenant.
        LOCAL FILES       exclusions.lab.csv, LabCredentials.csv, plan display.
        MAIN FLOW         Invoke-MfaLabRun: one run from start to end.

    Every Graph call goes through Invoke-MfaLabGraphRequest, so the Pester tests
    replace (mock) that one function and never touch a real tenant.
#>

#Requires -Version 7.2

# Stop on any error, and treat typos in variable or property names as errors.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'


# =============================================================================
# SETTINGS
# =============================================================================

$Script:HarnessVersion = '1.1.1'

# -----------------------------------------------------------------------------
# The tag. Users the harness creates get companyName = MfaLabSeed. Groups,
# Conditional Access policies and named locations get a name that starts with
# "LAB-" (letter case counts). Reset changes or deletes ONLY tagged objects, and
# never the signed-in admin, even if someone tagged that account.
# -----------------------------------------------------------------------------
$Script:LabTag = 'MfaLabSeed'
$Script:LabPrefix = 'LAB-'

# A lab tenant has a handful of users; a real tenant has more. Above this the run
# stops before anything else is read or changed.
$Script:MaxTenantUsers = 50

# Graph throttling, same rule as the tool: HTTP 429, 503 and 504 are retried up
# to 5 times (Retry-After when given, else 2, 4, 8, 16, 16 seconds).
$Script:RetryStatusCodes = @(429, 503, 504)
$Script:MaxRetries = 5

# Microsoft Entra can answer 404 (or 400) for a few seconds about an object that
# was created a moment ago. A step that uses an object created earlier in the
# same run is retried this many times, this many seconds apart.
$Script:ReplicationRetries = 6
$Script:ReplicationWaitSeconds = 10

# -----------------------------------------------------------------------------
# Delegated Microsoft Graph scopes asked for at sign-in. Checked on Microsoft
# Learn on 2026-12-15 (API pages and https://learn.microsoft.com/graph/permissions-reference).
# Each is the least-privileged delegated permission the API page lists for the
# call, except where a note says why not.
#
#   User.Read                       GET /organization, GET /me, GET /me/memberOf
#   User.Read.All                   GET /users (companyName, accountEnabled)
#   User.Create                     POST /users (least privileged on "Create user")
#   User.EnableDisableAccount.All   PATCH /users/{id} accountEnabled ("Update user":
#                                   "User.EnableDisableAccount.All + User.Read.All
#                                   is the least privileged combination")
#   UserAuthenticationMethod.ReadWrite.All
#                                   List methods, add a phone, delete methods, all
#                                   for OTHER users. The add-phone page lists
#                                   UserAuthMethod-Phone.ReadWrite as least
#                                   privileged, but the permissions reference says
#                                   it covers only the signed-in user's own phone
#                                   methods; this scope is the page's next option.
#   Policy.Read.All                 GET per-user MFA (beta), Security Defaults,
#                                   Conditional Access policies, named locations,
#                                   and GET /policies/authenticationMethodsPolicy
#                                   (checked 2026-12-16: that page lists
#                                   Policy.Read.AuthenticationMethod as least
#                                   privileged and "Policy.ReadWrite.AuthenticationMethod,
#                                   Policy.Read.All" as higher; both are asked for
#                                   anyway, so no scope is added for it)
#   Policy.ReadWrite.AuthenticationMethod
#                                   PATCH /beta/users/{id}/authentication/requirements,
#                                   and PATCH .../authenticationMethodConfigurations/sms
#                                   (least privileged on "Update
#                                   smsAuthenticationMethodConfiguration", checked
#                                   2026-12-16)
#   Group.ReadWrite.All             POST /groups, GET /groups (Group.Create is
#                                   application-only)
#   GroupMember.ReadWrite.All       GET /groups/{id}/members,
#                                   POST and DELETE /groups/{id}/members/$ref
#   Policy.ReadWrite.ConditionalAccess
#                                   POST/DELETE CA policies, POST/PATCH named
#                                   locations, PATCH Security Defaults (see below)
#   Policy.ReadWrite.SecurityDefaults
#                                   PATCH Security Defaults (see below)
#   RoleManagement.ReadWrite.Directory
#                                   GET/POST/DELETE /roleManagement/directory/roleAssignments
#
# Why TWO scopes for Security Defaults: the "Update
# identitySecurityDefaultsEnforcementPolicy" page lists Policy.Read.All as least
# privileged (a read scope, for a write) and "Policy.Read.All and
# Policy.ReadWrite.ConditionalAccess" as higher privileged. The permissions
# reference also has Policy.ReadWrite.SecurityDefaults ("Read and write your
# organization's security defaults policy"), which the API page does not list.
# Both are asked for, so the change works whichever one Graph checks.
# -----------------------------------------------------------------------------
$Script:Scopes = @(
    'User.Read'
    'User.Read.All'
    'User.Create'
    'User.EnableDisableAccount.All'
    'UserAuthenticationMethod.ReadWrite.All'
    'Policy.Read.All'
    'Policy.ReadWrite.AuthenticationMethod'
    'Group.ReadWrite.All'
    'GroupMember.ReadWrite.All'
    'Policy.ReadWrite.ConditionalAccess'
    'Policy.ReadWrite.SecurityDefaults'
    'RoleManagement.ReadWrite.Directory'
)

# -----------------------------------------------------------------------------
# Built-in Microsoft Entra roles. Template IDs copied from "Microsoft Entra
# built-in roles" (checked 2026-12-15):
# https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference
# "Create unifiedRoleAssignment": roleDefinitionId "can be either the
# service-wide template Id or the directory-specific roleDefinitionId".
# -----------------------------------------------------------------------------
$Script:LabRoles = [ordered]@{
    GlobalAdministrator               = @{ Name = 'Global Administrator'; TemplateId = '62e90394-69f5-4237-9190-012177145e10' }
    GlobalReader                      = @{ Name = 'Global Reader'; TemplateId = 'f2ef992c-3afb-46b9-b7cf-a126ee74c451' }
    AuthenticationPolicyAdministrator = @{ Name = 'Authentication Policy Administrator'; TemplateId = '0526716b-113d-4c15-b2c8-68e3c22b9f80' }
    HelpdeskAdministrator             = @{ Name = 'Helpdesk Administrator'; TemplateId = '729827e3-9c14-49f7-bb1b-9608f156bbb8' }
}

# -----------------------------------------------------------------------------
# THE LAB TABLE. One line per fictional user; the UPN is <Prefix>@<lab domain>.
# Anything a line leaves out gets the default:
#   AccountEnabled = $true, PerUserState = 'disabled', Phone = none,
#   Groups = none, Roles = none, ManageMethods = $true, ExcludeReason = none.
# Phone numbers are fictional: +1 206 555-0100 to 555-0199 only.
# ManageMethods = $false (the two operator accounts): Reset never adds or
# removes their methods, so MFA you register to sign in as them stays.
# ExcludeReason: the user is written to exclusions.lab.csv with that reason.
# Roles: permanent ACTIVE assignments at tenant scope (not PIM).
# -----------------------------------------------------------------------------
$Script:LabUserTable = @(
    @{ Prefix = 'lab.protected'; DisplayName = 'Lab Protected'; PerUserState = 'enforced'; Phone = '+1 2065550101' }
    @{ Prefix = 'lab.enabled.noreg'; DisplayName = 'Lab Enabled NoReg'; PerUserState = 'enabled' }
    @{ Prefix = 'lab.registered'; DisplayName = 'Lab Registered'; Phone = '+1 2065550102' }
    @{ Prefix = 'lab.unprotected1'; DisplayName = 'Lab Unprotected 1' }
    @{ Prefix = 'lab.unprotected2'; DisplayName = 'Lab Unprotected 2' }
    @{ Prefix = 'lab.ca.full'; DisplayName = 'Lab CA Full'; Phone = '+1 2065550103'; Groups = @('LAB-CA-MFA-Full') }
    @{ Prefix = 'lab.ca.partial'; DisplayName = 'Lab CA Partial'; Groups = @('LAB-CA-MFA-Partial') }
    @{ Prefix = 'lab.roleholder'; DisplayName = 'Lab Role Holder'; Roles = @('HelpdeskAdministrator') }
    @{ Prefix = 'lab.disabled'; DisplayName = 'Lab Disabled'; AccountEnabled = $false }
    @{ Prefix = 'breakglass01'; DisplayName = 'Break Glass 01'; ExcludeReason = 'Emergency access (break-glass) account' }
    @{ Prefix = 'svc-scanner'; DisplayName = 'Svc Scanner'; ExcludeReason = 'Scan-to-email service account' }
    @{ Prefix = 'svc-sync'; DisplayName = 'Svc Sync'; ExcludeReason = 'Directory sync service account' }
    @{ Prefix = 'frontdesk-shared'; DisplayName = 'Front Desk Shared'; ExcludeReason = 'Shared front-desk account' }
    @{ Prefix = 'conf-room-a'; DisplayName = 'Conference Room A'; ExcludeReason = 'Conference room resource account' }
    @{ Prefix = 'op.reader'; DisplayName = 'Operator Reader'; Roles = @('GlobalReader'); ManageMethods = $false }
    @{ Prefix = 'op.policyadmin'; DisplayName = 'Operator Policy Admin'; Roles = @('AuthenticationPolicyAdministrator', 'GlobalReader'); ManageMethods = $false }
)

# The lab's security groups (both scenarios keep them and their members).
#   MembersFromPhone      $true: the members are the table users with a Phone
#                         (not the users that list the group under Groups).
#   RemoveUntaggedMembers $true: Reset also removes members that are NOT lab
#                         users, each as its own planned change (never the
#                         signed-in admin: that stops the run). Only
#                         LAB-SMS-Methods does this. Being in it lets an account
#                         use SMS, so an untagged member would change what the
#                         tenant allows; in the other groups an untagged member
#                         is only reported.
$Script:LabGroups = @(
    @{ Name = 'LAB-CA-MFA-Full'; Description = 'MFA lab: members are fully covered by the LAB-CA-MFA-Full policy.'; MembersFromPhone = $false; RemoveUntaggedMembers = $false }
    @{ Name = 'LAB-CA-MFA-Partial'; Description = 'MFA lab: members are covered by the LAB-CA-MFA-Partial policy, which has a location condition.'; MembersFromPhone = $false; RemoveUntaggedMembers = $false }
    @{ Name = 'LAB-SMS-Methods'; Description = 'MFA lab: members can use SMS as an MFA method (authentication methods policy). Lab users with a phone only.'; MembersFromPhone = $true; RemoveUntaggedMembers = $true }
)

# -----------------------------------------------------------------------------
# SMS in the tenant's authentication methods policy (both scenarios). A new
# tenant has SMS disabled, so the fictional phones the lab adds would be
# "Disabled by policy". The lab turns SMS on for LAB-SMS-Methods ONLY:
#   state enabled, includeTargets = that group only (isUsableForSignIn false:
#   SMS is an MFA method, not a way to sign in instead of a password),
#   excludeTargets = none.
# No other authentication method configuration is ever written (the policy GET
# returns them all; only the SMS entry is used). Microsoft Learn, checked
# 2026-12-16:
#   GET   v1.0/policies/authenticationMethodsPolicy
#         (authenticationMethodConfigurations are expanded on GET)
#   PATCH v1.0/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/sms
#         ("Update smsAuthenticationMethodConfiguration": the body must include
#         @odata.type; properties left out keep their values; 204 No Content)
# A change is read back up to ReadBackAttempts times, ReadBackWaitSeconds apart.
# -----------------------------------------------------------------------------
$Script:LabSms = @{
    Group               = 'LAB-SMS-Methods'
    ODataType           = '#microsoft.graph.smsAuthenticationMethodConfiguration'
    PolicyUri           = 'v1.0/policies/authenticationMethodsPolicy'
    Uri                 = 'v1.0/policies/authenticationMethodsPolicy/authenticationMethodConfigurations/sms'
    IsUsableForSignIn   = $false
    ReadBackAttempts    = 3
    ReadBackWaitSeconds = 10
}

# The lab's IP named location (ConditionalAccess scenario). 203.0.113.0/24 is
# TEST-NET-3, an address range reserved for documentation: no real office.
$Script:LabLocation = @{ Name = 'LAB-Office'; Cidr = '203.0.113.0/24'; IsTrusted = $false }

# The lab's Conditional Access policies (ConditionalAccess scenario). Both are
# ON, target one group, all cloud apps, grant = require MFA, and exclude
# breakglass01. The Partial one also excludes the LAB-Office location, a
# narrowing condition, so the tool reads its coverage as Partial.
$Script:LabCaPolicies = @(
    @{ Name = 'LAB-CA-MFA-Full'; Group = 'LAB-CA-MFA-Full'; ExcludeUserPrefix = 'breakglass01'; ExcludeLocation = $null }
    @{ Name = 'LAB-CA-MFA-Partial'; Group = 'LAB-CA-MFA-Partial'; ExcludeUserPrefix = 'breakglass01'; ExcludeLocation = 'LAB-Office' }
)

# Authentication method types (without "#microsoft.graph.") the lab can delete,
# with the Graph collection each one is deleted from (DELETE
# /users/{id}/authentication/<collection>/{methodId}, v1.0, checked 2026-12-15).
# passwordAuthenticationMethod is never touched. Any other type is reported.
$Script:MethodCollections = [ordered]@{
    phoneAuthenticationMethod                   = 'phoneMethods'
    emailAuthenticationMethod                   = 'emailMethods'
    microsoftAuthenticatorAuthenticationMethod  = 'microsoftAuthenticatorMethods'
    fido2AuthenticationMethod                   = 'fido2Methods'
    softwareOathAuthenticationMethod            = 'softwareOathMethods'
    windowsHelloForBusinessAuthenticationMethod = 'windowsHelloForBusinessMethods'
    temporaryAccessPassAuthenticationMethod     = 'temporaryAccessPassMethods'
    platformCredentialAuthenticationMethod      = 'platformCredentialMethods'
}

# Order the planned steps are applied in. Security Defaults goes OFF first (a
# Conditional Access policy is never created while it is on) and ON last (after
# the lab's policies are deleted). Every group is created before any member is
# added. SMS (MethodsPolicy) is changed only after LAB-SMS-Methods holds exactly
# the lab's members.
$Script:PlanPhases = @(
    'SecurityDefaultsOff', 'PolicyDelete', 'Users', 'PerUserMfa', 'Methods',
    'Roles', 'Groups', 'GroupMembers', 'MethodsPolicy', 'Location', 'PolicyCreate', 'SecurityDefaultsOn'
)


# =============================================================================
# SMALL HELPERS
# =============================================================================

# Reads a value from nested Graph data without failing when a level is missing
# (under Set-StrictMode, $hashtable.missingKey throws). $null when missing.
#   Example: Get-MfaLabValue -InputObject $policy -Path 'conditions.users.includeGroups'
# A path that starts with @ is an OData annotation (@odata.type, @odata.nextLink):
# one key, not split on its dots.
function Get-MfaLabValue {
    [CmdletBinding()]
    param(
        [AllowNull()][object]$InputObject,
        [Parameter(Mandatory)][string]$Path
    )

    $current = $InputObject
    $names = if ($Path.StartsWith('@')) { , $Path } else { $Path.Split('.') }
    foreach ($name in $names) {
        if ($null -eq $current) { return $null }
        if ($current -is [System.Collections.IDictionary]) {
            if (-not $current.Contains($name)) { return $null }
            $current = $current[$name]
        }
        elseif ($current.PSObject.Properties[$name]) {
            $current = $current.$name
        }
        else {
            return $null
        }
    }
    return $current
}

# Same as Get-MfaLabValue for list values: returns the items one by one, blank
# ones removed. ALWAYS wrap the call in @( ) to get an array you can count.
function Get-MfaLabList {
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [AllowNull()][object]$InputObject,
        [Parameter(Mandatory)][string]$Path
    )

    $value = Get-MfaLabValue -InputObject $InputObject -Path $Path
    if ($null -eq $value) { return }
    return $value | Where-Object { $null -ne $_ -and "$_" -ne '' }
}

# True when a Graph value holds anything: not $null, not an empty string, not an
# empty list, and (for an object) at least one property that holds something.
# Used to tell "no condition" from "a condition is set", whatever shape Graph
# uses for "nothing" (null, [], or an object full of nulls).
function Test-MfaLabHasValue {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][object]$Value)

    if ($null -eq $Value) { return $false }
    if ($Value -is [string]) { return $Value.Trim() -ne '' }
    if ($Value -is [System.Collections.IDictionary]) {
        foreach ($key in @($Value.Keys)) {
            if ([string]$key -like '@odata*') { continue }
            if (Test-MfaLabHasValue -Value $Value[$key]) { return $true }
        }
        return $false
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        foreach ($item in $Value) {
            if (Test-MfaLabHasValue -Value $item) { return $true }
        }
        return $false
    }
    return $true
}

# A phone number reduced to + and digits, so "+1 2065550101" and "+12065550101"
# compare equal.
function ConvertTo-MfaLabPhoneKey {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][AllowEmptyString()][string]$PhoneNumber)

    if (-not $PhoneNumber) { return '' }
    return ($PhoneNumber -replace '[^\d+]', '')
}

# Sort key for "oldest first": createdDateTime (a date or an ISO 8601 text),
# then the object ID, so the same object is always picked first.
function Get-MfaLabAgeKey {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][object]$InputObject)

    $created = Get-MfaLabValue -InputObject $InputObject -Path 'createdDateTime'
    $when = [datetimeoffset]::MaxValue
    if ($created -is [datetime]) { $when = [datetimeoffset]$created.ToUniversalTime() }
    elseif ($created -is [datetimeoffset]) { $when = $created }
    elseif ($created) {
        $parsed = [datetimeoffset]::MinValue
        if ([datetimeoffset]::TryParse([string]$created, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) { $when = $parsed }
    }
    return '{0:yyyyMMddHHmmssfffffff}|{1}' -f $when.UtcDateTime, [string](Get-MfaLabValue -InputObject $InputObject -Path 'id')
}

# The objects whose displayName is exactly $Name (letter case counts), oldest
# first. The first one is the one the lab uses; any others are duplicates.
# Wrap the call in @( ).
function Get-MfaLabNamedObject {
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [AllowEmptyCollection()][object[]]$InputObject = @(),
        [Parameter(Mandatory)][string]$Name
    )

    return $InputObject | Where-Object { [string](Get-MfaLabValue -InputObject $_ -Path 'displayName') -ceq $Name } |
        Sort-Object -Property { Get-MfaLabAgeKey -InputObject $_ }
}

# A random password for a lab user: 24 characters from a cryptographic random
# generator, with at least one upper-case letter, lower-case letter, digit and
# symbol (Microsoft Entra needs 3 of the 4). Letters and digits that look alike
# (I, l, O, 0, 1) and characters that need escaping (quotes, commas, spaces,
# backtick, $) are left out.
function Get-MfaLabRandomPassword {
    [CmdletBinding()]
    [OutputType([string])]
    param([ValidateRange(16, 128)][int]$Length = 24)

    $sets = @('ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!#%+-=?@^_*')
    $all = -join $sets
    $chars = [System.Collections.Generic.List[char]]::new()
    foreach ($set in $sets) { $chars.Add($set[[System.Security.Cryptography.RandomNumberGenerator]::GetInt32($set.Length)]) }
    while ($chars.Count -lt $Length) { $chars.Add($all[[System.Security.Cryptography.RandomNumberGenerator]::GetInt32($all.Length)]) }

    # Fisher-Yates shuffle, so the guaranteed characters are not always first.
    for ($i = $chars.Count - 1; $i -gt 0; $i--) {
        $j = [System.Security.Cryptography.RandomNumberGenerator]::GetInt32($i + 1)
        $swap = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $swap
    }
    return -join $chars
}


# =============================================================================
# RUN STATE, LOG AND CONSOLE
# =============================================================================

# Starts a fresh run. Called at the start of Invoke-MfaLabRun (and when the
# module loads, so helpers work in tests).
function Initialize-MfaLabRunState {
    [CmdletBinding()]
    param(
        [string]$Action = '',
        [string]$OutputPath = ''
    )

    $Script:Run = @{
        Action           = $Action
        OutputPath       = $OutputPath
        LogPath          = $null
        CredentialPath   = $null
        ConnectAttempted = $false
        ChangesAttempted = $false
    }
}

# Creates the output folder if it is missing and sets the log file:
#   <OutputPath>\ResetLog.txt (Reset) or <OutputPath>\InitializeLog.txt (Initialize).
# -WhatIf:$false so a dry run still writes its log.
function Initialize-MfaLabOutputFolder {
    [CmdletBinding()]
    param()

    $folder = $Script:Run.OutputPath
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) {
        $null = New-Item -Path $folder -ItemType Directory -Force -WhatIf:$false
    }
    $Script:Run.LogPath = Join-Path -Path $folder -ChildPath "$($Script:Run.Action)Log.txt"
    $Script:Run.CredentialPath = Join-Path -Path $folder -ChildPath 'LabCredentials.csv'
}

# Writes one timestamped line to the log file and shows it on screen.
# Levels: Step (heading), Info, Success, Warning, Error, Detail (log file only,
# and the screen with -Verbose). Passwords are never logged.
function Write-MfaLabLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][AllowEmptyString()][string]$Message,
        [ValidateSet('Step', 'Info', 'Success', 'Warning', 'Error', 'Detail')][string]$Level = 'Info'
    )

    if ($Script:Run.LogPath) {
        $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level.ToUpper(), $Message
        Add-Content -LiteralPath $Script:Run.LogPath -Value $line -Encoding utf8 -WhatIf:$false
    }

    switch ($Level) {
        'Warning' { Write-Warning $Message }
        'Detail' { Write-Verbose $Message }
        default { Show-MfaLabConsole -Message $Message -Level $Level }
    }
}

# Shows one line on screen in the colour for its level. (PSScriptAnalyzer allows
# Write-Host in Show-* functions: showing text is their whole job.)
function Show-MfaLabConsole {
    [CmdletBinding()]
    param(
        [AllowEmptyString()][string]$Message = '',
        [string]$Level = 'Info'
    )

    switch ($Level) {
        'Step' { Write-Host "`n$Message" -ForegroundColor Cyan }
        'Success' { Write-Host $Message -ForegroundColor Green }
        'Error' { Write-Host $Message -ForegroundColor Red }
        default { Write-Host $Message }
    }
}

# A loud, framed warning (used before a tenant-wide change: Security Defaults
# off or on, SMS). The lines also go to the log file. An empty line separates.
function Show-MfaLabBanner {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string[]]$Line)

    $frame = '!' * 78
    Write-Host ''
    Write-Host $frame -ForegroundColor Yellow -BackgroundColor DarkRed
    foreach ($text in $Line) {
        Write-Host ('  ' + $text).PadRight(78) -ForegroundColor Yellow -BackgroundColor DarkRed
        Write-MfaLabLog -Level Detail -Message "BANNER: $text"
    }
    Write-Host $frame -ForegroundColor Yellow -BackgroundColor DarkRed
    Write-Host ''
}


# =============================================================================
# MICROSOFT GRAPH
# =============================================================================

# The ONLY place in this module that calls Invoke-MgGraphRequest. Sends one HTTP
# request and returns status code, headers and body without throwing on HTTP
# errors, so Invoke-MfaLabGraphRequest can see 429 codes and Retry-After.
function Invoke-MfaLabGraphHttp {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Method,
        [Parameter(Mandatory)][string]$Uri,
        [string]$JsonBody
    )

    $statusCode = 0
    $responseHeaders = $null
    $request = @{
        Method                  = $Method
        Uri                     = $Uri
        OutputType              = 'HashTable'
        SkipHttpErrorCheck      = $true
        StatusCodeVariable      = 'statusCode'
        ResponseHeadersVariable = 'responseHeaders'
    }
    if ($JsonBody) {
        $request.Body = $JsonBody
        $request.ContentType = 'application/json'
    }

    $content = Invoke-MgGraphRequest @request

    return [pscustomobject]@{
        StatusCode = [int]$statusCode
        Headers    = $responseHeaders
        Content    = $content
    }
}

# Seconds to wait before retry number $Attempt: the Retry-After header when Graph
# sends one (seconds or an HTTP date), else 2, 4, 8, 16, 16.
function Get-MfaLabRetryDelay {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [AllowNull()][object]$Headers,
        [Parameter(Mandatory)][int]$Attempt
    )

    $retryAfter = $null
    if ($Headers -is [System.Collections.IDictionary]) {
        foreach ($key in @($Headers.Keys)) {
            if ([string]$key -eq 'Retry-After') { $retryAfter = @($Headers[$key])[0] }
        }
    }
    if ($null -ne $retryAfter) {
        $seconds = 0
        if ([int]::TryParse([string]$retryAfter, [ref]$seconds)) { return [Math]::Max(1, $seconds) }
        $retryDate = [datetimeoffset]::MinValue
        if ([datetimeoffset]::TryParse([string]$retryAfter, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$retryDate)) {
            return [Math]::Max(1, [int][Math]::Ceiling(($retryDate - [datetimeoffset]::UtcNow).TotalSeconds))
        }
    }
    return [int][Math]::Min(16, [Math]::Pow(2, $Attempt))
}

# One readable line from a Graph error reply: "HTTP 403 (Code): message".
function ConvertTo-MfaLabGraphErrorMessage {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][int]$StatusCode,
        [AllowNull()][object]$Content
    )

    $code = Get-MfaLabValue -InputObject $Content -Path 'error.code'
    $text = Get-MfaLabValue -InputObject $Content -Path 'error.message'
    if (-not $text -and $Content -is [string] -and $Content.Trim()) { $text = $Content.Trim() }
    if (-not $text) { $text = 'Graph returned no error message.' }
    if ($code) { return "HTTP $StatusCode ($code): $text" }
    return "HTTP $StatusCode`: $text"
}

# The HTTP status code stored on an error thrown by Invoke-MfaLabGraphRequest,
# or $null when the error did not come from a Graph reply.
function Get-MfaLabGraphStatusCode {
    [CmdletBinding()]
    param([Parameter(Mandatory)][System.Management.Automation.ErrorRecord]$ErrorRecord)

    return $ErrorRecord.Exception.Data['StatusCode']
}

# THE Graph wrapper. Every Graph call of the lab harness goes through here.
#   - Uri is relative to graph.microsoft.com, e.g. 'v1.0/users'.
#   - Body (POST/PATCH): a hashtable, sent as JSON.
#   - GET replies holding a list are paged: every @odata.nextLink is followed and
#     every item returned. -FirstPageOnly returns the first page as Graph sent it
#     (value and @odata.nextLink), to count users without reading a big tenant.
#   - HTTP 429, 503, 504 are retried (see Get-MfaLabRetryDelay).
#   - Any other error stops with a readable message; the HTTP status code is
#     stored on the error (read it with Get-MfaLabGraphStatusCode).
function Invoke-MfaLabGraphRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('GET', 'POST', 'PATCH', 'DELETE')][string]$Method,
        [Parameter(Mandatory)][string]$Uri,
        [AllowNull()][object]$Body,
        [switch]$FirstPageOnly
    )

    $jsonBody = $null
    if ($null -ne $Body) { $jsonBody = ConvertTo-Json -InputObject $Body -Depth 10 -Compress }

    $pageUri = $Uri
    while ($pageUri) {
        $retry = 0
        while ($true) {
            $response = Invoke-MfaLabGraphHttp -Method $Method -Uri $pageUri -JsonBody $jsonBody
            $status = $response.StatusCode
            if ($status -ge 200 -and $status -le 299) { break }

            if ($status -in $Script:RetryStatusCodes -and $retry -lt $Script:MaxRetries) {
                $retry++
                $wait = Get-MfaLabRetryDelay -Headers $response.Headers -Attempt $retry
                Write-MfaLabLog -Level Warning -Message "Graph returned HTTP $status for $Method $pageUri. Retry $retry of $($Script:MaxRetries) in $wait second(s)."
                Start-Sleep -Seconds $wait
                continue
            }

            $reason = ConvertTo-MfaLabGraphErrorMessage -StatusCode $status -Content $response.Content
            if ($status -in $Script:RetryStatusCodes) { $reason = "Gave up after $($Script:MaxRetries) retries. $reason" }
            $exception = [System.Exception]::new("Graph $Method $pageUri failed. $reason")
            $exception.Data['StatusCode'] = $status
            throw $exception
        }

        $content = $response.Content
        if ($FirstPageOnly) { return $content }
        if ($Method -eq 'GET' -and $content -is [System.Collections.IDictionary] -and $content.Contains('value')) {
            foreach ($item in @(Get-MfaLabList -InputObject $content -Path 'value')) { $item }
            $pageUri = $content['@odata.nextLink']
        }
        else {
            if ($null -ne $content) { $content }
            $pageUri = $null
        }
    }
}

# Signs in with an interactive (or device code) sign-in. -ContextScope Process
# keeps the token in memory for this PowerShell process only; nothing is saved.
function Connect-MfaLabGraph {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [switch]$UseDeviceCode
    )

    $connectParams = @{
        TenantId     = $TenantId
        Scopes       = $Script:Scopes
        NoWelcome    = $true
        ContextScope = 'Process'
    }
    if ($UseDeviceCode) { $connectParams.UseDeviceCode = $true }

    # With -UseDeviceCode, Connect-MgGraph writes the device code message ("To
    # sign in, use a web browser to open the page https://microsoft.com/devicelogin
    # and enter the code ... to authenticate.") to the OUTPUT stream while it
    # waits for the sign-in (Microsoft.Graph.Authentication 2.42.0: its device
    # code callback calls the cmdlet's WriteObject; microsoftgraph/
    # msgraph-sdk-powershell issue #2798). Harness 1.1.0 and earlier discarded
    # that output ($null = ...), so the code was never shown and the sign-in
    # timed out. Out-Host shows each line on screen as soon as it is written,
    # and this function still returns nothing to its caller. The message is not
    # written to the run log: the code is a short-lived sign-in secret.
    Connect-MgGraph @connectParams | Out-Host
}


# =============================================================================
# SAFETY CHECKS (pure: no Graph calls)
# Each Test-* function returns the problems it found, one text line each.
# Nothing returned = the check passed.
# =============================================================================

# The required scopes the sign-in did NOT grant (-notin ignores letter case).
function Test-MfaLabGrantedScope {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyCollection()][string[]]$GrantedScopes = @())

    return $Script:Scopes | Where-Object { $_ -notin $GrantedScopes }
}

# The tenant's INITIAL domain (the <name>.onmicrosoft.com the tenant was created
# with; verifiedDomain.isInitial), or '' when Graph returned none.
function Get-MfaLabInitialDomain {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][object]$Organization)

    $initial = @(Get-MfaLabList -InputObject $Organization -Path 'verifiedDomains' |
            Where-Object { (Get-MfaLabValue -InputObject $_ -Path 'isInitial') -eq $true }) | Select-Object -First 1
    if ($null -eq $initial) { return '' }
    return [string](Get-MfaLabValue -InputObject $initial -Path 'name')
}

# Wrong-tenant protection:
#   1. the tenant of the sign-in (Get-MgContext) is the organization Graph returns;
#   2. that tenant's INITIAL domain is -LabTenantDomain. Domain names ignore
#      letter case, so the comparison does too; a custom or default domain that
#      is not the initial domain does NOT count.
function Test-MfaLabTenant {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$LabTenantDomain,
        [AllowEmptyString()][string]$ContextTenantId = '',
        [AllowNull()][object]$Organization
    )

    $orgId = [string](Get-MfaLabValue -InputObject $Organization -Path 'id')
    $orgName = [string](Get-MfaLabValue -InputObject $Organization -Path 'displayName')
    if (-not $orgId) {
        'Could not read the organization of the signed-in tenant.'
        return
    }
    if (-not $ContextTenantId -or $ContextTenantId -ne $orgId) {
        "Wrong tenant: the sign-in is for tenant '$ContextTenantId', but Graph returned organization '$orgName' ($orgId)."
    }

    $initialDomain = Get-MfaLabInitialDomain -Organization $Organization
    if (-not $initialDomain) {
        "Graph returned no initial domain for '$orgName' ($orgId)."
    }
    elseif (-not [string]::Equals($initialDomain, $LabTenantDomain, [System.StringComparison]::OrdinalIgnoreCase)) {
        "Wrong tenant: the initial domain of '$orgName' ($orgId) is $initialDomain, not $LabTenantDomain."
    }
}

# A lab tenant has at most $Script:MaxTenantUsers users. -HasMore: Graph said
# there are more users than the first page holds.
function Test-MfaLabUserCount {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][int]$Count,
        [bool]$HasMore = $false
    )

    if ($HasMore -or $Count -gt $Script:MaxTenantUsers) {
        $countText = if ($HasMore) { "more than $Count" } else { "$Count" }
        "This tenant has $countText users. A lab tenant has at most $($Script:MaxTenantUsers); this looks like a real tenant."
    }
}

# The signed-in admin must hold Global Administrator (ACTIVE role). -RoleTemplateId:
# the template IDs from /me/memberOf/microsoft.graph.directoryRole.
function Test-MfaLabAdminRole {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyCollection()][string[]]$RoleTemplateId = @())

    if ($Script:LabRoles.GlobalAdministrator.TemplateId -notin $RoleTemplateId) {
        'The signed-in admin does not hold the Global Administrator role (active). Sign in with the trial''s Global Administrator. If the role is PIM-eligible, activate it first.'
    }
}

# True when a name carries the lab's name tag: it starts with "LAB-" (letter
# case counts, so "lab-x" and "Lab-x" are NOT lab objects).
function Test-MfaLabTaggedName {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][AllowEmptyString()][string]$Name)

    if (-not $Name) { return $false }
    return $Name.StartsWith($Script:LabPrefix, [System.StringComparison]::Ordinal)
}

# True when a user carries the lab's tag (companyName is exactly "MfaLabSeed",
# letter case counts) and is NOT the signed-in admin.
function Test-MfaLabTaggedUser {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][object]$User,
        [Parameter(Mandatory)][string]$AdminId
    )

    $companyName = [string](Get-MfaLabValue -InputObject $User -Path 'companyName')
    $id = [string](Get-MfaLabValue -InputObject $User -Path 'id')
    return ($companyName -ceq $Script:LabTag) -and $id -and ($id -ne $AdminId)
}

# The tagged users among -User (see Test-MfaLabTaggedUser). Wrap the call in @( ).
function Get-MfaLabTaggedUser {
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [AllowEmptyCollection()][object[]]$User = @(),
        [Parameter(Mandatory)][string]$AdminId
    )

    return $User | Where-Object { Test-MfaLabTaggedUser -User $_ -AdminId $AdminId }
}

# Stops the run when a UPN from the lab table already belongs to the signed-in
# admin or to an UNTAGGED user: the harness never changes such an account.
function Test-MfaLabUpnConflict {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyCollection()][object[]]$User = @(),
        [Parameter(Mandatory)][object[]]$Table,
        [Parameter(Mandatory)][string]$AdminId
    )

    foreach ($row in $Table) {
        $matching = @($User | Where-Object { [string]::Equals([string](Get-MfaLabValue -InputObject $_ -Path 'userPrincipalName'), $row.Upn, [System.StringComparison]::OrdinalIgnoreCase) })
        foreach ($u in $matching) {
            if ([string](Get-MfaLabValue -InputObject $u -Path 'id') -eq $AdminId) {
                "$($row.Upn) is the signed-in admin. The lab never changes the signed-in admin."
            }
            elseif (-not (Test-MfaLabTaggedUser -User $u -AdminId $AdminId)) {
                $company = [string](Get-MfaLabValue -InputObject $u -Path 'companyName')
                "$($row.Upn) already exists and is not a lab user (companyName '$company', not '$($Script:LabTag)'). The lab never changes untagged users."
            }
        }
    }
}

# Initialize is for an EMPTY lab: it refuses when any tagged object exists
# (Reset is the script that brings an existing lab back to the table).
function Test-MfaLabEmptyLab {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][object]$State)

    $found = @(
        $tagged = @(Get-MfaLabTaggedUser -User @($State.Users) -AdminId $State.AdminId)
        if ($tagged.Count -gt 0) { "$($tagged.Count) user(s) with companyName $($Script:LabTag)" }
        $groups = @($State.Groups | Where-Object { Test-MfaLabTaggedName -Name ([string]$_['displayName']) })
        if ($groups.Count -gt 0) { "$($groups.Count) LAB- group(s)" }
        $locations = @($State.NamedLocations | Where-Object { Test-MfaLabTaggedName -Name ([string]$_['displayName']) })
        if ($locations.Count -gt 0) { "$($locations.Count) LAB- named location(s)" }
        $policies = @($State.CaPolicies | Where-Object { Test-MfaLabTaggedName -Name ([string]$_['displayName']) })
        if ($policies.Count -gt 0) { "$($policies.Count) LAB- Conditional Access polic(ies)" }
    )
    if ($found.Count -gt 0) {
        "This tenant already has lab objects: $($found -join ', '). Initialize only seeds an empty lab; run Reset-MfaLab.ps1 to bring the lab back to the table."
    }
}

# The typed confirmation. The admin must type the lab's initial domain; letter
# case and spaces around it are ignored. Any other answer, an empty answer, or a
# session that cannot ask (non-interactive) means NO. There is no switch to skip it.
function Confirm-MfaLabTypedDomain {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$Domain,
        [Parameter(Mandatory)][int]$ChangeCount
    )

    try {
        $answer = Read-Host -Prompt "Type the lab's initial domain ($Domain) to make these $ChangeCount change(s), or anything else to cancel"
    }
    catch {
        Write-MfaLabLog -Level Error -Message "The typed confirmation could not be asked ($($_.Exception.Message)). Run the script at an interactive PowerShell window."
        return $false
    }
    $typed = if ($null -eq $answer) { '' } else { ([string]$answer).Trim() }
    return [string]::Equals($typed, $Domain, [System.StringComparison]::OrdinalIgnoreCase)
}


# =============================================================================
# DESIRED STATE (pure)
# =============================================================================

# The lab table for one lab domain: every line with its defaults filled in and
# its UPN. Returns one object per lab user, in table order.
function Get-MfaLabUserTable {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][string]$Domain)

    foreach ($line in $Script:LabUserTable) {
        $row = [ordered]@{
            Prefix         = $line.Prefix
            Upn            = "$($line.Prefix)@$Domain"
            DisplayName    = $line.DisplayName
            AccountEnabled = $true
            PerUserState   = 'disabled'
            Phone          = $null
            Groups         = @()
            Roles          = @()
            ManageMethods  = $true
            ExcludeReason  = ''
        }
        foreach ($key in $line.Keys) { $row[$key] = $line[$key] }
        $row.Groups = @($row.Groups)
        $row.Roles = @($row.Roles)
        [pscustomobject]$row
    }
}

# The request body of one lab Conditional Access policy, with real object IDs.
#   -Definition : one entry of $Script:LabCaPolicies
#   -GroupId, -ExcludeUserId, -LocationId : IDs of the group, breakglass01 and
#                 LAB-Office (LocationId only for a policy with a location)
function Get-MfaLabCaPolicyBody {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][hashtable]$Definition,
        [Parameter(Mandatory)][string]$GroupId,
        [Parameter(Mandatory)][string]$ExcludeUserId,
        [string]$LocationId
    )

    $conditions = @{
        users          = @{ includeGroups = @($GroupId); excludeUsers = @($ExcludeUserId) }
        applications   = @{ includeApplications = @('All') }
        clientAppTypes = @('all')
    }
    if ($Definition.ExcludeLocation) {
        if (-not $LocationId) { throw "Policy $($Definition.Name) needs the ID of named location $($Definition.ExcludeLocation)." }
        $conditions.locations = @{ includeLocations = @('All'); excludeLocations = @($LocationId) }
    }
    return @{
        displayName   = $Definition.Name
        state         = 'enabled'
        conditions    = $conditions
        grantControls = @{ operator = 'OR'; builtInControls = @('mfa') }
    }
}

# The request body of the LAB-Office IP named location.
function Get-MfaLabNamedLocationBody {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    return @{
        '@odata.type' = '#microsoft.graph.ipNamedLocation'
        displayName   = $Script:LabLocation.Name
        isTrusted     = $Script:LabLocation.IsTrusted
        ipRanges      = @(@{ '@odata.type' = '#microsoft.graph.iPv4CidrRange'; cidrAddress = $Script:LabLocation.Cidr })
    }
}

# Everything about a Conditional Access policy that decides whom it covers and
# how, as one text per item (lists sorted, "nothing" in any shape = '').
# Used to compare a policy in the tenant with the lab's definition; Graph adds
# defaults (nulls, empty lists, dates) that this ignores.
function Get-MfaLabCaPolicySignature {
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory)][object]$Policy)

    $listText = {
        param($Path)
        (@(Get-MfaLabList -InputObject $Policy -Path $Path | ForEach-Object { [string]$_ }) | Sort-Object) -join ','
    }
    $setText = {
        param($Path)
        if (Test-MfaLabHasValue -Value (Get-MfaLabValue -InputObject $Policy -Path $Path)) { 'set' } else { '' }
    }

    $signature = [ordered]@{
        state                        = [string](Get-MfaLabValue -InputObject $Policy -Path 'state')
        includeUsers                 = & $listText 'conditions.users.includeUsers'
        excludeUsers                 = & $listText 'conditions.users.excludeUsers'
        includeGroups                = & $listText 'conditions.users.includeGroups'
        excludeGroups                = & $listText 'conditions.users.excludeGroups'
        includeRoles                 = & $listText 'conditions.users.includeRoles'
        excludeRoles                 = & $listText 'conditions.users.excludeRoles'
        includeGuestsOrExternalUsers = & $setText 'conditions.users.includeGuestsOrExternalUsers'
        excludeGuestsOrExternalUsers = & $setText 'conditions.users.excludeGuestsOrExternalUsers'
        includeApplications          = & $listText 'conditions.applications.includeApplications'
        excludeApplications          = & $listText 'conditions.applications.excludeApplications'
        includeUserActions           = & $listText 'conditions.applications.includeUserActions'
        includeAuthenticationContext = & $listText 'conditions.applications.includeAuthenticationContextClassReferences'
        applicationFilter            = & $setText 'conditions.applications.applicationFilter'
        clientAppTypes               = & $listText 'conditions.clientAppTypes'
        includeLocations             = & $listText 'conditions.locations.includeLocations'
        excludeLocations             = & $listText 'conditions.locations.excludeLocations'
        platforms                    = & $setText 'conditions.platforms'
        devices                      = & $setText 'conditions.devices'
        clientApplications           = & $setText 'conditions.clientApplications'
        userRiskLevels               = & $listText 'conditions.userRiskLevels'
        signInRiskLevels             = & $listText 'conditions.signInRiskLevels'
        servicePrincipalRiskLevels   = & $listText 'conditions.servicePrincipalRiskLevels'
        insiderRiskLevels            = & $setText 'conditions.insiderRiskLevels'
        authenticationFlows          = & $setText 'conditions.authenticationFlows'
        grantOperator                = [string](Get-MfaLabValue -InputObject $Policy -Path 'grantControls.operator')
        builtInControls              = & $listText 'grantControls.builtInControls'
        customAuthenticationFactors  = & $listText 'grantControls.customAuthenticationFactors'
        termsOfUse                   = & $listText 'grantControls.termsOfUse'
        authenticationStrength       = & $setText 'grantControls.authenticationStrength'
        sessionControls              = & $setText 'sessionControls'
    }
    return $signature
}

# The items in which policy -Actual differs from -Desired (nothing = same).
function Compare-MfaLabCaPolicy {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][object]$Actual,
        [Parameter(Mandatory)][object]$Desired
    )

    $a = Get-MfaLabCaPolicySignature -Policy $Actual
    $d = Get-MfaLabCaPolicySignature -Policy $Desired
    foreach ($key in $d.Keys) {
        if ($a[$key] -cne $d[$key]) { $key }
    }
}

# The exclusion list for the tool (lab/output/exclusions.lab.csv): the lab users
# with an ExcludeReason. Pure; Export-MfaLabExclusionFile writes it.
function Get-MfaLabExclusionRow {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][object[]]$Table)

    foreach ($row in $Table) {
        if ($row.ExcludeReason) {
            [pscustomobject]@{ UserPrincipalName = $row.Upn; Reason = $row.ExcludeReason }
        }
    }
}

# What differs between -Configuration (the SMS entry of the authentication
# methods policy) and the SMS settings the lab wants ($Script:LabSms) for
# LAB-SMS-Methods with ID -GroupId. One name per difference:
#   state           SMS is not enabled
#   includeTargets  not exactly ONE target: group -GroupId, isUsableForSignIn false
#   excludeTargets  SMS has an exclusion
# Nothing returned = SMS is as the lab wants it. An empty -GroupId (the group is
# created in this run) always differs in includeTargets.
function Get-MfaLabSmsDifference {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()][object]$Configuration,
        [AllowEmptyString()][string]$GroupId = ''
    )

    if ([string](Get-MfaLabValue -InputObject $Configuration -Path 'state') -ne 'enabled') { 'state' }

    $include = @(Get-MfaLabList -InputObject $Configuration -Path 'includeTargets')
    $includeOk = [bool]$GroupId -and $include.Count -eq 1
    if ($includeOk) {
        $target = $include[0]
        $includeOk = [string](Get-MfaLabValue -InputObject $target -Path 'targetType') -eq 'group' -and
            [string](Get-MfaLabValue -InputObject $target -Path 'id') -eq $GroupId -and
            (Get-MfaLabValue -InputObject $target -Path 'isUsableForSignIn') -eq $Script:LabSms.IsUsableForSignIn
    }
    if (-not $includeOk) { 'includeTargets' }

    if (@(Get-MfaLabList -InputObject $Configuration -Path 'excludeTargets').Count -gt 0) { 'excludeTargets' }
}

# SMS settings as one short line for the plan, the banner and the log:
#   "disabled, targets: all users, exclusions: none"
#   "enabled, targets: group LAB-SMS-Methods, exclusions: none"
# -GroupName: group ID -> name, for the groups the lab knows; any other target
# is shown by its type and ID.
function Format-MfaLabSmsState {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()][object]$Configuration,
        [hashtable]$GroupName = @{}
    )

    $texts = @{}
    foreach ($list in 'includeTargets', 'excludeTargets') {
        $described = foreach ($target in @(Get-MfaLabList -InputObject $Configuration -Path $list)) {
            $id = [string](Get-MfaLabValue -InputObject $target -Path 'id')
            $text = if ($id -eq 'all_users') { 'all users' }
            elseif ($GroupName.ContainsKey($id)) { "group $($GroupName[$id])" }
            else { "$(Get-MfaLabValue -InputObject $target -Path 'targetType') $id".Trim() }
            if ((Get-MfaLabValue -InputObject $target -Path 'isUsableForSignIn') -eq $true) { $text += ' (SMS sign-in on)' }
            $text
        }
        $texts[$list] = if (@($described).Count -gt 0) { @($described) -join ' + ' } else { 'none' }
    }

    $state = [string](Get-MfaLabValue -InputObject $Configuration -Path 'state')
    if (-not $state) { $state = '(no state)' }
    return "$state, targets: $($texts.includeTargets), exclusions: $($texts.excludeTargets)"
}

# The body of the FIRST SMS change: the targets only (LAB-SMS-Methods with SMS
# sign-in off, no exclusions); state is left out, so it stays as it is. The API
# needs @odata.type in the body.
function Get-MfaLabSmsTargetBody {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][string]$GroupId)

    return @{
        '@odata.type'  = $Script:LabSms.ODataType
        includeTargets = @(@{ targetType = 'group'; id = $GroupId; isUsableForSignIn = $Script:LabSms.IsUsableForSignIn })
        excludeTargets = @()
    }
}


# =============================================================================
# PLANNING (pure)
# =============================================================================

# Adds one step to the plan. A step is one Graph write:
#   Phase        when it runs (see $Script:PlanPhases)
#   Action       what Invoke-MfaLabStep does
#   Text         the line shown in the plan and the log
#   Data         what the action needs (UPNs and names, resolved to IDs when run)
#   DependsOnNew true when it uses an object created earlier in the same run
function Add-MfaLabPlanStep {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Steps,
        [Parameter(Mandatory)][string]$Phase,
        [Parameter(Mandatory)][string]$Action,
        [Parameter(Mandatory)][string]$Text,
        [hashtable]$Data = @{},
        [bool]$DependsOnNew = $false
    )

    $Steps.Add([pscustomobject]@{
            Phase        = $Phase
            Action       = $Action
            Text         = $Text
            Data         = $Data
            DependsOnNew = $DependsOnNew
        })
}

# Compares the tenant (-State, see Get-MfaLabTenantState) with the lab table and
# the -Scenario, and lists every change needed to make them match. Pure: no Graph
# calls, so the tests can check every decision.
# Only tagged objects are ever in a step, with two exceptions: the SMS setting of
# the authentication methods policy, and members of LAB-SMS-Methods that are not
# lab users (removed; see $Script:LabGroups). Everything else that looks wrong is
# a warning (reported, never changed).
# Returns: Steps (in the order they must run), Warnings, and Stops (problems the
# run must stop for before it changes anything).
function Get-MfaLabPlan {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][object]$State,
        [Parameter(Mandatory)][ValidateSet('ConditionalAccess', 'SecurityDefaults')][string]$Scenario,
        [Parameter(Mandatory)][string]$Domain
    )

    $steps = [System.Collections.Generic.List[object]]::new()
    $warnings = [System.Collections.Generic.List[string]]::new()
    $stops = [System.Collections.Generic.List[string]]::new()
    $table = @(Get-MfaLabUserTable -Domain $Domain)
    $isCa = $Scenario -eq 'ConditionalAccess'

    # --- Who is a lab user ---------------------------------------------------
    $tagged = @{}      # UPN (lower case) -> user, tagged users only
    $taggedById = @{}  # ID -> UPN (lower case)
    foreach ($u in @(Get-MfaLabTaggedUser -User @($State.Users) -AdminId $State.AdminId)) {
        $key = ([string]$u['userPrincipalName']).ToLowerInvariant()
        $tagged[$key] = $u
        $taggedById[[string]$u['id']] = $key
    }
    $tableKeys = @($table | ForEach-Object { $_.Upn.ToLowerInvariant() })
    foreach ($key in @($tagged.Keys | Sort-Object)) {
        if ($key -notin $tableKeys) {
            $warnings.Add("Tagged user $key is not in the lab table. It is left alone, but the tool's report will list it.")
        }
    }
    $isNewUser = @{}
    foreach ($row in $table) { $isNewUser[$row.Upn.ToLowerInvariant()] = -not $tagged.ContainsKey($row.Upn.ToLowerInvariant()) }

    # --- Security Defaults OFF (ConditionalAccess scenario) -----------------
    if ($isCa -and $State.SecurityDefaultsEnabled) {
        Add-MfaLabPlanStep -Steps $steps -Phase SecurityDefaultsOff -Action SetSecurityDefaults -Data @{ Enabled = $false } `
            -Text 'Turn Security Defaults OFF (tenant-wide)'
    }

    # --- Users -----------------------------------------------------------------
    foreach ($row in $table) {
        $key = $row.Upn.ToLowerInvariant()
        if ($isNewUser[$key]) {
            $text = "Create user $($row.Upn) ($($row.DisplayName))"
            if (-not $row.AccountEnabled) { $text += ', sign-in blocked' }
            Add-MfaLabPlanStep -Steps $steps -Phase Users -Action CreateUser -Text $text -Data @{
                Upn = $row.Upn; DisplayName = $row.DisplayName; MailNickname = $row.Prefix; AccountEnabled = $row.AccountEnabled
            }
            continue
        }
        $current = (Get-MfaLabValue -InputObject $tagged[$key] -Path 'accountEnabled') -eq $true
        if ($current -ne $row.AccountEnabled) {
            $text = if ($row.AccountEnabled) { "Allow sign-in for $($row.Upn) (accountEnabled true)" } else { "Block sign-in for $($row.Upn) (accountEnabled false)" }
            Add-MfaLabPlanStep -Steps $steps -Phase Users -Action SetAccountEnabled -Text $text -Data @{ Upn = $row.Upn; Enabled = $row.AccountEnabled }
        }
    }

    # --- Per-user MFA ------------------------------------------------------------
    foreach ($row in $table) {
        $key = $row.Upn.ToLowerInvariant()
        $current = 'disabled'   # a new user starts with per-user MFA disabled
        if (-not $isNewUser[$key]) {
            $id = [string]$tagged[$key]['id']
            $current = if ($State.PerUserState.ContainsKey($id)) { ([string]$State.PerUserState[$id]).ToLowerInvariant() } else { '(unknown)' }
        }
        if ($current -ne $row.PerUserState) {
            Add-MfaLabPlanStep -Steps $steps -Phase PerUserMfa -Action SetPerUserState -DependsOnNew $isNewUser[$key] `
                -Text "Set per-user MFA of $($row.Upn): $current -> $($row.PerUserState)" -Data @{ Upn = $row.Upn; State = $row.PerUserState }
        }
    }

    # --- Authentication methods (not for the operator accounts) ------------
    foreach ($row in @($table | Where-Object { $_.ManageMethods })) {
        $key = $row.Upn.ToLowerInvariant()
        $methods = @()
        if (-not $isNewUser[$key]) {
            $id = [string]$tagged[$key]['id']
            if ($State.Methods.ContainsKey($id)) { $methods = @($State.Methods[$id]) }
        }
        $phoneKept = $false
        foreach ($m in $methods) {
            $type = ([string](Get-MfaLabValue -InputObject $m -Path '@odata.type')) -replace '^#microsoft\.graph\.', ''
            if ($type -eq 'passwordAuthenticationMethod') { continue }
            if ($type -eq 'phoneAuthenticationMethod' -and $row.Phone -and -not $phoneKept -and
                [string](Get-MfaLabValue -InputObject $m -Path 'phoneType') -eq 'mobile' -and
                (ConvertTo-MfaLabPhoneKey -PhoneNumber ([string](Get-MfaLabValue -InputObject $m -Path 'phoneNumber'))) -eq (ConvertTo-MfaLabPhoneKey -PhoneNumber $row.Phone)) {
                $phoneKept = $true
                continue
            }
            if ($Script:MethodCollections.Contains($type)) {
                $detail = $type
                if ($type -eq 'phoneAuthenticationMethod') {
                    $detail = "phone $(Get-MfaLabValue -InputObject $m -Path 'phoneNumber') ($(Get-MfaLabValue -InputObject $m -Path 'phoneType'))"
                }
                Add-MfaLabPlanStep -Steps $steps -Phase Methods -Action DeleteMethod -Text "Remove method $detail from $($row.Upn)" -Data @{
                    Upn = $row.Upn; Collection = $Script:MethodCollections[$type]; MethodId = [string](Get-MfaLabValue -InputObject $m -Path 'id')
                }
            }
            else {
                $warnings.Add("$($row.Upn) has a method of type '$type' that the lab cannot remove. It is left alone (the tool does not count it as MFA unless it is one of its MFA method types).")
            }
        }
        if ($row.Phone -and -not $phoneKept) {
            Add-MfaLabPlanStep -Steps $steps -Phase Methods -Action AddPhone -DependsOnNew $isNewUser[$key] `
                -Text "Add phone method $($row.Phone) (mobile) to $($row.Upn)" -Data @{ Upn = $row.Upn; PhoneNumber = $row.Phone; PhoneType = 'mobile' }
        }
    }

    # --- Directory roles (strict: tagged users get exactly their table roles) --
    foreach ($row in $table) {
        $key = $row.Upn.ToLowerInvariant()
        $wanted = @($row.Roles | ForEach-Object { $Script:LabRoles[$_].TemplateId })
        $assignments = @()
        if (-not $isNewUser[$key]) {
            $id = [string]$tagged[$key]['id']
            if ($State.RoleAssignments.ContainsKey($id)) { $assignments = @($State.RoleAssignments[$id]) }
        }
        $held = @{}
        foreach ($a in $assignments) {
            $roleId = [string](Get-MfaLabValue -InputObject $a -Path 'roleDefinitionId')
            $scope = [string](Get-MfaLabValue -InputObject $a -Path 'directoryScopeId')
            if ($roleId -in $wanted -and $scope -eq '/' -and -not $held.ContainsKey($roleId)) {
                $held[$roleId] = $true
                continue
            }
            $roleName = @($Script:LabRoles.Values | Where-Object { $_.TemplateId -eq $roleId } | ForEach-Object { $_.Name }) | Select-Object -First 1
            if (-not $roleName) { $roleName = "role $roleId" }
            Add-MfaLabPlanStep -Steps $steps -Phase Roles -Action RemoveRoleAssignment -Text "Remove $roleName (scope $scope) from $($row.Upn)" -Data @{
                Upn = $row.Upn; AssignmentId = [string](Get-MfaLabValue -InputObject $a -Path 'id')
            }
        }
        foreach ($roleKey in $row.Roles) {
            $role = $Script:LabRoles[$roleKey]
            if (-not $held.ContainsKey($role.TemplateId)) {
                Add-MfaLabPlanStep -Steps $steps -Phase Roles -Action AddRoleAssignment -DependsOnNew $isNewUser[$key] `
                    -Text "Assign $($role.Name) to $($row.Upn) (permanent, active, tenant-wide)" -Data @{ Upn = $row.Upn; RoleTemplateId = $role.TemplateId }
            }
        }
    }

    # --- Groups and their members (both scenarios) --------------------------
    $labGroups = @($State.Groups | Where-Object { Test-MfaLabTaggedName -Name ([string]$_['displayName']) })
    $groupIsNew = @{}
    $groupId = @{}
    foreach ($def in $Script:LabGroups) {
        $same = @(Get-MfaLabNamedObject -InputObject $labGroups -Name $def.Name)
        $members = @()
        if ($same.Count -eq 0) {
            $groupIsNew[$def.Name] = $true
            Add-MfaLabPlanStep -Steps $steps -Phase Groups -Action CreateGroup -Text "Create security group $($def.Name)" -Data @{ Name = $def.Name; Description = $def.Description }
        }
        else {
            $groupIsNew[$def.Name] = $false
            $groupId[$def.Name] = [string]$same[0]['id']
            if ($same.Count -gt 1) {
                $warnings.Add("$($same.Count) groups are named $($def.Name). The oldest ($($groupId[$def.Name])) is used; the others are left alone.")
            }
            if ($State.GroupMembers.ContainsKey($groupId[$def.Name])) { $members = @($State.GroupMembers[$groupId[$def.Name]]) }
        }

        $wanted = if ($def.MembersFromPhone) { @($table | Where-Object { $_.Phone }) } else { @($table | Where-Object { $_.Groups -contains $def.Name }) }
        $wantedKeys = @($wanted | ForEach-Object { $_.Upn.ToLowerInvariant() })
        $memberIds = @()
        foreach ($m in $members) {
            $memberId = [string](Get-MfaLabValue -InputObject $m -Path 'id')
            $memberIds += $memberId
            if ($taggedById.ContainsKey($memberId)) {
                if ($taggedById[$memberId] -notin $wantedKeys) {
                    Add-MfaLabPlanStep -Steps $steps -Phase GroupMembers -Action RemoveGroupMember -Text "Remove $($taggedById[$memberId]) from group $($def.Name)" -Data @{
                        Group = $def.Name; Upn = $taggedById[$memberId]
                    }
                }
            }
            else {
                $label = [string](Get-MfaLabValue -InputObject $m -Path 'userPrincipalName')
                if (-not $label) { $label = "$((Get-MfaLabValue -InputObject $m -Path '@odata.type') -replace '^#microsoft\.graph\.', '') $memberId" }
                if (-not $def.RemoveUntaggedMembers) {
                    $warnings.Add("Group $($def.Name) has a member that is not a lab user: $label. It is reported only and never removed.")
                }
                elseif ($memberId -eq [string]$State.AdminId) {
                    $stops.Add("The signed-in admin ($label) is a member of group $($def.Name), whose members can use SMS. The lab never changes the signed-in admin: remove the account from $($def.Name) yourself, then run again.")
                }
                else {
                    Add-MfaLabPlanStep -Steps $steps -Phase GroupMembers -Action RemoveUntaggedGroupMember -Text "Remove $label from group $($def.Name) (not a lab user; members of this group can use SMS)" -Data @{
                        Group = $def.Name; MemberId = $memberId; Label = $label
                    }
                }
            }
        }
        foreach ($row in $wanted) {
            $key = $row.Upn.ToLowerInvariant()
            $isMember = (-not $isNewUser[$key]) -and ([string]$tagged[$key]['id'] -in $memberIds)
            if (-not $isMember) {
                Add-MfaLabPlanStep -Steps $steps -Phase GroupMembers -Action AddGroupMember -DependsOnNew ($isNewUser[$key] -or $groupIsNew[$def.Name]) `
                    -Text "Add $($row.Upn) to group $($def.Name)" -Data @{ Group = $def.Name; Upn = $row.Upn }
            }
        }
    }

    # --- SMS in the authentication methods policy (both scenarios) ----------
    # One step, whatever differs; the step itself changes the targets first and
    # turns SMS on only once they read back right (see Invoke-MfaLabStep).
    $smsGroup = $Script:LabSms.Group
    $smsGroupId = if ($groupIsNew[$smsGroup]) { '' } else { $groupId[$smsGroup] }
    $smsDifferences = @(Get-MfaLabSmsDifference -Configuration $State.SmsConfiguration -GroupId $smsGroupId)
    if ($smsDifferences.Count -gt 0) {
        $knownGroups = @{}
        foreach ($name in @($groupId.Keys)) { $knownGroups[$groupId[$name]] = $name }
        $before = Format-MfaLabSmsState -Configuration $State.SmsConfiguration -GroupName $knownGroups
        $wantedSms = Get-MfaLabSmsTargetBody -GroupId 'lab-sms-group'
        $wantedSms.state = 'enabled'
        $after = Format-MfaLabSmsState -Configuration $wantedSms -GroupName @{ 'lab-sms-group' = $smsGroup }
        Add-MfaLabPlanStep -Steps $steps -Phase MethodsPolicy -Action SetSmsMethod -DependsOnNew $groupIsNew[$smsGroup] `
            -Text "Set SMS (authentication methods policy): $before -> $after" -Data @{
            Group = $smsGroup; Before = $before; After = $after; Differences = $smsDifferences
        }
    }

    # --- Named location (ConditionalAccess scenario) -----------------------
    $labLocations = @($State.NamedLocations | Where-Object { Test-MfaLabTaggedName -Name ([string]$_['displayName']) })
    $sameName = @(Get-MfaLabNamedObject -InputObject $labLocations -Name $Script:LabLocation.Name)
    $ipLocations = @($sameName | Where-Object { [string]$_['@odata.type'] -eq '#microsoft.graph.ipNamedLocation' })
    if ($sameName.Count -gt $ipLocations.Count) {
        $warnings.Add("A named location called $($Script:LabLocation.Name) is not an IP location. It is left alone.")
    }
    $locationIsNew = $ipLocations.Count -eq 0
    $locationId = if ($locationIsNew) { $null } else { [string]$ipLocations[0]['id'] }
    if ($isCa) {
        if ($locationIsNew) {
            Add-MfaLabPlanStep -Steps $steps -Phase Location -Action CreateNamedLocation -Text "Create IP named location $($Script:LabLocation.Name) ($($Script:LabLocation.Cidr), not trusted)" -Data @{ Name = $Script:LabLocation.Name }
        }
        else {
            if ($ipLocations.Count -gt 1) {
                $warnings.Add("$($ipLocations.Count) IP named locations are called $($Script:LabLocation.Name). The oldest ($locationId) is used; the others are left alone.")
            }
            $ranges = (@(Get-MfaLabList -InputObject $ipLocations[0] -Path 'ipRanges' | ForEach-Object { [string](Get-MfaLabValue -InputObject $_ -Path 'cidrAddress') }) | Sort-Object) -join ','
            $trusted = (Get-MfaLabValue -InputObject $ipLocations[0] -Path 'isTrusted') -eq $true
            if ($ranges -ne $Script:LabLocation.Cidr -or $trusted -ne $Script:LabLocation.IsTrusted) {
                Add-MfaLabPlanStep -Steps $steps -Phase Location -Action UpdateNamedLocation -Text "Set named location $($Script:LabLocation.Name) back to $($Script:LabLocation.Cidr), not trusted (now: $ranges, trusted $trusted)" -Data @{ Name = $Script:LabLocation.Name }
            }
        }
    }

    # --- Conditional Access policies ---------------------------------------
    $labPolicies = @($State.CaPolicies | Where-Object { Test-MfaLabTaggedName -Name ([string]$_['displayName']) })
    $otherOn = @($State.CaPolicies | Where-Object { -not (Test-MfaLabTaggedName -Name ([string]$_['displayName'])) -and [string]$_['state'] -eq 'enabled' })
    if ($isCa) {
        foreach ($def in $Script:LabCaPolicies) {
            $same = @(Get-MfaLabNamedObject -InputObject $labPolicies -Name $def.Name)
            $excludeKey = "$($def.ExcludeUserPrefix)@$Domain".ToLowerInvariant()
            $usesNewObject = $groupIsNew[$def.Group] -or $isNewUser[$excludeKey] -or ([bool]$def.ExcludeLocation -and $locationIsNew)
            $needCreate = $true
            if ($same.Count -gt 0) {
                # The oldest policy with the name is the lab's; it is kept only
                # when it matches the definition exactly.
                $differences = @('uses objects that are being created')
                if (-not $usesNewObject) {
                    $bodyParams = @{ Definition = $def; GroupId = $groupId[$def.Group]; ExcludeUserId = [string]$tagged[$excludeKey]['id'] }
                    if ($def.ExcludeLocation) { $bodyParams.LocationId = $locationId }
                    $differences = @(Compare-MfaLabCaPolicy -Actual $same[0] -Desired (Get-MfaLabCaPolicyBody @bodyParams))
                }
                if ($differences.Count -eq 0) {
                    $needCreate = $false
                }
                else {
                    Add-MfaLabPlanStep -Steps $steps -Phase PolicyDelete -Action DeleteCaPolicy -Text "Delete Conditional Access policy $($def.Name) to re-create it (differs: $($differences -join ', '))" -Data @{
                        Name = $def.Name; PolicyId = [string]$same[0]['id']
                    }
                }
                foreach ($duplicate in @($same | Select-Object -Skip 1)) {
                    Add-MfaLabPlanStep -Steps $steps -Phase PolicyDelete -Action DeleteCaPolicy -Text "Delete duplicate Conditional Access policy $($def.Name) ($($duplicate['id']))" -Data @{
                        Name = $def.Name; PolicyId = [string]$duplicate['id']
                    }
                }
            }
            if ($needCreate) {
                $dependsOnNew = $usesNewObject
                $text = "Create Conditional Access policy $($def.Name) (ON; group $($def.Group); all cloud apps; require MFA; excludes $($def.ExcludeUserPrefix)"
                if ($def.ExcludeLocation) { $text += "; excludes location $($def.ExcludeLocation)" }
                Add-MfaLabPlanStep -Steps $steps -Phase PolicyCreate -Action CreateCaPolicy -DependsOnNew $dependsOnNew -Text "$text)" -Data @{ Name = $def.Name }
            }
        }
        $definedNames = @($Script:LabCaPolicies | ForEach-Object { $_.Name })
        foreach ($policy in @($labPolicies | Sort-Object -Property { Get-MfaLabAgeKey -InputObject $_ })) {
            if ([string]$policy['displayName'] -cin $definedNames) { continue }
            Add-MfaLabPlanStep -Steps $steps -Phase PolicyDelete -Action DeleteCaPolicy -Text "Delete Conditional Access policy $($policy['displayName']) (a LAB- policy that is not part of the lab)" -Data @{
                Name = [string]$policy['displayName']; PolicyId = [string]$policy['id']
            }
        }
        foreach ($policy in $otherOn) {
            $warnings.Add("Conditional Access policy '$($policy['displayName'])' is not a lab policy and is ON. It is left alone, but it can change the verdicts the README expects.")
        }
    }
    else {
        foreach ($policy in @($labPolicies | Sort-Object -Property { Get-MfaLabAgeKey -InputObject $_ })) {
            Add-MfaLabPlanStep -Steps $steps -Phase PolicyDelete -Action DeleteCaPolicy -Text "Delete Conditional Access policy $($policy['displayName']) (SecurityDefaults scenario)" -Data @{
                Name = [string]$policy['displayName']; PolicyId = [string]$policy['id']
            }
        }
        foreach ($policy in $otherOn) {
            $warnings.Add("Conditional Access policy '$($policy['displayName'])' is not a lab policy and is ON. Microsoft Learn: organizations that use Conditional Access policies must disable Security Defaults, so turning Security Defaults on may fail while it is on. It is left alone.")
        }
        if (-not $State.SecurityDefaultsEnabled) {
            Add-MfaLabPlanStep -Steps $steps -Phase SecurityDefaultsOn -Action SetSecurityDefaults -Data @{ Enabled = $true } `
                -Text 'Turn Security Defaults ON (tenant-wide)'
        }
    }

    # --- Put the steps in the order they must run ------------------------------
    $ordered = foreach ($phase in $Script:PlanPhases) { $steps | Where-Object { $_.Phase -eq $phase } }
    return [pscustomobject]@{
        Steps    = @($ordered)
        Warnings = $warnings.ToArray()
        Stops    = $stops.ToArray()
    }
}


# =============================================================================
# DATA COLLECTION (Graph reads)
# =============================================================================

# The signed-in tenant: ID, name and verified domains (with isInitial).
function Get-MfaLabOrganization {
    [CmdletBinding()]
    param()

    return @(Invoke-MfaLabGraphRequest -Method GET -Uri 'v1.0/organization?$select=id,displayName,verifiedDomains') | Select-Object -First 1
}

# The signed-in admin: ID and UPN.
function Get-MfaLabSignedInUser {
    [CmdletBinding()]
    param()

    return Invoke-MfaLabGraphRequest -Method GET -Uri 'v1.0/me?$select=id,userPrincipalName'
}

# Template IDs of the signed-in admin's ACTIVE directory roles.
function Get-MfaLabSignedInRoleId {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $roles = @(Invoke-MfaLabGraphRequest -Method GET -Uri 'v1.0/me/memberOf/microsoft.graph.directoryRole?$select=id,displayName,roleTemplateId')
    return $roles | ForEach-Object { [string]$_['roleTemplateId'] } | Where-Object { $_ }
}

# The FIRST page of users (up to 999). HasMore = Graph has more pages, which a
# lab never does: the run then stops without reading the rest.
function Get-MfaLabUserList {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $page = Invoke-MfaLabGraphRequest -Method GET -Uri 'v1.0/users?$select=id,userPrincipalName,displayName,accountEnabled,companyName&$top=999' -FirstPageOnly
    return [pscustomobject]@{
        Users   = @(Get-MfaLabList -InputObject $page -Path 'value')
        HasMore = [bool](Get-MfaLabValue -InputObject $page -Path '@odata.nextLink')
    }
}

# The SMS entry of the tenant's authentication methods policy (state,
# includeTargets, excludeTargets, ...). Read with the policy itself, which
# expands its method configurations on GET. Throws when there is no SMS entry.
function Get-MfaLabSmsConfiguration {
    [CmdletBinding()]
    param()

    $policy = Invoke-MfaLabGraphRequest -Method GET -Uri $Script:LabSms.PolicyUri
    $sms = @(Get-MfaLabList -InputObject $policy -Path 'authenticationMethodConfigurations' |
            Where-Object { [string](Get-MfaLabValue -InputObject $_ -Path '@odata.type') -eq $Script:LabSms.ODataType }) | Select-Object -First 1
    if ($null -eq $sms) {
        throw "Graph returned no SMS entry ($($Script:LabSms.ODataType)) in the authentication methods policy."
    }
    return $sms
}

# Reads what the planner needs. Only tagged users are read in detail.
#   -User    : every user (from Get-MfaLabUserList)
#   -AdminId : the signed-in admin's ID
#   -Table   : the lab table (Get-MfaLabUserTable)
function Get-MfaLabTenantState {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$User,
        [Parameter(Mandatory)][string]$AdminId,
        [Parameter(Mandatory)][object[]]$Table
    )

    $securityDefaults = Invoke-MfaLabGraphRequest -Method GET -Uri 'v1.0/policies/identitySecurityDefaultsEnforcementPolicy'
    $state = [pscustomobject]@{
        AdminId                 = $AdminId
        SecurityDefaultsEnabled = (Get-MfaLabValue -InputObject $securityDefaults -Path 'isEnabled') -eq $true
        Users                   = @($User)
        PerUserState            = @{}
        Methods                 = @{}
        RoleAssignments         = @{}
        Groups                  = @()
        GroupMembers            = @{}
        NamedLocations          = @()
        CaPolicies              = @()
        SmsConfiguration        = $null
    }

    # Tagged users that are in the table: per-user MFA, methods, role assignments.
    $tagged = @{}
    foreach ($u in @(Get-MfaLabTaggedUser -User $User -AdminId $AdminId)) { $tagged[([string]$u['userPrincipalName']).ToLowerInvariant()] = $u }
    foreach ($row in $Table) {
        $key = $row.Upn.ToLowerInvariant()
        if (-not $tagged.ContainsKey($key)) { continue }
        $id = [string]$tagged[$key]['id']
        Write-MfaLabLog -Level Detail -Message "Reading $($row.Upn)"

        $requirements = Invoke-MfaLabGraphRequest -Method GET -Uri "beta/users/$id/authentication/requirements"
        $state.PerUserState[$id] = ([string](Get-MfaLabValue -InputObject $requirements -Path 'perUserMfaState')).ToLowerInvariant()

        if ($row.ManageMethods) {
            $state.Methods[$id] = @(Invoke-MfaLabGraphRequest -Method GET -Uri "v1.0/users/$id/authentication/methods")
        }

        $filter = [uri]::EscapeDataString("principalId eq '$id'")
        $state.RoleAssignments[$id] = @(Invoke-MfaLabGraphRequest -Method GET -Uri "v1.0/roleManagement/directory/roleAssignments?`$filter=$filter&`$select=id,principalId,roleDefinitionId,directoryScopeId")
    }

    # LAB- groups, and the members of the lab's own groups.
    $state.Groups = @(Invoke-MfaLabGraphRequest -Method GET -Uri 'v1.0/groups?$select=id,displayName,createdDateTime&$top=999' |
            Where-Object { Test-MfaLabTaggedName -Name ([string]$_['displayName']) })
    $groupNames = @($Script:LabGroups | ForEach-Object { $_.Name })
    foreach ($group in @($state.Groups | Where-Object { [string]$_['displayName'] -cin $groupNames })) {
        $state.GroupMembers[[string]$group['id']] = @(Invoke-MfaLabGraphRequest -Method GET -Uri "v1.0/groups/$($group['id'])/members")
    }

    # LAB- named locations, and ALL Conditional Access policies (the planner only
    # changes LAB- ones; the others are needed for warnings).
    $state.NamedLocations = @(Invoke-MfaLabGraphRequest -Method GET -Uri 'v1.0/identity/conditionalAccess/namedLocations' |
            Where-Object { Test-MfaLabTaggedName -Name ([string]$_['displayName']) })
    $state.CaPolicies = @(Invoke-MfaLabGraphRequest -Method GET -Uri 'v1.0/identity/conditionalAccess/policies')

    # SMS in the authentication methods policy (the only method the lab sets).
    $state.SmsConfiguration = Get-MfaLabSmsConfiguration

    return $state
}


# =============================================================================
# CHANGES (the only code that writes to the tenant)
# =============================================================================

# Looks up the ID of a lab object by its UPN or name in the run's ID map, which
# holds ONLY tagged objects and objects created in this run. Throws when the
# object is not there, so a write can never reach an untagged object.
function Get-MfaLabMappedId {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][hashtable]$Map,
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][string]$Kind
    )

    $lookup = if ($Kind -eq 'user') { $Key.ToLowerInvariant() } else { $Key }
    if (-not $Map.ContainsKey($lookup) -or -not $Map[$lookup]) {
        throw "Lab $Kind '$Key' was not found among the lab's objects. Nothing was sent for this step."
    }
    return [string]$Map[$lookup]
}

# Reads SMS back after a change until it is as the lab wants it: at most
# $Script:LabSms.ReadBackAttempts reads, ReadBackWaitSeconds apart. -Check:
#   Targets  includeTargets and excludeTargets only (after the first change)
#   All      state too (after SMS is turned on)
# Throws when it still differs, so the caller stops there.
function Wait-MfaLabSmsConfiguration {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$GroupId,
        [Parameter(Mandatory)][ValidateSet('Targets', 'All')][string]$Check,
        [hashtable]$GroupName = @{}
    )

    $configuration = $null
    $differences = @()
    for ($attempt = 1; $attempt -le $Script:LabSms.ReadBackAttempts; $attempt++) {
        $configuration = Get-MfaLabSmsConfiguration
        $differences = @(Get-MfaLabSmsDifference -Configuration $configuration -GroupId $GroupId |
                Where-Object { $Check -eq 'All' -or $_ -ne 'state' })
        if ($differences.Count -eq 0) { return }
        if ($attempt -lt $Script:LabSms.ReadBackAttempts) {
            Write-MfaLabLog -Level Detail -Message "SMS read back ($attempt of $($Script:LabSms.ReadBackAttempts)) still differs in $($differences -join ', '). Reading again in $($Script:LabSms.ReadBackWaitSeconds) s."
            Start-Sleep -Seconds $Script:LabSms.ReadBackWaitSeconds
        }
    }
    throw "SMS read back after the change is not as the lab wants it ($($differences -join ', ') differ). Graph shows: $(Format-MfaLabSmsState -Configuration $configuration -GroupName $GroupName)."
}

# Carries out ONE planned step. -Ids holds the run's ID map:
#   Users (UPN lower case -> ID), Groups (name -> ID), Locations (name -> ID),
#   Policies (IDs of LAB- policies the planner may delete), AdminId (the
#   signed-in admin), SmsGroupMembers (IDs of the LAB-SMS-Methods members read
#   in this run).
# Objects created here are added to the map for the steps after them.
function Invoke-MfaLabStep {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Step,
        [Parameter(Mandatory)][hashtable]$Ids,
        [Parameter(Mandatory)][string]$Domain
    )

    $d = $Step.Data
    switch ($Step.Action) {
        'SetSecurityDefaults' {
            $null = Invoke-MfaLabGraphRequest -Method PATCH -Uri 'v1.0/policies/identitySecurityDefaultsEnforcementPolicy' -Body @{ isEnabled = [bool]$d.Enabled }
        }
        'CreateUser' {
            $secret = Get-MfaLabRandomPassword
            $body = @{
                accountEnabled    = [bool]$d.AccountEnabled
                displayName       = $d.DisplayName
                mailNickname      = $d.MailNickname
                userPrincipalName = $d.Upn
                companyName       = $Script:LabTag
                passwordProfile   = @{ forceChangePasswordNextSignIn = $false; password = $secret }
            }
            $created = Invoke-MfaLabGraphRequest -Method POST -Uri 'v1.0/users' -Body $body
            $id = [string](Get-MfaLabValue -InputObject $created -Path 'id')
            if (-not $id) { throw "Graph created $($d.Upn) but returned no ID." }
            $Ids.Users[$d.Upn.ToLowerInvariant()] = $id
            Export-MfaLabCredentialFile -Entry ([pscustomobject]@{ UserPrincipalName = $d.Upn; Password = $secret; SetOnUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') })
        }
        'SetAccountEnabled' {
            $id = Get-MfaLabMappedId -Map $Ids.Users -Key $d.Upn -Kind user
            $null = Invoke-MfaLabGraphRequest -Method PATCH -Uri "v1.0/users/$id" -Body @{ accountEnabled = [bool]$d.Enabled }
        }
        'SetPerUserState' {
            $id = Get-MfaLabMappedId -Map $Ids.Users -Key $d.Upn -Kind user
            $null = Invoke-MfaLabGraphRequest -Method PATCH -Uri "beta/users/$id/authentication/requirements" -Body @{ perUserMfaState = $d.State }
        }
        'DeleteMethod' {
            $id = Get-MfaLabMappedId -Map $Ids.Users -Key $d.Upn -Kind user
            $null = Invoke-MfaLabGraphRequest -Method DELETE -Uri "v1.0/users/$id/authentication/$($d.Collection)/$($d.MethodId)"
        }
        'AddPhone' {
            $id = Get-MfaLabMappedId -Map $Ids.Users -Key $d.Upn -Kind user
            $null = Invoke-MfaLabGraphRequest -Method POST -Uri "v1.0/users/$id/authentication/phoneMethods" -Body @{ phoneNumber = $d.PhoneNumber; phoneType = $d.PhoneType }
        }
        'AddRoleAssignment' {
            $id = Get-MfaLabMappedId -Map $Ids.Users -Key $d.Upn -Kind user
            $body = @{
                '@odata.type'    = '#microsoft.graph.unifiedRoleAssignment'
                principalId      = $id
                roleDefinitionId = $d.RoleTemplateId
                directoryScopeId = '/'
            }
            $null = Invoke-MfaLabGraphRequest -Method POST -Uri 'v1.0/roleManagement/directory/roleAssignments' -Body $body
        }
        'RemoveRoleAssignment' {
            $null = Get-MfaLabMappedId -Map $Ids.Users -Key $d.Upn -Kind user   # the holder must be a lab user
            $null = Invoke-MfaLabGraphRequest -Method DELETE -Uri "v1.0/roleManagement/directory/roleAssignments/$($d.AssignmentId)"
        }
        'CreateGroup' {
            if (-not (Test-MfaLabTaggedName -Name $d.Name)) { throw "Refusing to create group '$($d.Name)': lab group names start with $($Script:LabPrefix)." }
            $body = @{
                displayName     = $d.Name
                description     = $d.Description
                mailEnabled     = $false
                mailNickname    = $d.Name
                securityEnabled = $true
            }
            $created = Invoke-MfaLabGraphRequest -Method POST -Uri 'v1.0/groups' -Body $body
            $Ids.Groups[$d.Name] = [string](Get-MfaLabValue -InputObject $created -Path 'id')
        }
        'AddGroupMember' {
            $groupId = Get-MfaLabMappedId -Map $Ids.Groups -Key $d.Group -Kind group
            $userId = Get-MfaLabMappedId -Map $Ids.Users -Key $d.Upn -Kind user
            $null = Invoke-MfaLabGraphRequest -Method POST -Uri "v1.0/groups/$groupId/members/`$ref" -Body @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$userId" }
        }
        'RemoveGroupMember' {
            $groupId = Get-MfaLabMappedId -Map $Ids.Groups -Key $d.Group -Kind group
            $userId = Get-MfaLabMappedId -Map $Ids.Users -Key $d.Upn -Kind user
            $null = Invoke-MfaLabGraphRequest -Method DELETE -Uri "v1.0/groups/$groupId/members/$userId/`$ref"
        }
        'RemoveUntaggedGroupMember' {
            # The one write that reaches an object that is not a lab object: an
            # untagged member of LAB-SMS-Methods (members can use SMS). Only that
            # group, only a member read in this run, never the signed-in admin.
            # DELETE .../members/{id}/$ref removes the membership only.
            if ($d.Group -cne $Script:LabSms.Group) {
                throw "Refusing to remove '$($d.Label)' from group '$($d.Group)': non-lab members are removed only from $($Script:LabSms.Group)."
            }
            if (-not $Ids['AdminId'] -or -not $d.MemberId -or $d.MemberId -eq [string]$Ids['AdminId']) {
                throw "Refusing to remove '$($d.Label)' from group $($d.Group): the lab never changes the signed-in admin."
            }
            if ($d.MemberId -notin @($Ids['SmsGroupMembers'])) {
                throw "Refusing to remove '$($d.Label)' from group $($d.Group): it was not read as a member of the group in this run."
            }
            $groupId = Get-MfaLabMappedId -Map $Ids.Groups -Key $d.Group -Kind group
            $null = Invoke-MfaLabGraphRequest -Method DELETE -Uri "v1.0/groups/$groupId/members/$($d.MemberId)/`$ref"
        }
        'SetSmsMethod' {
            # SMS in the authentication methods policy, in two guarded changes:
            #   1. the targets (LAB-SMS-Methods only, SMS sign-in off, no
            #      exclusions) while the state stays as it is, then read back: a
            #      mismatch stops the run HERE, before SMS is turned on;
            #   2. state enabled, then read back.
            # Each body holds only what it changes (Graph keeps the rest, e.g.
            # telecomProviderSettings). No other method configuration is touched.
            if ($d.Group -cne $Script:LabSms.Group) {
                throw "Refusing to set SMS for group '$($d.Group)': the lab turns SMS on for $($Script:LabSms.Group) only."
            }
            $smsGroupId = Get-MfaLabMappedId -Map $Ids.Groups -Key $d.Group -Kind group
            $names = @{ $smsGroupId = $d.Group }
            $differences = @(Get-MfaLabSmsDifference -Configuration (Get-MfaLabSmsConfiguration) -GroupId $smsGroupId)
            if ($differences -contains 'includeTargets' -or $differences -contains 'excludeTargets') {
                # TODO-VERIFY: "Update smsAuthenticationMethodConfiguration" (v1.0
                # and beta, checked 2026-12-16) lists only excludeTargets, state and
                # telecomProviderSettings as properties to update. It does not list
                # includeTargets; the FIDO2, Microsoft Authenticator and Temporary
                # Access Pass update pages do. The read-back below proves whether
                # Graph applied it; if not, the run stops before SMS is turned on
                # and shows the admin center steps instead.
                $null = Invoke-MfaLabGraphRequest -Method PATCH -Uri $Script:LabSms.Uri -Body (Get-MfaLabSmsTargetBody -GroupId $smsGroupId)
                Wait-MfaLabSmsConfiguration -GroupId $smsGroupId -Check Targets -GroupName $names
                Write-MfaLabLog -Level Detail -Message "SMS targets read back: $($d.Group) only, SMS sign-in off, no exclusions."
            }
            if ($differences -contains 'state') {
                $null = Invoke-MfaLabGraphRequest -Method PATCH -Uri $Script:LabSms.Uri -Body @{ '@odata.type' = $Script:LabSms.ODataType; state = 'enabled' }
            }
            Wait-MfaLabSmsConfiguration -GroupId $smsGroupId -Check All -GroupName $names
        }
        'CreateNamedLocation' {
            $created = Invoke-MfaLabGraphRequest -Method POST -Uri 'v1.0/identity/conditionalAccess/namedLocations' -Body (Get-MfaLabNamedLocationBody)
            $Ids.Locations[$d.Name] = [string](Get-MfaLabValue -InputObject $created -Path 'id')
        }
        'UpdateNamedLocation' {
            $locationId = Get-MfaLabMappedId -Map $Ids.Locations -Key $d.Name -Kind 'named location'
            $null = Invoke-MfaLabGraphRequest -Method PATCH -Uri "v1.0/identity/conditionalAccess/namedLocations/$locationId" -Body (Get-MfaLabNamedLocationBody)
        }
        'CreateCaPolicy' {
            $def = $Script:LabCaPolicies | Where-Object { $_.Name -ceq $d.Name } | Select-Object -First 1
            if ($null -eq $def) { throw "Unknown lab policy '$($d.Name)'." }
            $bodyParams = @{
                Definition    = $def
                GroupId       = Get-MfaLabMappedId -Map $Ids.Groups -Key $def.Group -Kind group
                ExcludeUserId = Get-MfaLabMappedId -Map $Ids.Users -Key "$($def.ExcludeUserPrefix)@$Domain" -Kind user
            }
            if ($def.ExcludeLocation) { $bodyParams.LocationId = Get-MfaLabMappedId -Map $Ids.Locations -Key $def.ExcludeLocation -Kind 'named location' }
            $null = Invoke-MfaLabGraphRequest -Method POST -Uri 'v1.0/identity/conditionalAccess/policies' -Body (Get-MfaLabCaPolicyBody @bodyParams)
        }
        'DeleteCaPolicy' {
            if (-not (Test-MfaLabTaggedName -Name $d.Name) -or $d.PolicyId -notin $Ids.Policies) {
                throw "Refusing to delete policy '$($d.Name)' ($($d.PolicyId)): it is not a LAB- policy read in this run."
            }
            $null = Invoke-MfaLabGraphRequest -Method DELETE -Uri "v1.0/identity/conditionalAccess/policies/$($d.PolicyId)"
        }
        default { throw "Unknown step action '$($Step.Action)'." }
    }
}

# Invoke-MfaLabStep, retried when Graph has not caught up with an object created
# earlier in this run (HTTP 404 or 400 on a step with DependsOnNew).
function Invoke-MfaLabStepWithRetry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Step,
        [Parameter(Mandatory)][hashtable]$Ids,
        [Parameter(Mandatory)][string]$Domain
    )

    $attempt = 0
    while ($true) {
        try {
            Invoke-MfaLabStep -Step $Step -Ids $Ids -Domain $Domain
            return
        }
        catch {
            $status = Get-MfaLabGraphStatusCode -ErrorRecord $_
            if ($Step.DependsOnNew -and $status -in 400, 404 -and $attempt -lt $Script:ReplicationRetries) {
                $attempt++
                Write-MfaLabLog -Level Warning -Message "Graph has not caught up with an object created in this run (HTTP $status). Waiting $($Script:ReplicationWaitSeconds) s, then retry $attempt of $($Script:ReplicationRetries)."
                Start-Sleep -Seconds $Script:ReplicationWaitSeconds
                continue
            }
            throw
        }
    }
}


# =============================================================================
# LOCAL FILES AND PLAN DISPLAY
# =============================================================================

# Writes exclusions.lab.csv (UserPrincipalName,Reason) for the tool's
# -ExclusionListPath. Rewritten on every run that passes the safety checks.
function Export-MfaLabExclusionFile {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][object[]]$Table)

    $path = Join-Path -Path $Script:Run.OutputPath -ChildPath 'exclusions.lab.csv'
    Get-MfaLabExclusionRow -Table $Table | Export-Csv -LiteralPath $path -Encoding utf8 -WhatIf:$false
    return $path
}

# Adds or replaces one row of LabCredentials.csv (UserPrincipalName, Password,
# SetOnUtc). Written right after each user is created, so a later failure never
# loses a password. The file is plain text: delete it when the project ends.
function Export-MfaLabCredentialFile {
    [CmdletBinding()]
    param([Parameter(Mandatory)][pscustomobject]$Entry)

    $path = $Script:Run.CredentialPath
    $rows = @()
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $rows = @(Import-Csv -LiteralPath $path | Where-Object { $_.UserPrincipalName -ne $Entry.UserPrincipalName })
    }
    $rows += $Entry
    $rows | Sort-Object -Property UserPrincipalName | Select-Object -Property UserPrincipalName, Password, SetOnUtc |
        Export-Csv -LiteralPath $path -Encoding utf8 -WhatIf:$false
}

# Shows the planned steps, numbered and grouped, and any warnings.
function Show-MfaLabPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Plan,
        [Parameter(Mandatory)][string]$Domain,
        [Parameter(Mandatory)][string]$Scenario
    )

    $titles = @{
        SecurityDefaultsOff = 'Security Defaults'; PolicyDelete = 'Conditional Access policies (delete)'
        Users = 'Users'; PerUserMfa = 'Per-user MFA'; Methods = 'Authentication methods'; Roles = 'Directory roles'
        Groups = 'Groups'; GroupMembers = 'Group members'; MethodsPolicy = 'Authentication methods policy (tenant-wide)'
        Location = 'Named location'; PolicyCreate = 'Conditional Access policies (create)'; SecurityDefaultsOn = 'Security Defaults'
    }
    Write-Host ''
    Write-Host "PLANNED CHANGES in $Domain - scenario $Scenario - $($Plan.Steps.Count) change(s)" -ForegroundColor Cyan
    $number = 0
    $lastPhase = ''
    foreach ($step in $Plan.Steps) {
        $number++
        if ($step.Phase -ne $lastPhase) {
            Write-Host "  $($titles[$step.Phase])" -ForegroundColor Cyan
            $lastPhase = $step.Phase
        }
        Write-Host ('    {0,3}. {1}' -f $number, $step.Text)
    }
    Write-Host ''
}

# What to do when the SMS change fails (Graph refused it, or it did not read
# back as planned): the same change in the Microsoft Entra admin center. Steps
# worded as on Microsoft Learn, "Authentication methods in Microsoft Entra ID - SMS"
# (checked 2026-12-16).
function Write-MfaLabSmsFallback {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Domain)

    $group = $Script:LabSms.Group
    Write-MfaLabLog -Level Error -Message "SMS was not set as planned. Make this one change in the Microsoft Entra admin center instead, signed in to $Domain as at least an Authentication Policy Administrator:"
    foreach ($line in @(
            '  1. Browse to Entra ID > Authentication methods > Policies.'
            '  2. From the list of available authentication methods, select SMS.'
            '  3. Select Enable.'
            "  4. Under Target, choose Select users and add ONLY the group $group. Remove any other target (All users included)."
            "  5. Don't select Enable first factor sign-in."
            '  6. Select Save.'
            "  7. Check that Enable and Target shows only $group."
            '  8. Run Reset-MfaLab.ps1 -WhatIf: it should no longer list an SMS change. If it still does, that line shows what differs (for example an exclusion; the lab wants none).'
        )) {
        Write-MfaLabLog -Message $line
    }
}


# =============================================================================
# MAIN FLOW
# =============================================================================

# The steps of one run. Returns the exit code. Errors thrown here are caught by
# Invoke-MfaLabRun.
function Invoke-MfaLabCore {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)][string]$Action,
        [Parameter(Mandatory)][string]$LabTenantDomain,
        [Parameter(Mandatory)][string]$Scenario,
        [switch]$UseDeviceCode
    )

    # --- 1. Sign in ----------------------------------------------------------
    Write-MfaLabLog -Level Step -Message "Signing in to $LabTenantDomain"
    Write-MfaLabLog -Message "Requested Graph scopes: $($Script:Scopes -join ', ')"
    $Script:Run.ConnectAttempted = $true
    Connect-MfaLabGraph -TenantId $LabTenantDomain -UseDeviceCode:$UseDeviceCode

    $mgContext = Get-MgContext
    if ($null -eq $mgContext) { throw 'Sign-in did not complete. Nothing was changed.' }
    Write-MfaLabLog -Message "Signed in as: $($mgContext.Account)"
    $missingScopes = @(Test-MfaLabGrantedScope -GrantedScopes @($mgContext.Scopes))
    if ($missingScopes.Count -gt 0) {
        Write-MfaLabLog -Level Error -Message "The sign-in was not granted these Graph permissions: $($missingScopes -join ', '). Sign in as the trial's Global Administrator and accept the consent screen for 'Microsoft Graph Command Line Tools'. Nothing was changed."
        return 1
    }

    # --- 2. Is this the lab tenant? (initial domain + tenant ID) -------------
    Write-MfaLabLog -Level Step -Message 'Safety checks'
    $organization = Get-MfaLabOrganization
    $problems = @(Test-MfaLabTenant -LabTenantDomain $LabTenantDomain -ContextTenantId ([string]$mgContext.TenantId) -Organization $organization)
    if ($problems.Count -gt 0) {
        foreach ($problem in $problems) { Write-MfaLabLog -Level Error -Message $problem }
        Write-MfaLabLog -Level Error -Message 'Stopped: this is not the lab tenant named by -LabTenantDomain. Nothing was changed.'
        return 1
    }
    $domain = Get-MfaLabInitialDomain -Organization $organization
    Write-MfaLabLog -Level Success -Message "Tenant verified: $($organization['displayName']) (initial domain $domain, tenant ID $($organization['id']))"

    # --- 3. Small enough to be a lab? ---------------------------------------
    $userList = Get-MfaLabUserList
    $problems = @(Test-MfaLabUserCount -Count $userList.Users.Count -HasMore $userList.HasMore)
    if ($problems.Count -gt 0) {
        foreach ($problem in $problems) { Write-MfaLabLog -Level Error -Message $problem }
        Write-MfaLabLog -Level Error -Message 'Stopped: the lab harness only runs in a lab tenant. Nothing was changed.'
        return 1
    }
    Write-MfaLabLog -Level Success -Message "User count OK: $($userList.Users.Count) user(s) (limit $($Script:MaxTenantUsers))."

    # --- 4. Signed in as a Global Administrator? ------------------------------
    $me = Get-MfaLabSignedInUser
    $adminId = [string](Get-MfaLabValue -InputObject $me -Path 'id')
    if (-not $adminId) { throw 'Could not read the signed-in admin. Nothing was changed.' }
    $problems = @(Test-MfaLabAdminRole -RoleTemplateId @(Get-MfaLabSignedInRoleId))
    if ($problems.Count -gt 0) {
        foreach ($problem in $problems) { Write-MfaLabLog -Level Error -Message $problem }
        Write-MfaLabLog -Level Error -Message 'Stopped. Nothing was changed.'
        return 1
    }
    Write-MfaLabLog -Level Success -Message "Role check passed: $($me['userPrincipalName']) is a Global Administrator. This account is never changed by the lab."

    # --- 5. No lab UPN may belong to the admin or an untagged user ---------
    $table = @(Get-MfaLabUserTable -Domain $domain)
    $problems = @(Test-MfaLabUpnConflict -User $userList.Users -Table $table -AdminId $adminId)
    if ($problems.Count -gt 0) {
        foreach ($problem in $problems) { Write-MfaLabLog -Level Error -Message $problem }
        Write-MfaLabLog -Level Error -Message 'Stopped: rename or delete those accounts yourself, then run again. Nothing was changed.'
        return 1
    }
    Write-MfaLabLog -Level Success -Message 'No lab UPN belongs to the signed-in admin or to an untagged user.'

    $exclusionPath = Export-MfaLabExclusionFile -Table $table
    Write-MfaLabLog -Message "Exclusion list for the tool written: $exclusionPath"

    # --- 6. Read the lab and plan the changes --------------------------------
    Write-MfaLabLog -Level Step -Message 'Reading the lab objects'
    $state = Get-MfaLabTenantState -User $userList.Users -AdminId $adminId -Table $table
    if ($Action -eq 'Initialize') {
        $problems = @(Test-MfaLabEmptyLab -State $state)
        if ($problems.Count -gt 0) {
            foreach ($problem in $problems) { Write-MfaLabLog -Level Error -Message $problem }
            Write-MfaLabLog -Level Error -Message 'Stopped. Nothing was changed.'
            return 1
        }
    }
    $plan = Get-MfaLabPlan -State $state -Scenario $Scenario -Domain $domain
    foreach ($warning in $plan.Warnings) { Write-MfaLabLog -Level Warning -Message $warning }
    if ($plan.Stops.Count -gt 0) {
        foreach ($problem in $plan.Stops) { Write-MfaLabLog -Level Error -Message $problem }
        Write-MfaLabLog -Level Error -Message 'Stopped. Nothing was changed.'
        return 1
    }

    if ($plan.Steps.Count -eq 0) {
        Write-MfaLabLog -Level Success -Message "Nothing to change: the lab already matches the lab table and the $Scenario scenario."
        return 0
    }

    Show-MfaLabPlan -Plan $plan -Domain $domain -Scenario $Scenario
    $number = 0
    foreach ($step in $plan.Steps) { $number++; Write-MfaLabLog -Level Detail -Message ('Planned {0}. {1}' -f $number, $step.Text) }
    Write-MfaLabLog -Message "$($plan.Steps.Count) change(s) planned for scenario $Scenario."

    # Tenant-wide changes get a loud warning: Security Defaults and SMS.
    $bannerLines = [System.Collections.Generic.List[string]]::new()
    $sdStep = @($plan.Steps | Where-Object { $_.Action -eq 'SetSecurityDefaults' }) | Select-Object -First 1
    if ($null -ne $sdStep) {
        if ($sdStep.Data.Enabled) {
            $bannerLines.AddRange([string[]]@(
                    "THIS RUN TURNS SECURITY DEFAULTS ON FOR THE WHOLE TENANT $domain."
                    'Every user, your admin account included, must then register for MFA'
                    '(Microsoft Authenticator), and admins must use MFA at every sign-in.'
                    'The lab''s Conditional Access policies are deleted first.'
                ))
        }
        else {
            $bannerLines.AddRange([string[]]@(
                    "THIS RUN TURNS SECURITY DEFAULTS OFF FOR THE WHOLE TENANT $domain."
                    'Security Defaults then no longer requires MFA for ANY account, your admin'
                    'account included. Only the lab''s two Conditional Access policies (for'
                    'their lab group members) will require MFA. Lab tenant only.'
                ))
        }
    }
    $smsStep = @($plan.Steps | Where-Object { $_.Action -eq 'SetSmsMethod' }) | Select-Object -First 1
    if ($null -ne $smsStep) {
        if ($bannerLines.Count -gt 0) { $bannerLines.Add('') }
        $bannerLines.AddRange([string[]]@(
                "THIS RUN CHANGES SMS FOR THE WHOLE TENANT $domain"
                '(Authentication methods policy > SMS):'
                "  Before: $($smsStep.Data.Before)"
                "  After:  $($smsStep.Data.After)"
                "Only members of $($Script:LabSms.Group) (the lab users with a phone) can"
                'then use SMS, as an MFA method only (not to sign in without a password).'
                'No other authentication method is changed.'
            ))
    }
    if ($bannerLines.Count -gt 0) { Show-MfaLabBanner -Line $bannerLines.ToArray() }

    # --- 7. Dry run, or the typed confirmation ------------------------------
    if ($WhatIfPreference) {
        Write-MfaLabLog -Level Success -Message "What if: $($plan.Steps.Count) change(s) would be made. Nothing was changed."
        return 0
    }
    if (-not (Confirm-MfaLabTypedDomain -Domain $domain -ChangeCount $plan.Steps.Count)) {
        Write-MfaLabLog -Level Error -Message "Cancelled: the confirmation did not match $domain. Nothing was changed."
        return 1
    }
    Write-MfaLabLog -Level Success -Message "Typed confirmation matched $domain."

    # --- 8. Apply, in order; stop at the first failure ---------------------
    $ids = @{ Users = @{}; Groups = @{}; Locations = @{}; Policies = @(); AdminId = $adminId; SmsGroupMembers = @() }
    foreach ($u in @(Get-MfaLabTaggedUser -User $state.Users -AdminId $adminId)) { $ids.Users[([string]$u['userPrincipalName']).ToLowerInvariant()] = [string]$u['id'] }
    foreach ($def in $Script:LabGroups) {
        $same = @(Get-MfaLabNamedObject -InputObject @($state.Groups) -Name $def.Name)
        if ($same.Count -gt 0) { $ids.Groups[$def.Name] = [string]$same[0]['id'] }
    }
    if ($ids.Groups.ContainsKey($Script:LabSms.Group) -and $state.GroupMembers.ContainsKey($ids.Groups[$Script:LabSms.Group])) {
        $ids.SmsGroupMembers = @($state.GroupMembers[$ids.Groups[$Script:LabSms.Group]] | ForEach-Object { [string](Get-MfaLabValue -InputObject $_ -Path 'id') })
    }
    $location = @(Get-MfaLabNamedObject -InputObject @($state.NamedLocations) -Name $Script:LabLocation.Name |
            Where-Object { [string]$_['@odata.type'] -eq '#microsoft.graph.ipNamedLocation' }) | Select-Object -First 1
    if ($null -ne $location) { $ids.Locations[$Script:LabLocation.Name] = [string]$location['id'] }
    $ids.Policies = @($state.CaPolicies | Where-Object { Test-MfaLabTaggedName -Name ([string]$_['displayName']) } | ForEach-Object { [string]$_['id'] })

    Write-MfaLabLog -Level Step -Message "Applying $($plan.Steps.Count) change(s)"
    $Script:Run.ChangesAttempted = $true
    $number = 0
    foreach ($step in $plan.Steps) {
        $number++
        try {
            Invoke-MfaLabStepWithRetry -Step $step -Ids $ids -Domain $domain
            Write-MfaLabLog -Level Success -Message ('[{0}/{1}] {2}' -f $number, $plan.Steps.Count, $step.Text)
        }
        catch {
            Write-MfaLabLog -Level Error -Message ('[{0}/{1}] FAILED: {2}: {3}' -f $number, $plan.Steps.Count, $step.Text, $_.Exception.Message)
            if ($step.Action -eq 'SetSmsMethod') { Write-MfaLabSmsFallback -Domain $domain }
            Write-MfaLabLog -Level Error -Message "Stopped at change $number of $($plan.Steps.Count): changes 1 to $($number - 1) were made, nothing after this one was tried. Fix the cause, then run Reset-MfaLab.ps1 (safe to run again)."
            return 2
        }
    }
    Write-MfaLabLog -Level Success -Message "Done: $($plan.Steps.Count) change(s) made. To check, run Reset-MfaLab.ps1 -WhatIf in a few minutes: it should say 'Nothing to change'."
    return 0
}

<#
.SYNOPSIS
    Runs Initialize or Reset of the lab from start to end and returns the exit code.

.DESCRIPTION
    Called by Initialize-MfaLab.ps1 (-Action Initialize) and Reset-MfaLab.ps1
    (-Action Reset), which pass their parameters through. See those scripts' help
    and the README section "Lab setup".

    Exit codes: 0 = done, nothing to change, or -WhatIf run.
                1 = stopped by a safety check, a refused confirmation, or an error
                    before any change was sent. Nothing was changed.
                2 = a change failed; the changes before it were made. Run Reset.

    Microsoft Graph is always disconnected at the end, even after an error.
#>
function Invoke-MfaLabRun {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)][ValidateSet('Initialize', 'Reset')][string]$Action,
        [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.onmicrosoft\.com$')][string]$LabTenantDomain,
        [ValidateSet('ConditionalAccess', 'SecurityDefaults')][string]$Scenario = 'ConditionalAccess',
        [Parameter(Mandatory)][string]$OutputPath,
        [switch]$UseDeviceCode
    )

    Initialize-MfaLabRunState -Action $Action -OutputPath $OutputPath
    $exitCode = 1
    try {
        Initialize-MfaLabOutputFolder
        Write-MfaLabLog -Level Step -Message "MFA lab harness v$($Script:HarnessVersion) - $Action - scenario $Scenario - lab $LabTenantDomain"
        if ($WhatIfPreference) { Write-MfaLabLog -Message '-WhatIf: dry run. Nothing will be changed.' }
        $coreParams = @{
            Action          = $Action
            LabTenantDomain = $LabTenantDomain
            Scenario        = $Scenario
            UseDeviceCode   = $UseDeviceCode
        }
        $exitCode = Invoke-MfaLabCore @coreParams
    }
    catch {
        Write-MfaLabLog -Level Error -Message "Run stopped: $($_.Exception.Message)"
        $exitCode = if ($Script:Run.ChangesAttempted) { 2 } else { 1 }
    }
    finally {
        if ($Script:Run.ConnectAttempted) {
            try {
                $null = Disconnect-MgGraph -ErrorAction Stop
                Write-MfaLabLog -Message 'Disconnected from Microsoft Graph.'
            }
            catch {
                Write-MfaLabLog -Level Warning -Message "Could not disconnect from Microsoft Graph: $($_.Exception.Message)"
            }
        }
        if ($Script:Run.CredentialPath -and (Test-Path -LiteralPath $Script:Run.CredentialPath -PathType Leaf)) {
            Write-MfaLabLog -Level Warning -Message "$($Script:Run.CredentialPath) holds the lab users' passwords in plain text. Keep it out of Git (lab/output/ is in .gitignore) and DELETE it when the project ends."
        }
        Write-MfaLabLog -Message "Finished with exit code $exitCode. Log: $($Script:Run.LogPath)"
    }
    return $exitCode
}


# =============================================================================
# MODULE START-UP
# =============================================================================

Initialize-MfaLabRunState

Export-ModuleMember -Function 'Invoke-MfaLabRun'

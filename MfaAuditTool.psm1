<#
.SYNOPSIS
    MFA Audit Tool
    Version 1.1.2
    2026-12-23
    Author: Elias Karam
    Academic project — lab use only.

    MfaAuditTool.psm1 - All functions of the three-mode Microsoft 365 MFA audit and
    enforcement tool. Loaded by Invoke-MfaAuditTool.ps1; not meant to be run on its own.

.DESCRIPTION
    This module holds every function of the tool. The entry script
    Invoke-MfaAuditTool.ps1 only checks its parameters and calls
    Invoke-MfaAuditToolRun, the one function this module exports.

    How the file is laid out (search for the "=====" banners):

        SETTINGS            Scopes, role IDs, method types and limits in one place.
        SMALL HELPERS       Safe reading of nested Graph data.
        RUN STATE, LOGGING  RunId, output folder, RunLog.txt, console output.
        MICROSOFT GRAPH     The single Graph wrapper (paging, retries, errors).
        SIGN-IN AND SAFETY  Sign-in, wrong-tenant check, admin role check,
                            typed confirmation.
        EXCLUSION LIST      Loading and checking the exclusion CSV.
        EVALUATION          Pure logic: CA coverage, MFA methods, scope, verdict,
                            guard, EnforceAll target selection. No Graph calls.
        DATA COLLECTION     Reads the tenant (users, per-user MFA, methods, policies).
        CHANGES             The only code that writes to the tenant (one PATCH).
        REPORT FILES ...    MfaReport.csv, Summary.txt, snapshot, ChangeLog.csv.
        MODES               Report, EnforceUser, EnforceAll.
        MAIN FLOW           Invoke-MfaAuditToolRun: runs one mode from start to end.

    Every Graph call in this module goes through Invoke-MfaGraphRequest, so the
    Pester tests can replace (mock) that one function and never touch a real tenant.

    See Invoke-MfaAuditTool.ps1 (Get-Help .\Invoke-MfaAuditTool.ps1 -Full) and
    README.md for how to use the tool.
#>

#Requires -Version 7.2

# Stop on any error, and treat typos in variable or property names as errors.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'


# =============================================================================
# SETTINGS
# =============================================================================

# Keep in sync with "Version" in the header of every file of this tool.
$Script:ToolVersion = '1.1.2'

# -----------------------------------------------------------------------------
# Microsoft Graph permissions (delegated scopes) asked for at sign-in, per mode.
#
# Each scope is the LEAST-privileged delegated permission that Microsoft Learn
# lists for the Graph call that needs it (pages checked 2026-12-14):
#
#   User.Read
#       GET /organization - "User.Read ... able to read only the id, displayName,
#       and verifiedDomains properties", which is all this tool reads.
#       https://learn.microsoft.com/graph/api/organization-list?view=graph-rest-1.0
#       GET /me/memberOf - the signed-in admin's own directory roles.
#       https://learn.microsoft.com/graph/api/user-list-memberof?view=graph-rest-1.0
#   User.Read.All
#       GET /users and GET /users/{upn}. User.ReadBasic.All is lower, but its
#       "basic profile" does not include accountEnabled or userType.
#       https://learn.microsoft.com/graph/api/user-list?view=graph-rest-1.0
#       https://learn.microsoft.com/graph/api/user-get?view=graph-rest-1.0
#       https://learn.microsoft.com/graph/permissions-reference#userreadbasicall
#   UserAuthenticationMethod.Read.All
#       GET /users/{id}/authentication/methods (acting on other users).
#       https://learn.microsoft.com/graph/api/authentication-list-methods?view=graph-rest-1.0
#   Policy.Read.All
#       GET /beta/users/{id}/authentication/requirements (per-user MFA state),
#       "Get authentication method states" (beta).
#       https://learn.microsoft.com/graph/api/authentication-get?view=graph-rest-beta
#       GET /policies/identitySecurityDefaultsEnforcementPolicy
#       https://learn.microsoft.com/graph/api/identitysecuritydefaultsenforcementpolicy-get?view=graph-rest-1.0
#       GET /identity/conditionalAccess/policies
#       https://learn.microsoft.com/graph/api/conditionalaccessroot-list-policies?view=graph-rest-1.0
#       GET /policies/authenticationMethodsPolicy (version 1.1.0). The page lists
#       Policy.Read.AuthenticationMethod as least privileged and Policy.Read.All
#       among the higher ones (checked 2026-12-16). The tool already holds
#       Policy.Read.All for the reads above, so it asks for no new scope.
#       https://learn.microsoft.com/graph/api/authenticationmethodspolicy-get?view=graph-rest-1.0
#       GET /policies/authenticationMethodsPolicy?$select=policyMigrationState
#       (version 1.1.1): the same call, asking for the migration state by name.
#       Same permission. The page says the method "doesn't support any optional
#       query parameters", but its example reply suggests $select; if Graph
#       refuses this read (HTTP 400), the tool uses the full reply's value
#       (checked 2026-12-22). OBSERVED in the lab on 2026-12-22 (run
#       20261222-182513): Graph v1.0 refused this read with HTTP 400 "Query
#       option 'Select' is not allowed", and the full reply had no
#       policyMigrationState, so the tool logged the state as unknown, as
#       designed.
#   GroupMember.Read.All
#       POST /users/{id}/checkMemberGroups. The page lists "User.ReadBasic.All and
#       GroupMember.Read.All" as least privileged; this tool already holds
#       User.Read.All (above), which the page lists with GroupMember.Read.All too.
#       https://learn.microsoft.com/graph/api/directoryobject-checkmembergroups?view=graph-rest-1.0
#   RoleManagement.Read.Directory
#       GET /roleManagement/directory/roleAssignments?$filter=principalId eq '{id}'
#       https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignments?view=graph-rest-1.0
#   Policy.ReadWrite.AuthenticationMethod      (EnforceUser and EnforceAll only)
#       PATCH /beta/users/{id}/authentication/requirements, "Update authentication
#       method states" (beta). The page lists no lower (and no higher) permission.
#       https://learn.microsoft.com/graph/api/authentication-update?view=graph-rest-beta
#
# Report mode never asks for a write scope.
# -----------------------------------------------------------------------------
$Script:Scopes = @{
    Report = @(
        'User.Read'
        'User.Read.All'
        'UserAuthenticationMethod.Read.All'
        'Policy.Read.All'
        'GroupMember.Read.All'
        'RoleManagement.Read.Directory'
    )
}
$Script:Scopes.EnforceUser = $Script:Scopes.Report + 'Policy.ReadWrite.AuthenticationMethod'
$Script:Scopes.EnforceAll = $Script:Scopes.Report + 'Policy.ReadWrite.AuthenticationMethod'

# -----------------------------------------------------------------------------
# Built-in Microsoft Entra roles the tool checks for. Template IDs copied from
# "Microsoft Entra built-in roles" (checked 2026-12-14):
# https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference
# -----------------------------------------------------------------------------
$Script:Roles = @{
    GlobalAdministrator               = @{ Name = 'Global Administrator'; TemplateId = '62e90394-69f5-4237-9190-012177145e10' }
    GlobalReader                      = @{ Name = 'Global Reader'; TemplateId = 'f2ef992c-3afb-46b9-b7cf-a126ee74c451' }
    AuthenticationPolicyAdministrator = @{ Name = 'Authentication Policy Administrator'; TemplateId = '0526716b-113d-4c15-b2c8-68e3c22b9f80' }
}

# -----------------------------------------------------------------------------
# Roles the signed-in admin must hold (ACTIVE, not just PIM-eligible) per mode.
# The admin passes if they hold ALL roles of ANY one entry in the list.
#
# Why these roles (Microsoft Learn):
#   - Only Global Reader can read everything Report mode reads by itself: user
#     authentication methods (Global Reader, Authentication Administrator,
#     Privileged Authentication Administrator), per-user MFA state (Global Reader,
#     Authentication Policy Administrator), Conditional Access policies (Global
#     Reader, Security Reader, Security Administrator, Conditional Access
#     Administrator, Global Secure Access Administrator) and role assignments
#     (Directory Readers, Global Reader, Privileged Role Administrator).
#     Security Reader is not enough: it cannot read methods or per-user MFA.
#   - Changing per-user MFA: "Authentication Policy Administrator is the least
#     privileged role supported for this operation" (Update authentication method
#     states). The built-in roles page shows "Manage per-user MFA: No" for
#     Authentication Administrator and Privileged Authentication Administrator.
#     Authentication Policy Administrator cannot read methods or Conditional
#     Access, so it must be paired with Global Reader for the data collection.
#   - Global Administrator can do all of it.
# -----------------------------------------------------------------------------
$Script:RequiredRoleSets = @{
    Report      = @(
        @{ Name = 'Global Administrator'; Roles = @('GlobalAdministrator') }
        @{ Name = 'Global Reader'; Roles = @('GlobalReader') }
    )
    EnforceUser = @(
        @{ Name = 'Global Administrator'; Roles = @('GlobalAdministrator') }
        @{ Name = 'Authentication Policy Administrator + Global Reader'; Roles = @('AuthenticationPolicyAdministrator', 'GlobalReader') }
    )
}
$Script:RequiredRoleSets.EnforceAll = $Script:RequiredRoleSets.EnforceUser

# -----------------------------------------------------------------------------
# Authentication methods that count as MFA. Key = the method's Graph type
# (without "#microsoft.graph."); value = the name shown in the MfaMethods column.
# A registered method of these types counts toward IsRegistered only when the
# Authentication methods policy lets the user use it (see the next block).
# NOT counted on purpose ($Script:NonMfaMethodTypes): passwordAuthenticationMethod,
# emailAuthenticationMethod (password reset only) and
# temporaryAccessPassAuthenticationMethod. Any other type is unknown to the tool
# (see $Script:MethodReviewFlag.UnknownType).
# -----------------------------------------------------------------------------
$Script:MfaCapableMethodTypes = [ordered]@{
    microsoftAuthenticatorAuthenticationMethod  = 'Microsoft Authenticator'
    phoneAuthenticationMethod                   = 'Phone'
    fido2AuthenticationMethod                   = 'FIDO2 security key / passkey'
    softwareOathAuthenticationMethod            = 'Software OATH token'
    windowsHelloForBusinessAuthenticationMethod = 'Windows Hello for Business'
    platformCredentialAuthenticationMethod      = 'Platform credential (macOS)'
}
$Script:NonMfaMethodTypes = @(
    'passwordAuthenticationMethod'
    'emailAuthenticationMethod'
    'temporaryAccessPassAuthenticationMethod'
)

# -----------------------------------------------------------------------------
# What "registered" means (version 1.1.0): IsRegistered = the user has at least
# one registered MFA method that the tenant's Authentication methods policy
# lets them USE. A method's setting ("configuration") allows a user when:
#   - its state is enabled, and
#   - its includeTargets has all_users, the user, or a group the user is in, and
#   - its excludeTargets has none of these.
# The policy is read once per tenant read (Report, and the before/after reads
# of EnforceUser and EnforceAll), plus one explicit read of its migration state
# (version 1.1.1, see Get-MfaMethodsPolicy):
#   GET /policies/authenticationMethodsPolicy - authenticationMethodConfigurations
#   are "Automatically expanded on GET". Pages checked 2026-12-16:
#   https://learn.microsoft.com/graph/api/authenticationmethodspolicy-get?view=graph-rest-1.0
#   https://learn.microsoft.com/graph/api/resources/authenticationmethodspolicy?view=graph-rest-1.0
#   https://learn.microsoft.com/graph/api/resources/authenticationmethodconfiguration?view=graph-rest-1.0
#   https://learn.microsoft.com/graph/api/resources/authenticationmethodtarget?view=graph-rest-1.0
#
# Which settings (their @odata.type without "#microsoft.graph.") govern each
# registered method type. An empty list means the policy has no setting for the
# method (Windows Hello for Business, platform credential), so the policy cannot
# turn it off: always usable. A method counts when ANY of its settings allows it.
#   softwareOath: "If users register Microsoft Authenticator only for OTP code
#   using the I want to use a different authenticator app wizard, it's needed to
#   enable Third-party software OATH tokens policy."
#   https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-methods-manage
# -----------------------------------------------------------------------------
$Script:MethodsPolicyUri = 'v1.0/policies/authenticationMethodsPolicy'
$Script:MethodConfigurationTypes = @{
    microsoftAuthenticatorAuthenticationMethod  = @('microsoftAuthenticatorAuthenticationMethodConfiguration')
    fido2AuthenticationMethod                   = @('fido2AuthenticationMethodConfiguration')
    softwareOathAuthenticationMethod            = @('softwareOathAuthenticationMethodConfiguration')
    windowsHelloForBusinessAuthenticationMethod = @()
    platformCredentialAuthenticationMethod      = @()
}

# Phones are mapped by their phoneType (mobile, alternateMobile or office):
# https://learn.microsoft.com/graph/api/resources/phoneauthenticationmethod?view=graph-rest-1.0
#   mobile           text (SMS) or call (Voice)
#   alternateMobile  SMS or Voice; flagged when only SMS allows it
#   office           call (Voice) only
$Script:PhoneTypeConfigurations = @{
    mobile          = @('smsAuthenticationMethodConfiguration', 'voiceAuthenticationMethodConfiguration')
    alternateMobile = @('smsAuthenticationMethodConfiguration', 'voiceAuthenticationMethodConfiguration')
    office          = @('voiceAuthenticationMethodConfiguration')
}

# policyMigrationState of the authentication methods policy (v1.0 resource
# authenticationMethodsPolicy). migrationComplete: "legacy policies are
# ignored". preMigration and migrationInProgress: "legacy policies are
# respected", so a method this policy disables may still work through them.
# Any other value (unknownFutureValue: "Do not use"), or no value at all, is
# "unknown": the tool then neither warns nor flags (see Get-MfaMigrationStatus).
$Script:MethodsPolicyMigrationComplete = 'migrationComplete'
$Script:MethodsPolicyMigrationIncomplete = @('preMigration', 'migrationInProgress')

# The explicit read of the migration state (single quotes: $select is literal).
# Graph has been seen to leave policyMigrationState out of the full GET reply,
# so the tool also asks for it by name. v1.0 documents the property; beta is
# not needed.
$Script:MethodsPolicyMigrationStateUri = 'v1.0/policies/authenticationMethodsPolicy?$select=policyMigrationState'

# ReviewFlag texts for method usability. The tool never guesses silently: when
# it cannot tell whether a method is usable, it counts the method (so the user
# is not under-reported) and flags the user (so it is not silently over-reported).
$Script:MethodReviewFlag = @{
    UnknownType      = 'Unknown authentication method type – check method usability manually'
    NoSetting        = 'Method setting missing from the authentication methods policy – check method usability manually'
    AlternateSmsOnly = 'Alternate mobile phone counted through SMS only – check method usability manually'
    Migration        = 'Authentication methods policy migration incomplete – check method usability manually'
}

# Microsoft retires Microsoft-provided SMS and voice authentication on this date
# (2027-07-01 for Global Administrators and external users). From this date
# Summary.txt warns about users whose only usable MFA method is a phone.
# https://learn.microsoft.com/entra/identity/authentication/concept-sms-voice-retirement
$Script:PhoneRetirementDate = [datetime]::new(2027, 2, 1)

# The four verdicts, in the order the summary lists them.
$Script:Verdicts = @('Protected', 'Enforced, not registered', 'Registered, not enforced', 'Unprotected')

# Microsoft names the Conditional Access policies it creates "Microsoft-managed: ..."
# and they cannot be renamed, so the prefix identifies them.
# https://learn.microsoft.com/entra/identity/conditional-access/managed-policies
$Script:MicrosoftManagedPrefix = 'Microsoft-managed:'

# checkMemberGroups accepts at most 20 group IDs per call.
# https://learn.microsoft.com/graph/api/directoryobject-checkmembergroups?view=graph-rest-1.0
$Script:CheckMemberGroupsBatchSize = 20

# Same rule as the -UserPrincipalName parameter: name@domain.tld
$Script:UpnPattern = '^[^@\s]+@[^@\s]+\.[^@\s]+$'

# Graph calls that fail with one of these HTTP codes are retried:
# 429 Too Many Requests, 503 Service Unavailable, 504 Gateway Timeout.
$Script:RetryStatusCodes = @(429, 503, 504)
$Script:MaxRetries = 5


# =============================================================================
# SMALL HELPERS
# =============================================================================

# Reads a value from nested Graph data without failing when a level is missing.
# Graph replies are hashtables; under Set-StrictMode, reading a key that is not
# there with dot notation ($policy.conditions) throws an error, so this walks
# the path one key at a time. Returns $null when any level is missing.
#   Example: Get-MfaValue -InputObject $policy -Path 'conditions.users.includeUsers'
function Get-MfaValue {
    [CmdletBinding()]
    param(
        [AllowNull()][object]$InputObject,
        [Parameter(Mandatory)][string]$Path
    )

    $current = $InputObject
    foreach ($name in $Path.Split('.')) {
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

# Same as Get-MfaValue, for list values such as includeUsers: returns the
# items one by one, with blank entries removed, and nothing when the value is
# missing. ALWAYS wrap the call in @( ) so you get an array you can count:
#   $includeUsers = @(Get-MfaList -InputObject $policy -Path 'conditions.users.includeUsers')
function Get-MfaList {
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [AllowNull()][object]$InputObject,
        [Parameter(Mandatory)][string]$Path
    )

    $value = Get-MfaValue -InputObject $InputObject -Path $Path
    if ($null -eq $value) { return }
    return $value | Where-Object { $null -ne $_ -and "$_" -ne '' }
}


# =============================================================================
# RUN STATE, LOGGING AND CONSOLE OUTPUT
# =============================================================================

# Starts a fresh run: new RunId and empty log. Called once at the start of
# Invoke-MfaAuditToolRun (and when the module loads, so helpers work in tests).
function Initialize-MfaRunState {
    [CmdletBinding()]
    param(
        [string]$Mode = '',
        [string]$OutputPath = ''
    )

    $Script:Run = @{
        RunId            = Get-Date -Format 'yyyyMMdd-HHmmss'   # also the run folder name
        Mode             = $Mode
        OutputPath       = $OutputPath
        LogPath          = $null      # RunLog.txt, set once the run folder exists
        LogBuffer        = [System.Collections.Generic.List[string]]::new()
        TenantFolder     = $null      # <OutputPath>\<default-domain>
        RunFolder        = $null      # <OutputPath>\<default-domain>\<RunId>
        ChangeLogPath    = $null      # <OutputPath>\<default-domain>\ChangeLog.csv
        TenantId         = $null
        TenantDomain     = $null
        Operator         = $null      # UPN of the signed-in admin
        ConnectAttempted = $false
        ChangesAttempted = $false     # true once the first PATCH is about to be sent
        RoleCache        = @{}        # user ID -> role IDs, so each user is read once
    }
}

# Writes one timestamped line to RunLog.txt and shows it on screen.
# Levels: Step (section heading), Info, Success, Warning, Error, and Detail
# (Detail goes to RunLog.txt only, and to the screen with -Verbose).
# Lines written before the run folder exists are kept in memory and written to
# RunLog.txt as soon as it does. RunLog.txt is written even on a -WhatIf run.
function Write-RunLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)][AllowEmptyString()][string]$Message,
        [ValidateSet('Step', 'Info', 'Success', 'Warning', 'Error', 'Detail')][string]$Level = 'Info'
    )

    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level.ToUpper(), $Message
    if ($Script:Run.LogPath) {
        Add-Content -LiteralPath $Script:Run.LogPath -Value $line -Encoding utf8 -WhatIf:$false
    }
    else {
        $Script:Run.LogBuffer.Add($line)
    }

    switch ($Level) {
        'Warning' { Write-Warning $Message }
        'Detail' { Write-Verbose $Message }
        default { Show-MfaConsole -Message $Message -Level $Level }
    }
}

# Shows one line on screen in the colour for its level. Console output lives in
# Show-* functions: PSScriptAnalyzer allows Write-Host in functions whose verb is
# Show, because showing text on screen is their whole job.
function Show-MfaConsole {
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

# Returns <ParentFolder>\<RunId>. Two runs started in the same second would
# share that folder, so when it already exists the RunId gets -2, -3 ... added
# (for example 20261214-153012-2) and the files of two runs never mix.
function Resolve-MfaRunFolderPath {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$ParentFolder)

    $baseRunId = $Script:Run.RunId
    $suffix = 1
    while (Test-Path -LiteralPath (Join-Path -Path $ParentFolder -ChildPath $Script:Run.RunId)) {
        $suffix++
        $Script:Run.RunId = "$baseRunId-$suffix"
    }
    return Join-Path -Path $ParentFolder -ChildPath $Script:Run.RunId
}

# Creates the output folders once the tenant is verified, and starts RunLog.txt:
#   <OutputPath>\<default-domain>\<RunId>\RunLog.txt
#   <OutputPath>\<default-domain>\ChangeLog.csv      (used by modes 2 and 3)
# Folders are created only when missing; New-Item -Force also creates any
# missing parent folder, -OutputPath included. -WhatIf:$false so a dry run
# still gets its logs.
function Initialize-MfaRunFolder {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$OutputPath,
        [Parameter(Mandatory)][string]$TenantDomain
    )

    $tenantFolder = Join-Path -Path $OutputPath -ChildPath $TenantDomain
    $runFolder = Resolve-MfaRunFolderPath -ParentFolder $tenantFolder
    $null = New-Item -Path $runFolder -ItemType Directory -Force -WhatIf:$false

    $Script:Run.TenantFolder = $tenantFolder
    $Script:Run.RunFolder = $runFolder
    $Script:Run.ChangeLogPath = Join-Path -Path $tenantFolder -ChildPath 'ChangeLog.csv'
    $Script:Run.LogPath = Join-Path -Path $runFolder -ChildPath 'RunLog.txt'

    # Write the lines logged so far (before the folder existed).
    if ($Script:Run.LogBuffer.Count -gt 0) {
        Add-Content -LiteralPath $Script:Run.LogPath -Value $Script:Run.LogBuffer -Encoding utf8 -WhatIf:$false
        $Script:Run.LogBuffer.Clear()
    }
}

# A run that stops before the tenant is verified (bad parameters, failed
# sign-in, wrong tenant) has no tenant folder. Its log still goes to disk, in
# <OutputPath>\_NoTenant\<RunId>\RunLog.txt, so every run leaves a record.
function Save-MfaUnverifiedRunLog {
    [CmdletBinding()]
    param()

    if ($Script:Run.LogPath -or $Script:Run.LogBuffer.Count -eq 0 -or -not $Script:Run.OutputPath) { return }
    try {
        $folder = Resolve-MfaRunFolderPath -ParentFolder (Join-Path -Path $Script:Run.OutputPath -ChildPath '_NoTenant')
        $null = New-Item -Path $folder -ItemType Directory -Force -WhatIf:$false
        $Script:Run.RunFolder = $folder
        $Script:Run.LogPath = Join-Path -Path $folder -ChildPath 'RunLog.txt'
        Add-Content -LiteralPath $Script:Run.LogPath -Value $Script:Run.LogBuffer -Encoding utf8 -WhatIf:$false
        $Script:Run.LogBuffer.Clear()
    }
    catch {
        Write-Warning "Could not save RunLog.txt: $($_.Exception.Message)"
    }
}


# =============================================================================
# MICROSOFT GRAPH
# =============================================================================

# The ONLY place in this tool that calls Invoke-MgGraphRequest. It sends one
# HTTP request and returns the status code, response headers and body, without
# throwing on HTTP errors (-SkipHttpErrorCheck), so that Invoke-MfaGraphRequest
# can see 429 codes and Retry-After headers and decide what to do.
# The Pester test TC-15 replaces this function to fake a 429 reply.
function Invoke-MfaGraphHttp {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Method,
        [Parameter(Mandatory)][string]$Uri,
        [string]$JsonBody
    )

    # Invoke-MgGraphRequest fills these two variables (named by the
    # -StatusCodeVariable and -ResponseHeadersVariable parameters below).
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

# How many seconds to wait before retry number $Attempt (1 to 5).
# Uses the Retry-After header when Graph sends one (seconds or an HTTP date);
# otherwise exponential backoff 2, 4, 8, 16 seconds (the design's sequence),
# held at 16 for the fifth retry: 2, 4, 8, 16, 16.
function Get-MfaRetryDelay {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [AllowNull()][object]$Headers,
        [Parameter(Mandatory)][int]$Attempt
    )

    $retryAfter = $null
    if ($Headers -is [System.Collections.IDictionary]) {
        foreach ($key in @($Headers.Keys)) {
            # -eq on strings ignores case, so "retry-after" matches too.
            if ([string]$key -eq 'Retry-After') { $retryAfter = @($Headers[$key])[0] }
        }
    }

    if ($null -ne $retryAfter) {
        $seconds = 0
        if ([int]::TryParse([string]$retryAfter, [ref]$seconds)) {
            return [Math]::Max(1, $seconds)
        }
        $retryDate = [datetimeoffset]::MinValue
        if ([datetimeoffset]::TryParse([string]$retryAfter, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$retryDate)) {
            return [Math]::Max(1, [int][Math]::Ceiling(($retryDate - [datetimeoffset]::UtcNow).TotalSeconds))
        }
    }

    return [int][Math]::Min(16, [Math]::Pow(2, $Attempt))
}

# Turns a Graph error reply into one readable line:
#   "HTTP 403 (Authorization_RequestDenied): Insufficient privileges to ..."
function ConvertTo-MfaGraphErrorMessage {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][int]$StatusCode,
        [AllowNull()][object]$Content
    )

    $code = Get-MfaValue -InputObject $Content -Path 'error.code'
    $text = Get-MfaValue -InputObject $Content -Path 'error.message'
    if (-not $text -and $Content -is [string] -and $Content.Trim()) { $text = $Content.Trim() }
    if (-not $text) { $text = 'Graph returned no error message.' }

    if ($code) { return "HTTP $StatusCode ($code): $text" }
    return "HTTP $StatusCode`: $text"
}

# Returns the HTTP status code stored on an error thrown by
# Invoke-MfaGraphRequest (for example 404 for a user that does not exist),
# or $null when the error did not come from a Graph reply.
function Get-MfaGraphStatusCode {
    [CmdletBinding()]
    param([Parameter(Mandatory)][System.Management.Automation.ErrorRecord]$ErrorRecord)

    return $ErrorRecord.Exception.Data['StatusCode']
}

# THE Graph wrapper. Every Graph call in this tool goes through here.
#   - Method GET, POST or PATCH; Uri relative to graph.microsoft.com
#     (for example 'v1.0/users' or 'beta/users/{id}/authentication/requirements').
#   - Body (POST/PATCH): a hashtable, sent as JSON.
#   - GET replies that hold a list are paged: every @odata.nextLink is followed
#     and every item of every page is returned. Other replies are returned as-is.
#   - HTTP 429, 503 and 504 are retried up to 5 times (see Get-MfaRetryDelay).
#     Each retry is written to RunLog.txt.
#   - Any other error stops with a readable message. The HTTP status code is
#     stored on the error; read it with Get-MfaGraphStatusCode.
function Invoke-MfaGraphRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('GET', 'POST', 'PATCH')][string]$Method,
        [Parameter(Mandatory)][string]$Uri,
        [AllowNull()][object]$Body
    )

    $jsonBody = $null
    if ($null -ne $Body) { $jsonBody = ConvertTo-Json -InputObject $Body -Depth 10 -Compress }

    $pageUri = $Uri
    while ($pageUri) {

        # --- Send the request, retrying when Graph is busy -------------------
        $retry = 0
        while ($true) {
            $response = Invoke-MfaGraphHttp -Method $Method -Uri $pageUri -JsonBody $jsonBody
            $status = $response.StatusCode
            if ($status -ge 200 -and $status -le 299) { break }

            if ($status -in $Script:RetryStatusCodes -and $retry -lt $Script:MaxRetries) {
                $retry++
                $wait = Get-MfaRetryDelay -Headers $response.Headers -Attempt $retry
                Write-RunLog -Level Warning -Message "Graph returned HTTP $status for $Method $pageUri. Retry $retry of $($Script:MaxRetries) in $wait second(s)."
                Start-Sleep -Seconds $wait
                continue
            }

            # Not retryable, or out of retries: stop with a readable error.
            $reason = ConvertTo-MfaGraphErrorMessage -StatusCode $status -Content $response.Content
            if ($status -in $Script:RetryStatusCodes) { $reason = "Gave up after $($Script:MaxRetries) retries. $reason" }
            $exception = [System.Exception]::new("Graph $Method $pageUri failed. $reason")
            $exception.Data['StatusCode'] = $status
            throw $exception
        }

        # --- Return the result ------------------------------------------------
        $content = $response.Content
        if ($Method -eq 'GET' -and $content -is [System.Collections.IDictionary] -and $content.Contains('value')) {
            # A list: return each item, then fetch the next page if there is one.
            foreach ($item in @(Get-MfaList -InputObject $content -Path 'value')) { $item }
            $pageUri = $content['@odata.nextLink']
        }
        else {
            # A single object (or nothing, e.g. "204 No Content" after a PATCH).
            if ($null -ne $content) { $content }
            $pageUri = $null
        }
    }
}


# =============================================================================
# SIGN-IN AND SAFETY CHECKS
# =============================================================================

# Checks the parameter combinations that the entry script's parameter
# attributes cannot express. Returns the problems found, one text line each
# (nothing = all good).
function Test-MfaRunParameter {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$Mode,
        [string]$UserPrincipalName,
        [bool]$TargetStateGiven,
        [string]$ExclusionListPath
    )

    # Each problem found is written out as one line of text.
    if ($Mode -eq 'EnforceUser' -and -not $UserPrincipalName) {
        '-UserPrincipalName is required with -Mode EnforceUser.'
    }
    if ($Mode -ne 'EnforceUser' -and $UserPrincipalName) {
        '-UserPrincipalName is only used with -Mode EnforceUser.'
    }
    if ($Mode -ne 'EnforceUser' -and $TargetStateGiven) {
        '-TargetState is only used with -Mode EnforceUser.'
    }
    # Both change modes need the exclusion list, so an excluded account (such as
    # a break-glass account) can never be changed because the list was left
    # out. For EnforceUser this includes restores (-TargetState Disabled or
    # Enabled). Report may run without it.
    if ($Mode -eq 'EnforceAll' -and -not $ExclusionListPath) {
        '-ExclusionListPath is required with -Mode EnforceAll. Use an exclusion list with your break-glass and service accounts (see samples\exclusions.sample.csv).'
    }
    if ($Mode -eq 'EnforceUser' -and -not $ExclusionListPath) {
        '-ExclusionListPath is required with -Mode EnforceUser, also for a restore (-TargetState Disabled or Enabled). Use an exclusion list with your break-glass and service accounts (see samples\exclusions.sample.csv).'
    }
    if ($ExclusionListPath -and -not (Test-Path -LiteralPath $ExclusionListPath -PathType Leaf)) {
        "Exclusion list not found: $ExclusionListPath"
    }
}

# Signs in to the tenant with an interactive (or device code) sign-in.
# -ContextScope Process keeps the token in memory for this PowerShell window
# only; nothing is cached to disk, and no secret or certificate is used.
function Connect-MfaGraph {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string[]]$Scopes,
        [switch]$UseDeviceCode
    )

    $connectParams = @{
        TenantId     = $TenantId
        Scopes       = $Scopes
        NoWelcome    = $true
        ContextScope = 'Process'
    }
    if ($UseDeviceCode) { $connectParams.UseDeviceCode = $true }

    # With -UseDeviceCode, Connect-MgGraph writes the device code message ("To
    # sign in, use a web browser to open the page https://microsoft.com/devicelogin
    # and enter the code ... to authenticate.") to the OUTPUT stream while it
    # waits for the sign-in (Microsoft.Graph.Authentication 2.42.0: its device
    # code callback calls the cmdlet's WriteObject; microsoftgraph/
    # msgraph-sdk-powershell issue #2798). Version 1.1.1 and earlier discarded
    # that output ($null = ...), so the code was never shown and the sign-in
    # timed out. Out-Host shows each line on screen as soon as it is written,
    # and this function still returns nothing to its caller. The message is not
    # written to RunLog.txt: the code is a short-lived sign-in secret.
    Connect-MgGraph @connectParams | Out-Host
}

# Returns the required scopes that the sign-in did NOT grant (nothing = all
# granted). A scope is missing when consent was not given, for example when a
# Global Administrator has not yet consented to Policy.ReadWrite.AuthenticationMethod.
function Test-MfaGrantedScope {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyCollection()][string[]]$GrantedScopes,
        [Parameter(Mandatory)][string[]]$RequiredScopes
    )

    # -notin ignores case, so "user.read.all" counts as "User.Read.All".
    return $RequiredScopes | Where-Object { $_ -notin $GrantedScopes }
}

# Reads the tenant the session is signed in to: ID, name and verified domains.
function Get-MfaTenantInfo {
    [CmdletBinding()]
    param()

    $org = @(Invoke-MfaGraphRequest -Method GET -Uri 'v1.0/organization?$select=id,displayName,verifiedDomains') | Select-Object -First 1
    if ($null -eq $org) { throw 'Could not read the organization of the signed-in tenant.' }

    $domains = @(Get-MfaList -InputObject $org -Path 'verifiedDomains')
    $default = $domains | Where-Object { $_['isDefault'] -eq $true } | Select-Object -First 1
    if ($null -eq $default) { $default = $domains | Select-Object -First 1 }
    if ($null -eq $default) { throw 'The signed-in tenant has no verified domain.' }

    return [pscustomobject]@{
        Id            = [string]$org['id']
        DisplayName   = [string]$org['displayName']
        Domains       = [string[]]@($domains | ForEach-Object { [string]$_['name'] })
        DefaultDomain = [string]$default['name']
    }
}

# Wrong-tenant protection. Stops the run (throws) unless:
#   1. the tenant in the sign-in context (Get-MgContext) is the tenant that
#      GET /organization returns, and
#   2. that tenant is the one asked for with -TenantId (its GUID, or one of its
#      verified domains).
function Assert-MfaTenantMatch {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RequestedTenant,
        [AllowEmptyString()][string]$ContextTenantId,
        [Parameter(Mandatory)][object]$Tenant
    )

    if (-not $ContextTenantId -or $ContextTenantId -ne $Tenant.Id) {
        throw "Wrong tenant: the sign-in context is tenant '$ContextTenantId', but Graph returned organization '$($Tenant.DisplayName)' ($($Tenant.Id)). Nothing was read or changed."
    }

    $requestedGuid = [guid]::Empty
    if ([guid]::TryParse($RequestedTenant, [ref]$requestedGuid)) {
        if ($requestedGuid.ToString() -ne $Tenant.Id) {
            throw "Wrong tenant: signed in to '$($Tenant.DisplayName)' ($($Tenant.Id)), not -TenantId $RequestedTenant. Nothing was read or changed."
        }
    }
    elseif ($RequestedTenant -notin $Tenant.Domains) {
        throw "Wrong tenant: signed in to '$($Tenant.DisplayName)' ($($Tenant.DefaultDomain)), which does not own the domain '$RequestedTenant'. Nothing was read or changed."
    }
}

# Returns the template IDs of the directory roles that are ACTIVE for the
# signed-in admin (direct assignments, including activated PIM roles).
function Get-MfaOperatorRoleId {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $roles = @(Invoke-MfaGraphRequest -Method GET -Uri 'v1.0/me/memberOf/microsoft.graph.directoryRole?$select=id,displayName,roleTemplateId')
    return $roles | ForEach-Object { [string]$_['roleTemplateId'] } | Where-Object { $_ }
}

# Decides whether the signed-in admin's active roles allow the mode
# (see $Script:RequiredRoleSets). Makes no Graph calls.
# Returns: Allowed, IsGlobalAdministrator, HeldRoles (names) and Message.
function Test-MfaOperatorRole {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][ValidateSet('Report', 'EnforceUser', 'EnforceAll')][string]$Mode,
        [AllowEmptyCollection()][string[]]$RoleTemplateId = @()
    )

    # Which of the roles this tool knows about does the admin hold?
    $heldKeys = @($Script:Roles.Keys | Where-Object { $Script:Roles[$_].TemplateId -in $RoleTemplateId })
    $heldNames = @($heldKeys | ForEach-Object { $Script:Roles[$_].Name } | Sort-Object)
    $isGlobalAdmin = 'GlobalAdministrator' -in $heldKeys
    $heldText = if ($heldNames.Count -gt 0) { $heldNames -join ', ' } else { 'none of them' }

    foreach ($roleSet in $Script:RequiredRoleSets[$Mode]) {
        $missing = @($roleSet.Roles | Where-Object { $_ -notin $heldKeys })
        if ($missing.Count -eq 0) {
            return [pscustomobject]@{
                Allowed               = $true
                IsGlobalAdministrator = $isGlobalAdmin
                HeldRoles             = $heldNames
                Message               = "Role check passed for mode $Mode ($($roleSet.Name))."
            }
        }
    }

    $options = ($Script:RequiredRoleSets[$Mode] | ForEach-Object { $_.Name }) -join '  OR  '
    return [pscustomobject]@{
        Allowed               = $false
        IsGlobalAdministrator = $isGlobalAdmin
        HeldRoles             = $heldNames
        Message               = "Mode $Mode needs these ACTIVE directory roles: $options. Your active roles from that list: $heldText. If a role is PIM-eligible, activate it and run again. Nothing was read or changed."
    }
}

# The typed confirmation of EnforceAll. The admin must type the tenant's
# default domain; letter case and spaces around it are ignored. Any other
# answer, an empty answer, or a session that cannot ask (non-interactive)
# means NO. There is no switch to skip this question (by design, no -Force).
# The typed text itself is not logged.
function Confirm-MfaTypedDomain {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$Domain,
        [Parameter(Mandatory)][int]$UserCount
    )

    Show-MfaConsole -Level Step -Message "CONFIRM: per-user MFA will be set to Enforced for $UserCount user(s) in $Domain."
    try {
        $answer = Read-Host -Prompt "Type the tenant's default domain ($Domain) to continue, or anything else to cancel"
    }
    catch {
        Write-RunLog -Level Error -Message "The typed confirmation could not be asked ($($_.Exception.Message)). EnforceAll must be run by an admin at an interactive PowerShell window."
        return $false
    }

    $typed = if ($null -eq $answer) { '' } else { ([string]$answer).Trim() }
    return [string]::Equals($typed, $Domain, [System.StringComparison]::OrdinalIgnoreCase)
}

# =============================================================================
# EXCLUSION LIST
# =============================================================================

# Loads and checks the exclusion list (CSV with columns UserPrincipalName,Reason).
# Returns a hashtable: UPN -> reason. UPN lookups ignore letter case.
#   - Missing file, missing columns, a blank or malformed UPN: stops the run.
#   - An empty file (or only the header line): allowed, with a warning.
#   - A blank reason or a duplicate UPN: allowed, with a warning.
function Import-MfaExclusionList {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Exclusion list not found: $Path" }

    $exclusion = @{}
    $emptyWarning = "The exclusion list $Path is EMPTY: no user is excluded. Make sure that is intended (break-glass and service accounts usually belong on it)."

    $lines = @(Get-Content -LiteralPath $Path | Where-Object { $_.Trim() })
    if ($lines.Count -eq 0) {
        Write-RunLog -Level Warning -Message $emptyWarning
        return $exclusion
    }

    # Check the header line ourselves: Import-Csv cannot show the columns of a
    # file that has no data rows.
    $columns = @($lines[0].Split(',') | ForEach-Object { $_.Trim().Trim('"').Trim() })
    $missing = @('UserPrincipalName', 'Reason' | Where-Object { $_ -notin $columns })
    if ($missing.Count -gt 0) {
        throw "The exclusion list $Path must have the columns UserPrincipalName,Reason. Missing: $($missing -join ', '). First line of the file: $($lines[0])"
    }

    $rows = @($lines | ConvertFrom-Csv)
    if ($rows.Count -eq 0) {
        Write-RunLog -Level Warning -Message $emptyWarning
        return $exclusion
    }

    $rowNumber = 0
    foreach ($row in $rows) {
        $rowNumber++
        $upn = ([string]$row.UserPrincipalName).Trim()
        $reason = ([string]$row.Reason).Trim()

        if (-not $upn) { throw "Exclusion list $Path, data row $($rowNumber): UserPrincipalName is empty." }
        if ($upn -notmatch $Script:UpnPattern) { throw "Exclusion list $Path, data row $($rowNumber): '$upn' is not a user principal name (name@domain)." }
        if (-not $reason) {
            Write-RunLog -Level Warning -Message "Exclusion list, data row $($rowNumber): $upn has no reason. Add one for the audit trail."
            $reason = '(no reason given)'
        }
        if ($exclusion.ContainsKey($upn)) {
            Write-RunLog -Level Warning -Message "Exclusion list, data row $($rowNumber): $upn is listed twice; the first entry is used."
            continue
        }
        $exclusion[$upn] = $reason
    }

    Write-RunLog -Message "Exclusion list: $($exclusion.Count) user(s) from $Path"
    return $exclusion
}

# Warns about exclusion list entries that match no user in the tenant
# (usually a typo, or a user that was deleted or renamed).
function Test-MfaExclusionUpn {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$User,
        [Parameter(Mandatory)][hashtable]$Exclusion
    )

    $tenantUpns = @($User | ForEach-Object { [string]$_['userPrincipalName'] })
    foreach ($upn in @($Exclusion.Keys | Sort-Object)) {
        if ($upn -notin $tenantUpns) {
            Write-RunLog -Level Warning -Message "Exclusion list entry $upn matches no user in this tenant. Check it for typos."
        }
    }
}


# =============================================================================
# EVALUATION (pure functions: no Graph calls, tested directly by Pester)
# =============================================================================

# True when a policy's grant controls require MFA: built-in control "mfa" or
# any authentication strength. (The policy state is checked by the caller.)
function Test-MfaCaGrantRequiresMfa {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][object]$Policy)

    $builtIn = @(Get-MfaList -InputObject $Policy -Path 'grantControls.builtInControls')
    $strength = Get-MfaValue -InputObject $Policy -Path 'grantControls.authenticationStrength'
    return ($builtIn -contains 'mfa') -or ($null -ne $strength)
}

# A policy "requires MFA" when it is ON (state "enabled"; report-only does not
# count) and its grant controls require MFA.
function Test-MfaCaPolicyRequiresMfa {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][object]$Policy)

    if ((Get-MfaValue -InputObject $Policy -Path 'state') -ne 'enabled') { return $false }
    return Test-MfaCaGrantRequiresMfa -Policy $Policy
}

# Lists what stops a policy from covering a user FULLY. An empty list means the
# policy applies to all cloud apps with no narrowing condition.
#   - not "All" cloud apps (selected apps, or user actions only such as
#     registering security info), excluded apps, an app filter
#   - locations, device platforms, client app types other than "all",
#     user / sign-in / insider risk, authentication flows, a device filter
#   - MFA is one of several grant controls joined by OR (the user can meet the
#     policy another way, e.g. with a compliant device)
function Get-MfaCaPolicyNarrowing {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][object]$Policy)

    # --- Target resources (apps) ---------------------------------------------
    $includeApps = @(Get-MfaList -InputObject $Policy -Path 'conditions.applications.includeApplications')
    $userActions = @(Get-MfaList -InputObject $Policy -Path 'conditions.applications.includeUserActions')
    if ($includeApps -notcontains 'All') {
        if ($userActions.Count -gt 0) { "user actions only ($($userActions -join ', '))" }
        else { 'selected apps only' }
    }
    if (@(Get-MfaList -InputObject $Policy -Path 'conditions.applications.excludeApplications').Count -gt 0) { 'excludes some apps' }
    if ($null -ne (Get-MfaValue -InputObject $Policy -Path 'conditions.applications.applicationFilter')) { 'app filter' }

    # --- Conditions ------------------------------------------------------------
    $includeLocations = @(Get-MfaList -InputObject $Policy -Path 'conditions.locations.includeLocations')
    $excludeLocations = @(Get-MfaList -InputObject $Policy -Path 'conditions.locations.excludeLocations')
    if (@($includeLocations | Where-Object { $_ -ne 'All' }).Count -gt 0 -or $excludeLocations.Count -gt 0) { 'location condition' }

    $includePlatforms = @(Get-MfaList -InputObject $Policy -Path 'conditions.platforms.includePlatforms')
    $excludePlatforms = @(Get-MfaList -InputObject $Policy -Path 'conditions.platforms.excludePlatforms')
    if (@($includePlatforms | Where-Object { $_ -ne 'all' }).Count -gt 0 -or $excludePlatforms.Count -gt 0) { 'device platform condition' }

    $clientAppTypes = @(Get-MfaList -InputObject $Policy -Path 'conditions.clientAppTypes')
    $otherClientApps = @($clientAppTypes | Where-Object { $_ -ne 'all' })
    if ($otherClientApps.Count -gt 0) { "client app types ($($otherClientApps -join ', '))" }

    if (@(Get-MfaList -InputObject $Policy -Path 'conditions.userRiskLevels').Count -gt 0) { 'user risk condition' }
    if (@(Get-MfaList -InputObject $Policy -Path 'conditions.signInRiskLevels').Count -gt 0) { 'sign-in risk condition' }
    if ([string](Get-MfaValue -InputObject $Policy -Path 'conditions.insiderRiskLevels')) { 'insider risk condition' }
    $transferMethods = [string](Get-MfaValue -InputObject $Policy -Path 'conditions.authenticationFlows.transferMethods')
    if ($transferMethods -and $transferMethods -ne 'none') { 'authentication flows condition' }
    if ($null -ne (Get-MfaValue -InputObject $Policy -Path 'conditions.devices.deviceFilter')) { 'device filter' }

    # --- Grant controls ------------------------------------------------------
    $controlCount = @(Get-MfaList -InputObject $Policy -Path 'grantControls.builtInControls').Count +
    @(Get-MfaList -InputObject $Policy -Path 'grantControls.customAuthenticationFactors').Count
    if ($null -ne (Get-MfaValue -InputObject $Policy -Path 'grantControls.authenticationStrength')) { $controlCount++ }
    if ((Get-MfaValue -InputObject $Policy -Path 'grantControls.operator') -eq 'OR' -and $controlCount -gt 1) {
        'MFA is one of several OR grant controls'
    }
}

# Keeps only what the tool needs from a Conditional Access policy.
function ConvertTo-MfaCaPolicyInfo {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][object]$Policy)

    $name = [string](Get-MfaValue -InputObject $Policy -Path 'displayName')
    return [pscustomobject]@{
        Id                 = [string](Get-MfaValue -InputObject $Policy -Path 'id')
        Name               = $name
        IsMicrosoftManaged = $name.StartsWith($Script:MicrosoftManagedPrefix, [System.StringComparison]::OrdinalIgnoreCase)
        Narrowing          = @(Get-MfaCaPolicyNarrowing -Policy $Policy)
        Users              = Get-MfaValue -InputObject $Policy -Path 'conditions.users'
    }
}

# Works out how the MFA-requiring Conditional Access policies cover ONE user.
#   -Policy  : the MFA-requiring policies (ConvertTo-MfaCaPolicyInfo objects)
#   -GroupId : the policy groups the user is a (transitive) member of
#   -RoleId  : the role template IDs the user holds (active assignments)
# A policy targets the user when includeUsers has "All" or the user's ID, or the
# user is in an included group or holds an included role, AND the user is not
# excluded (excluded users, groups or roles always win).
# Coverage: Full    = at least one targeting policy has no narrowing
#           Partial = only narrowed policies target the user
#           None    = no policy targets the user
# includeGuestsOrExternalUsers is not evaluated (members only; see README).
function Get-MfaCaCoverage {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()][object[]]$Policy = @(),
        [Parameter(Mandatory)][string]$UserId,
        [AllowEmptyCollection()][string[]]$GroupId = @(),
        [AllowEmptyCollection()][string[]]$RoleId = @()
    )

    $fullNames = [System.Collections.Generic.List[string]]::new()
    $partialNames = [System.Collections.Generic.List[string]]::new()

    foreach ($p in $Policy) {
        $includeUsers = @(Get-MfaList -InputObject $p.Users -Path 'includeUsers')
        $included = ($includeUsers -contains 'All') -or ($includeUsers -contains $UserId) -or
        (@(Get-MfaList -InputObject $p.Users -Path 'includeGroups' | Where-Object { $_ -in $GroupId }).Count -gt 0) -or
        (@(Get-MfaList -InputObject $p.Users -Path 'includeRoles' | Where-Object { $_ -in $RoleId }).Count -gt 0)

        $excluded = (@(Get-MfaList -InputObject $p.Users -Path 'excludeUsers') -contains $UserId) -or
        (@(Get-MfaList -InputObject $p.Users -Path 'excludeGroups' | Where-Object { $_ -in $GroupId }).Count -gt 0) -or
        (@(Get-MfaList -InputObject $p.Users -Path 'excludeRoles' | Where-Object { $_ -in $RoleId }).Count -gt 0)

        if (-not $included -or $excluded) { continue }

        $label = $p.Name
        if ($p.IsMicrosoftManaged) { $label += ' [Microsoft-managed]' }
        if ($p.Narrowing.Count -eq 0) {
            $fullNames.Add($label)
        }
        else {
            $partialNames.Add("$label (Partial: $($p.Narrowing -join ', '))")
        }
    }

    $coverage = if ($fullNames.Count -gt 0) { 'Full' } elseif ($partialNames.Count -gt 0) { 'Partial' } else { 'None' }
    return [pscustomobject]@{
        Coverage    = $coverage
        PolicyNames = @($fullNames) + @($partialNames)
    }
}

# Turns the Graph reply of GET /policies/authenticationMethodsPolicy into what
# Get-MfaMethodSummary needs. Pure.
#   -Policy               the full reply (method settings are expanded on GET)
#   -MigrationStateReply  the reply of the explicit read
#                         GET ...?$select=policyMigrationState, or $null when
#                         Graph refused that read
# Returns:
#   MigrationState        policyMigrationState as Graph gives it: from the
#                         explicit read when it has a value, else from the full
#                         reply; '' when neither has one (missing or null)
#   MigrationStateSource  where the value came from: 'select', 'policy' or ''
#   MigrationStatus       Complete, Incomplete or Unknown (Get-MfaMigrationStatus)
#   Configurations        method settings by type (without "#microsoft.graph.")
#   GroupIds              groups that the ENABLED settings the tool uses include
#                         or exclude (all_users is not a group ID and is left out)
# A reply without any method setting stops the run: without the policy the
# tool cannot tell which registered methods users may use.
function ConvertTo-MfaMethodsPolicy {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()][object]$Policy,
        [AllowNull()][object]$MigrationStateReply
    )

    $configurations = @{}
    foreach ($configuration in @(Get-MfaList -InputObject $Policy -Path 'authenticationMethodConfigurations')) {
        $type = ''
        if ($configuration -is [System.Collections.IDictionary] -and $configuration.Contains('@odata.type')) {
            $type = [string]$configuration['@odata.type'] -replace '^#microsoft\.graph\.', ''
        }
        if ($type) { $configurations[$type] = $configuration }
    }
    if ($configurations.Count -eq 0) {
        throw 'Graph returned no authentication method settings in the authentication methods policy (GET policies/authenticationMethodsPolicy). The tool cannot tell which registered methods users may use, so it stops. Nothing was changed.'
    }

    # Settings the tool consults, so group lookups are only made where they matter.
    $usedTypes = @($Script:MethodConfigurationTypes.Values | ForEach-Object { $_ }) +
    @($Script:PhoneTypeConfigurations.Values | ForEach-Object { $_ })
    $groupIds = [System.Collections.Generic.List[string]]::new()
    foreach ($type in ($usedTypes | Select-Object -Unique)) {
        if (-not $configurations.ContainsKey($type)) { continue }
        $configuration = $configurations[$type]
        if ([string](Get-MfaValue -InputObject $configuration -Path 'state') -ne 'enabled') { continue }
        foreach ($listName in 'includeTargets', 'excludeTargets') {
            foreach ($target in @(Get-MfaList -InputObject $configuration -Path $listName)) {
                $id = [string](Get-MfaValue -InputObject $target -Path 'id')
                if ($id -and $id -ne 'all_users' -and [string](Get-MfaValue -InputObject $target -Path 'targetType') -eq 'group' -and -not $groupIds.Contains($id)) {
                    $groupIds.Add($id)
                }
            }
        }
    }

    # The migration state: the explicit read first, then the full reply.
    $migrationState = ''
    $migrationStateSource = ''
    foreach ($source in @(@{ Name = 'select'; Reply = $MigrationStateReply }, @{ Name = 'policy'; Reply = $Policy })) {
        $value = [string](Get-MfaValue -InputObject $source.Reply -Path 'policyMigrationState')
        if (-not [string]::IsNullOrWhiteSpace($value)) {
            $migrationState = $value.Trim()
            $migrationStateSource = $source.Name
            break
        }
    }

    return [pscustomobject]@{
        MigrationState       = $migrationState
        MigrationStateSource = $migrationStateSource
        MigrationStatus      = Get-MfaMigrationStatus -State $migrationState
        Configurations       = $configurations
        GroupIds             = $groupIds.ToArray()
    }
}

# Classifies a policyMigrationState value. Pure. Returns:
#   Complete    migrationComplete: the legacy policies are ignored
#   Incomplete  preMigration or migrationInProgress: the legacy policies are
#               respected, so the tool warns and flags (see Get-MfaMethodSummary)
#   Unknown     no value (missing or null), or a value the tool does not know,
#               such as unknownFutureValue: no warning and no ReviewFlag
# Graph enum values are compared without regard to case (the property's
# description on Learn writes "premigration", its example "preMigration").
function Get-MfaMigrationStatus {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][AllowEmptyString()][string]$State)

    if ([string]::IsNullOrWhiteSpace($State)) { return 'Unknown' }
    $value = $State.Trim()
    if ($value -eq $Script:MethodsPolicyMigrationComplete) { return 'Complete' }
    if ($value -in $Script:MethodsPolicyMigrationIncomplete) { return 'Incomplete' }
    return 'Unknown'
}

# The migration state as one log / Summary.txt text. Pure.
#   preMigration (and every other known value)  ->  preMigration
#   no value                                    ->  unknown
#   a value the tool does not know              ->  unknown (Graph returned 'x')
function Format-MfaMigrationState {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][AllowEmptyString()][string]$State)

    if ((Get-MfaMigrationStatus -State $State) -ne 'Unknown') { return $State.Trim() }
    if ([string]::IsNullOrWhiteSpace($State)) { return 'unknown' }
    return "unknown (Graph returned '$($State.Trim())')"
}

# True when ONE method setting of the authentication methods policy lets the
# user use its method: state enabled, the user included (all_users, the user's
# own ID or a group the user is in) and not excluded. Exclusion always wins.
# -GroupId: the groups the user is in (from checkMemberGroups). Pure.
function Test-MfaMethodEnabledForUser {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][object]$Configuration,
        [Parameter(Mandatory)][string]$UserId,
        [AllowEmptyCollection()][string[]]$GroupId = @()
    )

    if ([string](Get-MfaValue -InputObject $Configuration -Path 'state') -ne 'enabled') { return $false }

    $included = $false
    foreach ($target in @(Get-MfaList -InputObject $Configuration -Path 'includeTargets')) {
        $id = [string](Get-MfaValue -InputObject $target -Path 'id')
        if ($id -eq 'all_users' -or $id -eq $UserId -or $id -in $GroupId) { $included = $true }
    }
    if (-not $included) { return $false }

    foreach ($target in @(Get-MfaList -InputObject $Configuration -Path 'excludeTargets')) {
        $id = [string](Get-MfaValue -InputObject $target -Path 'id')
        if ($id -eq 'all_users' -or $id -eq $UserId -or $id -in $GroupId) { return $false }
    }
    return $true
}

# Sorts a user's registered authentication methods (see the SETTINGS blocks on
# methods). Pure. -Method takes objects with Type (the @odata.type) and
# PhoneType (phones only); -MethodsPolicy is the output of ConvertTo-MfaMethodsPolicy;
# -GroupId the groups the user is in. Returns:
#   IsRegistered        at least one MFA method the policy lets the user use
#   MfaMethods          every registered MFA method, usable or not (as in 1.0.0)
#   UsableMfaMethods    the ones that count toward IsRegistered
#   UnusableMfaMethods  the ones the policy disables for this user
#   OnlyDisabled        registered MFA methods, but the policy disables them all
#   ReviewFlags         method-usability flags for the ReviewFlag column
#   Warnings            one line per method whose usability the tool cannot tell
function Get-MfaMethodSummary {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()][object[]]$Method = @(),
        [Parameter(Mandatory)][object]$MethodsPolicy,
        [Parameter(Mandatory)][string]$UserId,
        [AllowEmptyCollection()][string[]]$GroupId = @()
    )

    $all = [System.Collections.Generic.List[string]]::new()
    $usable = [System.Collections.Generic.List[string]]::new()
    $unusable = [System.Collections.Generic.List[string]]::new()
    $flags = [System.Collections.Generic.List[string]]::new()
    $warnings = [System.Collections.Generic.List[string]]::new()
    $configurations = $MethodsPolicy.Configurations

    foreach ($m in $Method) {
        $type = [string](Get-MfaValue -InputObject $m -Path 'Type') -replace '^#microsoft\.graph\.', ''
        if ($type -in $Script:NonMfaMethodTypes) { continue }

        # Work out the name to show and the settings that govern the method.
        $settingTypes = $null
        $phoneType = ''
        if ($type -eq 'phoneAuthenticationMethod') {
            $phoneType = [string](Get-MfaValue -InputObject $m -Path 'PhoneType')
            $listName = $Script:MfaCapableMethodTypes[$type]
            $detailName = "Phone ($(if ($phoneType) { $phoneType } else { 'no phoneType' }))"
            if ($phoneType -and $Script:PhoneTypeConfigurations.ContainsKey($phoneType)) {
                $settingTypes = @($Script:PhoneTypeConfigurations[$phoneType])
            }
        }
        elseif ($Script:MethodConfigurationTypes.ContainsKey($type)) {
            $listName = $Script:MfaCapableMethodTypes[$type]
            $detailName = $listName
            $settingTypes = @($Script:MethodConfigurationTypes[$type])
        }
        else {
            $listName = "$(if ($type) { $type } else { '(no type)' }) (unknown type)"
            $detailName = $listName
        }
        if (-not $all.Contains($listName)) { $all.Add($listName) }

        # Unknown type (or a phone with an unknown phoneType): counted, flagged.
        if ($null -eq $settingTypes) {
            if (-not $usable.Contains($detailName)) { $usable.Add($detailName) }
            if (-not $flags.Contains($Script:MethodReviewFlag.UnknownType)) { $flags.Add($Script:MethodReviewFlag.UnknownType) }
            $warnings.Add("$detailName is not a method type the tool knows. Counted as usable; check it in the Entra admin center.")
            continue
        }

        # No setting in the policy can turn it off: always usable.
        if ($settingTypes.Count -eq 0) {
            if (-not $usable.Contains($detailName)) { $usable.Add($detailName) }
            continue
        }

        $allowedBy = @(foreach ($settingType in $settingTypes) {
                if ($configurations.ContainsKey($settingType) -and
                    (Test-MfaMethodEnabledForUser -Configuration $configurations[$settingType] -UserId $UserId -GroupId $GroupId)) {
                    $settingType
                }
            })
        $missing = @($settingTypes | Where-Object { -not $configurations.ContainsKey($_) })

        if ($allowedBy.Count -gt 0) {
            if (-not $usable.Contains($detailName)) { $usable.Add($detailName) }
            if ($phoneType -eq 'alternateMobile' -and $allowedBy -notcontains 'voiceAuthenticationMethodConfiguration') {
                if (-not $flags.Contains($Script:MethodReviewFlag.AlternateSmsOnly)) { $flags.Add($Script:MethodReviewFlag.AlternateSmsOnly) }
            }
        }
        elseif ($missing.Count -gt 0) {
            # The policy has no setting the tool expected: it cannot tell. Counted, flagged.
            if (-not $usable.Contains($detailName)) { $usable.Add($detailName) }
            if (-not $flags.Contains($Script:MethodReviewFlag.NoSetting)) { $flags.Add($Script:MethodReviewFlag.NoSetting) }
            $warnings.Add("The authentication methods policy has no $($missing -join ' / ') setting for $detailName. Counted as usable; check it in the Entra admin center.")
        }
        else {
            if (-not $unusable.Contains($detailName)) { $unusable.Add($detailName) }
        }
    }

    $onlyDisabled = $usable.Count -eq 0 -and $unusable.Count -gt 0
    if ($onlyDisabled -and (Get-MfaMigrationStatus -State $MethodsPolicy.MigrationState) -eq 'Incomplete') {
        # The legacy MFA/SSPR policies may still allow what this policy disables.
        # Not when the state is unknown: the tool flags only what Graph reports.
        $flags.Add($Script:MethodReviewFlag.Migration)
    }

    return [pscustomobject]@{
        IsRegistered       = $usable.Count -gt 0
        MfaMethods         = $all -join ', '
        UsableMfaMethods   = $usable -join ', '
        UnusableMfaMethods = $unusable -join ', '
        OnlyDisabled       = $onlyDisabled
        ReviewFlags        = $flags.ToArray()
        Warnings           = $warnings.ToArray()
    }
}

# In scope = account enabled AND userType Member AND not on the exclusion list.
# OutOfScopeReason lists every reason that applies, e.g. "Disabled; Excluded: ...".
function Get-MfaScope {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][object]$User,
        [Parameter(Mandatory)][hashtable]$Exclusion
    )

    $reasons = [System.Collections.Generic.List[string]]::new()

    if ((Get-MfaValue -InputObject $User -Path 'accountEnabled') -ne $true) {
        $reasons.Add('Disabled')
    }

    $userType = [string](Get-MfaValue -InputObject $User -Path 'userType')
    if ($userType -eq 'Guest') {
        $reasons.Add('Guest')
    }
    elseif ($userType -ne 'Member') {
        if (-not $userType) { $userType = '(blank)' }
        $reasons.Add("UserType: $userType")
    }

    $upn = [string](Get-MfaValue -InputObject $User -Path 'userPrincipalName')
    if ($Exclusion.ContainsKey($upn)) {
        $reasons.Add("Excluded: $($Exclusion[$upn])")
    }

    return [pscustomobject]@{
        InScope          = $reasons.Count -eq 0
        OutOfScopeReason = $reasons -join '; '
    }
}

# The verdict logic. Pure: works only on its inputs.
#   IsEnforced = per-user MFA enabled/enforced OR Security Defaults on OR CaCoverage Full
#   EnforcedBy = which of PerUser / SecurityDefaults / ConditionalAccess apply
#   Verdict    = Protected                 (enforced and registered)
#                Enforced, not registered  (enforced, no MFA method)
#                Registered, not enforced  (MFA method, nothing enforces it)
#                Unprotected               (neither)
#   ReviewFlag = "Partial CA coverage - manual review" when CaCoverage is Partial
function Get-MfaVerdict {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$PerUserMfaState,
        [Parameter(Mandatory)][bool]$SecurityDefaultsEnabled,
        [Parameter(Mandatory)][ValidateSet('None', 'Partial', 'Full')][string]$CaCoverage,
        [Parameter(Mandatory)][bool]$IsRegistered
    )

    $enforcedBy = @(
        if ($PerUserMfaState -in 'enabled', 'enforced') { 'PerUser' }
        if ($SecurityDefaultsEnabled) { 'SecurityDefaults' }
        if ($CaCoverage -eq 'Full') { 'ConditionalAccess' }
    )
    $isEnforced = $enforcedBy.Count -gt 0

    $verdict = if ($isEnforced -and $IsRegistered) { 'Protected' }
    elseif ($isEnforced) { 'Enforced, not registered' }
    elseif ($IsRegistered) { 'Registered, not enforced' }
    else { 'Unprotected' }

    return [pscustomobject]@{
        IsEnforced = $isEnforced
        EnforcedBy = $enforcedBy -join ', '
        Verdict    = $verdict
        ReviewFlag = if ($CaCoverage -eq 'Partial') { 'Partial CA coverage - manual review' } else { '' }
    }
}

# Builds one MfaReport.csv row from data already collected. Pure.
function ConvertTo-MfaReportRow {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][object]$User,
        [Parameter(Mandatory)][object]$Scope,
        [Parameter(Mandatory)][string]$PerUserMfaState,
        [Parameter(Mandatory)][object]$Methods,
        [Parameter(Mandatory)][bool]$SecurityDefaultsEnabled,
        [Parameter(Mandatory)][object]$CaResult,
        [Parameter(Mandatory)][object]$Verdict
    )

    # ReviewFlag: the verdict's flag first, then the method-usability flags.
    $reviewFlags = @(
        if ($Verdict.ReviewFlag) { $Verdict.ReviewFlag }
        Get-MfaList -InputObject $Methods -Path 'ReviewFlags'
    )

    # The column order here is the column order of MfaReport.csv.
    return [pscustomobject]@{
        UserPrincipalName  = [string](Get-MfaValue -InputObject $User -Path 'userPrincipalName')
        DisplayName        = [string](Get-MfaValue -InputObject $User -Path 'displayName')
        UserId             = [string](Get-MfaValue -InputObject $User -Path 'id')
        AccountEnabled     = (Get-MfaValue -InputObject $User -Path 'accountEnabled') -eq $true
        UserType           = [string](Get-MfaValue -InputObject $User -Path 'userType')
        InScope            = $Scope.InScope
        OutOfScopeReason   = $Scope.OutOfScopeReason
        PerUserMfaState    = $PerUserMfaState
        MfaMethods         = $Methods.MfaMethods
        UsableMfaMethods   = [string](Get-MfaValue -InputObject $Methods -Path 'UsableMfaMethods')
        UnusableMfaMethods = [string](Get-MfaValue -InputObject $Methods -Path 'UnusableMfaMethods')
        IsRegistered       = $Methods.IsRegistered
        SecurityDefaults   = if ($SecurityDefaultsEnabled) { 'On' } else { 'Off' }
        CaCoverage         = $CaResult.Coverage
        CaPolicies         = $CaResult.PolicyNames -join '; '
        EnforcedBy         = $Verdict.EnforcedBy
        Verdict            = $Verdict.Verdict
        ReviewFlag         = $reviewFlags -join '; '
    }
}

# True when a report row's usable MFA methods are all phones (SMS or voice).
function Test-MfaRowPhoneOnly {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][object]$Row)

    $names = @(([string]$Row.UsableMfaMethods) -split ', ' | Where-Object { $_ })
    if ($names.Count -eq 0) { return $false }
    return @($names | Where-Object { $_ -notlike 'Phone (*' }).Count -eq 0
}

# Totals for Summary.txt and the console. Pure (-Today defaults to today's date;
# it decides whether the SMS and voice retirement warning applies).
function Get-MfaSummary {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Row,
        [Parameter(Mandatory)][object]$TenantPolicy,
        [datetime]$Today = (Get-Date).Date
    )

    $inScope = @($Row | Where-Object { $_.InScope })
    $verdictCounts = [ordered]@{}
    foreach ($verdict in $Script:Verdicts) {
        $verdictCounts[$verdict] = [pscustomobject]@{
            InScope = @($inScope | Where-Object { $_.Verdict -eq $verdict }).Count
            All     = @($Row | Where-Object { $_.Verdict -eq $verdict }).Count
        }
    }

    # Registered MFA methods, but the authentication methods policy disables them all.
    $onlyDisabled = { -not $_.UsableMfaMethods -and $_.UnusableMfaMethods }
    # Any method-usability ReviewFlag (unknown type, missing setting, SMS-only
    # alternate mobile, migration incomplete).
    $usabilityFlagged = {
        $flagText = [string]$_.ReviewFlag
        @($Script:MethodReviewFlag.Values | Where-Object { $flagText.Contains($_) }).Count -gt 0
    }

    # In-scope coverage % = (Protected + Enforced, not registered) / in-scope users
    $coverage = $null
    if ($inScope.Count -gt 0) {
        $covered = $verdictCounts['Protected'].InScope + $verdictCounts['Enforced, not registered'].InScope
        $coverage = [Math]::Round(100 * $covered / $inScope.Count, 1)
    }

    # policyMigrationState ('' when Graph gave none) and its status.
    $migrationState = [string](Get-MfaValue -InputObject $TenantPolicy -Path 'MethodsPolicy.MigrationState')

    return [pscustomobject]@{
        TotalUsers                 = $Row.Count
        InScopeUsers               = $inScope.Count
        VerdictCounts              = $verdictCounts
        CoveragePercent            = $coverage
        SecurityDefaultsEnabled    = $TenantPolicy.SecurityDefaultsEnabled
        MfaCaPolicies              = @($TenantPolicy.MfaPolicies)
        ReportOnlyMfaPolicies      = @($TenantPolicy.ReportOnlyMfaPolicyNames)
        PartialCaUsers             = @($Row | Where-Object { $_.CaCoverage -eq 'Partial' }).Count
        PartialCaUsersInScope      = @($inScope | Where-Object { $_.CaCoverage -eq 'Partial' }).Count
        MethodsPolicyMigration     = $migrationState
        MigrationStatus            = Get-MfaMigrationStatus -State $migrationState
        OnlyDisabledUsers          = @($Row | Where-Object $onlyDisabled).Count
        OnlyDisabledUsersInScope   = @($inScope | Where-Object $onlyDisabled).Count
        CheckUsabilityUsers        = @($Row | Where-Object $usabilityFlagged).Count
        CheckUsabilityUsersInScope = @($inScope | Where-Object $usabilityFlagged).Count
        MigrationFlagUsers         = @($Row | Where-Object { ([string]$_.ReviewFlag).Contains($Script:MethodReviewFlag.Migration) }).Count
        PhoneOnlyUsers             = @($Row | Where-Object { Test-MfaRowPhoneOnly -Row $_ }).Count
        PhoneOnlyUsersInScope      = @($inScope | Where-Object { Test-MfaRowPhoneOnly -Row $_ }).Count
        PhoneRetirementApplies     = $Today -ge $Script:PhoneRetirementDate
    }
}

# Turns the summary into the text lines of Summary.txt (and the console). Pure.
function Format-MfaSummary {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][object]$Summary,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][string]$TenantDomain,
        [Parameter(Mandatory)][string]$RunId
    )

    $culture = [cultureinfo]::InvariantCulture
    $coverageText = if ($null -eq $Summary.CoveragePercent) { 'n/a (no in-scope users)' }
    else { [string]::Format($culture, '{0:0.0} %', $Summary.CoveragePercent) }

    "$Title - $TenantDomain - run $RunId"
    "Created $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') by MFA Audit Tool v$($Script:ToolVersion)"
    ''
    'USERS'
    '  Total users                          {0,6}' -f $Summary.TotalUsers
    '  In scope                             {0,6}   (enabled members, not excluded)' -f $Summary.InScopeUsers
    '  Out of scope                         {0,6}' -f ($Summary.TotalUsers - $Summary.InScopeUsers)
    ''
    'VERDICTS                             In scope   All users'
    foreach ($verdict in $Summary.VerdictCounts.Keys) {
        '  {0,-30} {1,10} {2,11}' -f $verdict, $Summary.VerdictCounts[$verdict].InScope, $Summary.VerdictCounts[$verdict].All
    }
    ''
    "IN-SCOPE MFA COVERAGE                {0}" -f $coverageText
    '  = (Protected + Enforced, not registered) / in-scope users'
    ''
    'HOW MFA IS REQUIRED IN THIS TENANT'
    '  Security Defaults                    {0}' -f $(if ($Summary.SecurityDefaultsEnabled) { 'ON' } else { 'Off' })
    '  Enabled CA policies requiring MFA    {0}' -f $Summary.MfaCaPolicies.Count
    foreach ($policy in $Summary.MfaCaPolicies) {
        $line = "    - $($policy.Name)"
        if ($policy.IsMicrosoftManaged) { $line += ' [Microsoft-managed]' }
        if ($policy.Narrowing.Count -gt 0) { $line += " (narrowed: $($policy.Narrowing -join ', '))" }
        $line
    }
    if ($Summary.ReportOnlyMfaPolicies.Count -gt 0) {
        '  Report-only CA policies requiring MFA (NOT enforced, not counted):'
        foreach ($name in $Summary.ReportOnlyMfaPolicies) { "    - $name" }
    }
    '  Users with Partial CA coverage       {0,6}   ({1} in scope; see ReviewFlag in the report)' -f $Summary.PartialCaUsers, $Summary.PartialCaUsersInScope
    ''
    'AUTHENTICATION METHODS POLICY'
    '  Migration state                      {0}' -f (Format-MfaMigrationState -State $Summary.MethodsPolicyMigration)
    '  Only MFA methods disabled by policy  {0,6}   ({1} in scope; registered, but none usable: IsRegistered False)' -f $Summary.OnlyDisabledUsers, $Summary.OnlyDisabledUsersInScope
    '  Method usability to check by hand    {0,6}   ({1} in scope; see ReviewFlag in the report)' -f $Summary.CheckUsabilityUsers, $Summary.CheckUsabilityUsersInScope
    if ($Summary.MigrationStatus -eq 'Incomplete') {
        '  WARNING: the migration to the authentication methods policy is not complete. Until it'
        '  is, "legacy policies are respected": the legacy MFA and SSPR policies may still let'
        '  users use a method this policy disables. {0} user(s) whose verdict depends on such a' -f $Summary.MigrationFlagUsers
        '  method are flagged "Authentication methods policy migration incomplete".'
    }
    if ($Summary.PhoneRetirementApplies -and $Summary.PhoneOnlyUsers -gt 0) {
        '  WARNING: Microsoft-provided SMS and voice authentication is retired from 2027-02-01'
        '  (2027-07-01 for Global Administrators and external users). {0} user(s) ({1} in scope)' -f $Summary.PhoneOnlyUsers, $Summary.PhoneOnlyUsersInScope
        '  can use only a phone for MFA (UsableMfaMethods in the report).'
    }
}


# The guard for modes 2 and 3 (R-06), plus the exclusion and admin-role rules.
# Decides whether per-user MFA may be changed for ONE user. Pure.
# Checked in this order; the first rule that applies decides:
#   1. On the exclusion list            -> never changed.
#   2. Holds an admin role, and the operator is not a Global Administrator
#                                        -> skipped.
#   3. Only when turning per-user MFA ON (Enabled or Enforced):
#        Security Defaults is on         -> skipped (must not be combined).
#        A Conditional Access policy that requires MFA targets the user
#        (Full OR Partial)               -> skipped (must not be stacked).
# Restoring to Disabled passes rule 3 with a warning, because turning per-user
# MFA off is what Microsoft recommends when SD or CA already require MFA.
# Returns: Allowed (true/false), Reason (why not), Warning (allowed, but note this).
function Test-MfaGuard {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][ValidateSet('Enabled', 'Enforced', 'Disabled')][string]$TargetState,
        [Parameter(Mandatory)][bool]$SecurityDefaultsEnabled,
        [Parameter(Mandatory)][ValidateSet('None', 'Partial', 'Full')][string]$CaCoverage,
        [AllowEmptyString()][string]$CaPolicies = '',
        [AllowEmptyString()][string]$ExclusionReason = '',
        [Parameter(Mandatory)][bool]$UserHoldsRole,
        [Parameter(Mandatory)][bool]$OperatorIsGlobalAdministrator
    )

    $result = [pscustomobject]@{ Allowed = $false; Reason = ''; Warning = '' }

    if ($ExclusionReason) {
        $result.Reason = "on the exclusion list ($ExclusionReason). Excluded users are never changed."
        return $result
    }
    if ($UserHoldsRole -and -not $OperatorIsGlobalAdministrator) {
        $result.Reason = 'holds an admin (directory) role. Only a Global Administrator may change per-user MFA for admins.'
        return $result
    }

    if ($TargetState -ne 'Disabled') {
        if ($SecurityDefaultsEnabled) {
            $result.Reason = 'Security Defaults is ON in this tenant. Per-user MFA must not be combined with Security Defaults.'
            return $result
        }
        if ($CaCoverage -ne 'None') {
            $result.Reason = "targeted by a Conditional Access policy that requires MFA ($CaCoverage coverage: $CaPolicies). Per-user MFA must not be stacked on Conditional Access."
            return $result
        }
    }
    elseif ($SecurityDefaultsEnabled -or $CaCoverage -ne 'None') {
        $result.Warning = 'Security Defaults or a Conditional Access MFA policy also applies to this user. Restoring per-user MFA to Disabled is allowed.'
    }

    $result.Allowed = $true
    return $result
}

# Picks the users EnforceAll will change. Pure (no Graph calls).
# Only in-scope users whose per-user MFA is 'disabled' are looked at; everyone
# else is left alone without a ChangeLog row: users already Enabled/Enforced
# need no change, and out-of-scope users (excluded, sign-in blocked, guests)
# are never changed by EnforceAll. Each remaining user goes through the same
# guard as EnforceUser (Test-MfaGuard). Returns:
#   Targets  the report rows of the users to set to Enforced
#   Skipped  one object per user the guard held back: Row and Reason
# RoleHolderId: IDs of users who hold an admin role. Only needed when the
# operator is not a Global Administrator.
function Get-MfaEnforcementTarget {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Row,
        [Parameter(Mandatory)][bool]$SecurityDefaultsEnabled,
        [Parameter(Mandatory)][bool]$OperatorIsGlobalAdministrator,
        [AllowEmptyCollection()][string[]]$RoleHolderId = @()
    )

    $targets = [System.Collections.Generic.List[object]]::new()
    $skipped = [System.Collections.Generic.List[object]]::new()

    foreach ($r in $Row) {
        if (-not $r.InScope -or $r.PerUserMfaState -ne 'disabled') { continue }

        $guardParams = @{
            TargetState                   = 'Enforced'
            SecurityDefaultsEnabled       = $SecurityDefaultsEnabled
            CaCoverage                    = $r.CaCoverage
            CaPolicies                    = $r.CaPolicies
            UserHoldsRole                 = $RoleHolderId -contains $r.UserId
            OperatorIsGlobalAdministrator = $OperatorIsGlobalAdministrator
        }
        $guard = Test-MfaGuard @guardParams
        if ($guard.Allowed) { $targets.Add($r) }
        else { $skipped.Add([pscustomobject]@{ Row = $r; Reason = $guard.Reason }) }
    }

    return [pscustomobject]@{
        Targets = $targets.ToArray()
        Skipped = $skipped.ToArray()
    }
}

# =============================================================================
# DATA COLLECTION (Graph reads)
# =============================================================================

# Reads the authentication methods policy (method settings are expanded on GET)
# and logs each method setting the tool uses. A read error stops the run, like
# every other read: method usability is never guessed.
# The migration state is also read on its own, with
# $select=policyMigrationState, because Graph has been seen to leave it out of
# the full reply. Learn says this GET "doesn't support any optional query
# parameters", so a refusal of that read (HTTP 400) is not an error: the value
# of the full reply is used, or the state is unknown. Any other error stops.
function Get-MfaMethodsPolicy {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $reply = Invoke-MfaGraphRequest -Method GET -Uri $Script:MethodsPolicyUri

    $stateReply = $null
    try {
        $stateReply = Invoke-MfaGraphRequest -Method GET -Uri $Script:MethodsPolicyMigrationStateUri
    }
    catch {
        if ((Get-MfaGraphStatusCode -ErrorRecord $_) -ne 400) { throw }
        Write-RunLog -Level Detail -Message "Graph refused the explicit read of the migration state; using the full policy reply. $($_.Exception.Message)"
    }

    $policy = ConvertTo-MfaMethodsPolicy -Policy $reply -MigrationStateReply $stateReply

    # INFO for every value; the WARNING only for a migration Graph reports as
    # not complete (preMigration, migrationInProgress). Unknown: INFO only.
    Write-RunLog -Message "Authentication methods policy migration state: $(Format-MfaMigrationState -State $policy.MigrationState)"
    $source = switch ($policy.MigrationStateSource) {
        'select' { 'the explicit read (GET policies/authenticationMethodsPolicy?$select=policyMigrationState)' }
        'policy' { 'the full policy reply (GET policies/authenticationMethodsPolicy)' }
        default { 'neither read: Graph returned no value (missing or null)' }
    }
    Write-RunLog -Level Detail -Message "Migration state source: $source"
    if ($policy.MigrationStatus -eq 'Incomplete') {
        Write-RunLog -Level Warning -Message "The authentication methods policy migration is not complete ($($policy.MigrationState)): the legacy MFA and SSPR policies may still allow a method this policy disables. Users whose verdict depends on such a method get a ReviewFlag."
    }
    foreach ($type in ($policy.Configurations.Keys | Sort-Object)) {
        $configuration = $policy.Configurations[$type]
        $id = [string](Get-MfaValue -InputObject $configuration -Path 'id')
        $include = @(Get-MfaList -InputObject $configuration -Path 'includeTargets' | ForEach-Object { [string](Get-MfaValue -InputObject $_ -Path 'id') })
        $exclude = @(Get-MfaList -InputObject $configuration -Path 'excludeTargets')
        $targets = if ($include -contains 'all_users') { 'all users' } else { "$($include.Count) target(s)" }
        Write-RunLog -Message "  Method setting $(if ($id) { $id } else { $type }): $([string](Get-MfaValue -InputObject $configuration -Path 'state')) (include: $targets; exclude: $($exclude.Count))"
    }
    return $policy
}

# Reads the tenant-wide MFA settings: Security Defaults, the Conditional
# Access policies and the authentication methods policy. Returns:
#   SecurityDefaultsEnabled, CaPolicyCount,
#   MfaPolicies              (enabled policies that require MFA),
#   ReportOnlyMfaPolicyNames (report-only policies that would require MFA),
#   ReferencedGroupIds       (groups the MFA policies include or exclude),
#   UsesRoles                (whether any MFA policy includes or excludes roles),
#   MethodsPolicy            (see ConvertTo-MfaMethodsPolicy),
#   LookupGroupIds           (ReferencedGroupIds + the groups the methods
#                             policy targets: the groups checked per user)
function Get-MfaTenantPolicy {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $securityDefaults = Invoke-MfaGraphRequest -Method GET -Uri 'v1.0/policies/identitySecurityDefaultsEnforcementPolicy'
    $sdEnabled = (Get-MfaValue -InputObject $securityDefaults -Path 'isEnabled') -eq $true
    Write-RunLog -Message "Security Defaults: $(if ($sdEnabled) { 'ON' } else { 'Off' })"

    $allPolicies = @(Invoke-MfaGraphRequest -Method GET -Uri 'v1.0/identity/conditionalAccess/policies')
    $mfaPolicies = @($allPolicies | Where-Object { Test-MfaCaPolicyRequiresMfa -Policy $_ } | ForEach-Object { ConvertTo-MfaCaPolicyInfo -Policy $_ })
    $reportOnlyNames = @($allPolicies |
            Where-Object { (Get-MfaValue -InputObject $_ -Path 'state') -eq 'enabledForReportingButNotEnforced' -and (Test-MfaCaGrantRequiresMfa -Policy $_) } |
            ForEach-Object { [string](Get-MfaValue -InputObject $_ -Path 'displayName') })

    Write-RunLog -Message "Conditional Access policies: $($allPolicies.Count), of which $($mfaPolicies.Count) enabled and requiring MFA."
    foreach ($policy in $mfaPolicies) {
        $flags = @(
            if ($policy.IsMicrosoftManaged) { 'Microsoft-managed' }
            if ($policy.Narrowing.Count -gt 0) { "narrowed: $($policy.Narrowing -join ', ')" } else { 'all apps, no narrowing conditions' }
        )
        Write-RunLog -Message "  MFA policy: $($policy.Name) ($($flags -join '; '))"
    }
    foreach ($name in $reportOnlyNames) {
        Write-RunLog -Message "  Report-only (not enforced, not counted): $name"
    }

    $groupIds = @($mfaPolicies | ForEach-Object {
            Get-MfaList -InputObject $_.Users -Path 'includeGroups'
            Get-MfaList -InputObject $_.Users -Path 'excludeGroups'
        } | Select-Object -Unique)
    $usesRoles = @($mfaPolicies | ForEach-Object {
            Get-MfaList -InputObject $_.Users -Path 'includeRoles'
            Get-MfaList -InputObject $_.Users -Path 'excludeRoles'
        }).Count -gt 0

    $methodsPolicy = Get-MfaMethodsPolicy
    $lookupGroupIds = @(@($groupIds) + @($methodsPolicy.GroupIds) | Select-Object -Unique)

    return [pscustomobject]@{
        SecurityDefaultsEnabled  = $sdEnabled
        CaPolicyCount            = $allPolicies.Count
        MfaPolicies              = $mfaPolicies
        ReportOnlyMfaPolicyNames = $reportOnlyNames
        ReferencedGroupIds       = $groupIds
        UsesRoles                = $usesRoles
        MethodsPolicy            = $methodsPolicy
        LookupGroupIds           = $lookupGroupIds
    }
}

# Reads every user in the tenant (members and guests, enabled and disabled).
function Get-MfaUserList {
    [CmdletBinding()]
    [OutputType([object])]
    param()

    return Invoke-MfaGraphRequest -Method GET -Uri 'v1.0/users?$select=id,userPrincipalName,displayName,accountEnabled,userType&$top=999'
}

# Reads a user's per-user MFA state (beta endpoint): disabled, enabled or enforced.
function Get-MfaPerUserState {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$UserId)

    $reply = Invoke-MfaGraphRequest -Method GET -Uri "beta/users/$UserId/authentication/requirements"
    $state = [string](Get-MfaValue -InputObject $reply -Path 'perUserMfaState')
    if (-not $state) { throw "Graph returned no per-user MFA state for user $UserId." }
    return $state.ToLowerInvariant()
}

# Returns every authentication method a user has registered, as objects with
# Type (the @odata.type) and PhoneType (mobile, alternateMobile or office for
# phones; empty for other methods).
function Get-MfaUserMethod {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][string]$UserId)

    $methods = @(Invoke-MfaGraphRequest -Method GET -Uri "v1.0/users/$UserId/authentication/methods")
    foreach ($m in $methods) {
        [pscustomobject]@{
            Type      = [string]$m['@odata.type']
            PhoneType = [string](Get-MfaValue -InputObject $m -Path 'phoneType')
        }
    }
}

# Returns which of the given groups the user is a member of, directly or
# through nested groups (checkMemberGroups is transitive). At most 20 group IDs
# fit in one call, so longer lists are sent in batches.
function Get-MfaUserGroupMatch {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$UserId,
        [AllowEmptyCollection()][string[]]$GroupId = @()
    )

    $size = $Script:CheckMemberGroupsBatchSize
    for ($start = 0; $start -lt $GroupId.Count; $start += $size) {
        $end = [Math]::Min($start + $size, $GroupId.Count) - 1
        $batch = @($GroupId[$start..$end])
        $reply = Invoke-MfaGraphRequest -Method POST -Uri "v1.0/users/$UserId/checkMemberGroups" -Body @{ groupIds = $batch }
        Get-MfaList -InputObject $reply -Path 'value'
    }
}

# Returns the role definition IDs of the user's active directory role
# assignments (for built-in roles this is the role template ID). Each user is
# read once per run; later calls use the copy in $Script:Run.RoleCache.
function Get-MfaUserRoleId {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$UserId)

    if (-not $Script:Run.RoleCache.ContainsKey($UserId)) {
        $filter = [uri]::EscapeDataString("principalId eq '$UserId'")
        $assignments = @(Invoke-MfaGraphRequest -Method GET -Uri "v1.0/roleManagement/directory/roleAssignments?`$filter=$filter&`$select=roleDefinitionId")
        $Script:Run.RoleCache[$UserId] = @($assignments | ForEach-Object { [string]$_['roleDefinitionId'] } | Where-Object { $_ } | Select-Object -Unique)
    }
    return $Script:Run.RoleCache[$UserId]
}

# Reads everything about ONE user and returns their MfaReport.csv row.
# Group lookups are only made when an MFA policy or an enabled method setting
# targets groups; role lookups only when an MFA policy uses roles.
function Get-MfaUserReportRow {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][object]$User,
        [Parameter(Mandatory)][object]$TenantPolicy,
        [Parameter(Mandatory)][hashtable]$Exclusion
    )

    $userId = [string]$User['id']
    $perUserState = Get-MfaPerUserState -UserId $userId

    $groupIds = @()
    if ($TenantPolicy.LookupGroupIds.Count -gt 0) {
        $groupIds = @(Get-MfaUserGroupMatch -UserId $userId -GroupId $TenantPolicy.LookupGroupIds)
    }
    $methodParams = @{
        Method        = @(Get-MfaUserMethod -UserId $userId)
        MethodsPolicy = $TenantPolicy.MethodsPolicy
        UserId        = $userId
        GroupId       = $groupIds
    }
    $methods = Get-MfaMethodSummary @methodParams
    foreach ($warning in $methods.Warnings) {
        Write-RunLog -Level Warning -Message "$([string]$User['userPrincipalName']): $warning"
    }

    $roleIds = @()
    if ($TenantPolicy.UsesRoles) { $roleIds = @(Get-MfaUserRoleId -UserId $userId) }
    $caResult = Get-MfaCaCoverage -Policy $TenantPolicy.MfaPolicies -UserId $userId -GroupId $groupIds -RoleId $roleIds

    $scope = Get-MfaScope -User $User -Exclusion $Exclusion
    $verdict = Get-MfaVerdict -PerUserMfaState $perUserState -SecurityDefaultsEnabled $TenantPolicy.SecurityDefaultsEnabled -CaCoverage $caResult.Coverage -IsRegistered $methods.IsRegistered

    $rowParams = @{
        User                    = $User
        Scope                   = $scope
        PerUserMfaState         = $perUserState
        Methods                 = $methods
        SecurityDefaultsEnabled = $TenantPolicy.SecurityDefaultsEnabled
        CaResult                = $caResult
        Verdict                 = $verdict
    }
    return ConvertTo-MfaReportRow @rowParams
}

# The full data collection of Report mode (also step 1 of EnforceAll, and its
# "after" check). Reads the tenant-wide settings, every user, and each user's
# details. Returns TenantPolicy and Rows (one MfaReport.csv row per user).
# Any Graph error stops the run: a half-read tenant is never used for decisions.
# -SkipExclusionCheck: for the EnforceAll after-check, so the "exclusion entry
# matches no user" warnings are not shown a second time.
function Get-MfaTenantReport {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][hashtable]$Exclusion,
        [switch]$SkipExclusionCheck
    )

    Write-RunLog -Level Step -Message 'Reading tenant-wide MFA settings'
    $tenantPolicy = Get-MfaTenantPolicy

    Write-RunLog -Level Step -Message 'Reading users'
    $users = @(Get-MfaUserList | Sort-Object { [string]$_['userPrincipalName'] })
    Write-RunLog -Message "Found $($users.Count) user(s)."
    if (-not $SkipExclusionCheck) { Test-MfaExclusionUpn -User $users -Exclusion $Exclusion }

    Write-RunLog -Level Step -Message "Reading per-user MFA state, MFA methods and policy coverage for $($users.Count) user(s)"
    $rows = [System.Collections.Generic.List[object]]::new()
    $count = 0
    foreach ($user in $users) {
        $count++
        $upn = [string]$user['userPrincipalName']
        Write-Progress -Activity 'Reading users' -Status "$count of $($users.Count): $upn" -PercentComplete (100 * $count / $users.Count)
        $row = Get-MfaUserReportRow -User $user -TenantPolicy $tenantPolicy -Exclusion $Exclusion
        Write-RunLog -Level Detail -Message "$upn : $($row.Verdict) (per-user $($row.PerUserMfaState), CA $($row.CaCoverage), in scope $($row.InScope))"
        $rows.Add($row)
    }
    Write-Progress -Activity 'Reading users' -Completed

    return [pscustomobject]@{
        TenantPolicy = $tenantPolicy
        Rows         = $rows.ToArray()
    }
}


# =============================================================================
# CHANGES (the only code that writes to the tenant)
# =============================================================================

# Reads ONE user by UPN. Returns $null when no such user exists (HTTP 404).
function Get-MfaUserByUpn {
    [CmdletBinding()]
    [OutputType([object])]
    param([Parameter(Mandatory)][string]$UserPrincipalName)

    # Encode characters that would break the URL (e.g. # in guest UPNs), but
    # keep the @ as it is, which is how Graph's own examples write it.
    $upnInUrl = [uri]::EscapeDataString($UserPrincipalName).Replace('%40', '@')
    try {
        return Invoke-MfaGraphRequest -Method GET -Uri "v1.0/users/$upnInUrl`?`$select=id,userPrincipalName,displayName,accountEnabled,userType"
    }
    catch {
        if ((Get-MfaGraphStatusCode -ErrorRecord $_) -eq 404) { return $null }
        throw
    }
}

# THE ONLY function that changes anything in the tenant: sets one user's
# per-user MFA state (PATCH, beta endpoint). Wrapped in ShouldProcess, so
# -WhatIf never sends it and -Confirm asks first.
# Returns $true when the change was sent, $false when -WhatIf/-Confirm held it back.
function Set-MfaPerUserState {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$UserId,
        [Parameter(Mandatory)][string]$UserPrincipalName,
        [Parameter(Mandatory)][ValidateSet('disabled', 'enabled', 'enforced')][string]$State
    )

    if (-not $PSCmdlet.ShouldProcess($UserPrincipalName, "Set per-user MFA to $State")) { return $false }

    $Script:Run.ChangesAttempted = $true
    $null = Invoke-MfaGraphRequest -Method PATCH -Uri "beta/users/$UserId/authentication/requirements" -Body @{ perUserMfaState = $State.ToLowerInvariant() }
    return $true
}

# Reads a user's per-user MFA state back after a change. Graph can take a few
# seconds to show a change, so a mismatch is read again (up to 3 reads, 5
# seconds apart). Returns the last state read.
function Wait-MfaPerUserState {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$UserId,
        [Parameter(Mandatory)][string]$ExpectedState
    )

    $state = ''
    foreach ($attempt in 1..3) {
        $state = Get-MfaPerUserState -UserId $UserId
        if ($state -eq $ExpectedState -or $attempt -eq 3) { break }
        Start-Sleep -Seconds 5
    }
    return $state
}


# =============================================================================
# REPORT FILES, SNAPSHOT AND CHANGE LOG
# =============================================================================

# Writes report rows to <FileName> in the run folder; returns the full path.
function Export-MfaReportCsv {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Row,
        [Parameter(Mandatory)][string]$FileName
    )

    $path = Join-Path -Path $Script:Run.RunFolder -ChildPath $FileName
    # utf8BOM so Excel shows accented names correctly.
    $Row | Export-Csv -LiteralPath $path -Encoding utf8BOM -WhatIf:$false
    Write-RunLog -Message "Wrote $path"
    return $path
}

# Saves Snapshot-<RunId>.csv: the per-user MFA state of every user about to be
# changed, BEFORE any change. This file is the restore source (see RESTORE in
# the help): run EnforceUser with -TargetState = the PerUserMfaState saved here.
function Export-MfaSnapshot {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][object[]]$Row)

    $timestamp = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
    $snapshot = foreach ($r in $Row) {
        [pscustomobject]@{
            Timestamp         = $timestamp
            RunId             = $Script:Run.RunId
            TenantId          = $Script:Run.TenantId
            UserPrincipalName = $r.UserPrincipalName
            UserId            = $r.UserId
            PerUserMfaState   = $r.PerUserMfaState
            Verdict           = $r.Verdict
        }
    }
    $path = Export-MfaReportCsv -Row @($snapshot) -FileName "Snapshot-$($Script:Run.RunId).csv"
    Write-RunLog -Level Success -Message "Snapshot of $(@($snapshot).Count) user(s) saved before any change (restore source)."
    return $path
}

# Appends one row to <OutputPath>\<default-domain>\ChangeLog.csv, which keeps
# growing across runs. Result: Success, Failed, Skipped or WhatIf.
# Written with -WhatIf:$false so dry runs are logged too.
function Add-MfaChangeLogEntry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$UserPrincipalName,
        [AllowEmptyString()][string]$UserId = '',
        [AllowEmptyString()][string]$OldState = '',
        [AllowEmptyString()][string]$NewState = '',
        [Parameter(Mandatory)][ValidateSet('Success', 'Failed', 'Skipped', 'WhatIf')][string]$Result,
        [AllowEmptyString()][string]$Message = ''
    )

    $entry = [pscustomobject]@{
        TimestampUtc      = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
        RunId             = $Script:Run.RunId
        Operator          = $Script:Run.Operator
        TenantId          = $Script:Run.TenantId
        TenantDomain      = $Script:Run.TenantDomain
        Mode              = $Script:Run.Mode
        UserPrincipalName = $UserPrincipalName
        UserId            = $UserId
        OldState          = $OldState
        NewState          = $NewState
        Result            = $Result
        Message           = $Message
    }
    $entry | Export-Csv -LiteralPath $Script:Run.ChangeLogPath -Append -Encoding utf8BOM -WhatIf:$false
}

# Shows the summary lines on screen.
function Show-MfaSummary {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string[]]$Line)

    Write-Host ''
    foreach ($text in $Line) {
        if ($text -cmatch '^[A-Z][A-Z -]+') { Write-Host $text -ForegroundColor Cyan }
        else { Write-Host $text }
    }
    Write-Host ''
}

# Writes MfaReport<Suffix>.csv and Summary<Suffix>.txt to the run folder and
# shows the summary. Suffix is '' for the main report and '-After' for the
# EnforceAll after-check. Written with -WhatIf:$false so dry runs get them too.
function Export-MfaRunReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Collection,
        [AllowEmptyString()][string]$Suffix = '',
        [Parameter(Mandatory)][string]$Title
    )

    $null = Export-MfaReportCsv -Row $Collection.Rows -FileName "MfaReport$Suffix.csv"

    $summary = Get-MfaSummary -Row $Collection.Rows -TenantPolicy $Collection.TenantPolicy
    $lines = @(Format-MfaSummary -Summary $summary -Title $Title -TenantDomain $Script:Run.TenantDomain -RunId $Script:Run.RunId)
    $summaryPath = Join-Path -Path $Script:Run.RunFolder -ChildPath "Summary$Suffix.txt"
    Set-Content -LiteralPath $summaryPath -Value $lines -Encoding utf8 -WhatIf:$false
    Write-RunLog -Message "Wrote $summaryPath"

    $coverageText = if ($null -eq $summary.CoveragePercent) { 'n/a' } else { [string]::Format([cultureinfo]::InvariantCulture, '{0:0.0} %', $summary.CoveragePercent) }
    Write-RunLog -Message "$($Title): $($summary.TotalUsers) users, $($summary.InScopeUsers) in scope, in-scope coverage $coverageText."
    Show-MfaSummary -Line $lines
}

# Shows the users EnforceAll is about to change, as a table.
function Show-MfaTargetTable {
    [CmdletBinding()]
    param([Parameter(Mandatory)][object[]]$Row)

    $table = $Row |
        Select-Object -Property UserPrincipalName, DisplayName, PerUserMfaState, MfaMethods, Verdict |
        Format-Table -AutoSize -Wrap |
        Out-String -Width 250
    Write-Host $table.TrimEnd()
    Write-Host ''
}

# Saves WhatIf-<RunId>.csv on an EnforceAll -WhatIf run: the users a real run
# would change, their current state and the new state. Returns the path.
function Export-MfaWhatIfPlan {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][object[]]$Row)

    $plan = foreach ($r in $Row) {
        [pscustomobject]@{
            UserPrincipalName = $r.UserPrincipalName
            DisplayName       = $r.DisplayName
            UserId            = $r.UserId
            PerUserMfaState   = $r.PerUserMfaState
            NewState          = 'enforced'
            MfaMethods        = $r.MfaMethods
            Verdict           = $r.Verdict
        }
    }
    return Export-MfaReportCsv -Row @($plan) -FileName "WhatIf-$($Script:Run.RunId).csv"
}

# =============================================================================
# MODES
# =============================================================================

# MODE 1 - Report (read-only). Collects everything and writes MfaReport.csv,
# Summary.txt and RunLog.txt. Sends no change to Graph.
function Invoke-MfaReportMode {
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)][hashtable]$Context)

    $collection = Get-MfaTenantReport -Exclusion $Context.Exclusion
    Export-MfaRunReport -Collection $collection -Title 'MFA report'
    Write-RunLog -Level Success -Message 'Report complete. Nothing was changed (Report mode is read-only).'
    return 0
}

# MODE 2 - EnforceUser. Sets per-user MFA for ONE user to -TargetState
# (default Enforced). Also the restore tool: -TargetState Disabled/Enabled/
# Enforced puts a user back to the state saved in a snapshot.
# Order: find user -> exclusion -> collect -> admin role + guard ->
#        already there? -> -WhatIf? -> snapshot -> change -> read back.
function Invoke-MfaEnforceUserMode {
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)][hashtable]$Context)

    $newState = $Context.TargetState.ToLowerInvariant()
    if ($newState -eq 'disabled') {
        Write-RunLog -Level Warning -Message "-TargetState Disabled turns per-user MFA OFF. Use it only to restore a user to the state saved in a snapshot (see RESTORE in the help)."
    }

    # --- 1. Find the user (an unknown UPN stops here) ----------------------
    Write-RunLog -Level Step -Message "Reading user $($Context.UserPrincipalName)"
    $user = Get-MfaUserByUpn -UserPrincipalName $Context.UserPrincipalName
    if ($null -eq $user) {
        Write-RunLog -Level Error -Message "User $($Context.UserPrincipalName) was not found in $($Context.Tenant.DefaultDomain). Check the spelling. Nothing was changed."
        return 1
    }
    $upn = [string]$user['userPrincipalName']
    $userId = [string]$user['id']

    # --- 2. Excluded users are refused before anything else is read --------
    if ($Context.Exclusion.ContainsKey($upn)) {
        $reason = "$upn is on the exclusion list ($($Context.Exclusion[$upn])). Excluded users are never changed. Nothing was changed."
        Write-RunLog -Level Error -Message "Refused: $reason"
        Add-MfaChangeLogEntry -UserPrincipalName $upn -UserId $userId -NewState $newState -Result Skipped -Message "Refused: $reason"
        return 1
    }

    # --- 3. Collect this user's data and the tenant-wide settings ---------
    Write-RunLog -Level Step -Message 'Reading tenant-wide MFA settings'
    $tenantPolicy = Get-MfaTenantPolicy
    Write-RunLog -Level Step -Message "Reading per-user MFA state, MFA methods and policy coverage for $upn"
    $row = Get-MfaUserReportRow -User $user -TenantPolicy $tenantPolicy -Exclusion $Context.Exclusion
    $null = Export-MfaReportCsv -Row @($row) -FileName 'MfaReport.csv'
    Write-RunLog -Message "Current: per-user MFA $($row.PerUserMfaState); methods: $(if ($row.MfaMethods) { $row.MfaMethods } else { 'none' }); usable: $(if ($row.UsableMfaMethods) { $row.UsableMfaMethods } else { 'none' }); CA coverage $($row.CaCoverage); verdict: $($row.Verdict)."
    if ($row.ReviewFlag) { Write-RunLog -Message "Review flag: $($row.ReviewFlag)" }
    if (-not $row.InScope) {
        Write-RunLog -Level Warning -Message "$upn is out of scope ($($row.OutOfScopeReason)). It is changed only because it was named on purpose."
    }

    # --- 4. Admin-role rule and guard ----------------------------------------
    $userHoldsRole = @(Get-MfaUserRoleId -UserId $userId).Count -gt 0
    $guardParams = @{
        TargetState                   = $Context.TargetState
        SecurityDefaultsEnabled       = $tenantPolicy.SecurityDefaultsEnabled
        CaCoverage                    = $row.CaCoverage
        CaPolicies                    = $row.CaPolicies
        UserHoldsRole                 = $userHoldsRole
        OperatorIsGlobalAdministrator = $Context.IsGlobalAdministrator
    }
    $guard = Test-MfaGuard @guardParams
    if (-not $guard.Allowed) {
        Write-RunLog -Level Warning -Message "Skipped $($upn): $($guard.Reason) Nothing was changed."
        Add-MfaChangeLogEntry -UserPrincipalName $upn -UserId $userId -OldState $row.PerUserMfaState -NewState $newState -Result Skipped -Message $guard.Reason
        return 1
    }
    if ($guard.Warning) { Write-RunLog -Level Warning -Message $guard.Warning }

    # --- 5. Already there? ---------------------------------------------------
    if ($row.PerUserMfaState -eq $newState) {
        Write-RunLog -Level Success -Message "No change needed: per-user MFA for $upn is already $newState."
        Add-MfaChangeLogEntry -UserPrincipalName $upn -UserId $userId -OldState $row.PerUserMfaState -NewState $newState -Result Skipped -Message 'No change needed'
        return 0
    }

    # --- 6. Dry run ------------------------------------------------------------
    if ($WhatIfPreference) {
        Write-RunLog -Message "What if: per-user MFA for $upn would change from $($row.PerUserMfaState) to $newState. Nothing was changed."
        Add-MfaChangeLogEntry -UserPrincipalName $upn -UserId $userId -OldState $row.PerUserMfaState -NewState $newState -Result WhatIf -Message 'Dry run (-WhatIf)'
        return 0
    }

    # --- 7. Snapshot, then the change ----------------------------------------
    $null = Export-MfaSnapshot -Row @($row)
    Write-RunLog -Level Step -Message "Setting per-user MFA for $upn from $($row.PerUserMfaState) to $newState"
    try {
        $sent = Set-MfaPerUserState -UserId $userId -UserPrincipalName $upn -State $newState
    }
    catch {
        Write-RunLog -Level Error -Message "FAILED to change $($upn): $($_.Exception.Message)"
        Add-MfaChangeLogEntry -UserPrincipalName $upn -UserId $userId -OldState $row.PerUserMfaState -NewState $newState -Result Failed -Message $_.Exception.Message
        return 2
    }
    if (-not $sent) {
        Write-RunLog -Message "Not changed: declined at the confirmation prompt."
        Add-MfaChangeLogEntry -UserPrincipalName $upn -UserId $userId -OldState $row.PerUserMfaState -NewState $newState -Result Skipped -Message 'Declined at the confirmation prompt'
        return 0
    }

    # --- 8. Read back to verify ----------------------------------------------
    $after = Wait-MfaPerUserState -UserId $userId -ExpectedState $newState
    if ($after -ne $newState) {
        $message = "Change sent, but per-user MFA now reads '$after' instead of '$newState'. Check the user in the Entra admin center."
        Write-RunLog -Level Error -Message "$($upn): $message"
        Add-MfaChangeLogEntry -UserPrincipalName $upn -UserId $userId -OldState $row.PerUserMfaState -NewState $newState -Result Failed -Message $message
        return 2
    }
    Write-RunLog -Level Success -Message "Done and verified: per-user MFA for $upn is now $after."
    Add-MfaChangeLogEntry -UserPrincipalName $upn -UserId $userId -OldState $row.PerUserMfaState -NewState $newState -Result Success -Message "Verified: per-user MFA now reads $after"
    return 0
}

# MODE 3 - EnforceAll. Sets per-user MFA to Enforced for every in-scope user
# who has no MFA enforcement yet and is not held back by the guard, after the
# admin types the tenant's default domain.
# Order: collect + MfaReport.csv -> Security Defaults stop -> pick targets
#        (guard) -> show table -> -WhatIf? -> typed confirmation -> snapshot
#        -> change each user -> collect again + MfaReport-After.csv -> verify.
function Invoke-MfaEnforceAllMode {
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)][hashtable]$Context)

    $domain = $Context.Tenant.DefaultDomain

    # --- 1. Full collection, the same as Report mode -------------------------
    $before = Get-MfaTenantReport -Exclusion $Context.Exclusion
    Export-MfaRunReport -Collection $before -Title 'MFA report (before changes)'

    # --- 2. Security Defaults on: per-user MFA is never added on top ---------
    if ($before.TenantPolicy.SecurityDefaultsEnabled) {
        Write-RunLog -Level Warning -Message 'Security Defaults is ON in this tenant, so it already requires MFA. EnforceAll does not set per-user MFA on top of it. Nothing was changed.'
        return 1
    }

    # --- 3. Pick the targets ---------------------------------------------------
    Write-RunLog -Level Step -Message 'Choosing the users to enforce'
    # Admin-role lookups are only needed when the operator is not a Global
    # Administrator (only a Global Administrator may change admins), and only
    # for users who could otherwise become targets.
    $roleHolderIds = @()
    if (-not $Context.IsGlobalAdministrator) {
        $roleHolderIds = @(
            foreach ($r in $before.Rows) {
                if ($r.InScope -and $r.PerUserMfaState -eq 'disabled' -and $r.CaCoverage -eq 'None' -and
                    @(Get-MfaUserRoleId -UserId $r.UserId).Count -gt 0) {
                    $r.UserId
                }
            }
        )
    }
    $targetParams = @{
        Row                           = $before.Rows
        SecurityDefaultsEnabled       = $before.TenantPolicy.SecurityDefaultsEnabled
        OperatorIsGlobalAdministrator = $Context.IsGlobalAdministrator
        RoleHolderId                  = $roleHolderIds
    }
    $selection = Get-MfaEnforcementTarget @targetParams

    foreach ($skip in $selection.Skipped) {
        Write-RunLog -Level Warning -Message "Skipped $($skip.Row.UserPrincipalName): $($skip.Reason)"
        Add-MfaChangeLogEntry -UserPrincipalName $skip.Row.UserPrincipalName -UserId $skip.Row.UserId -OldState $skip.Row.PerUserMfaState -NewState 'enforced' -Result Skipped -Message $skip.Reason
    }

    $targets = @($selection.Targets)
    if ($targets.Count -eq 0) {
        Write-RunLog -Level Success -Message 'No user needs per-user MFA: every in-scope user is already enforced or was skipped above. Nothing was changed.'
        return 0
    }
    Write-RunLog -Message "$($targets.Count) user(s) would be set to per-user MFA Enforced:"
    foreach ($t in $targets) {
        Write-RunLog -Level Detail -Message "Target: $($t.UserPrincipalName) (per-user $($t.PerUserMfaState), $($t.Verdict))"
    }
    Show-MfaTargetTable -Row $targets

    # --- 4. Dry run: write the plan, change nothing --------------------------
    if ($WhatIfPreference) {
        $null = Export-MfaWhatIfPlan -Row $targets
        foreach ($t in $targets) {
            Add-MfaChangeLogEntry -UserPrincipalName $t.UserPrincipalName -UserId $t.UserId -OldState $t.PerUserMfaState -NewState 'enforced' -Result WhatIf -Message 'Dry run (-WhatIf)'
        }
        Write-RunLog -Level Success -Message "What if: $($targets.Count) user(s) would be set to per-user MFA Enforced. Nothing was changed."
        return 0
    }

    # --- 5. Typed confirmation (cannot be skipped) ---------------------------
    if (-not (Confirm-MfaTypedDomain -Domain $domain -UserCount $targets.Count)) {
        Write-RunLog -Level Error -Message "Cancelled: the confirmation did not match $domain. Nothing was changed."
        return 1
    }
    Write-RunLog -Level Success -Message "Typed confirmation matched $domain."

    # --- 6. Snapshot, then change each user ------------------------------------
    # One user's failure does not stop the others; each result is logged.
    $null = Export-MfaSnapshot -Row $targets
    Write-RunLog -Level Step -Message "Setting per-user MFA to Enforced for $($targets.Count) user(s)"
    $changed = [System.Collections.Generic.List[object]]::new()
    $failedCount = 0
    $declinedCount = 0
    $count = 0
    foreach ($t in $targets) {
        $count++
        Write-Progress -Activity 'Setting per-user MFA' -Status "$count of $($targets.Count): $($t.UserPrincipalName)" -PercentComplete (100 * $count / $targets.Count)
        $logParams = @{ UserPrincipalName = $t.UserPrincipalName; UserId = $t.UserId; OldState = $t.PerUserMfaState; NewState = 'enforced' }
        try {
            if (Set-MfaPerUserState -UserId $t.UserId -UserPrincipalName $t.UserPrincipalName -State enforced) {
                $changed.Add($t)
                Write-RunLog -Level Success -Message "Changed $($t.UserPrincipalName): $($t.PerUserMfaState) -> enforced"
                Add-MfaChangeLogEntry @logParams -Result Success -Message 'Change accepted by Microsoft Graph'
            }
            else {
                $declinedCount++
                Write-RunLog -Message "Not changed $($t.UserPrincipalName): declined at the confirmation prompt."
                Add-MfaChangeLogEntry @logParams -Result Skipped -Message 'Declined at the confirmation prompt'
            }
        }
        catch {
            $failedCount++
            Write-RunLog -Level Error -Message "FAILED to change $($t.UserPrincipalName): $($_.Exception.Message)"
            Add-MfaChangeLogEntry @logParams -Result Failed -Message $_.Exception.Message
        }
    }
    Write-Progress -Activity 'Setting per-user MFA' -Completed

    # --- 7. Collect again: MfaReport-After.csv, Summary-After.txt, verify ------
    Write-RunLog -Level Step -Message 'After-check: reading the tenant again'
    $after = Get-MfaTenantReport -Exclusion $Context.Exclusion -SkipExclusionCheck
    Export-MfaRunReport -Collection $after -Suffix '-After' -Title 'MFA report (after changes)'

    $afterById = @{}
    foreach ($r in $after.Rows) { $afterById[$r.UserId] = $r }
    $unverifiedCount = 0
    foreach ($t in $changed) {
        $state = if ($afterById.ContainsKey($t.UserId)) { $afterById[$t.UserId].PerUserMfaState } else { '(user not found)' }
        # Graph can take a few seconds to show a change: read a mismatch again.
        if ($state -ne 'enforced' -and $afterById.ContainsKey($t.UserId)) {
            $state = Wait-MfaPerUserState -UserId $t.UserId -ExpectedState 'enforced'
        }
        if ($state -ne 'enforced') {
            $unverifiedCount++
            $message = "After-check: per-user MFA reads '$state' instead of 'enforced'. Check the user in the Entra admin center."
            Write-RunLog -Level Error -Message "$($t.UserPrincipalName): $message"
            Add-MfaChangeLogEntry -UserPrincipalName $t.UserPrincipalName -UserId $t.UserId -OldState $t.PerUserMfaState -NewState 'enforced' -Result Failed -Message $message
        }
    }

    # --- 8. Result ------------------------------------------------------------
    $verifiedCount = $changed.Count - $unverifiedCount
    Write-RunLog -Level Step -Message 'Enforcement result'
    Write-RunLog -Message "Changed and verified: $verifiedCount | Failed: $failedCount | Not verified: $unverifiedCount | Skipped by the guard: $(@($selection.Skipped).Count) | Declined: $declinedCount"
    if ($failedCount + $unverifiedCount -gt 0) {
        Write-RunLog -Level Error -Message "$($failedCount + $unverifiedCount) change(s) failed or could not be verified. See ChangeLog.csv. To undo the successful ones, use the snapshot (see RESTORE in the help)."
        return 2
    }
    Write-RunLog -Level Success -Message "Done: $verifiedCount user(s) set to per-user MFA Enforced and verified."
    return 0
}


# =============================================================================
# MAIN FLOW
# =============================================================================

# The steps every run goes through before its mode starts. Returns the exit
# code. Any error thrown here is caught by Invoke-MfaAuditToolRun.
function Invoke-MfaRunCore {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)][string]$Mode,
        [Parameter(Mandatory)][string]$TenantId,
        [string]$UserPrincipalName,
        [string]$TargetState,
        [bool]$TargetStateGiven,
        [string]$ExclusionListPath,
        [Parameter(Mandatory)][string]$OutputPath,
        [switch]$UseDeviceCode
    )

    # --- Step 1: parameters ------------------------------------------------
    $problems = @(Test-MfaRunParameter -Mode $Mode -UserPrincipalName $UserPrincipalName -TargetStateGiven $TargetStateGiven -ExclusionListPath $ExclusionListPath)
    if ($problems.Count -gt 0) {
        foreach ($problem in $problems) { Write-RunLog -Level Error -Message $problem }
        Write-RunLog -Level Error -Message 'Stopped before sign-in. Nothing was read or changed.'
        return 1
    }

    # --- Step 1b: exclusion list (a file check; no Graph call) ---------------
    $exclusion = @{}
    if ($ExclusionListPath) { $exclusion = Import-MfaExclusionList -Path $ExclusionListPath }

    # --- Step 2: sign in ---------------------------------------------------
    $scopes = $Script:Scopes[$Mode]
    Write-RunLog -Level Step -Message "Signing in to $TenantId"
    Write-RunLog -Message "Requested Graph scopes: $($scopes -join ', ')"
    $Script:Run.ConnectAttempted = $true
    Connect-MfaGraph -TenantId $TenantId -Scopes $scopes -UseDeviceCode:$UseDeviceCode

    $mgContext = Get-MgContext
    if ($null -eq $mgContext) { throw 'Sign-in did not complete. Nothing was read or changed.' }
    $Script:Run.Operator = [string]$mgContext.Account

    $missingScopes = @(Test-MfaGrantedScope -GrantedScopes @($mgContext.Scopes) -RequiredScopes $scopes)
    if ($missingScopes.Count -gt 0) {
        Write-RunLog -Level Error -Message "The sign-in was not granted these Graph permissions: $($missingScopes -join ', '). A Global Administrator must consent to them for the 'Microsoft Graph Command Line Tools' app. Nothing was read or changed."
        return 1
    }

    # --- Step 3: wrong-tenant check ---------------------------------------
    $tenant = Get-MfaTenantInfo
    Assert-MfaTenantMatch -RequestedTenant $TenantId -ContextTenantId ([string]$mgContext.TenantId) -Tenant $tenant
    $Script:Run.TenantId = $tenant.Id
    $Script:Run.TenantDomain = $tenant.DefaultDomain
    Initialize-MfaRunFolder -OutputPath $OutputPath -TenantDomain $tenant.DefaultDomain
    Write-RunLog -Level Success -Message "Tenant verified: $($tenant.DisplayName) ($($tenant.DefaultDomain), $($tenant.Id))"
    Write-RunLog -Message "Signed in as: $($Script:Run.Operator)"

    # --- Step 4: admin role check (before any data is read) --------------
    $roleCheck = Test-MfaOperatorRole -Mode $Mode -RoleTemplateId @(Get-MfaOperatorRoleId)
    if (-not $roleCheck.Allowed) {
        Write-RunLog -Level Error -Message $roleCheck.Message
        return 1
    }
    Write-RunLog -Level Success -Message $roleCheck.Message

    # --- Step 5: run the mode ---------------------------------------------
    $context = @{
        Mode                  = $Mode
        Tenant                = $tenant
        UserPrincipalName     = $UserPrincipalName
        TargetState           = $TargetState
        Exclusion             = $exclusion
        IsGlobalAdministrator = $roleCheck.IsGlobalAdministrator
    }
    switch ($Mode) {
        'Report' { return Invoke-MfaReportMode -Context $context }
        'EnforceUser' { return Invoke-MfaEnforceUserMode -Context $context }
        'EnforceAll' { return Invoke-MfaEnforceAllMode -Context $context }
    }
}

<#
.SYNOPSIS
    Runs one mode of the MFA audit tool from start to end and returns the exit code.

.DESCRIPTION
    Called by Invoke-MfaAuditTool.ps1, which passes its parameters through. See
    that script's help for the parameters, the modes and the safety rules.

    Exit codes: 0 = success, no change needed, or -WhatIf run.
                1 = stopped by a check (parameters, sign-in, wrong tenant, roles,
                    exclusion, guard, typed confirmation) or an error before any
                    change was sent.
                2 = at least one change failed or could not be verified.

    Microsoft Graph is always disconnected at the end, even after an error.
#>
function Invoke-MfaAuditToolRun {
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)][ValidateSet('Report', 'EnforceUser', 'EnforceAll')][string]$Mode,
        [Parameter(Mandatory)][string]$TenantId,
        [ValidatePattern('^[^@\s]+@[^@\s]+\.[^@\s]+$')][string]$UserPrincipalName,
        [ValidateSet('Enabled', 'Enforced', 'Disabled')][string]$TargetState = 'Enforced',
        [string]$ExclusionListPath,
        [Parameter(Mandatory)][string]$OutputPath,
        [switch]$UseDeviceCode
    )

    Initialize-MfaRunState -Mode $Mode -OutputPath $OutputPath
    $exitCode = 1

    try {
        Write-RunLog -Level Step -Message "MFA Audit Tool v$($Script:ToolVersion) - mode $Mode - run $($Script:Run.RunId)"
        if ($WhatIfPreference) { Write-RunLog -Message '-WhatIf: this is a dry run. No change will be made.' }

        $coreParams = @{
            Mode              = $Mode
            TenantId          = $TenantId
            UserPrincipalName = $UserPrincipalName
            TargetState       = $TargetState
            TargetStateGiven  = $PSBoundParameters.ContainsKey('TargetState')
            ExclusionListPath = $ExclusionListPath
            OutputPath        = $OutputPath
            UseDeviceCode     = $UseDeviceCode
        }
        $exitCode = Invoke-MfaRunCore @coreParams
    }
    catch {
        Write-RunLog -Level Error -Message "Run stopped: $($_.Exception.Message)"
        # Changes may already have been sent if the error came after enforcement started.
        $exitCode = if ($Script:Run.ChangesAttempted) { 2 } else { 1 }
    }
    finally {
        if ($Script:Run.ConnectAttempted) {
            try {
                $null = Disconnect-MgGraph -ErrorAction Stop
                Write-RunLog -Message 'Disconnected from Microsoft Graph.'
            }
            catch {
                Write-RunLog -Level Warning -Message "Could not disconnect from Microsoft Graph: $($_.Exception.Message)"
            }
        }
        Write-RunLog -Level Step -Message "Finished with exit code $exitCode."
        Save-MfaUnverifiedRunLog
        if ($Script:Run.RunFolder) { Show-MfaConsole -Message "Output folder: $($Script:Run.RunFolder)" }
    }

    return $exitCode
}


# =============================================================================
# MODULE START-UP
# =============================================================================

# Give the helpers a run state to work with as soon as the module loads.
Initialize-MfaRunState

Export-ModuleMember -Function 'Invoke-MfaAuditToolRun'

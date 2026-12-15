<#
.SYNOPSIS
    MFA Audit Tool — Lab harness
    Version 1.0.0
    2026-12-15
    Author: Elias Karam
    Academic project — lab use only.

    MfaLab.Tests.ps1 - Pester 5 tests for the lab harness (lab\MfaLab.psm1).

.DESCRIPTION
    No real tenant is ever contacted. A FAKE trial tenant lives in memory: one
    fake Microsoft Graph answers both the lab harness (Invoke-MfaLabGraphRequest
    is mocked) and the MFA Audit Tool (Invoke-MfaGraphRequest is mocked), so a
    test can seed the lab with Initialize and then run the TOOL against the
    result. Connect-MgGraph, Get-MgContext, Disconnect-MgGraph, Read-Host and
    Start-Sleep are mocked too.

    Blocks:
        Lab table            users, phones, exclusions, roles, scopes, file headers
        Tag filter           companyName MfaLabSeed, "LAB-" prefix, signed-in admin
        Safety checks        initial domain, tenant ID, user count, admin role,
                             UPN conflicts, typed confirmation
        Policy definitions   the tool reads LAB-CA-MFA-Full as Full and
                             LAB-CA-MFA-Partial as Partial; policy comparison
        Planning             empty tenant, order of steps, scenarios
        Passwords, Graph wrapper
        End to end           Initialize -> the tool's Report (expected verdicts
                             for both scenarios) -> the tool's EnforceAll -WhatIf
                             as op.policyadmin -> Reset (idempotent, drift,
                             scenario switch, failure and retry)
        Safety stops         every stop makes zero writes; -WhatIf makes none

    Run from the root of the repository:
        Invoke-Pester -Path .\lab\tests -Output Detailed

    Requires Pester 5 and Microsoft.Graph.Authentication (loaded so every mock is
    checked against the real cmdlet; it is never used to connect).
#>

BeforeAll {
    Import-Module -Name Microsoft.Graph.Authentication -ErrorAction Stop
    $script:RepoRoot = (Resolve-Path -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath '..' -AdditionalChildPath '..')).Path
    Import-Module -Name (Join-Path -Path $script:RepoRoot -ChildPath 'lab' -AdditionalChildPath 'MfaLab.psm1') -Force
    Import-Module -Name (Join-Path -Path $script:RepoRoot -ChildPath 'MfaAuditTool.psm1') -Force

    $script:Domain = 'CascadeRidgeLab.onmicrosoft.com'
    $script:TenantId = '7d3c5a1e-0b2f-4c6d-9e8f-1a2b3c4d5e6f'
    $script:RoleId = @{
        GlobalAdministrator               = '62e90394-69f5-4237-9190-012177145e10'
        GlobalReader                      = 'f2ef992c-3afb-46b9-b7cf-a126ee74c451'
        AuthenticationPolicyAdministrator = '0526716b-113d-4c15-b2c8-68e3c22b9f80'
        HelpdeskAdministrator             = '729827e3-9c14-49f7-bb1b-9608f156bbb8'
        UserAdministrator                 = 'fe930be7-5e62-47db-91af-98c3a49a38b1'
    }
    $script:LabScopes = @(InModuleScope MfaLab { $Script:Scopes })
    $script:ToolScopes = @(
        'User.Read', 'User.Read.All', 'UserAuthenticationMethod.Read.All', 'Policy.Read.All',
        'GroupMember.Read.All', 'RoleManagement.Read.Directory', 'Policy.ReadWrite.AuthenticationMethod'
    )
    $script:AllPrefixes = @(
        'lab.protected', 'lab.enabled.noreg', 'lab.registered', 'lab.unprotected1', 'lab.unprotected2',
        'lab.ca.full', 'lab.ca.partial', 'lab.roleholder', 'lab.disabled', 'breakglass01', 'svc-scanner',
        'svc-sync', 'frontdesk-shared', 'conf-room-a', 'op.reader', 'op.policyadmin'
    )

    # --- Expected verdicts of the tool's Report (README "Lab setup") ----------
    # "Out of scope: <reason>" for users the tool leaves out of scope;
    # "+ review" when the tool sets the Partial CA review flag.
    # op.reader / op.policyadmin have no MFA method in the fake tenant; in the
    # real lab their verdict depends on what you registered for them.
    $script:ExpectedConditionalAccess = [ordered]@{
        'lab.protected'     = 'Protected'
        'lab.enabled.noreg' = 'Enforced, not registered'
        'lab.registered'    = 'Registered, not enforced'
        'lab.unprotected1'  = 'Unprotected'
        'lab.unprotected2'  = 'Unprotected'
        'lab.ca.full'       = 'Protected'
        'lab.ca.partial'    = 'Unprotected + review'
        'lab.roleholder'    = 'Unprotected'
        'lab.disabled'      = 'Out of scope: Disabled'
        'breakglass01'      = 'Out of scope: Excluded'
        'svc-scanner'       = 'Out of scope: Excluded'
        'svc-sync'          = 'Out of scope: Excluded'
        'frontdesk-shared'  = 'Out of scope: Excluded'
        'conf-room-a'       = 'Out of scope: Excluded'
        'op.reader'         = 'Unprotected'
        'op.policyadmin'    = 'Unprotected'
        'labadmin'          = 'Registered, not enforced'
    }
    $script:ExpectedSecurityDefaults = [ordered]@{
        'lab.protected'     = 'Protected'
        'lab.enabled.noreg' = 'Enforced, not registered'
        'lab.registered'    = 'Protected'
        'lab.unprotected1'  = 'Enforced, not registered'
        'lab.unprotected2'  = 'Enforced, not registered'
        'lab.ca.full'       = 'Protected'
        'lab.ca.partial'    = 'Enforced, not registered'
        'lab.roleholder'    = 'Enforced, not registered'
        'lab.disabled'      = 'Out of scope: Disabled'
        'breakglass01'      = 'Out of scope: Excluded'
        'svc-scanner'       = 'Out of scope: Excluded'
        'svc-sync'          = 'Out of scope: Excluded'
        'frontdesk-shared'  = 'Out of scope: Excluded'
        'conf-room-a'       = 'Out of scope: Excluded'
        'op.reader'         = 'Enforced, not registered'
        'op.policyadmin'    = 'Enforced, not registered'
        'labadmin'          = 'Protected'
    }

    # --- The fake tenant ----------------------------------------------------------
    function Get-FakeId { return [guid]::NewGuid().ToString() }

    # An error shaped like the one the Graph wrappers throw (status code in Data).
    function Get-FakeGraphError {
        param([int]$Status, [string]$Message)
        $exception = [System.Exception]::new("Fake Graph: HTTP $Status. $Message")
        $exception.Data['StatusCode'] = $Status
        return $exception
    }

    # A new trial tenant: Security Defaults ON, one Global Administrator
    # (labadmin, Microsoft Authenticator registered, no companyName), nothing else.
    function Build-FakeLabTenant {
        $script:Clock = 0
        $script:Fake = @{
            TenantId         = $script:TenantId
            OrgName          = 'Cascade Ridge Lab'
            Domains          = @(@{ name = $script:Domain; isInitial = $true; isDefault = $true })
            SecurityDefaults = $true
            Users            = [ordered]@{}
            Passwords        = @{}
            PerUserState     = @{}
            Methods          = @{}
            Groups           = [ordered]@{}
            Members          = @{}
            RoleAssignments  = [System.Collections.Generic.List[hashtable]]::new()
            NamedLocations   = [ordered]@{}
            CaPolicies       = [ordered]@{}
            MoreUsers        = $false
            SignedInId       = $null
            FailOn           = $null    # scriptblock (Method, Uri) -> HTTP status to fail with, or nothing
            Writes           = [System.Collections.Generic.List[string]]::new()
        }
        $script:AdminId = Add-FakeLabUser -Upn "labadmin@$($script:Domain)" -DisplayName 'Lab Admin' -Roles @($script:RoleId.GlobalAdministrator) -MethodType @('microsoftAuthenticatorAuthenticationMethod')
        $script:Fake.SignedInId = $script:AdminId
        $script:ContextTenantId = $script:TenantId
        $script:GrantedScopes = $script:LabScopes + $script:ToolScopes
        $script:TypedAnswer = $script:Domain
    }

    # Adds a user straight into the fake tenant (not a Graph write). Returns the ID.
    function Add-FakeLabUser {
        param(
            [Parameter(Mandatory)][string]$Upn,
            [string]$DisplayName = 'Someone',
            [string]$CompanyName = '',
            [string[]]$MethodType = @(),
            [string[]]$Roles = @()
        )
        $t = $script:Fake
        $id = Get-FakeId
        $t.Users[$id] = @{
            id = $id; userPrincipalName = $Upn; displayName = $DisplayName; accountEnabled = $true
            userType = 'Member'; companyName = $CompanyName; mailNickname = ($Upn -split '@')[0]
        }
        $t.PerUserState[$id] = 'disabled'
        $t.Methods[$id] = [System.Collections.Generic.List[hashtable]]::new()
        $t.Methods[$id].Add(@{ '@odata.type' = '#microsoft.graph.passwordAuthenticationMethod'; id = Get-FakeId })
        foreach ($type in $MethodType) { $t.Methods[$id].Add(@{ '@odata.type' = "#microsoft.graph.$type"; id = Get-FakeId }) }
        foreach ($role in $Roles) { $t.RoleAssignments.Add(@{ id = Get-FakeId; principalId = $id; roleDefinitionId = $role; directoryScopeId = '/' }) }
        return $id
    }

    # ID of a user by UPN prefix (lab.protected) or full UPN.
    function Get-FakeUserId {
        param([Parameter(Mandatory)][string]$Name)
        $upn = if ($Name -like '*@*') { $Name } else { "$Name@$($script:Domain)" }
        return @($script:Fake.Users.Values | Where-Object { $_.userPrincipalName -eq $upn } | ForEach-Object { $_.id }) | Select-Object -First 1
    }

    function Get-FakeGroupId {
        param([Parameter(Mandatory)][string]$Name)
        return @($script:Fake.Groups.Values | Where-Object { $_.displayName -ceq $Name } | ForEach-Object { $_.id }) | Select-Object -First 1
    }

    function Get-FakePolicy {
        param([Parameter(Mandatory)][string]$Name)
        return @($script:Fake.CaPolicies.Values | Where-Object { $_.displayName -ceq $Name })
    }

    function Get-FakeTimestamp {
        $script:Clock++
        return ([datetime]'2026-12-15T10:00:00Z').ToUniversalTime().AddSeconds($script:Clock).ToString('yyyy-MM-ddTHH:mm:ssZ')
    }

    # A posted Conditional Access policy as Graph would return it later: every
    # condition present, unused ones null or empty.
    function ConvertTo-FakeGraphPolicy {
        param([Parameter(Mandatory)][hashtable]$Body, [Parameter(Mandatory)][string]$Id)
        $c = $Body.conditions
        $users = if ($c.ContainsKey('users')) { $c.users } else { @{} }
        $apps = if ($c.ContainsKey('applications')) { $c.applications } else { @{} }
        $pick = { param($Table, $Key) if ($Table.ContainsKey($Key)) { @($Table[$Key]) } else { @() } }
        return @{
            id               = $Id
            displayName      = $Body.displayName
            state            = $Body.state
            createdDateTime  = Get-FakeTimestamp
            modifiedDateTime = $null
            templateId       = $null
            conditions       = @{
                users                      = @{
                    includeUsers = & $pick $users 'includeUsers'; excludeUsers = & $pick $users 'excludeUsers'
                    includeGroups = & $pick $users 'includeGroups'; excludeGroups = & $pick $users 'excludeGroups'
                    includeRoles = & $pick $users 'includeRoles'; excludeRoles = & $pick $users 'excludeRoles'
                    includeGuestsOrExternalUsers = $null; excludeGuestsOrExternalUsers = $null
                }
                applications               = @{
                    includeApplications = & $pick $apps 'includeApplications'; excludeApplications = @()
                    includeUserActions = @(); includeAuthenticationContextClassReferences = @(); applicationFilter = $null
                }
                clientAppTypes             = @($c.clientAppTypes)
                locations                  = if ($c.ContainsKey('locations')) { @{ includeLocations = @($c.locations.includeLocations); excludeLocations = @($c.locations.excludeLocations) } } else { $null }
                platforms                  = $null
                devices                    = $null
                clientApplications         = $null
                userRiskLevels             = @()
                signInRiskLevels           = @()
                servicePrincipalRiskLevels = @()
                insiderRiskLevels          = $null
                authenticationFlows        = $null
            }
            grantControls    = @{
                operator = $Body.grantControls.operator; builtInControls = @($Body.grantControls.builtInControls)
                customAuthenticationFactors = @(); termsOfUse = @(); authenticationStrength = $null
            }
            sessionControls  = $null
        }
    }

    # The fake Microsoft Graph. Answers every call the lab harness and the tool
    # make, like the real service would, and refuses bad requests (missing
    # fields, duplicates, unknown IDs). Records every write in $Fake.Writes.
    # Stricter than needed on purpose: it refuses a Conditional Access policy
    # while Security Defaults is on, so the tests prove the lab turns it off first.
    function Invoke-FakeLabGraph {
        param([string]$Method, [string]$Uri, [object]$Body, [bool]$FirstPageOnly)
        $t = $script:Fake
        $path = ($Uri -split '\?')[0]
        if ($Method -ne 'GET' -and $path -notlike '*/checkMemberGroups') {
            if ($null -ne $t.FailOn) {
                $status = & $t.FailOn $Method $path
                if ($status) { throw (Get-FakeGraphError -Status $status -Message "Injected failure for $Method $path") }
            }
            $t.Writes.Add("$Method $path")
        }
        $methodCollection = @{
            phoneMethods = 'phoneAuthenticationMethod'; emailMethods = 'emailAuthenticationMethod'
            microsoftAuthenticatorMethods = 'microsoftAuthenticatorAuthenticationMethod'; fido2Methods = 'fido2AuthenticationMethod'
            softwareOathMethods = 'softwareOathAuthenticationMethod'; windowsHelloForBusinessMethods = 'windowsHelloForBusinessAuthenticationMethod'
            temporaryAccessPassMethods = 'temporaryAccessPassAuthenticationMethod'; platformCredentialMethods = 'platformCredentialAuthenticationMethod'
        }

        switch -Regex ($path) {
            '^v1\.0/organization$' {
                return @{ id = $t.TenantId; displayName = $t.OrgName; verifiedDomains = @($t.Domains) }
            }
            '^v1\.0/me$' {
                $me = $t.Users[$t.SignedInId]
                return @{ id = $me.id; userPrincipalName = $me.userPrincipalName }
            }
            '^v1\.0/me/memberOf/microsoft\.graph\.directoryRole$' {
                return @($t.RoleAssignments | Where-Object { $_.principalId -eq $t.SignedInId } | ForEach-Object { @{ id = Get-FakeId; roleTemplateId = $_.roleDefinitionId } })
            }
            '^v1\.0/users$' {
                if ($Method -eq 'POST') {
                    foreach ($key in 'accountEnabled', 'displayName', 'mailNickname', 'userPrincipalName', 'passwordProfile') {
                        if (-not $Body.ContainsKey($key)) { throw (Get-FakeGraphError -Status 400 -Message "Missing $key.") }
                    }
                    if (@($t.Users.Values | Where-Object { $_.userPrincipalName -eq $Body.userPrincipalName }).Count -gt 0) {
                        throw (Get-FakeGraphError -Status 400 -Message 'Another object with the same value for property userPrincipalName already exists.')
                    }
                    $id = Get-FakeId
                    $t.Users[$id] = @{
                        id = $id; userPrincipalName = $Body.userPrincipalName; displayName = $Body.displayName
                        accountEnabled = $Body.accountEnabled; userType = 'Member'; companyName = $Body.companyName; mailNickname = $Body.mailNickname
                    }
                    $t.Passwords[$id] = $Body.passwordProfile
                    $t.PerUserState[$id] = 'disabled'
                    $t.Methods[$id] = [System.Collections.Generic.List[hashtable]]::new()
                    $t.Methods[$id].Add(@{ '@odata.type' = '#microsoft.graph.passwordAuthenticationMethod'; id = Get-FakeId })
                    return $t.Users[$id].Clone()
                }
                $list = @($t.Users.Values | ForEach-Object { $_.Clone() })
                if ($FirstPageOnly) {
                    $page = @{ value = $list }
                    if ($t.MoreUsers) { $page['@odata.nextLink'] = 'https://graph.microsoft.com/v1.0/users?$skiptoken=next' }
                    return $page
                }
                return $list
            }
            '^v1\.0/users/([^/]+)$' {
                $id = $Matches[1]
                if (-not $t.Users.Contains($id)) { throw (Get-FakeGraphError -Status 404 -Message "User $id not found.") }
                if ($Method -ne 'PATCH') { return $t.Users[$id].Clone() }
                foreach ($key in $Body.Keys) {
                    if ($key -ne 'accountEnabled') { throw (Get-FakeGraphError -Status 400 -Message "The lab only changes accountEnabled, not $key.") }
                    $t.Users[$id][$key] = $Body[$key]
                }
                return
            }
            '^beta/users/([^/]+)/authentication/requirements$' {
                $id = $Matches[1]
                if (-not $t.Users.Contains($id)) { throw (Get-FakeGraphError -Status 404 -Message "User $id not found.") }
                if ($Method -eq 'PATCH') {
                    if ($Body.perUserMfaState -notin 'disabled', 'enabled', 'enforced') { throw (Get-FakeGraphError -Status 400 -Message 'Bad state.') }
                    $t.PerUserState[$id] = $Body.perUserMfaState
                    return
                }
                return @{ perUserMfaState = $t.PerUserState[$id] }
            }
            '^v1\.0/users/([^/]+)/authentication/methods$' {
                return @($t.Methods[$Matches[1]] | ForEach-Object { $_.Clone() })
            }
            '^v1\.0/users/([^/]+)/authentication/phoneMethods$' {
                $id = $Matches[1]
                if (-not $t.Users.Contains($id)) { throw (Get-FakeGraphError -Status 404 -Message "User $id not found.") }
                if ($Body.phoneNumber -notmatch '^\+1 20655501\d\d$') { throw (Get-FakeGraphError -Status 400 -Message "Not a fictional lab number: $($Body.phoneNumber)") }
                if (@($t.Methods[$id] | Where-Object { $_['@odata.type'] -eq '#microsoft.graph.phoneAuthenticationMethod' -and $_.phoneType -eq $Body.phoneType }).Count -gt 0) {
                    throw (Get-FakeGraphError -Status 400 -Message "The user already has a $($Body.phoneType) phone.")
                }
                $newPhone = @{ '@odata.type' = '#microsoft.graph.phoneAuthenticationMethod'; id = Get-FakeId; phoneNumber = $Body.phoneNumber; phoneType = $Body.phoneType; smsSignInState = 'notAllowedByPolicy' }
                $t.Methods[$id].Add($newPhone)
                return $newPhone.Clone()
            }
            '^v1\.0/users/([^/]+)/authentication/([A-Za-z]+)/([^/]+)$' {
                $id = $Matches[1]; $collection = $Matches[2]; $methodId = $Matches[3]
                $found = @($t.Methods[$id] | Where-Object { $_.id -eq $methodId }) | Select-Object -First 1
                if ($null -eq $found) { throw (Get-FakeGraphError -Status 404 -Message "Method $methodId not found.") }
                if ("#microsoft.graph.$($methodCollection[$collection])" -ne $found['@odata.type']) { throw (Get-FakeGraphError -Status 400 -Message "Method $methodId is not in $collection.") }
                $null = $t.Methods[$id].Remove($found)
                return
            }
            '^v1\.0/users/([^/]+)/checkMemberGroups$' {
                $id = $Matches[1]
                return @{ value = @($Body.groupIds | Where-Object { $t.Members.ContainsKey($_) -and $t.Members[$_] -contains $id }) }
            }
            '^v1\.0/roleManagement/directory/roleAssignments$' {
                if ($Method -eq 'POST') {
                    if ($Body['@odata.type'] -ne '#microsoft.graph.unifiedRoleAssignment' -or $Body.directoryScopeId -ne '/') { throw (Get-FakeGraphError -Status 400 -Message 'Bad role assignment body.') }
                    if (-not $t.Users.Contains($Body.principalId)) { throw (Get-FakeGraphError -Status 404 -Message 'Principal not found.') }
                    if (@($t.RoleAssignments | Where-Object { $_.principalId -eq $Body.principalId -and $_.roleDefinitionId -eq $Body.roleDefinitionId -and $_.directoryScopeId -eq '/' }).Count -gt 0) {
                        throw (Get-FakeGraphError -Status 400 -Message 'A conflicting object with one or more of the specified property values is present in the directory.')
                    }
                    $assignment = @{ id = Get-FakeId; principalId = $Body.principalId; roleDefinitionId = $Body.roleDefinitionId; directoryScopeId = '/' }
                    $t.RoleAssignments.Add($assignment)
                    return $assignment.Clone()
                }
                $principal = [regex]::Match([uri]::UnescapeDataString($Uri), "principalId eq '([^']+)'").Groups[1].Value
                return @($t.RoleAssignments | Where-Object { $_.principalId -eq $principal } | ForEach-Object { $_.Clone() })
            }
            '^v1\.0/roleManagement/directory/roleAssignments/([^/]+)$' {
                $assignment = @($t.RoleAssignments | Where-Object { $_.id -eq $Matches[1] }) | Select-Object -First 1
                if ($null -eq $assignment) { throw (Get-FakeGraphError -Status 404 -Message 'Assignment not found.') }
                $null = $t.RoleAssignments.Remove($assignment)
                return
            }
            '^v1\.0/groups$' {
                if ($Method -eq 'POST') {
                    if ($Body.mailEnabled -ne $false -or $Body.securityEnabled -ne $true -or -not $Body.mailNickname) { throw (Get-FakeGraphError -Status 400 -Message 'Bad group body.') }
                    $id = Get-FakeId
                    $t.Groups[$id] = @{ id = $id; displayName = $Body.displayName; description = $Body.description; createdDateTime = Get-FakeTimestamp }
                    $t.Members[$id] = [System.Collections.Generic.List[string]]::new()
                    return $t.Groups[$id].Clone()
                }
                return @($t.Groups.Values | ForEach-Object { $_.Clone() })
            }
            '^v1\.0/groups/([^/]+)/members$' {
                $groupId = $Matches[1]
                return @($t.Members[$groupId] | ForEach-Object {
                        if ($t.Users.Contains($_)) { @{ '@odata.type' = '#microsoft.graph.user'; id = $_; userPrincipalName = $t.Users[$_].userPrincipalName } }
                        else { @{ '@odata.type' = '#microsoft.graph.device'; id = $_ } }
                    })
            }
            '^v1\.0/groups/([^/]+)/members/\$ref$' {
                $groupId = $Matches[1]
                if (-not $t.Groups.Contains($groupId)) { throw (Get-FakeGraphError -Status 404 -Message 'Group not found.') }
                $memberId = ([string]$Body['@odata.id']) -replace '^https://graph\.microsoft\.com/v1\.0/directoryObjects/', ''
                if (-not $t.Users.Contains($memberId)) { throw (Get-FakeGraphError -Status 404 -Message 'Member not found.') }
                if ($t.Members[$groupId] -contains $memberId) { throw (Get-FakeGraphError -Status 400 -Message 'One or more added object references already exist.') }
                $t.Members[$groupId].Add($memberId)
                return
            }
            '^v1\.0/groups/([^/]+)/members/([^/]+)/\$ref$' {
                if (-not $t.Members[$Matches[1]].Remove($Matches[2])) { throw (Get-FakeGraphError -Status 404 -Message 'Not a member.') }
                return
            }
            '^v1\.0/policies/identitySecurityDefaultsEnforcementPolicy$' {
                if ($Method -eq 'PATCH') { $t.SecurityDefaults = [bool]$Body.isEnabled; return }
                return @{ id = '00000000-0000-0000-0000-000000000005'; displayName = 'Security Defaults'; isEnabled = $t.SecurityDefaults }
            }
            '^v1\.0/identity/conditionalAccess/namedLocations$' {
                if ($Method -eq 'POST') {
                    if ($Body['@odata.type'] -ne '#microsoft.graph.ipNamedLocation') { throw (Get-FakeGraphError -Status 400 -Message 'Bad location body.') }
                    $id = Get-FakeId
                    $t.NamedLocations[$id] = @{
                        '@odata.type' = '#microsoft.graph.ipNamedLocation'; id = $id; displayName = $Body.displayName
                        isTrusted = $Body.isTrusted; ipRanges = @($Body.ipRanges); createdDateTime = Get-FakeTimestamp
                    }
                    return $t.NamedLocations[$id].Clone()
                }
                return @($t.NamedLocations.Values | ForEach-Object { $_.Clone() })
            }
            '^v1\.0/identity/conditionalAccess/namedLocations/([^/]+)$' {
                $id = $Matches[1]
                if (-not $t.NamedLocations.Contains($id)) { throw (Get-FakeGraphError -Status 404 -Message 'Location not found.') }
                if ($Body['@odata.type'] -ne '#microsoft.graph.ipNamedLocation') { throw (Get-FakeGraphError -Status 400 -Message '@odata.type is required.') }
                foreach ($key in 'displayName', 'isTrusted', 'ipRanges') { $t.NamedLocations[$id][$key] = $Body[$key] }
                return
            }
            '^v1\.0/identity/conditionalAccess/policies$' {
                if ($Method -eq 'POST') {
                    if ($t.SecurityDefaults) { throw (Get-FakeGraphError -Status 400 -Message 'Security Defaults is on.') }
                    foreach ($ref in @($Body.conditions.users.includeGroups)) { if (-not $t.Groups.Contains($ref)) { throw (Get-FakeGraphError -Status 400 -Message "Unknown group $ref.") } }
                    foreach ($ref in @($Body.conditions.users.excludeUsers)) { if (-not $t.Users.Contains($ref)) { throw (Get-FakeGraphError -Status 400 -Message "Unknown user $ref.") } }
                    if ($Body.conditions.ContainsKey('locations')) {
                        foreach ($ref in @($Body.conditions.locations.excludeLocations)) { if (-not $t.NamedLocations.Contains($ref)) { throw (Get-FakeGraphError -Status 400 -Message "Unknown location $ref.") } }
                    }
                    $id = Get-FakeId
                    $t.CaPolicies[$id] = ConvertTo-FakeGraphPolicy -Body $Body -Id $id
                    return $t.CaPolicies[$id]
                }
                return @($t.CaPolicies.Values)
            }
            '^v1\.0/identity/conditionalAccess/policies/([^/]+)$' {
                if (-not $t.CaPolicies.Contains($Matches[1])) { throw (Get-FakeGraphError -Status 404 -Message 'Policy not found.') }
                $t.CaPolicies.Remove($Matches[1])
                return
            }
            default { throw "Fake Graph has no answer for $Method $Uri" }
        }
    }

    # Replaces everything that would leave this machine, in BOTH modules.
    function Enable-FakeLabGraphMock {
        Mock Invoke-MfaLabGraphRequest -ModuleName MfaLab -MockWith { Invoke-FakeLabGraph -Method $Method -Uri $Uri -Body $Body -FirstPageOnly ([bool]$FirstPageOnly) }
        Mock Invoke-MfaGraphRequest -ModuleName MfaAuditTool -MockWith { Invoke-FakeLabGraph -Method $Method -Uri $Uri -Body $Body -FirstPageOnly $false }
        Mock Read-Host -ModuleName MfaLab -MockWith { $script:TypedAnswer }
        Mock Read-Host -ModuleName MfaAuditTool -MockWith { throw 'The tool must not ask anything in these tests.' }
        foreach ($module in 'MfaLab', 'MfaAuditTool') {
            Mock Connect-MgGraph -ModuleName $module -MockWith { }
            Mock Disconnect-MgGraph -ModuleName $module -MockWith { }
            Mock Get-MgContext -ModuleName $module -MockWith {
                [pscustomobject]@{
                    TenantId = $script:ContextTenantId
                    Account  = $script:Fake.Users[$script:Fake.SignedInId].userPrincipalName
                    Scopes   = @($script:GrantedScopes)
                }
            }
            Mock Start-Sleep -ModuleName $module -MockWith { }
            Mock Write-Host -ModuleName $module -MockWith { }
            Mock Write-Warning -ModuleName $module -MockWith { }
        }
    }

    # Runs Initialize or Reset against the fake tenant; returns the exit code.
    function Invoke-LabRun {
        param(
            [ValidateSet('Initialize', 'Reset')][string]$Action = 'Reset',
            [string]$Scenario = 'ConditionalAccess',
            [switch]$DryRun,
            [string]$Domain = $script:Domain
        )
        $runParams = @{ Action = $Action; LabTenantDomain = $Domain; Scenario = $Scenario; OutputPath = $script:LabOutput; WhatIf = [bool]$DryRun }
        return Invoke-MfaLabRun @runParams
    }

    # Runs the MFA Audit Tool against the fake tenant, signed in as a lab user,
    # with the exclusion list the lab wrote. Returns the exit code.
    function Invoke-ToolRun {
        param([string]$Mode = 'Report', [Parameter(Mandatory)][string]$SignInAs, [switch]$DryRun)
        $script:Fake.SignedInId = Get-FakeUserId -Name $SignInAs
        $script:ToolOutput = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString())
        try {
            $runParams = @{
                Mode = $Mode; TenantId = $script:Domain; OutputPath = $script:ToolOutput; WhatIf = [bool]$DryRun
                ExclusionListPath = (Join-Path -Path $script:LabOutput -ChildPath 'exclusions.lab.csv')
            }
            return Invoke-MfaAuditToolRun @runParams
        }
        finally {
            $script:Fake.SignedInId = $script:AdminId
        }
    }

    function Get-ToolFile {
        param([Parameter(Mandatory)][string]$Name)
        return Get-ChildItem -Path $script:ToolOutput -Recurse -Filter $Name -File | Select-Object -First 1 -ExpandProperty FullName
    }

    # The tool's MfaReport.csv of the last run, as UPN prefix -> verdict text.
    function Get-ToolVerdict {
        $result = [ordered]@{}
        foreach ($row in Import-Csv -LiteralPath (Get-ToolFile -Name 'MfaReport.csv')) {
            $text = if ($row.InScope -eq 'False') { 'Out of scope: ' + (($row.OutOfScopeReason -split ':')[0]) }
            elseif ($row.ReviewFlag) { "$($row.Verdict) + review" }
            else { $row.Verdict }
            $result[($row.UserPrincipalName -split '@')[0]] = $text
        }
        return $result
    }

    function Get-LabLog {
        param([string]$Action = 'Reset')
        $path = Join-Path -Path $script:LabOutput -ChildPath "$($Action)Log.txt"
        if (-not (Test-Path -LiteralPath $path)) { return '' }
        return Get-Content -LiteralPath $path -Raw
    }

    # The plan Reset would make for the fake tenant right now (pure planner).
    function Get-LabPlan {
        param([string]$Scenario = 'ConditionalAccess')
        return InModuleScope MfaLab -Parameters @{ Scenario = $Scenario; Domain = $script:Domain } {
            param($Scenario, $Domain)
            $users = (Get-MfaLabUserList).Users
            $me = Get-MfaLabSignedInUser
            $table = @(Get-MfaLabUserTable -Domain $Domain)
            $state = Get-MfaLabTenantState -User $users -AdminId $me['id'] -Table $table
            Get-MfaLabPlan -State $state -Scenario $Scenario -Domain $Domain
        }
    }

    # A state with nothing but the signed-in admin (for the pure planner tests).
    function Get-EmptyLabState {
        param([bool]$SecurityDefaults = $true)
        return [pscustomobject]@{
            AdminId                 = 'admin-id'
            SecurityDefaultsEnabled = $SecurityDefaults
            Users                   = @(@{ id = 'admin-id'; userPrincipalName = "labadmin@$($script:Domain)"; accountEnabled = $true; companyName = $null })
            PerUserState            = @{}
            Methods                 = @{}
            RoleAssignments         = @{}
            Groups                  = @()
            GroupMembers            = @{}
            NamedLocations          = @()
            CaPolicies              = @()
        }
    }
}


Describe 'MfaLab' {
    # Every test starts with a fresh run state in the module (no log path left
    # over from an earlier test, whose TestDrive folder may be gone).
    BeforeEach {
        InModuleScope MfaLab { Initialize-MfaLabRunState }
    }

    Describe 'Lab table' {
        BeforeAll {
            $script:Table = @(InModuleScope MfaLab -Parameters @{ Domain = $script:Domain } { param($Domain) Get-MfaLabUserTable -Domain $Domain })
        }

        It 'has the 16 users of the design, in order, each on the lab domain' {
            @($script:Table.Prefix) | Should -Be $script:AllPrefixes
            foreach ($row in $script:Table) { $row.Upn | Should -Be "$($row.Prefix)@$($script:Domain)" }
        }

        It 'sets the per-user state, phone, group and role of each user as designed' {
            $byPrefix = @{}
            foreach ($row in $script:Table) { $byPrefix[$row.Prefix] = $row }
            $byPrefix['lab.protected'].PerUserState | Should -Be 'enforced'
            $byPrefix['lab.protected'].Phone | Should -Be '+1 2065550101'
            $byPrefix['lab.enabled.noreg'].PerUserState | Should -Be 'enabled'
            $byPrefix['lab.enabled.noreg'].Phone | Should -BeNullOrEmpty
            $byPrefix['lab.registered'].PerUserState | Should -Be 'disabled'
            $byPrefix['lab.registered'].Phone | Should -Be '+1 2065550102'
            $byPrefix['lab.ca.full'].Phone | Should -Be '+1 2065550103'
            $byPrefix['lab.ca.full'].Groups | Should -Be @('LAB-CA-MFA-Full')
            $byPrefix['lab.ca.partial'].Groups | Should -Be @('LAB-CA-MFA-Partial')
            $byPrefix['lab.roleholder'].Roles | Should -Be @('HelpdeskAdministrator')
            $byPrefix['lab.disabled'].AccountEnabled | Should -BeFalse
            $byPrefix['op.reader'].Roles | Should -Be @('GlobalReader')
            $byPrefix['op.policyadmin'].Roles | Should -Be @('AuthenticationPolicyAdministrator', 'GlobalReader')
            foreach ($prefix in 'lab.unprotected1', 'lab.unprotected2', 'lab.ca.partial', 'lab.roleholder', 'lab.disabled', 'breakglass01', 'svc-scanner', 'svc-sync', 'frontdesk-shared', 'conf-room-a', 'op.reader', 'op.policyadmin') {
                $byPrefix[$prefix].PerUserState | Should -Be 'disabled'
                $byPrefix[$prefix].Phone | Should -BeNullOrEmpty
            }
        }

        It 'uses only fictional phone numbers (+1 206 555-0100 to 555-0199), each once' {
            $phones = @($script:Table | Where-Object { $_.Phone } | ForEach-Object { $_.Phone })
            $phones.Count | Should -Be 3
            foreach ($phone in $phones) { $phone | Should -Match '^\+1 20655501\d\d$' }
            @($phones | Select-Object -Unique).Count | Should -Be $phones.Count
        }

        It 'leaves the methods of the two operator accounts alone, and manages everyone else''s' {
            @($script:Table | Where-Object { -not $_.ManageMethods } | ForEach-Object { $_.Prefix }) | Should -Be @('op.reader', 'op.policyadmin')
        }

        It 'puts exactly the five break-glass, service and shared accounts on the exclusion list' {
            $rows = @(InModuleScope MfaLab -Parameters @{ Table = $script:Table } { param($Table) Get-MfaLabExclusionRow -Table $Table })
            @($rows | ForEach-Object { ($_.UserPrincipalName -split '@')[0] }) | Should -Be @('breakglass01', 'svc-scanner', 'svc-sync', 'frontdesk-shared', 'conf-room-a')
            foreach ($row in $rows) { $row.Reason | Should -Not -BeNullOrEmpty }
        }

        It 'uses the same role template IDs as the tool, and the Microsoft Learn ID for Helpdesk Administrator' {
            $lab = InModuleScope MfaLab { $Script:LabRoles }
            $tool = InModuleScope MfaAuditTool { $Script:Roles }
            foreach ($key in 'GlobalAdministrator', 'GlobalReader', 'AuthenticationPolicyAdministrator') {
                $lab[$key].TemplateId | Should -Be $tool[$key].TemplateId
                $lab[$key].TemplateId | Should -Be $script:RoleId[$key]
            }
            $lab.HelpdeskAdministrator.TemplateId | Should -Be '729827e3-9c14-49f7-bb1b-9608f156bbb8'
        }

        It 'asks for exactly the 12 delegated scopes, both Security Defaults scopes included' {
            $script:LabScopes | Should -Be @(
                'User.Read', 'User.Read.All', 'User.Create', 'User.EnableDisableAccount.All',
                'UserAuthenticationMethod.ReadWrite.All', 'Policy.Read.All', 'Policy.ReadWrite.AuthenticationMethod',
                'Group.ReadWrite.All', 'GroupMember.ReadWrite.All', 'Policy.ReadWrite.ConditionalAccess',
                'Policy.ReadWrite.SecurityDefaults', 'RoleManagement.ReadWrite.Directory'
            )
            $script:LabScopes | Should -Not -Contain 'Directory.ReadWrite.All'
        }

        It 'lists every scope in the help of both scripts and in the README, with no open verification marker left' {
            $files = @('lab/Initialize-MfaLab.ps1', 'lab/Reset-MfaLab.ps1', 'README.md') | ForEach-Object { Join-Path -Path $script:RepoRoot -ChildPath $_ }
            foreach ($file in $files) {
                $text = Get-Content -LiteralPath $file -Raw
                foreach ($scope in $script:LabScopes) { $text | Should -Match ([regex]::Escape($scope)) -Because "$file must list $scope" }
            }
            $marker = 'TODO' + '-VERIFY'
            foreach ($file in @(Get-ChildItem -Path (Join-Path -Path $script:RepoRoot -ChildPath 'lab') -Recurse -File -Include '*.ps1', '*.psm1')) {
                Get-Content -LiteralPath $file.FullName -Raw | Should -Not -Match $marker -Because $file.Name
            }
        }

        It 'starts <Name> with the project header' -ForEach @(
            @{ Name = 'MfaLab.psm1' }
            @{ Name = 'Initialize-MfaLab.ps1' }
            @{ Name = 'Reset-MfaLab.ps1' }
            @{ Name = 'tests/MfaLab.Tests.ps1' }
        ) {
            $lines = @(Get-Content -LiteralPath (Join-Path -Path $script:RepoRoot -ChildPath "lab/$Name") -TotalCount 7)
            $lines | Should -Be @('<#', '.SYNOPSIS', '    MFA Audit Tool — Lab harness', '    Version 1.0.0', '    2026-12-15', '    Author: Elias Karam', '    Academic project — lab use only.')
        }

        It '<Name> accepts only an initial domain (one label + .onmicrosoft.com)' -ForEach @(
            @{ Name = 'Initialize-MfaLab.ps1' }
            @{ Name = 'Reset-MfaLab.ps1' }
        ) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path -Path $script:RepoRoot -ChildPath "lab/$Name"), [ref]$null, [ref]$null)
            $param = $ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'LabTenantDomain' }
            $param.Attributes.Where({ $_.TypeName.Name -eq 'Parameter' }).NamedArguments.ArgumentName | Should -Contain 'Mandatory'
            $pattern = $param.Attributes.Where({ $_.TypeName.Name -eq 'ValidatePattern' })[0].PositionalArguments[0].Value
            foreach ($good in 'CascadeRidgeLab.onmicrosoft.com', 'mfalab123.onmicrosoft.com') { $good | Should -Match $pattern }
            foreach ($bad in 'contoso.com', 'cascaderidgelab.com', 'lab.CascadeRidgeLab.onmicrosoft.com', 'CascadeRidgeLab.onmicrosoft.com.example.com', '11111111-2222-3333-4444-555555555555') { $bad | Should -Not -Match $pattern }
        }
    }

    Describe 'Tag filter' {
        It 'treats "<Name>" as a lab object name: <Expected>' -ForEach @(
            @{ Name = 'LAB-CA-MFA-Full'; Expected = $true }
            @{ Name = 'LAB-Office'; Expected = $true }
            @{ Name = 'lab-CA-MFA-Full'; Expected = $false }
            @{ Name = 'Lab-CA-MFA-Full'; Expected = $false }
            @{ Name = 'Require MFA - LAB-CA-MFA-Full'; Expected = $false }
            @{ Name = 'LAB'; Expected = $false }
            @{ Name = ''; Expected = $false }
        ) {
            InModuleScope MfaLab -Parameters @{ Name = $Name } { param($Name) Test-MfaLabTaggedName -Name $Name } | Should -Be $Expected
        }

        It 'treats a user with companyName "<Company>" as a lab user: <Expected>' -ForEach @(
            @{ Company = 'MfaLabSeed'; Expected = $true }
            @{ Company = 'mfalabseed'; Expected = $false }
            @{ Company = 'MfaLabSeed '; Expected = $false }
            @{ Company = 'Contoso'; Expected = $false }
            @{ Company = ''; Expected = $false }
        ) {
            $user = @{ id = 'u1'; userPrincipalName = 'x@y.onmicrosoft.com'; companyName = $Company }
            InModuleScope MfaLab -Parameters @{ User = $user } { param($User) Test-MfaLabTaggedUser -User $User -AdminId 'admin-id' } | Should -Be $Expected
        }

        It 'never treats the signed-in admin as a lab user, even when tagged' {
            $users = @(
                @{ id = 'admin-id'; userPrincipalName = 'labadmin@x.onmicrosoft.com'; companyName = 'MfaLabSeed' }
                @{ id = 'u1'; userPrincipalName = 'lab.protected@x.onmicrosoft.com'; companyName = 'MfaLabSeed' }
                @{ id = 'u2'; userPrincipalName = 'alice@x.onmicrosoft.com' }
            )
            $tagged = @(InModuleScope MfaLab -Parameters @{ Users = $users } { param($Users) Get-MfaLabTaggedUser -User $Users -AdminId 'admin-id' })
            @($tagged | ForEach-Object { $_.id }) | Should -Be @('u1')
        }
    }

    Describe 'Safety checks' {
        It 'passes the tenant whose INITIAL domain is the lab domain (letter case ignored)' {
            $org = @{ id = 't1'; displayName = 'Lab'; verifiedDomains = @(@{ name = 'cascaderidgelab.onmicrosoft.com'; isInitial = $true; isDefault = $true }) }
            @(InModuleScope MfaLab -Parameters @{ Org = $org } { param($Org) Test-MfaLabTenant -LabTenantDomain 'CascadeRidgeLab.onmicrosoft.com' -ContextTenantId 't1' -Organization $Org }) | Should -BeNullOrEmpty
        }

        It 'stops when the lab domain is only a non-initial domain of the tenant' {
            $org = @{ id = 't1'; displayName = 'Contoso'; verifiedDomains = @(
                    @{ name = 'contosoprod.onmicrosoft.com'; isInitial = $true; isDefault = $false }
                    @{ name = 'CascadeRidgeLab.onmicrosoft.com'; isInitial = $false; isDefault = $true }
                )
            }
            $problems = @(InModuleScope MfaLab -Parameters @{ Org = $org } { param($Org) Test-MfaLabTenant -LabTenantDomain 'CascadeRidgeLab.onmicrosoft.com' -ContextTenantId 't1' -Organization $Org })
            $problems | Should -HaveCount 1
            $problems[0] | Should -BeLike '*initial domain*is contosoprod.onmicrosoft.com, not CascadeRidgeLab.onmicrosoft.com*'
        }

        It 'stops when the sign-in tenant is not the organization Graph returned' {
            $org = @{ id = 't1'; displayName = 'Lab'; verifiedDomains = @(@{ name = $script:Domain; isInitial = $true }) }
            $problems = @(InModuleScope MfaLab -Parameters @{ Org = $org } { param($Org) Test-MfaLabTenant -LabTenantDomain 'CascadeRidgeLab.onmicrosoft.com' -ContextTenantId 't2' -Organization $Org })
            $problems[0] | Should -BeLike 'Wrong tenant: the sign-in is for tenant*t2*'
        }

        It 'stops when Graph returned no organization or no initial domain' {
            @(InModuleScope MfaLab { Test-MfaLabTenant -LabTenantDomain 'a.onmicrosoft.com' -ContextTenantId 't1' -Organization $null }) | Should -HaveCount 1
            $org = @{ id = 't1'; displayName = 'Lab'; verifiedDomains = @(@{ name = 'a.onmicrosoft.com'; isInitial = $false }) }
            @(InModuleScope MfaLab -Parameters @{ Org = $org } { param($Org) Test-MfaLabTenant -LabTenantDomain 'a.onmicrosoft.com' -ContextTenantId 't1' -Organization $Org }) | Should -BeLike '*no initial domain*'
        }

        It 'allows <Count> users (more pages: <HasMore>): <Allowed>' -ForEach @(
            @{ Count = 17; HasMore = $false; Allowed = $true }
            @{ Count = 50; HasMore = $false; Allowed = $true }
            @{ Count = 51; HasMore = $false; Allowed = $false }
            @{ Count = 999; HasMore = $true; Allowed = $false }
        ) {
            $problems = @(InModuleScope MfaLab -Parameters @{ Count = $Count; HasMore = $HasMore } { param($Count, $HasMore) Test-MfaLabUserCount -Count $Count -HasMore $HasMore })
            ($problems.Count -eq 0) | Should -Be $Allowed
        }

        It 'requires the Global Administrator role' {
            @(InModuleScope MfaLab -Parameters @{ Ids = @($script:RoleId.GlobalReader, $script:RoleId.GlobalAdministrator) } { param($Ids) Test-MfaLabAdminRole -RoleTemplateId $Ids }) | Should -BeNullOrEmpty
            @(InModuleScope MfaLab -Parameters @{ Ids = @($script:RoleId.GlobalReader) } { param($Ids) Test-MfaLabAdminRole -RoleTemplateId $Ids }) | Should -HaveCount 1
            @(InModuleScope MfaLab { Test-MfaLabAdminRole -RoleTemplateId @() }) | Should -HaveCount 1
        }

        It 'stops when a lab UPN belongs to an untagged user or to the signed-in admin' {
            $users = @(
                @{ id = 'admin-id'; userPrincipalName = "BreakGlass01@$($script:Domain)"; companyName = 'MfaLabSeed' }
                @{ id = 'u1'; userPrincipalName = "lab.protected@$($script:Domain)"; companyName = 'Contoso' }
                @{ id = 'u2'; userPrincipalName = "lab.registered@$($script:Domain)"; companyName = 'MfaLabSeed' }
            )
            $problems = @(InModuleScope MfaLab -Parameters @{ Users = $users; Domain = $script:Domain } {
                    param($Users, $Domain)
                    Test-MfaLabUpnConflict -User $Users -Table @(Get-MfaLabUserTable -Domain $Domain) -AdminId 'admin-id'
                })
            $problems | Should -HaveCount 2
            $problems[0] | Should -BeLike 'lab.protected@*not a lab user*Contoso*'
            $problems[1] | Should -BeLike 'breakglass01@*is the signed-in admin*'
        }

        It 'accepts the typed lab domain "<Answer>": <Expected>' -ForEach @(
            @{ Answer = 'CascadeRidgeLab.onmicrosoft.com'; Expected = $true }
            @{ Answer = '  cascaderidgelab.onmicrosoft.com '; Expected = $true }
            @{ Answer = 'CascadeRidgeLab'; Expected = $false }
            @{ Answer = 'y'; Expected = $false }
            @{ Answer = ''; Expected = $false }
        ) {
            Mock Read-Host -ModuleName MfaLab -MockWith { $Answer }.GetNewClosure()
            InModuleScope MfaLab -Parameters @{ Domain = $script:Domain } { param($Domain) Confirm-MfaLabTypedDomain -Domain $Domain -ChangeCount 3 } | Should -Be $Expected
            Should -Invoke Read-Host -ModuleName MfaLab -Times 1 -Exactly -ParameterFilter { $Prompt -like '*(CascadeRidgeLab.onmicrosoft.com)*3 change(s)*' }
        }

        It 'treats a session that cannot ask (non-interactive) as NO' {
            Mock Read-Host -ModuleName MfaLab -MockWith { throw 'PowerShell is in NonInteractive mode.' }
            Mock Write-Host -ModuleName MfaLab -MockWith { }
            InModuleScope MfaLab -Parameters @{ Domain = $script:Domain } { param($Domain) Confirm-MfaLabTypedDomain -Domain $Domain -ChangeCount 1 } | Should -BeFalse
        }
    }

    Describe 'Policy definitions' {
        BeforeAll {
            $script:Bodies = InModuleScope MfaLab {
                @{
                    Full    = Get-MfaLabCaPolicyBody -Definition $Script:LabCaPolicies[0] -GroupId 'g-full' -ExcludeUserId 'u-bg'
                    Partial = Get-MfaLabCaPolicyBody -Definition $Script:LabCaPolicies[1] -GroupId 'g-partial' -ExcludeUserId 'u-bg' -LocationId 'loc-office'
                }
            }
        }

        It 'builds both policies ON, for their group, all cloud apps, require MFA, excluding breakglass01' {
            foreach ($key in 'Full', 'Partial') {
                $body = $script:Bodies[$key]
                $body.state | Should -Be 'enabled'
                $body.conditions.applications.includeApplications | Should -Be @('All')
                $body.conditions.clientAppTypes | Should -Be @('all')
                $body.conditions.users.excludeUsers | Should -Be @('u-bg')
                $body.grantControls.builtInControls | Should -Be @('mfa')
            }
            $script:Bodies.Full.displayName | Should -Be 'LAB-CA-MFA-Full'
            $script:Bodies.Full.conditions.users.includeGroups | Should -Be @('g-full')
            $script:Bodies.Full.conditions.ContainsKey('locations') | Should -BeFalse
            $script:Bodies.Partial.displayName | Should -Be 'LAB-CA-MFA-Partial'
            $script:Bodies.Partial.conditions.users.includeGroups | Should -Be @('g-partial')
            $script:Bodies.Partial.conditions.locations.includeLocations | Should -Be @('All')
            $script:Bodies.Partial.conditions.locations.excludeLocations | Should -Be @('loc-office')
        }

        It 'TC-06: the tool reads LAB-CA-MFA-Full as Full and LAB-CA-MFA-Partial as Partial (location condition)' {
            $result = InModuleScope MfaAuditTool -Parameters @{ Bodies = $script:Bodies } {
                param($Bodies)
                $policies = @(ConvertTo-MfaCaPolicyInfo -Policy $Bodies.Full; ConvertTo-MfaCaPolicyInfo -Policy $Bodies.Partial)
                @{
                    RequireMfa = @((Test-MfaCaPolicyRequiresMfa -Policy $Bodies.Full), (Test-MfaCaPolicyRequiresMfa -Policy $Bodies.Partial))
                    Full       = Get-MfaCaCoverage -Policy $policies -UserId 'u-full' -GroupId @('g-full')
                    Partial    = Get-MfaCaCoverage -Policy $policies -UserId 'u-partial' -GroupId @('g-partial')
                    BreakGlass = Get-MfaCaCoverage -Policy $policies -UserId 'u-bg' -GroupId @('g-full', 'g-partial')
                }
            }
            $result.RequireMfa | Should -Be @($true, $true)
            $result.Full.Coverage | Should -Be 'Full'
            $result.Partial.Coverage | Should -Be 'Partial'
            $result.Partial.PolicyNames[0] | Should -BeLike 'LAB-CA-MFA-Partial (Partial: location condition)'
            $result.BreakGlass.Coverage | Should -Be 'None'
        }

        It 'finds no difference between a policy and the same policy as Graph returns it' {
            $graphShape = ConvertTo-FakeGraphPolicy -Body $script:Bodies.Partial -Id 'p1'
            @(InModuleScope MfaLab -Parameters @{ A = $graphShape; D = $script:Bodies.Partial } { param($A, $D) Compare-MfaLabCaPolicy -Actual $A -Desired $D }) | Should -BeNullOrEmpty
        }

        It 'names what differs: <Change>' -ForEach @(
            @{ Change = 'state'; Edit = { param($p) $p.state = 'enabledForReportingButNotEnforced' } }
            @{ Change = 'excludeUsers'; Edit = { param($p) $p.conditions.users.excludeUsers = @() } }
            @{ Change = 'includeGroups'; Edit = { param($p) $p.conditions.users.includeGroups = @('g-other') } }
            @{ Change = 'platforms'; Edit = { param($p) $p.conditions.platforms = @{ includePlatforms = @('android'); excludePlatforms = @() } } }
            @{ Change = 'builtInControls'; Edit = { param($p) $p.grantControls.builtInControls = @('mfa', 'compliantDevice') } }
            @{ Change = 'excludeLocations'; Edit = { param($p) $p.conditions.locations = @{ includeLocations = @('All'); excludeLocations = @('loc-other') } } }
        ) {
            $graphShape = ConvertTo-FakeGraphPolicy -Body $script:Bodies.Partial -Id 'p1'
            & $Edit $graphShape
            @(InModuleScope MfaLab -Parameters @{ A = $graphShape; D = $script:Bodies.Partial } { param($A, $D) Compare-MfaLabCaPolicy -Actual $A -Desired $D }) | Should -Be @($Change)
        }

        It 'builds LAB-Office as an untrusted IP location for 203.0.113.0/24' {
            $body = InModuleScope MfaLab { Get-MfaLabNamedLocationBody }
            $body['@odata.type'] | Should -Be '#microsoft.graph.ipNamedLocation'
            $body.displayName | Should -Be 'LAB-Office'
            $body.isTrusted | Should -BeFalse
            $body.ipRanges[0]['@odata.type'] | Should -Be '#microsoft.graph.iPv4CidrRange'
            $body.ipRanges[0].cidrAddress | Should -Be '203.0.113.0/24'
        }
    }

    Describe 'Planning (pure)' {
        It 'plans the whole lab for an empty trial tenant, Security Defaults OFF first' {
            $plan = InModuleScope MfaLab -Parameters @{ State = (Get-EmptyLabState -SecurityDefaults $true); Domain = $script:Domain } {
                param($State, $Domain) Get-MfaLabPlan -State $State -Scenario ConditionalAccess -Domain $Domain
            }
            $actions = @($plan.Steps | ForEach-Object { $_.Action })
            $actions[0] | Should -Be 'SetSecurityDefaults'
            $plan.Steps[0].Data.Enabled | Should -BeFalse
            @($actions | Where-Object { $_ -eq 'CreateUser' }).Count | Should -Be 16
            @($actions | Where-Object { $_ -eq 'SetPerUserState' }).Count | Should -Be 2
            @($actions | Where-Object { $_ -eq 'AddPhone' }).Count | Should -Be 3
            @($actions | Where-Object { $_ -eq 'AddRoleAssignment' }).Count | Should -Be 4
            @($actions | Where-Object { $_ -eq 'CreateGroup' }).Count | Should -Be 2
            @($actions | Where-Object { $_ -eq 'AddGroupMember' }).Count | Should -Be 2
            @($actions | Where-Object { $_ -eq 'CreateNamedLocation' }).Count | Should -Be 1
            $actions[-2..-1] | Should -Be @('CreateCaPolicy', 'CreateCaPolicy')
            $actions.Count | Should -Be 33
            @($plan.Steps | Where-Object { ($_.Action -in @('SetPerUserState', 'AddPhone', 'AddRoleAssignment', 'AddGroupMember', 'CreateCaPolicy')) -and -not $_.DependsOnNew }) | Should -BeNullOrEmpty
            $plan.Warnings | Should -BeNullOrEmpty
        }

        It 'runs the steps in a safe order: users before their settings, groups and location before policies' {
            $plan = InModuleScope MfaLab -Parameters @{ State = (Get-EmptyLabState -SecurityDefaults $true); Domain = $script:Domain } {
                param($State, $Domain) Get-MfaLabPlan -State $State -Scenario ConditionalAccess -Domain $Domain
            }
            $actions = @($plan.Steps | ForEach-Object { $_.Action })
            $last = { param($a) [array]::LastIndexOf($actions, $a) }
            $first = { param($a) [array]::IndexOf($actions, $a) }
            (& $last 'CreateUser') | Should -BeLessThan (& $first 'SetPerUserState')
            (& $last 'CreateUser') | Should -BeLessThan (& $first 'AddPhone')
            (& $last 'CreateUser') | Should -BeLessThan (& $first 'AddRoleAssignment')
            (& $last 'CreateGroup') | Should -BeLessThan (& $first 'AddGroupMember')
            (& $last 'CreateNamedLocation') | Should -BeLessThan (& $first 'CreateCaPolicy')
        }

        It 'plans no policy, no location and no Security Defaults change for SecurityDefaults on a new trial' {
            $plan = InModuleScope MfaLab -Parameters @{ State = (Get-EmptyLabState -SecurityDefaults $true); Domain = $script:Domain } {
                param($State, $Domain) Get-MfaLabPlan -State $State -Scenario SecurityDefaults -Domain $Domain
            }
            $actions = @($plan.Steps | ForEach-Object { $_.Action })
            $actions | Should -Not -Contain 'SetSecurityDefaults'
            $actions | Should -Not -Contain 'CreateCaPolicy'
            $actions | Should -Not -Contain 'CreateNamedLocation'
            $actions.Count | Should -Be 29
        }

        It 'never puts the signed-in admin in a step' {
            $plan = InModuleScope MfaLab -Parameters @{ State = (Get-EmptyLabState -SecurityDefaults $false); Domain = $script:Domain } {
                param($State, $Domain) Get-MfaLabPlan -State $State -Scenario ConditionalAccess -Domain $Domain
            }
            foreach ($step in $plan.Steps) {
                if ($step.Data.ContainsKey('Upn')) { $step.Data.Upn | Should -Not -BeLike 'labadmin@*' }
            }
        }
    }

    Describe 'Passwords' {
        It 'makes 24-character passwords with upper, lower, digit and symbol, and no characters that need escaping' {
            $passwords = @(InModuleScope MfaLab { 1..40 | ForEach-Object { Get-MfaLabRandomPassword } })
            @($passwords | Select-Object -Unique).Count | Should -Be 40
            foreach ($p in $passwords) {
                $p.Length | Should -Be 24
                $p | Should -MatchExactly '[A-Z]'
                $p | Should -MatchExactly '[a-z]'
                $p | Should -Match '[0-9]'
                $p | Should -Match '[!#%+\-=?@^_*]'
                $p | Should -Not -MatchExactly '[\s,;"''`$IlO01]'
            }
        }
    }

    Describe 'Reading Graph data' {
        It 'reads nested paths, and @odata annotations as one key' {
            InModuleScope MfaLab {
                $data = @{
                    '@odata.nextLink' = 'next'
                    value             = @(@{ '@odata.type' = '#microsoft.graph.phoneAuthenticationMethod'; id = 'm1' })
                    conditions        = @{ users = @{ includeGroups = @('g1') } }
                }
                Get-MfaLabValue -InputObject $data -Path '@odata.nextLink' | Should -Be 'next'
                Get-MfaLabValue -InputObject $data.value[0] -Path '@odata.type' | Should -Be '#microsoft.graph.phoneAuthenticationMethod'
                Get-MfaLabValue -InputObject ([pscustomobject]@{ '@odata.type' = 'x' }) -Path '@odata.type' | Should -Be 'x'
                Get-MfaLabValue -InputObject $data -Path 'conditions.users.includeGroups' | Should -Be @('g1')
                Get-MfaLabValue -InputObject $data -Path 'conditions.locations.includeLocations' | Should -BeNullOrEmpty
                Get-MfaLabValue -InputObject @{ value = @() } -Path '@odata.nextLink' | Should -BeNullOrEmpty
            }
        }
    }

    Describe 'Graph wrapper Invoke-MfaLabGraphRequest' {
        BeforeEach {
            $script:Replies = [System.Collections.Generic.Queue[object]]::new()
            Mock Invoke-MfaLabGraphHttp -ModuleName MfaLab -MockWith { $script:Replies.Dequeue() }
            Mock Start-Sleep -ModuleName MfaLab -MockWith { }
            Mock Write-Warning -ModuleName MfaLab -MockWith { }
        }

        It 'retries HTTP 429 after Retry-After' {
            $script:Replies.Enqueue([pscustomobject]@{ StatusCode = 429; Headers = @{ 'Retry-After' = @('3') }; Content = $null })
            $script:Replies.Enqueue([pscustomobject]@{ StatusCode = 200; Headers = @{}; Content = @{ isEnabled = $false } })
            (InModuleScope MfaLab { Invoke-MfaLabGraphRequest -Method GET -Uri 'v1.0/policies/identitySecurityDefaultsEnforcementPolicy' }).isEnabled | Should -BeFalse
            Should -Invoke Start-Sleep -ModuleName MfaLab -Times 1 -Exactly -ParameterFilter { $Seconds -eq 3 }
        }

        It 'follows @odata.nextLink, but not with -FirstPageOnly' {
            $script:Replies.Enqueue([pscustomobject]@{ StatusCode = 200; Headers = @{}; Content = @{ value = @(@{ id = 'a' }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/users?$skiptoken=2' } })
            $script:Replies.Enqueue([pscustomobject]@{ StatusCode = 200; Headers = @{}; Content = @{ value = @(@{ id = 'b' }) } })
            @(InModuleScope MfaLab { Invoke-MfaLabGraphRequest -Method GET -Uri 'v1.0/users' } | ForEach-Object { $_.id }) | Should -Be @('a', 'b')

            $script:Replies.Enqueue([pscustomobject]@{ StatusCode = 200; Headers = @{}; Content = @{ value = @(@{ id = 'a' }); '@odata.nextLink' = 'next' } })
            $page = InModuleScope MfaLab { Invoke-MfaLabGraphRequest -Method GET -Uri 'v1.0/users' -FirstPageOnly }
            $page['@odata.nextLink'] | Should -Be 'next'
            Should -Invoke Invoke-MfaLabGraphHttp -ModuleName MfaLab -Times 3 -Exactly
        }

        It 'stops with the HTTP status on the error, and sends DELETE without a body' {
            $script:Replies.Enqueue([pscustomobject]@{ StatusCode = 403; Headers = @{}; Content = @{ error = @{ code = 'Authorization_RequestDenied'; message = 'Insufficient privileges' } } })
            $status = InModuleScope MfaLab {
                try { Invoke-MfaLabGraphRequest -Method DELETE -Uri 'v1.0/groups/g1/members/u1/$ref'; 0 }
                catch { Get-MfaLabGraphStatusCode -ErrorRecord $_ }
            }
            $status | Should -Be 403
            Should -Invoke Invoke-MfaLabGraphHttp -ModuleName MfaLab -Times 1 -Exactly -ParameterFilter { $Method -eq 'DELETE' -and -not $JsonBody }
        }
    }

    Describe 'End to end: Initialize, then the tool, then Reset' {
        BeforeAll {
            Enable-FakeLabGraphMock
        }

        BeforeEach {
            Build-FakeLabTenant
            $script:LabOutput = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString())
            Invoke-LabRun -Action Initialize | Should -Be 0
            $script:WritesAfterInitialize = $script:Fake.Writes.Count
        }

        It 'Initialize creates the tagged lab, signs in with -ContextScope Process and disconnects' {
            Should -Invoke Connect-MgGraph -ModuleName MfaLab -Times 1 -Exactly -ParameterFilter {
                $ContextScope -eq 'Process' -and $TenantId -eq 'CascadeRidgeLab.onmicrosoft.com' -and @($Scopes).Count -eq 12
            }
            Should -Invoke Disconnect-MgGraph -ModuleName MfaLab -Times 1 -Exactly
            $t = $script:Fake
            foreach ($prefix in $script:AllPrefixes) {
                $id = Get-FakeUserId -Name $prefix
                $id | Should -Not -BeNullOrEmpty -Because $prefix
                $t.Users[$id].companyName | Should -BeExactly 'MfaLabSeed'
                $t.Passwords[$id].forceChangePasswordNextSignIn | Should -BeFalse
            }
            $t.Users[(Get-FakeUserId -Name 'lab.disabled')].accountEnabled | Should -BeFalse
            $t.PerUserState[(Get-FakeUserId -Name 'lab.protected')] | Should -Be 'enforced'
            $t.PerUserState[(Get-FakeUserId -Name 'lab.enabled.noreg')] | Should -Be 'enabled'
            $t.SecurityDefaults | Should -BeFalse
            @($t.Groups.Values.displayName | Sort-Object) | Should -Be @('LAB-CA-MFA-Full', 'LAB-CA-MFA-Partial')
            @($t.NamedLocations.Values.displayName) | Should -Be @('LAB-Office')
            @($t.CaPolicies.Values.displayName | Sort-Object) | Should -Be @('LAB-CA-MFA-Full', 'LAB-CA-MFA-Partial')
            @($t.CaPolicies.Values.state | Select-Object -Unique) | Should -Be @('enabled')
            @($t.Members[(Get-FakeGroupId -Name 'LAB-CA-MFA-Full')]) | Should -Be @(Get-FakeUserId -Name 'lab.ca.full')
            @($t.Members[(Get-FakeGroupId -Name 'LAB-CA-MFA-Partial')]) | Should -Be @(Get-FakeUserId -Name 'lab.ca.partial')
        }

        It 'Initialize writes LabCredentials.csv (passwords that match) and exclusions.lab.csv, and logs no password' {
            $credentials = @(Import-Csv -LiteralPath (Join-Path -Path $script:LabOutput -ChildPath 'LabCredentials.csv'))
            $credentials.Count | Should -Be 16
            foreach ($row in $credentials) {
                $script:Fake.Passwords[(Get-FakeUserId -Name $row.UserPrincipalName)].password | Should -BeExactly $row.Password
                Get-LabLog -Action Initialize | Should -Not -Match ([regex]::Escape($row.Password))
            }
            $exclusions = @(Import-Csv -LiteralPath (Join-Path -Path $script:LabOutput -ChildPath 'exclusions.lab.csv'))
            @($exclusions.UserPrincipalName) | Should -Be @('breakglass01', 'svc-scanner', 'svc-sync', 'frontdesk-shared', 'conf-room-a' | ForEach-Object { "$_@$($script:Domain)" })
            Should -Invoke Write-Warning -ModuleName MfaLab -ParameterFilter { $Message -like '*LabCredentials.csv*DELETE it when the project ends*' }
        }

        It 'never changes the signed-in admin' {
            $script:Fake.Writes | Where-Object { $_ -like "*$($script:AdminId)*" } | Should -BeNullOrEmpty
            $script:Fake.Users[$script:AdminId].companyName | Should -Be ''
        }

        It 'the tool''s Report (as op.reader) gives the expected verdict for every user - ConditionalAccess scenario' {
            Invoke-ToolRun -Mode Report -SignInAs 'op.reader' | Should -Be 0
            $verdicts = Get-ToolVerdict
            foreach ($prefix in $script:ExpectedConditionalAccess.Keys) {
                $verdicts[$prefix] | Should -Be $script:ExpectedConditionalAccess[$prefix] -Because $prefix
            }
            $verdicts.Count | Should -Be 17
            $report = @(Import-Csv -LiteralPath (Get-ToolFile -Name 'MfaReport.csv'))
            ($report | Where-Object { $_.UserPrincipalName -like 'lab.ca.full@*' }).CaCoverage | Should -Be 'Full'
            ($report | Where-Object { $_.UserPrincipalName -like 'lab.ca.partial@*' }).CaCoverage | Should -Be 'Partial'
        }

        It 'the tool''s EnforceAll -WhatIf as op.policyadmin targets exactly lab.registered, lab.unprotected1 and lab.unprotected2' {
            Invoke-ToolRun -Mode EnforceAll -SignInAs 'op.policyadmin' -DryRun | Should -Be 0

            $plan = @(Import-Csv -LiteralPath (Get-ToolFile -Name 'WhatIf-*.csv'))
            @($plan | ForEach-Object { ($_.UserPrincipalName -split '@')[0] }) | Should -Be @('lab.registered', 'lab.unprotected1', 'lab.unprotected2')

            $log = @(Import-Csv -LiteralPath (Get-ToolFile -Name 'ChangeLog.csv'))
            $skipped = @($log | Where-Object Result -EQ 'Skipped')
            @($skipped | Where-Object { $_.Message -like '*admin (directory) role*' } | ForEach-Object { ($_.UserPrincipalName -split '@')[0] } | Sort-Object) |
                Should -Be @('lab.roleholder', 'labadmin', 'op.policyadmin', 'op.reader')
            @($skipped | Where-Object { $_.Message -like '*Conditional Access policy that requires MFA*' } | ForEach-Object { ($_.UserPrincipalName -split '@')[0] } | Sort-Object) |
                Should -Be @('lab.ca.full', 'lab.ca.partial')
            $skipped.Count | Should -Be 6
            @($log | Where-Object Result -EQ 'WhatIf').Count | Should -Be 3
            $log.Count | Should -Be 9
            foreach ($prefix in 'breakglass01', 'svc-scanner', 'svc-sync', 'frontdesk-shared', 'conf-room-a', 'lab.disabled', 'lab.protected', 'lab.enabled.noreg') {
                @($log | Where-Object { $_.UserPrincipalName -like "$prefix@*" }) | Should -BeNullOrEmpty -Because "$prefix is not listed"
            }
            $script:Fake.Writes.Count | Should -Be $script:WritesAfterInitialize
        }

        It 'Reset right after Initialize finds nothing to change, asks nothing and writes nothing (idempotent)' {
            Invoke-LabRun | Should -Be 0
            Invoke-LabRun | Should -Be 0
            $script:Fake.Writes.Count | Should -Be $script:WritesAfterInitialize
            Should -Invoke Read-Host -ModuleName MfaLab -Times 1 -Exactly   # only Initialize asked
            Get-LabLog | Should -Match 'Nothing to change'
        }

        It 'Initialize refuses to run again in a lab that exists, and points to Reset' {
            Invoke-LabRun -Action Initialize | Should -Be 1
            $script:Fake.Writes.Count | Should -Be $script:WritesAfterInitialize
            Get-LabLog -Action Initialize | Should -Match 'already has lab objects.*run Reset-MfaLab\.ps1'
        }

        It 'Reset undoes drift on tagged objects only, then finds nothing to change' {
            $t = $script:Fake
            $id = @{}
            foreach ($prefix in $script:AllPrefixes) { $id[$prefix] = Get-FakeUserId -Name $prefix }
            $fullGroup = Get-FakeGroupId -Name 'LAB-CA-MFA-Full'
            $adminBefore = @{ State = $t.PerUserState[$script:AdminId]; Methods = $t.Methods[$script:AdminId].Count; Roles = @($t.RoleAssignments | Where-Object { $_.principalId -eq $script:AdminId }).Count }

            # Drift, as if the tool and an admin had been busy in the lab:
            $t.PerUserState[$id['lab.unprotected1']] = 'enforced'
            $t.Methods[$id['lab.unprotected2']].Add(@{ '@odata.type' = '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod'; id = 'auth-1' })
            $phone = @($t.Methods[$id['lab.ca.full']] | Where-Object { $_['@odata.type'] -like '*phone*' })[0]
            $null = $t.Methods[$id['lab.ca.full']].Remove($phone)
            @($t.Methods[$id['lab.registered']] | Where-Object { $_['@odata.type'] -like '*phone*' })[0].phoneNumber = '+1 2065550199'
            $t.Users[$id['lab.disabled']].accountEnabled = $true
            $helpdesk = @($t.RoleAssignments | Where-Object { $_.principalId -eq $id['lab.roleholder'] })[0]
            $null = $t.RoleAssignments.Remove($helpdesk)
            $t.RoleAssignments.Add(@{ id = 'ra-extra'; principalId = $id['lab.unprotected1']; roleDefinitionId = $script:RoleId.UserAdministrator; directoryScopeId = '/' })
            $t.Members[$fullGroup].Add($id['lab.unprotected2'])
            $t.Members[$fullGroup].Add($script:AdminId)
            @(Get-FakePolicy -Name 'LAB-CA-MFA-Partial')[0].state = 'enabledForReportingButNotEnforced'
            $t.Users.Remove($id['svc-sync'])
            $t.CaPolicies['p-old'] = ConvertTo-FakeGraphPolicy -Id 'p-old' -Body @{ displayName = 'LAB-Old test'; state = 'disabled'; conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') }; clientAppTypes = @('all') }; grantControls = @{ operator = 'OR'; builtInControls = @('block') } }
            $t.CaPolicies['p-other'] = ConvertTo-FakeGraphPolicy -Id 'p-other' -Body @{ displayName = 'Lab-CA-MFA-Full'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('None') }; applications = @{ includeApplications = @('All') }; clientAppTypes = @('all') }; grantControls = @{ operator = 'OR'; builtInControls = @('mfa') } }

            $plan = Get-LabPlan
            @($plan.Steps | ForEach-Object { '{0} {1}' -f $_.Action, $(if ($_.Data.ContainsKey('Upn')) { ($_.Data.Upn -split '@')[0] } else { $_.Data.Name }) }) | Should -Be @(
                'DeleteCaPolicy LAB-CA-MFA-Partial'
                'DeleteCaPolicy LAB-Old test'
                'SetAccountEnabled lab.disabled'
                'CreateUser svc-sync'
                'SetPerUserState lab.unprotected1'
                'DeleteMethod lab.registered'
                'AddPhone lab.registered'
                'DeleteMethod lab.unprotected2'
                'AddPhone lab.ca.full'
                'RemoveRoleAssignment lab.unprotected1'
                'AddRoleAssignment lab.roleholder'
                'RemoveGroupMember lab.unprotected2'
                'CreateCaPolicy LAB-CA-MFA-Partial'
            )
            $plan.Warnings | Should -Contain "Group LAB-CA-MFA-Full has a member that is not a lab user: labadmin@$($script:Domain). It is reported only and never removed."
            @($plan.Warnings | Where-Object { $_ -like "*'Lab-CA-MFA-Full' is not a lab policy and is ON*" }) | Should -HaveCount 1

            Invoke-LabRun | Should -Be 0

            $id['svc-sync'] = Get-FakeUserId -Name 'svc-sync'
            $t.Users[$id['svc-sync']].companyName | Should -BeExactly 'MfaLabSeed'
            $t.PerUserState[$id['lab.unprotected1']] | Should -Be 'disabled'
            @($t.Methods[$id['lab.unprotected2']] | ForEach-Object { $_['@odata.type'] }) | Should -Be @('#microsoft.graph.passwordAuthenticationMethod')
            @($t.Methods[$id['lab.ca.full']] | Where-Object { $_['@odata.type'] -like '*phone*' }).phoneNumber | Should -Be '+1 2065550103'
            @($t.Methods[$id['lab.registered']] | Where-Object { $_['@odata.type'] -like '*phone*' }).phoneNumber | Should -Be '+1 2065550102'
            $t.Users[$id['lab.disabled']].accountEnabled | Should -BeFalse
            @($t.RoleAssignments | Where-Object { $_.principalId -eq $id['lab.unprotected1'] }) | Should -BeNullOrEmpty
            @($t.RoleAssignments | Where-Object { $_.principalId -eq $id['lab.roleholder'] }).roleDefinitionId | Should -Be $script:RoleId.HelpdeskAdministrator
            @($t.Members[$fullGroup] | Sort-Object) | Should -Be @(@($id['lab.ca.full'], $script:AdminId) | Sort-Object)
            (Get-FakePolicy -Name 'LAB-CA-MFA-Partial').state | Should -Be 'enabled'
            Get-FakePolicy -Name 'LAB-Old test' | Should -BeNullOrEmpty
            Get-FakePolicy -Name 'Lab-CA-MFA-Full' | Should -HaveCount 1   # not tagged: never touched

            # The signed-in admin is exactly as before.
            $t.PerUserState[$script:AdminId] | Should -Be $adminBefore.State
            $t.Methods[$script:AdminId].Count | Should -Be $adminBefore.Methods
            @($t.RoleAssignments | Where-Object { $_.principalId -eq $script:AdminId }).Count | Should -Be $adminBefore.Roles

            # svc-sync got a new password; LabCredentials.csv still has one row per user.
            $credentials = @(Import-Csv -LiteralPath (Join-Path -Path $script:LabOutput -ChildPath 'LabCredentials.csv'))
            $credentials.Count | Should -Be 16
            ($credentials | Where-Object { $_.UserPrincipalName -like 'svc-sync@*' }).Password | Should -BeExactly $t.Passwords[$id['svc-sync']].password

            $writes = $script:Fake.Writes.Count
            Invoke-LabRun | Should -Be 0
            $script:Fake.Writes.Count | Should -Be $writes
            # The tool's verdicts are back to the README's, except labadmin: it is
            # still in LAB-CA-MFA-Full (untagged members are never removed), so
            # that policy now covers it.
            Invoke-ToolRun -Mode Report -SignInAs 'op.reader' | Should -Be 0
            $verdicts = Get-ToolVerdict
            foreach ($prefix in @($script:ExpectedConditionalAccess.Keys | Where-Object { $_ -ne 'labadmin' })) {
                $verdicts[$prefix] | Should -Be $script:ExpectedConditionalAccess[$prefix] -Because $prefix
            }
            $verdicts['labadmin'] | Should -Be 'Protected'
        }

        It 'leaves a tagged user that is not in the table alone, with a warning' {
            $extra = Add-FakeLabUser -Upn "lab.extra@$($script:Domain)" -CompanyName 'MfaLabSeed' -MethodType @('fido2AuthenticationMethod')
            Invoke-LabRun | Should -Be 0
            $script:Fake.Writes | Where-Object { $_ -like "*$extra*" } | Should -BeNullOrEmpty
            Get-LabLog | Should -Match "Tagged user lab\.extra@.* is not in the lab table"
        }

        It 'TC-05: Reset -Scenario SecurityDefaults deletes the lab policies, then turns Security Defaults on' {
            $writesBefore = $script:Fake.Writes.Count
            Invoke-LabRun -Scenario SecurityDefaults | Should -Be 0
            $newWrites = @($script:Fake.Writes | Select-Object -Skip $writesBefore)
            $newWrites | Should -HaveCount 3
            $newWrites[0..1] | ForEach-Object { $_ | Should -BeLike 'DELETE v1.0/identity/conditionalAccess/policies/*' }
            $newWrites[2] | Should -Be 'PATCH v1.0/policies/identitySecurityDefaultsEnforcementPolicy'
            $script:Fake.SecurityDefaults | Should -BeTrue
            @($script:Fake.Groups.Values).Count | Should -Be 2
            @($script:Fake.NamedLocations.Values).Count | Should -Be 1
            Should -Invoke Write-Host -ModuleName MfaLab -ParameterFilter { "$Object" -like '*TURNS SECURITY DEFAULTS ON FOR THE WHOLE TENANT*' }

            Invoke-ToolRun -Mode Report -SignInAs 'op.reader' | Should -Be 0
            $verdicts = Get-ToolVerdict
            foreach ($prefix in $script:ExpectedSecurityDefaults.Keys) {
                $verdicts[$prefix] | Should -Be $script:ExpectedSecurityDefaults[$prefix] -Because $prefix
            }

            # And back: Security Defaults off FIRST, then the policies again.
            $writesBefore = $script:Fake.Writes.Count
            Invoke-LabRun | Should -Be 0
            $newWrites = @($script:Fake.Writes | Select-Object -Skip $writesBefore)
            $newWrites[0] | Should -Be 'PATCH v1.0/policies/identitySecurityDefaultsEnforcementPolicy'
            $newWrites | Should -HaveCount 3
            Should -Invoke Write-Host -ModuleName MfaLab -ParameterFilter { "$Object" -like '*TURNS SECURITY DEFAULTS OFF FOR THE WHOLE TENANT*' }
            Invoke-ToolRun -Mode Report -SignInAs 'op.reader' | Should -Be 0
            $verdicts = Get-ToolVerdict
            foreach ($prefix in $script:ExpectedConditionalAccess.Keys) { $verdicts[$prefix] | Should -Be $script:ExpectedConditionalAccess[$prefix] -Because $prefix }
        }
    }

    Describe 'Failures during the changes' {
        BeforeAll {
            Enable-FakeLabGraphMock
        }

        BeforeEach {
            Build-FakeLabTenant
            $script:LabOutput = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString())
        }

        It 'stops at the first failed change (exit 2); Reset then finishes the lab' {
            $script:Fake.FailOn = { param($Method, $Path) if ($Method -eq 'POST' -and $Path -like '*/phoneMethods') { 403 } }
            Invoke-LabRun -Action Initialize | Should -Be 2
            $script:Fake.Writes | Where-Object { $_ -like '*/phoneMethods' } | Should -BeNullOrEmpty
            $script:Fake.Groups.Count | Should -Be 0   # nothing after the failed change was tried
            Get-LabLog -Action Initialize | Should -Match 'Stopped at change \d+ of 33'

            $script:Fake.FailOn = $null
            Invoke-LabRun | Should -Be 0
            $writes = $script:Fake.Writes.Count
            Invoke-LabRun | Should -Be 0
            $script:Fake.Writes.Count | Should -Be $writes
        }

        It 'waits and retries when Graph has not caught up with a user created a moment ago' {
            $script:Failures = 0
            $script:Fake.FailOn = { param($Method, $Path) if ($Method -eq 'POST' -and $Path -like '*/phoneMethods' -and $script:Failures -lt 2) { $script:Failures++; 404 } }
            Invoke-LabRun -Action Initialize | Should -Be 0
            Should -Invoke Start-Sleep -ModuleName MfaLab -Times 2 -Exactly -ParameterFilter { $Seconds -eq 10 }
            @($script:Fake.Writes | Where-Object { $_ -like '*/phoneMethods' }) | Should -HaveCount 3
        }
    }

    Describe 'Safety stops: nothing is ever written' {
        BeforeAll {
            Enable-FakeLabGraphMock
        }

        BeforeEach {
            Build-FakeLabTenant
            $script:LabOutput = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString())
        }

        AfterEach {
            Should -Invoke Invoke-MfaLabGraphRequest -ModuleName MfaLab -Times 0 -Exactly -ParameterFilter { $Method -ne 'GET' }
            $script:Fake.Writes | Should -BeNullOrEmpty
        }

        It 'stops when the initial domain is not the lab domain (exit 1)' {
            $script:Fake.Domains = @(
                @{ name = 'contosoprod.onmicrosoft.com'; isInitial = $true; isDefault = $false }
                @{ name = $script:Domain; isInitial = $false; isDefault = $true }
            )
            Invoke-LabRun -Action Initialize | Should -Be 1
            Get-LabLog -Action Initialize | Should -Match 'initial domain .* is contosoprod\.onmicrosoft\.com'
            Should -Invoke Disconnect-MgGraph -ModuleName MfaLab -Times 1 -Exactly
        }

        It 'stops when the sign-in is for another tenant (exit 1)' {
            $script:ContextTenantId = '00000000-1111-2222-3333-444444444444'
            Invoke-LabRun | Should -Be 1
            Get-LabLog | Should -Match 'Wrong tenant'
        }

        It 'stops when the tenant has more than 50 users (exit 1)' {
            1..50 | ForEach-Object { $null = Add-FakeLabUser -Upn "user$_@$($script:Domain)" }
            Invoke-LabRun -Action Initialize | Should -Be 1
            Get-LabLog -Action Initialize | Should -Match 'This tenant has 51 users'
        }

        It 'stops when Graph has more pages of users (exit 1)' {
            $script:Fake.MoreUsers = $true
            Invoke-LabRun | Should -Be 1
            Get-LabLog | Should -Match 'more than 1 users'
        }

        It 'stops when the signed-in admin is not a Global Administrator (exit 1)' {
            $script:Fake.RoleAssignments.Clear()
            $script:Fake.RoleAssignments.Add(@{ id = 'ra1'; principalId = $script:AdminId; roleDefinitionId = $script:RoleId.GlobalReader; directoryScopeId = '/' })
            Invoke-LabRun -Action Initialize | Should -Be 1
            Get-LabLog -Action Initialize | Should -Match 'does not hold the Global Administrator role'
        }

        It 'stops when a lab UPN belongs to an untagged user (exit 1)' {
            $null = Add-FakeLabUser -Upn "lab.unprotected1@$($script:Domain)" -CompanyName 'Contoso'
            Invoke-LabRun -Action Initialize | Should -Be 1
            Get-LabLog -Action Initialize | Should -Match 'lab\.unprotected1@.* is not a lab user'
        }

        It 'stops when a lab UPN is the signed-in admin, even if tagged (exit 1)' {
            $script:Fake.Users[$script:AdminId].userPrincipalName = "op.reader@$($script:Domain)"
            $script:Fake.Users[$script:AdminId].companyName = 'MfaLabSeed'
            Invoke-LabRun | Should -Be 1
            Get-LabLog | Should -Match 'op\.reader@.* is the signed-in admin'
        }

        It 'stops when consent was not given for every scope (exit 1)' {
            $script:GrantedScopes = @($script:LabScopes | Where-Object { $_ -ne 'Policy.ReadWrite.SecurityDefaults' })
            Invoke-LabRun -Action Initialize | Should -Be 1
            Get-LabLog -Action Initialize | Should -Match 'not granted these Graph permissions: Policy\.ReadWrite\.SecurityDefaults'
        }

        It 'stops when the sign-in fails (exit 1), and still disconnects' {
            Mock Connect-MgGraph -ModuleName MfaLab -MockWith { throw 'User canceled authentication.' }
            Invoke-LabRun -Action Initialize | Should -Be 1
            Should -Invoke Invoke-MfaLabGraphRequest -ModuleName MfaLab -Times 0 -Exactly
            Should -Invoke Disconnect-MgGraph -ModuleName MfaLab -Times 1 -Exactly
        }

        It 'cancels when the typed domain is "<Answer>" (exit 1)' -ForEach @(
            @{ Answer = 'contosoprod.onmicrosoft.com' }
            @{ Answer = 'yes' }
            @{ Answer = '' }
        ) {
            $script:TypedAnswer = $Answer
            Invoke-LabRun -Action Initialize | Should -Be 1
            Should -Invoke Read-Host -ModuleName MfaLab -Times 1 -Exactly
            Get-LabLog -Action Initialize | Should -Match 'Cancelled: the confirmation did not match'
        }

        It 'cancels when the session cannot ask (non-interactive) (exit 1)' {
            Mock Read-Host -ModuleName MfaLab -MockWith { throw 'PowerShell is in NonInteractive mode.' }
            Invoke-LabRun -Action Initialize | Should -Be 1
        }

        It '-WhatIf shows the plan, asks nothing, changes nothing, but still writes the log and exclusions.lab.csv' {
            Invoke-LabRun -Action Initialize -DryRun | Should -Be 0
            Should -Invoke Read-Host -ModuleName MfaLab -Times 0 -Exactly
            Should -Invoke Write-Host -ModuleName MfaLab -ParameterFilter { "$Object" -like 'PLANNED CHANGES in CascadeRidgeLab.onmicrosoft.com - scenario ConditionalAccess - 33 change(s)' }
            Should -Invoke Write-Host -ModuleName MfaLab -ParameterFilter { "$Object" -like '*TURNS SECURITY DEFAULTS OFF FOR THE WHOLE TENANT*' }
            Get-LabLog -Action Initialize | Should -Match 'What if: 33 change\(s\) would be made\. Nothing was changed\.'
            Join-Path -Path $script:LabOutput -ChildPath 'exclusions.lab.csv' | Should -Exist
            Join-Path -Path $script:LabOutput -ChildPath 'LabCredentials.csv' | Should -Not -Exist
        }

        It 'Invoke-MfaLabRun refuses a domain that is not an onmicrosoft.com initial domain, before signing in' {
            { Invoke-LabRun -Domain 'contoso.com' } | Should -Throw
            Should -Invoke Connect-MgGraph -ModuleName MfaLab -Times 0 -Exactly
        }
    }
}

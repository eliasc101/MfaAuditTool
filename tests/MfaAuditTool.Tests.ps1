<#
.SYNOPSIS
    MFA Audit Tool
    Version 1.1.2
    2026-12-23
    Author: Elias Karam
    Academic project — lab use only.

    MfaAuditTool.Tests.ps1 - Pester 5 tests for the MFA audit tool.

.DESCRIPTION
    Runs the tool against a FAKE tenant held in memory. No real tenant is ever
    contacted: Invoke-MfaGraphRequest (the tool's single Graph wrapper),
    Connect-MgGraph, Get-MgContext, Disconnect-MgGraph, Read-Host and Start-Sleep
    are all replaced (mocked). PATCH calls are counted with Should -Invoke.

    Test names start with their test-case ID (TC-01 ... TC-16) from the design:
        TC-01..04  The four verdicts           Verdict logic
        TC-05      Security Defaults on        Verdict logic, Guard, Modes 1/2/3
        TC-06      CA coverage Full/Partial    Conditional Access evaluation
        TC-07      EnforceUser changes 1 user  Mode 2
        TC-08      CA-covered user skipped     Guard, Mode 2
        TC-09      Excluded user never changed Guard, Modes 2/3
        TC-10      EnforceAll -WhatIf          Mode 3
        TC-11      Typed confirmation          Typed confirmation, Mode 3
        TC-12      EnforceAll after-report     Mode 3
        TC-13      Role check before reading   Run start-up
        TC-14      Unknown UPN                 Mode 2
        TC-15      Throttling (429) retry      Graph wrapper
        TC-16      Restore with -TargetState   Mode 2
    Other blocks cover method classification, method usability under the
    authentication methods policy (version 1.1.0), its migration state and the
    exclusion list required for EnforceUser (version 1.1.1, marked FF-2 and
    FF-3), the device code message shown on screen (version 1.1.2, FF-4),
    exclusion CSV checks, scope rules, the wrong-tenant check and the
    ChangeLog.csv format.

    Run from the tool folder:
        Invoke-Pester -Path .\tests -Output Detailed

    Requires Pester 5 and the Microsoft.Graph.Authentication module (the tool's
    own prerequisite). The real module is loaded so that Pester checks every mock
    against the real cmdlet parameters; it is never used to connect.
#>

BeforeAll {
    Import-Module -Name Microsoft.Graph.Authentication -ErrorAction Stop
    Import-Module -Name (Join-Path -Path $PSScriptRoot -ChildPath '..' -AdditionalChildPath 'MfaAuditTool.psm1') -Force

    # --- Well-known IDs used by the fake tenant ---------------------------------
    $script:TenantId = '11111111-2222-3333-4444-555555555555'
    $script:Domain = 'contoso-lab.onmicrosoft.com'
    $script:RoleId = @{
        GlobalAdministrator               = '62e90394-69f5-4237-9190-012177145e10'
        GlobalReader                      = 'f2ef992c-3afb-46b9-b7cf-a126ee74c451'
        AuthenticationPolicyAdministrator = '0526716b-113d-4c15-b2c8-68e3c22b9f80'
        AuthenticationAdministrator       = 'c4e39bd9-1100-46d3-8c65-fb160da0071f'
        SecurityReader                    = '5d6b6bb7-de71-4623-b4af-96380a352509'
        UserAdministrator                 = 'fe930be7-5e62-47db-91af-98c3a49a38b1'
    }

    # --- The fake tenant --------------------------------------------------------
    # A target of a method setting, as Graph returns it.
    function Get-FakeTarget {
        param([string]$Id = 'all_users', [string]$TargetType = 'group')
        return @{ targetType = $TargetType; id = $Id; isRegistrationRequired = $false }
    }

    # The authentication methods policy, shaped like the Graph reply of
    # GET /policies/authenticationMethodsPolicy. By default every method setting
    # the tool reads is enabled for all users and the migration is complete, so
    # methods count as they did in 1.0.0. -Setting changes single settings:
    #   @{ Sms = @{ state = 'disabled' }; Voice = @{ state = 'enabled'; includeTargets = @(Get-FakeTarget 'g1') } }
    # -Remove leaves settings out of the reply. -MigrationState $null gives
    # "policyMigrationState": null; -OmitMigrationState leaves the property out.
    function Build-FakeMethodsPolicy {
        param(
            [AllowNull()][object]$MigrationState = 'migrationComplete',
            [switch]$OmitMigrationState,
            [hashtable]$Setting = @{},
            [string[]]$Remove = @()
        )
        $types = [ordered]@{
            Fido2                  = 'fido2AuthenticationMethodConfiguration'
            MicrosoftAuthenticator = 'microsoftAuthenticatorAuthenticationMethodConfiguration'
            Sms                    = 'smsAuthenticationMethodConfiguration'
            TemporaryAccessPass    = 'temporaryAccessPassAuthenticationMethodConfiguration'
            SoftwareOath           = 'softwareOathAuthenticationMethodConfiguration'
            Voice                  = 'voiceAuthenticationMethodConfiguration'
            Email                  = 'emailAuthenticationMethodConfiguration'
        }
        $configurations = foreach ($id in $types.Keys) {
            if ($id -in $Remove) { continue }
            $configuration = @{
                '@odata.type'  = "#microsoft.graph.$($types[$id])"
                id             = $id
                state          = 'enabled'
                includeTargets = @(Get-FakeTarget)
                excludeTargets = @()
            }
            if ($Setting.ContainsKey($id)) {
                foreach ($key in $Setting[$id].Keys) { $configuration[$key] = $Setting[$id][$key] }
            }
            $configuration
        }
        $policy = @{
            id                                 = 'authenticationMethodsPolicy'
            policyMigrationState               = $MigrationState
            authenticationMethodConfigurations = @($configurations)
        }
        if ($OmitMigrationState) { $policy.Remove('policyMigrationState') }
        return $policy
    }

    # A registered method, as Get-MfaUserMethod returns it.
    function Get-FakeMethod {
        param([Parameter(Mandatory)][string]$Type, [string]$PhoneType = '')
        return [pscustomobject]@{ Type = "#microsoft.graph.$Type"; PhoneType = $PhoneType }
    }

    # Runs Get-MfaMethodSummary inside the module for one user (u1 by default).
    function Invoke-MethodSummary {
        param(
            [object[]]$Method = @(),
            [hashtable]$Policy = (Build-FakeMethodsPolicy),
            [string[]]$GroupId = @(),
            [string]$UserId = 'u1'
        )
        return InModuleScope MfaAuditTool -Parameters @{ M = $Method; P = $Policy; G = $GroupId; U = $UserId } {
            param($M, $P, $G, $U)
            Get-MfaMethodSummary -Method $M -MethodsPolicy (ConvertTo-MfaMethodsPolicy -Policy $P) -UserId $U -GroupId $G
        }
    }

    # Builds a small tenant. Tests change its parts before running the tool.
    function Build-FakeTenant {
        $tenant = @{
            OperatorRoles      = @($script:RoleId.GlobalAdministrator)
            SecurityDefaults   = $false
            CaPolicies         = @()
            Users              = [ordered]@{}   # id -> user object
            PerUserState       = @{}            # id -> disabled | enabled | enforced
            Methods            = @{}            # id -> method objects as Graph returns them
            GroupMembers       = @{}            # group id -> user ids (transitive)
            RoleAssignments    = @{}            # user id -> role template ids
            MethodsPolicy      = Build-FakeMethodsPolicy
            MethodsPolicyError = $null          # HTTP status to fail the policy read with
            # The explicit read GET ...?$select=policyMigrationState (FF-2). By
            # default it answers like the full reply (value, null or no property).
            MigrationStateReply = $null         # a hashtable to answer with instead
            MigrationStateError = $null         # HTTP status to fail that read with
        }
        return $tenant
    }

    # Adds one user to the fake tenant.
    function Add-FakeUser {
        param(
            [Parameter(Mandatory)][hashtable]$Tenant,
            [Parameter(Mandatory)][string]$Id,
            [Parameter(Mandatory)][string]$Upn,
            [string]$State = 'disabled',
            [string[]]$MethodTypes = @('passwordAuthenticationMethod'),   # a phone is a mobile phone
            [bool]$Enabled = $true,
            [string]$UserType = 'Member',
            [string[]]$Roles = @()
        )
        $Tenant.Users[$Id] = @{
            id                = $Id
            userPrincipalName = $Upn
            displayName       = ($Upn -split '@')[0]
            accountEnabled    = $Enabled
            userType          = $UserType
        }
        $Tenant.PerUserState[$Id] = $State
        $Tenant.Methods[$Id] = @(foreach ($type in $MethodTypes) {
                $method = @{ '@odata.type' = "#microsoft.graph.$type"; id = [guid]::NewGuid().ToString() }
                if ($type -eq 'phoneAuthenticationMethod') { $method['phoneType'] = 'mobile'; $method['phoneNumber'] = '+1 2065550100' }
                $method
            })
        $Tenant.RoleAssignments[$Id] = @($Roles)
    }

    # A Conditional Access policy shaped like the Graph reply.
    function Build-FakeCaPolicy {
        param(
            [string]$Name = 'Require MFA for all users',
            [string]$State = 'enabled',
            [string[]]$IncludeUsers = @('All'),
            [string[]]$ExcludeUsers = @(),
            [string[]]$IncludeGroups = @(),
            [string[]]$ExcludeGroups = @(),
            [string[]]$IncludeRoles = @(),
            [string[]]$ExcludeRoles = @(),
            [string[]]$IncludeApplications = @('All'),
            [string[]]$BuiltInControls = @('mfa'),
            [string]$Operator = 'OR',
            [string[]]$ClientAppTypes = @('all'),
            [hashtable]$ExtraConditions = @{}
        )
        $conditions = @{
            users            = @{
                includeUsers  = @($IncludeUsers); excludeUsers = @($ExcludeUsers)
                includeGroups = @($IncludeGroups); excludeGroups = @($ExcludeGroups)
                includeRoles  = @($IncludeRoles); excludeRoles = @($ExcludeRoles)
            }
            applications     = @{ includeApplications = @($IncludeApplications); excludeApplications = @(); includeUserActions = @() }
            clientAppTypes   = @($ClientAppTypes)
            locations        = $null
            platforms        = $null
            devices          = $null
            userRiskLevels   = @()
            signInRiskLevels = @()
        }
        foreach ($key in $ExtraConditions.Keys) { $conditions[$key] = $ExtraConditions[$key] }
        return @{
            id            = [guid]::NewGuid().ToString()
            displayName   = $Name
            state         = $State
            conditions    = $conditions
            grantControls = @{ operator = $Operator; builtInControls = @($BuiltInControls); authenticationStrength = $null }
        }
    }

    # Answers a Graph call the way the tool's wrapper would, from the fake tenant.
    # GET lists come back as their items (the wrapper already pages them).
    function Invoke-FakeGraph {
        param([string]$Method, [string]$Uri, [object]$Body)
        $t = $script:Fake
        switch -Regex ($Uri) {
            '^v1\.0/organization' {
                return @{ id = $script:TenantId; displayName = 'Contoso Lab'; verifiedDomains = @(@{ name = $script:Domain; isDefault = $true }) }
            }
            '^v1\.0/me/memberOf/microsoft\.graph\.directoryRole' {
                return @($t.OperatorRoles | ForEach-Object { @{ id = [guid]::NewGuid().ToString(); roleTemplateId = $_ } })
            }
            '^v1\.0/users\?' {
                return @($t.Users.Values)
            }
            '^v1\.0/users/([^/?]+)\?\$select' {
                $key = [uri]::UnescapeDataString($Matches[1])
                $user = $t.Users.Values | Where-Object { $_.userPrincipalName -eq $key -or $_.id -eq $key } | Select-Object -First 1
                if ($null -eq $user) {
                    $ex = [System.Exception]::new("Graph GET $Uri failed. HTTP 404 (Request_ResourceNotFound): Resource '$key' does not exist.")
                    $ex.Data['StatusCode'] = 404
                    throw $ex
                }
                return $user
            }
            '^beta/users/([^/]+)/authentication/requirements' {
                $id = $Matches[1]
                if ($Method -eq 'PATCH') {
                    $t.PerUserState[$id] = $Body.perUserMfaState
                    return
                }
                return @{ perUserMfaState = $t.PerUserState[$id] }
            }
            '^v1\.0/users/([^/]+)/authentication/methods' {
                return @($t.Methods[$Matches[1]] | ForEach-Object { $_.Clone() })
            }
            '^v1\.0/users/([^/]+)/checkMemberGroups' {
                $id = $Matches[1]
                return @{ value = @($Body.groupIds | Where-Object { $t.GroupMembers.ContainsKey($_) -and $id -in $t.GroupMembers[$_] }) }
            }
            '^v1\.0/roleManagement/directory/roleAssignments' {
                $id = [regex]::Match([uri]::UnescapeDataString($Uri), "principalId eq '([^']+)'").Groups[1].Value
                return @($t.RoleAssignments[$id] | Where-Object { $_ } | ForEach-Object { @{ roleDefinitionId = $_; principalId = $id } })
            }
            '^v1\.0/policies/identitySecurityDefaultsEnforcementPolicy' {
                return @{ isEnabled = $t.SecurityDefaults }
            }
            '^v1\.0/identity/conditionalAccess/policies' {
                return @($t.CaPolicies)
            }
            '^v1\.0/policies/authenticationMethodsPolicy$' {
                if ($t.MethodsPolicyError) {
                    $ex = [System.Exception]::new("Graph GET $Uri failed. HTTP $($t.MethodsPolicyError) (Authorization_RequestDenied): Insufficient privileges to complete the operation.")
                    $ex.Data['StatusCode'] = $t.MethodsPolicyError
                    throw $ex
                }
                return $t.MethodsPolicy
            }
            '^v1\.0/policies/authenticationMethodsPolicy\?\$select=policyMigrationState$' {
                if ($t.MigrationStateError) {
                    $ex = [System.Exception]::new("Graph GET $Uri failed. HTTP $($t.MigrationStateError) (BadRequest): Invalid query.")
                    $ex.Data['StatusCode'] = $t.MigrationStateError
                    throw $ex
                }
                if ($null -ne $t.MigrationStateReply) { return $t.MigrationStateReply }
                $reply = @{ '@odata.context' = 'https://graph.microsoft.com/v1.0/$metadata#policies/authenticationMethodsPolicy(policyMigrationState)' }
                if ($t.MethodsPolicy -is [System.Collections.IDictionary] -and $t.MethodsPolicy.Contains('policyMigrationState')) {
                    $reply['policyMigrationState'] = $t.MethodsPolicy['policyMigrationState']
                }
                return $reply
            }
            default { throw "Fake Graph has no answer for $Method $Uri" }
        }
    }

    # Replaces everything that would leave this machine, for one Describe block.
    function Enable-FakeGraphMock {
        Mock Invoke-MfaGraphRequest -ModuleName MfaAuditTool -MockWith { Invoke-FakeGraph -Method $Method -Uri $Uri -Body $Body }
        Mock Connect-MgGraph -ModuleName MfaAuditTool -MockWith { }
        Mock Disconnect-MgGraph -ModuleName MfaAuditTool -MockWith { }
        Mock Get-MgContext -ModuleName MfaAuditTool -MockWith {
            [pscustomobject]@{
                TenantId = $script:TenantId
                Account  = "admin@$($script:Domain)"
                Scopes   = @($script:GrantedScopes)
            }
        }
        Mock Start-Sleep -ModuleName MfaAuditTool -MockWith { }
        Mock Write-Host -ModuleName MfaAuditTool -MockWith { }
        Mock Write-Warning -ModuleName MfaAuditTool -MockWith { }
    }

    # Every scope the tool can ask for, so the scope check passes by default.
    $script:AllScopes = @(
        'User.Read', 'User.Read.All', 'UserAuthenticationMethod.Read.All', 'Policy.Read.All',
        'GroupMember.Read.All', 'RoleManagement.Read.Directory', 'Policy.ReadWrite.AuthenticationMethod'
    )

    # Runs the tool's main function against the fake tenant; returns the exit code.
    # Each run writes to its own new folder under TestDrive ($script:OutputPath).
    function Invoke-ToolRun {
        param([hashtable]$Parameters)
        $script:OutputPath = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString())
        $runParams = @{ TenantId = $script:Domain; OutputPath = $script:OutputPath }
        foreach ($key in $Parameters.Keys) { $runParams[$key] = $Parameters[$key] }
        return Invoke-MfaAuditToolRun @runParams
    }

    # Full path of a file written by the last run started with Invoke-ToolRun
    # (searched under its output folder), or $null when there is none.
    function Get-LastRunFile {
        param([Parameter(Mandatory)][string]$Name)
        $file = Get-ChildItem -Path $script:OutputPath -Recurse -Filter $Name -File | Select-Object -First 1
        if ($file) { return $file.FullName }
        return $null
    }

    # Writes an exclusion list CSV under TestDrive and returns its path.
    function Add-ExclusionFile {
        param([string[]]$Line = @('UserPrincipalName,Reason'))
        $path = Join-Path -Path $TestDrive -ChildPath "exclusions-$([guid]::NewGuid()).csv"
        Set-Content -LiteralPath $path -Value $Line
        return $path
    }

    # Reads RunLog.txt of the last run started with Invoke-ToolRun.
    function Get-LastRunLog {
        $log = Get-ChildItem -Path $script:OutputPath -Recurse -Filter 'RunLog.txt' | Select-Object -First 1
        if ($null -eq $log) { return '' }
        return Get-Content -LiteralPath $log.FullName -Raw
    }
}



Describe 'MfaAuditTool' {
    # Every test starts with a fresh run state in the module (no log path left
    # over from an earlier test, whose TestDrive folder is gone).
    BeforeEach {
        InModuleScope MfaAuditTool { Initialize-MfaRunState }
    }

    Describe 'Graph wrapper Invoke-MfaGraphRequest' {
        BeforeAll {
            Mock Start-Sleep -ModuleName MfaAuditTool -MockWith { }
            Mock Write-Warning -ModuleName MfaAuditTool -MockWith { }
            Mock Write-Host -ModuleName MfaAuditTool -MockWith { }
        }

        BeforeEach {
            # Each test queues the raw HTTP replies the fake transport will return.
            $script:Replies = [System.Collections.Generic.Queue[object]]::new()
            Mock Invoke-MfaGraphHttp -ModuleName MfaAuditTool -MockWith { $script:Replies.Dequeue() }
        }

        It 'TC-15: waits for Retry-After on HTTP 429 and succeeds on the retry' {
            $script:Replies.Enqueue([pscustomobject]@{ StatusCode = 429; Headers = @{ 'Retry-After' = @('7') }; Content = @{ error = @{ code = 'TooManyRequests'; message = 'Slow down' } } })
            $script:Replies.Enqueue([pscustomobject]@{ StatusCode = 200; Headers = @{}; Content = @{ isEnabled = $true } })

            $result = InModuleScope MfaAuditTool { Invoke-MfaGraphRequest -Method GET -Uri 'v1.0/policies/identitySecurityDefaultsEnforcementPolicy' }

            $result.isEnabled | Should -BeTrue
            Should -Invoke Start-Sleep -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter { $Seconds -eq 7 }
            Should -Invoke Invoke-MfaGraphHttp -ModuleName MfaAuditTool -Times 2 -Exactly
        }

        It 'uses exponential backoff (2, 4 s) when HTTP 503 has no Retry-After' {
            $script:Replies.Enqueue([pscustomobject]@{ StatusCode = 503; Headers = @{}; Content = $null })
            $script:Replies.Enqueue([pscustomobject]@{ StatusCode = 504; Headers = @{}; Content = $null })
            $script:Replies.Enqueue([pscustomobject]@{ StatusCode = 200; Headers = @{}; Content = @{ id = 'x' } })

            $result = InModuleScope MfaAuditTool { Invoke-MfaGraphRequest -Method GET -Uri 'v1.0/organization' }

            $result.id | Should -Be 'x'
            Should -Invoke Start-Sleep -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter { $Seconds -eq 2 }
            Should -Invoke Start-Sleep -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter { $Seconds -eq 4 }
        }

        It 'gives up with a clear error after 5 retries' {
            1..6 | ForEach-Object { $script:Replies.Enqueue([pscustomobject]@{ StatusCode = 429; Headers = @{}; Content = @{ error = @{ code = 'TooManyRequests'; message = 'Slow down' } } }) }

            { InModuleScope MfaAuditTool { Invoke-MfaGraphRequest -Method GET -Uri 'v1.0/users' } } |
                Should -Throw -ExpectedMessage '*Gave up after 5 retries*HTTP 429 (TooManyRequests): Slow down*'
            Should -Invoke Start-Sleep -ModuleName MfaAuditTool -Times 5 -Exactly
            Should -Invoke Invoke-MfaGraphHttp -ModuleName MfaAuditTool -Times 6 -Exactly
        }

        It 'does not retry other errors, and keeps the status code on the error' {
            $script:Replies.Enqueue([pscustomobject]@{ StatusCode = 404; Headers = @{}; Content = @{ error = @{ code = 'Request_ResourceNotFound'; message = 'Not here' } } })

            $status = InModuleScope MfaAuditTool {
                try { Invoke-MfaGraphRequest -Method GET -Uri 'v1.0/users/nobody@contoso.com'; 'no error' }
                catch { Get-MfaGraphStatusCode -ErrorRecord $_ }
            }

            $status | Should -Be 404
            Should -Invoke Start-Sleep -ModuleName MfaAuditTool -Times 0 -Exactly
        }

        It 'follows @odata.nextLink and returns the items of every page' {
            $script:Replies.Enqueue([pscustomobject]@{ StatusCode = 200; Headers = @{}; Content = @{ value = @(@{ id = 1 }, @{ id = 2 }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/users?$skiptoken=abc' } })
            $script:Replies.Enqueue([pscustomobject]@{ StatusCode = 200; Headers = @{}; Content = @{ value = @(@{ id = 3 }) } })

            $items = InModuleScope MfaAuditTool { @(Invoke-MfaGraphRequest -Method GET -Uri 'v1.0/users') }

            $items.Count | Should -Be 3
            $items[2].id | Should -Be 3
            Should -Invoke Invoke-MfaGraphHttp -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter { $Uri -like '*skiptoken=abc' }
        }

        It 'sends a POST body as JSON and does not page the reply' {
            $script:Replies.Enqueue([pscustomobject]@{ StatusCode = 200; Headers = @{}; Content = @{ value = @('g1') } })

            $result = InModuleScope MfaAuditTool { Invoke-MfaGraphRequest -Method POST -Uri 'v1.0/users/u1/checkMemberGroups' -Body @{ groupIds = @('g1', 'g2') } }

            $result.value | Should -Be @('g1')
            Should -Invoke Invoke-MfaGraphHttp -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter { $JsonBody -eq '{"groupIds":["g1","g2"]}' }
        }
    }

    Describe 'Graph transport Invoke-MfaGraphHttp' {
        It 'asks Invoke-MgGraphRequest for the status code and headers instead of throwing on HTTP errors' {
            Mock Invoke-MgGraphRequest -ModuleName MfaAuditTool -MockWith { @{ ok = $true } }

            $null = InModuleScope MfaAuditTool { Invoke-MfaGraphHttp -Method PATCH -Uri 'beta/users/u1/authentication/requirements' -JsonBody '{"perUserMfaState":"enforced"}' }

            Should -Invoke Invoke-MgGraphRequest -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter {
                $SkipHttpErrorCheck -and $StatusCodeVariable -eq 'statusCode' -and $ResponseHeadersVariable -eq 'responseHeaders' -and
                $OutputType -eq 'HashTable' -and $ContentType -eq 'application/json' -and $Body -eq '{"perUserMfaState":"enforced"}'
            }
        }
    }

    Describe 'Retry delay and error text' {
        It 'uses Retry-After seconds, in any letter case' {
            InModuleScope MfaAuditTool { Get-MfaRetryDelay -Headers @{ 'retry-after' = @('12') } -Attempt 1 } | Should -Be 12
        }

        It 'uses a Retry-After HTTP date' {
            InModuleScope MfaAuditTool {
                $when = [datetimeoffset]::UtcNow.AddSeconds(30).ToString('r')
                Get-MfaRetryDelay -Headers @{ 'Retry-After' = @($when) } -Attempt 1
            } | Should -BeIn (28..31)
        }

        It 'backs off 2, 4, 8, 16, 16 seconds without Retry-After' {
            $delays = InModuleScope MfaAuditTool { 1..5 | ForEach-Object { Get-MfaRetryDelay -Headers @{} -Attempt $_ } }
            $delays | Should -Be @(2, 4, 8, 16, 16)
        }

        It 'turns a Graph error into status code + message' {
            InModuleScope MfaAuditTool {
                ConvertTo-MfaGraphErrorMessage -StatusCode 403 -Content @{ error = @{ code = 'Authorization_RequestDenied'; message = 'Insufficient privileges.' } }
            } | Should -Be 'HTTP 403 (Authorization_RequestDenied): Insufficient privileges.'
        }
    }

    Describe 'Admin role check Test-MfaOperatorRole' {
        It 'Report: <Label> -> allowed = <Allowed>' -ForEach @(
            @{ Label = 'Global Reader'; Roles = @('GlobalReader'); Allowed = $true }
            @{ Label = 'Global Administrator'; Roles = @('GlobalAdministrator'); Allowed = $true }
            @{ Label = 'Security Reader only'; Roles = @('SecurityReader'); Allowed = $false }
            @{ Label = 'no roles'; Roles = @(); Allowed = $false }
        ) {
            $ids = @($Roles | ForEach-Object { $script:RoleId[$_] })
            $check = InModuleScope MfaAuditTool -Parameters @{ Ids = $ids } { param($Ids) Test-MfaOperatorRole -Mode Report -RoleTemplateId $Ids }
            $check.Allowed | Should -Be $Allowed
        }

        It 'EnforceUser/EnforceAll: <Label> -> allowed = <Allowed>' -ForEach @(
            @{ Label = 'Global Administrator'; Roles = @('GlobalAdministrator'); Allowed = $true }
            @{ Label = 'Authentication Policy Administrator + Global Reader'; Roles = @('AuthenticationPolicyAdministrator', 'GlobalReader'); Allowed = $true }
            @{ Label = 'Authentication Policy Administrator only'; Roles = @('AuthenticationPolicyAdministrator'); Allowed = $false }
            @{ Label = 'Global Reader only'; Roles = @('GlobalReader'); Allowed = $false }
            @{ Label = 'Authentication Administrator + Global Reader'; Roles = @('AuthenticationAdministrator', 'GlobalReader'); Allowed = $false }
        ) {
            $ids = @($Roles | ForEach-Object { $script:RoleId[$_] })
            foreach ($mode in 'EnforceUser', 'EnforceAll') {
                $check = InModuleScope MfaAuditTool -Parameters @{ Ids = $ids; Mode = $mode } { param($Ids, $Mode) Test-MfaOperatorRole -Mode $Mode -RoleTemplateId $Ids }
                $check.Allowed | Should -Be $Allowed
            }
        }

        It 'flags a Global Administrator' {
            $check = InModuleScope MfaAuditTool -Parameters @{ Ids = @($script:RoleId.GlobalAdministrator) } { param($Ids) Test-MfaOperatorRole -Mode EnforceUser -RoleTemplateId $Ids }
            $check.IsGlobalAdministrator | Should -BeTrue
        }
    }

    Describe 'Wrong-tenant check Assert-MfaTenantMatch' {
        BeforeAll {
            $script:TenantObject = [pscustomobject]@{ Id = $script:TenantId; DisplayName = 'Contoso Lab'; Domains = @($script:Domain, 'contoso-lab.com'); DefaultDomain = $script:Domain }
        }

        It 'passes for the tenant GUID or any verified domain (any letter case)' {
            foreach ($requested in $script:TenantId, $script:Domain, 'CONTOSO-LAB.COM') {
                { InModuleScope MfaAuditTool -Parameters @{ R = $requested; T = $script:TenantObject; C = $script:TenantId } { param($R, $T, $C) Assert-MfaTenantMatch -RequestedTenant $R -ContextTenantId $C -Tenant $T } } |
                    Should -Not -Throw
            }
        }

        It 'stops when -TenantId names another tenant' {
            foreach ($requested in '99999999-2222-3333-4444-555555555555', 'fabrikam.com') {
                { InModuleScope MfaAuditTool -Parameters @{ R = $requested; T = $script:TenantObject; C = $script:TenantId } { param($R, $T, $C) Assert-MfaTenantMatch -RequestedTenant $R -ContextTenantId $C -Tenant $T } } |
                    Should -Throw -ExpectedMessage 'Wrong tenant*'
            }
        }

        It 'stops when the sign-in context and /organization disagree' {
            { InModuleScope MfaAuditTool -Parameters @{ T = $script:TenantObject } { param($T) Assert-MfaTenantMatch -RequestedTenant 'contoso-lab.onmicrosoft.com' -ContextTenantId '99999999-2222-3333-4444-555555555555' -Tenant $T } } |
                Should -Throw -ExpectedMessage 'Wrong tenant*'
        }
    }

    Describe 'Run start-up: parameters, sign-in, tenant and roles' {
        BeforeAll { Enable-FakeGraphMock }

        BeforeEach {
            $script:Fake = Build-FakeTenant
            Add-FakeUser -Tenant $script:Fake -Id 'u1' -Upn "adele@$($script:Domain)"
            $script:GrantedScopes = $script:AllScopes
        }

        It 'stops with exit code 1 before sign-in when -Mode EnforceUser has no -UserPrincipalName' {
            Invoke-ToolRun @{ Mode = 'EnforceUser' } | Should -Be 1
            Should -Invoke Connect-MgGraph -ModuleName MfaAuditTool -Times 0 -Exactly
            Get-LastRunLog | Should -Match 'UserPrincipalName is required'
        }

        It 'stops with exit code 1 before sign-in when -Mode EnforceAll has no exclusion list' {
            Invoke-ToolRun @{ Mode = 'EnforceAll' } | Should -Be 1
            Should -Invoke Connect-MgGraph -ModuleName MfaAuditTool -Times 0 -Exactly
        }

        It 'FF-3: EnforceUser without -ExclusionListPath stops with exit code 1 before sign-in (<Case>)' -ForEach @(
            @{ Case = 'default target state'; Extra = @{} }
            @{ Case = '-TargetState Enforced'; Extra = @{ TargetState = 'Enforced' } }
            @{ Case = '-TargetState Enabled (a restore)'; Extra = @{ TargetState = 'Enabled' } }
            @{ Case = '-WhatIf'; Extra = @{ WhatIf = $true } }
        ) {
            $parameters = @{ Mode = 'EnforceUser'; UserPrincipalName = "adele@$($script:Domain)" }
            foreach ($key in $Extra.Keys) { $parameters[$key] = $Extra[$key] }

            Invoke-ToolRun $parameters | Should -Be 1

            Should -Invoke Connect-MgGraph -ModuleName MfaAuditTool -Times 0 -Exactly
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly
            $log = Get-LastRunLog
            $log | Should -Match '\[ERROR\] -ExclusionListPath is required with -Mode EnforceUser, also for a restore'
            $log | Should -Match 'Stopped before sign-in\. Nothing was read or changed\.'
            $script:Fake.PerUserState['u1'] | Should -Be 'disabled'
            Get-LastRunFile -Name 'ChangeLog.csv' | Should -BeNullOrEmpty
        }

        It 'FF-3: a restore with -TargetState Disabled also requires the exclusion list: exit 1 before sign-in' {
            $script:Fake.PerUserState['u1'] = 'enforced'

            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = "adele@$($script:Domain)"; TargetState = 'Disabled' } | Should -Be 1

            Should -Invoke Connect-MgGraph -ModuleName MfaAuditTool -Times 0 -Exactly
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly
            Get-LastRunLog | Should -Match '-ExclusionListPath is required with -Mode EnforceUser, also for a restore \(-TargetState Disabled or Enabled\)'
            $script:Fake.PerUserState['u1'] | Should -Be 'enforced'
            Get-LastRunFile -Name 'Snapshot-*.csv' | Should -BeNullOrEmpty
        }

        It 'FF-3: Report still runs without -ExclusionListPath' {
            Invoke-ToolRun @{ Mode = 'Report' } | Should -Be 0
            Should -Invoke Connect-MgGraph -ModuleName MfaAuditTool -Times 1 -Exactly
            Get-LastRunLog | Should -Not -Match 'ExclusionListPath is required'
        }

        It 'FF-3: Test-MfaRunParameter requires the list for <Mode> (<Case>)' -ForEach @(
            @{ Mode = 'Report'; Case = 'no list'; Upn = ''; List = $false; Expected = '' }
            @{ Mode = 'Report'; Case = 'with list'; Upn = ''; List = $true; Expected = '' }
            @{ Mode = 'EnforceUser'; Case = 'no list'; Upn = 'adele@contoso-lab.onmicrosoft.com'; List = $false; Expected = '-ExclusionListPath is required with -Mode EnforceUser, also for a restore (-TargetState Disabled or Enabled). Use an exclusion list with your break-glass and service accounts (see samples\exclusions.sample.csv).' }
            @{ Mode = 'EnforceUser'; Case = 'with list'; Upn = 'adele@contoso-lab.onmicrosoft.com'; List = $true; Expected = '' }
            @{ Mode = 'EnforceAll'; Case = 'no list'; Upn = ''; List = $false; Expected = '-ExclusionListPath is required with -Mode EnforceAll. Use an exclusion list with your break-glass and service accounts (see samples\exclusions.sample.csv).' }
            @{ Mode = 'EnforceAll'; Case = 'with list'; Upn = ''; List = $true; Expected = '' }
        ) {
            $listPath = ''
            if ($List) { $listPath = Add-ExclusionFile }
            $problems = InModuleScope MfaAuditTool -Parameters @{ M = $Mode; U = $Upn; L = $listPath } {
                param($M, $U, $L)
                @(Test-MfaRunParameter -Mode $M -UserPrincipalName $U -TargetStateGiven $false -ExclusionListPath $L)
            }
            if ($Expected) { @($problems) | Should -Be @($Expected) } else { @($problems) | Should -BeNullOrEmpty }
        }

        It 'stops when -TargetState is used outside EnforceUser' {
            Invoke-ToolRun @{ Mode = 'Report'; TargetState = 'Enforced' } | Should -Be 1
        }

        It 'Report signs in with read scopes only, in this process only' {
            $null = Invoke-ToolRun @{ Mode = 'Report' }
            Should -Invoke Connect-MgGraph -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter {
                $ContextScope -eq 'Process' -and $NoWelcome -and $TenantId -eq 'contoso-lab.onmicrosoft.com' -and
                'Policy.Read.All' -in $Scopes -and -not ($Scopes | Where-Object { $_ -like '*ReadWrite*' })
            }
        }

        It 'EnforceUser adds the write scope and passes -UseDeviceCode' {
            $null = Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = "adele@$($script:Domain)"; ExclusionListPath = (Add-ExclusionFile); UseDeviceCode = $true; WhatIf = $true }
            Should -Invoke Connect-MgGraph -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter {
                'Policy.ReadWrite.AuthenticationMethod' -in $Scopes -and $UseDeviceCode
            }
        }

        It 'stops with exit code 1 when a scope was not granted' {
            $script:GrantedScopes = @('User.Read')
            Invoke-ToolRun @{ Mode = 'Report' } | Should -Be 1
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly
            Should -Invoke Disconnect-MgGraph -ModuleName MfaAuditTool -Times 1 -Exactly
        }

        It 'stops with exit code 1 in the wrong tenant, reads no user data, and disconnects' {
            Invoke-ToolRun @{ Mode = 'Report'; TenantId = 'fabrikam.com' } | Should -Be 1
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Uri -notlike 'v1.0/organization*' }
            Should -Invoke Disconnect-MgGraph -ModuleName MfaAuditTool -Times 1 -Exactly
            Get-LastRunLog | Should -Match 'Wrong tenant'
        }

        It 'TC-13: <Mode> with insufficient roles stops before any data collection or change' -ForEach @(
            @{ Mode = 'Report'; Roles = @('SecurityReader') }
            @{ Mode = 'EnforceUser'; Roles = @('AuthenticationAdministrator', 'GlobalReader') }
            @{ Mode = 'EnforceAll'; Roles = @('AuthenticationPolicyAdministrator') }
        ) {
            $script:Fake.OperatorRoles = @($Roles | ForEach-Object { $script:RoleId[$_] })
            $exclusions = Join-Path -Path $TestDrive -ChildPath 'exclusions.csv'
            Set-Content -LiteralPath $exclusions -Value 'UserPrincipalName,Reason'
            $parameters = @{ Mode = $Mode }
            if ($Mode -eq 'EnforceUser') { $parameters.UserPrincipalName = "adele@$($script:Domain)" }
            if ($Mode -in 'EnforceUser', 'EnforceAll') { $parameters.ExclusionListPath = $exclusions }

            Invoke-ToolRun $parameters | Should -Be 1

            # Only the tenant check and the role check talked to Graph.
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 2 -Exactly
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            Should -Invoke Disconnect-MgGraph -ModuleName MfaAuditTool -Times 1 -Exactly
            Get-LastRunLog | Should -Match "Mode $Mode needs these ACTIVE directory roles"
        }

        It 'always disconnects, even when a Graph call fails' {
            Mock Invoke-MfaGraphRequest -ModuleName MfaAuditTool -MockWith { throw 'Graph is down' }
            Invoke-ToolRun @{ Mode = 'Report' } | Should -Be 1
            Should -Invoke Disconnect-MgGraph -ModuleName MfaAuditTool -Times 1 -Exactly
        }
    }

    Describe 'Device code sign-in (FF-4)' {
        BeforeAll {
            Enable-FakeGraphMock
            $script:EntryScriptPath = (Resolve-Path -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath '..' -AdditionalChildPath 'Invoke-MfaAuditTool.ps1')).Path
        }

        BeforeEach {
            $script:GrantedScopes = $script:AllScopes
            $script:Fake = Build-FakeTenant
            Add-FakeUser -Tenant $script:Fake -Id 'u1' -Upn "adele@$($script:Domain)" -MethodTypes @('microsoftAuthenticatorAuthenticationMethod')
            # Like the Graph SDK: the device code message goes to the OUTPUT stream.
            Mock Connect-MgGraph -ModuleName MfaAuditTool -MockWith { 'To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code ABCD12345 to authenticate.' }
            Mock Out-Host -ModuleName MfaAuditTool -MockWith { }
        }

        It 'Connect-MfaGraph sends the device code message to the console and returns nothing' {
            $output = InModuleScope MfaAuditTool { Connect-MfaGraph -TenantId 'contoso-lab.onmicrosoft.com' -Scopes @('User.Read') -UseDeviceCode }

            $output | Should -BeNullOrEmpty
            @($output).Count | Should -Be 0
            Should -Invoke Out-Host -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter {
                $InputObject -eq 'To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code ABCD12345 to authenticate.'
            }
            Should -Invoke Connect-MgGraph -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter { $UseDeviceCode -and $ContextScope -eq 'Process' -and $NoWelcome }
        }

        It '<Mode> with -UseDeviceCode shows the message, returns only the exit code (<Expected>), and writes the code to no file' -ForEach @(
            @{ Mode = 'Report'; Expected = 0 }
            @{ Mode = 'EnforceUser'; Expected = 0 }
        ) {
            $parameters = @{ Mode = $Mode; UseDeviceCode = $true }
            if ($Mode -eq 'EnforceUser') {
                $parameters.UserPrincipalName = "adele@$($script:Domain)"
                $parameters.ExclusionListPath = Add-ExclusionFile
            }

            $result = Invoke-ToolRun $parameters

            # The message must not leak into the run's return value.
            @($result).Count | Should -Be 1
            $result | Should -BeOfType [int]
            $result | Should -Be $Expected
            Should -Invoke Out-Host -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter { "$InputObject" -like '*enter the code ABCD12345 to authenticate.' }
            $log = Get-LastRunLog
            $log | Should -Match 'Signing in to contoso-lab\.onmicrosoft\.com'
            $log | Should -Not -Match 'ABCD12345'
            $log | Should -Not -Match 'devicelogin'
            @(Get-ChildItem -LiteralPath $script:OutputPath -Recurse -File | Select-String -Pattern 'ABCD12345' -SimpleMatch).Count | Should -Be 0
        }

        It 'the message reaches the real console during sign-in (separate PowerShell process, entry script)' {
            # A separate process, so the entry script's Import-Module -Force and
            # exit cannot touch this session. Connect-MgGraph is replaced by a
            # function that writes the message to the output stream, as the SDK
            # does; Get-MgContext then reports no sign-in, so the run stops with
            # exit code 1 before any Graph call. Nothing real is contacted.
            $output = Join-Path -Path $TestDrive -ChildPath 'entry-ff4'
            $command = @"
function global:Connect-MgGraph { 'To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code ABCD12345 to authenticate.' }
function global:Get-MgContext { `$null }
function global:Disconnect-MgGraph { }
& '$($script:EntryScriptPath)' -Mode Report -TenantId contoso-lab.onmicrosoft.com -UseDeviceCode -OutputPath '$output'
exit `$LASTEXITCODE
"@
            $console = (& (Get-Process -Id $PID).Path -NoProfile -NonInteractive -Command $command 2>&1 | Out-String)
            $LASTEXITCODE | Should -Be 1

            $console | Should -Match ([regex]::Escape('To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code ABCD12345 to authenticate.'))
            # Shown while signing in: after "Signing in", before the sign-in check.
            $console.IndexOf('Signing in to contoso-lab.onmicrosoft.com') | Should -BeLessThan $console.IndexOf('ABCD12345')
            $console.IndexOf('ABCD12345') | Should -BeLessThan $console.IndexOf('Sign-in did not complete')

            $log = Get-ChildItem -LiteralPath $output -Recurse -Filter 'RunLog.txt' | Get-Content -Raw
            $log | Should -Match 'Sign-in did not complete'
            $log | Should -Not -Match 'ABCD12345'
        }
    }

    Describe 'Verdict logic Get-MfaVerdict (pure)' {
        It '<Id>: per-user <State>, SD <Sd>, CA <Ca>, registered <Registered> -> <Verdict>' -ForEach @(
            @{ Id = 'TC-01'; State = 'enforced'; Sd = $false; Ca = 'None'; Registered = $true; Verdict = 'Protected'; By = 'PerUser' }
            @{ Id = 'TC-02'; State = 'enabled'; Sd = $false; Ca = 'None'; Registered = $false; Verdict = 'Enforced, not registered'; By = 'PerUser' }
            @{ Id = 'TC-03'; State = 'disabled'; Sd = $false; Ca = 'None'; Registered = $true; Verdict = 'Registered, not enforced'; By = '' }
            @{ Id = 'TC-04'; State = 'disabled'; Sd = $false; Ca = 'None'; Registered = $false; Verdict = 'Unprotected'; By = '' }
            @{ Id = 'TC-01b'; State = 'disabled'; Sd = $false; Ca = 'Full'; Registered = $true; Verdict = 'Protected'; By = 'ConditionalAccess' }
            @{ Id = 'TC-03b'; State = 'disabled'; Sd = $false; Ca = 'Partial'; Registered = $true; Verdict = 'Registered, not enforced'; By = '' }
            @{ Id = 'TC-04b'; State = 'disabled'; Sd = $false; Ca = 'Partial'; Registered = $false; Verdict = 'Unprotected'; By = '' }
            @{ Id = 'multi'; State = 'enforced'; Sd = $true; Ca = 'Full'; Registered = $true; Verdict = 'Protected'; By = 'PerUser, SecurityDefaults, ConditionalAccess' }
        ) {
            $result = InModuleScope MfaAuditTool -Parameters $_ {
                param($State, $Sd, $Ca, $Registered)
                Get-MfaVerdict -PerUserMfaState $State -SecurityDefaultsEnabled $Sd -CaCoverage $Ca -IsRegistered $Registered
            }
            $result.Verdict | Should -Be $Verdict
            $result.EnforcedBy | Should -Be $By
            $result.IsEnforced | Should -Be ($By -ne '')
        }

        It 'TC-05: Security Defaults on -> IsEnforced, EnforcedBy SecurityDefaults' {
            $result = InModuleScope MfaAuditTool { Get-MfaVerdict -PerUserMfaState 'disabled' -SecurityDefaultsEnabled $true -CaCoverage 'None' -IsRegistered $false }
            $result.IsEnforced | Should -BeTrue
            $result.EnforcedBy | Should -Be 'SecurityDefaults'
            $result.Verdict | Should -Be 'Enforced, not registered'
        }

        It 'sets the ReviewFlag only for Partial CA coverage' {
            $flags = InModuleScope MfaAuditTool {
                foreach ($ca in 'None', 'Partial', 'Full') { (Get-MfaVerdict -PerUserMfaState 'disabled' -SecurityDefaultsEnabled $false -CaCoverage $ca -IsRegistered $true).ReviewFlag }
            }
            $flags | Should -Be @('', 'Partial CA coverage - manual review', '')
        }
    }

    Describe 'Conditional Access evaluation (pure)' {
        It 'TC-06: All users + All apps, break-glass excluded -> covered user Full, break-glass None' {
            $policy = Build-FakeCaPolicy -ExcludeUsers @('breakglass-id')
            $result = InModuleScope MfaAuditTool -Parameters @{ P = $policy } {
                param($P)
                $info = ConvertTo-MfaCaPolicyInfo -Policy $P
                [pscustomobject]@{
                    Covered    = Get-MfaCaCoverage -Policy @($info) -UserId 'user-id'
                    BreakGlass = Get-MfaCaCoverage -Policy @($info) -UserId 'breakglass-id'
                }
            }
            $result.Covered.Coverage | Should -Be 'Full'
            $result.Covered.PolicyNames | Should -Be @('Require MFA for all users')
            $result.BreakGlass.Coverage | Should -Be 'None'
            $result.BreakGlass.PolicyNames.Count | Should -Be 0
        }

        It 'TC-06: a narrowing condition (<Label>) makes coverage Partial' -ForEach @(
            @{ Label = 'location'; Extra = @{ locations = @{ includeLocations = @('All'); excludeLocations = @('trusted-ip') } }; Reason = 'location condition' }
            @{ Label = 'platform'; Extra = @{ platforms = @{ includePlatforms = @('android', 'iOS'); excludePlatforms = @() } }; Reason = 'device platform condition' }
            @{ Label = 'client app types'; Extra = @{ clientAppTypes = @('browser') }; Reason = 'client app types (browser)' }
            @{ Label = 'user risk'; Extra = @{ userRiskLevels = @('high') }; Reason = 'user risk condition' }
            @{ Label = 'sign-in risk'; Extra = @{ signInRiskLevels = @('medium', 'high') }; Reason = 'sign-in risk condition' }
            @{ Label = 'insider risk'; Extra = @{ insiderRiskLevels = 'elevated' }; Reason = 'insider risk condition' }
            @{ Label = 'authentication flows'; Extra = @{ authenticationFlows = @{ transferMethods = 'deviceCodeFlow' } }; Reason = 'authentication flows condition' }
            @{ Label = 'device filter'; Extra = @{ devices = @{ deviceFilter = @{ mode = 'exclude'; rule = 'device.isCompliant -eq True' } } }; Reason = 'device filter' }
            @{ Label = 'excluded apps'; Extra = @{ applications = @{ includeApplications = @('All'); excludeApplications = @('app-1') } }; Reason = 'excludes some apps' }
            @{ Label = 'selected apps'; Extra = @{ applications = @{ includeApplications = @('Office365') } }; Reason = 'selected apps only' }
            @{ Label = 'user action only'; Extra = @{ applications = @{ includeApplications = @(); includeUserActions = @('urn:user:registersecurityinfo') } }; Reason = 'user actions only (urn:user:registersecurityinfo)' }
        ) {
            $policy = Build-FakeCaPolicy -ExtraConditions $Extra
            $result = InModuleScope MfaAuditTool -Parameters @{ P = $policy } {
                param($P)
                Get-MfaCaCoverage -Policy @(ConvertTo-MfaCaPolicyInfo -Policy $P) -UserId 'user-id'
            }
            $result.Coverage | Should -Be 'Partial'
            $result.PolicyNames[0] | Should -BeLike "*(Partial: $Reason)"
        }

        It 'TC-06: MFA OR-ed with another grant control is Partial; MFA AND-ed is Full' {
            $orPolicy = Build-FakeCaPolicy -BuiltInControls @('mfa', 'compliantDevice') -Operator 'OR'
            $andPolicy = Build-FakeCaPolicy -BuiltInControls @('mfa', 'compliantDevice') -Operator 'AND'
            $result = InModuleScope MfaAuditTool -Parameters @{ OrP = $orPolicy; AndP = $andPolicy } {
                param($OrP, $AndP)
                (Get-MfaCaCoverage -Policy @(ConvertTo-MfaCaPolicyInfo -Policy $OrP) -UserId 'u').Coverage
                (Get-MfaCaCoverage -Policy @(ConvertTo-MfaCaPolicyInfo -Policy $AndP) -UserId 'u').Coverage
            }
            $result | Should -Be @('Partial', 'Full')
        }

        It 'a Full policy wins over a Partial one; both are listed' {
            $full = Build-FakeCaPolicy -Name 'Full policy'
            $partial = Build-FakeCaPolicy -Name 'Narrow policy' -ClientAppTypes @('exchangeActiveSync')
            $result = InModuleScope MfaAuditTool -Parameters @{ A = $full; B = $partial } {
                param($A, $B)
                Get-MfaCaCoverage -Policy @((ConvertTo-MfaCaPolicyInfo -Policy $B), (ConvertTo-MfaCaPolicyInfo -Policy $A)) -UserId 'u'
            }
            $result.Coverage | Should -Be 'Full'
            $result.PolicyNames.Count | Should -Be 2
        }

        It 'targets users by ID, group and role, and lets exclusions win' {
            $byUser = Build-FakeCaPolicy -IncludeUsers @('u1')
            $byGroup = Build-FakeCaPolicy -IncludeUsers @() -IncludeGroups @('g1') -ExcludeGroups @('g-exempt')
            $byRole = Build-FakeCaPolicy -IncludeUsers @() -IncludeRoles @($script:RoleId.UserAdministrator) -ExcludeRoles @($script:RoleId.GlobalAdministrator)
            $none = Build-FakeCaPolicy -IncludeUsers @('None')
            $result = InModuleScope MfaAuditTool -Parameters @{ U = $byUser; G = $byGroup; R = $byRole; N = $none; Roles = $script:RoleId } {
                param($U, $G, $R, $N, $Roles)
                [pscustomobject]@{
                    UserMatch    = (Get-MfaCaCoverage -Policy @(ConvertTo-MfaCaPolicyInfo -Policy $U) -UserId 'u1').Coverage
                    UserNoMatch  = (Get-MfaCaCoverage -Policy @(ConvertTo-MfaCaPolicyInfo -Policy $U) -UserId 'u2').Coverage
                    GroupMatch   = (Get-MfaCaCoverage -Policy @(ConvertTo-MfaCaPolicyInfo -Policy $G) -UserId 'u1' -GroupId @('g1')).Coverage
                    GroupExempt  = (Get-MfaCaCoverage -Policy @(ConvertTo-MfaCaPolicyInfo -Policy $G) -UserId 'u1' -GroupId @('g1', 'g-exempt')).Coverage
                    RoleMatch    = (Get-MfaCaCoverage -Policy @(ConvertTo-MfaCaPolicyInfo -Policy $R) -UserId 'u1' -RoleId @($Roles.UserAdministrator)).Coverage
                    RoleExempt   = (Get-MfaCaCoverage -Policy @(ConvertTo-MfaCaPolicyInfo -Policy $R) -UserId 'u1' -RoleId @($Roles.UserAdministrator, $Roles.GlobalAdministrator)).Coverage
                    IncludesNone = (Get-MfaCaCoverage -Policy @(ConvertTo-MfaCaPolicyInfo -Policy $N) -UserId 'u1').Coverage
                }
            }
            $result.UserMatch | Should -Be 'Full'
            $result.UserNoMatch | Should -Be 'None'
            $result.GroupMatch | Should -Be 'Full'
            $result.GroupExempt | Should -Be 'None'
            $result.RoleMatch | Should -Be 'Full'
            $result.RoleExempt | Should -Be 'None'
            $result.IncludesNone | Should -Be 'None'
        }

        It 'counts only enabled policies that grant with MFA or an authentication strength' {
            $policies = @(
                (Build-FakeCaPolicy -Name 'on, mfa')
                (Build-FakeCaPolicy -Name 'report-only' -State 'enabledForReportingButNotEnforced')
                (Build-FakeCaPolicy -Name 'off' -State 'disabled')
                (Build-FakeCaPolicy -Name 'block only' -BuiltInControls @('block'))
            )
            $strength = Build-FakeCaPolicy -Name 'on, strength' -BuiltInControls @()
            $strength.grantControls.authenticationStrength = @{ id = '00000000-0000-0000-0000-000000000002'; displayName = 'Multifactor authentication' }
            $policies += $strength

            $names = InModuleScope MfaAuditTool -Parameters @{ P = $policies } {
                param($P)
                $P | Where-Object { Test-MfaCaPolicyRequiresMfa -Policy $_ } | ForEach-Object { $_.displayName }
            }
            $names | Should -Be @('on, mfa', 'on, strength')
        }

        It 'flags Microsoft-managed policies' {
            $policy = Build-FakeCaPolicy -Name 'Microsoft-managed: Multifactor authentication for per-user multifactor authentication users'
            $result = InModuleScope MfaAuditTool -Parameters @{ P = $policy } {
                param($P)
                $info = ConvertTo-MfaCaPolicyInfo -Policy $P
                [pscustomobject]@{ Info = $info; Coverage = Get-MfaCaCoverage -Policy @($info) -UserId 'u' }
            }
            $result.Info.IsMicrosoftManaged | Should -BeTrue
            $result.Coverage.PolicyNames[0] | Should -BeLike '*[[]Microsoft-managed]'
        }
    }

    Describe 'MFA method classification Get-MfaMethodSummary (pure)' {
        It 'does not count password, email or Temporary Access Pass' {
            $result = Invoke-MethodSummary -Method @(
                Get-FakeMethod -Type 'passwordAuthenticationMethod'
                Get-FakeMethod -Type 'emailAuthenticationMethod'
                Get-FakeMethod -Type 'temporaryAccessPassAuthenticationMethod'
            )
            $result.IsRegistered | Should -BeFalse
            $result.MfaMethods | Should -Be ''
        }

        It 'counts <Type>' -ForEach @(
            @{ Type = 'microsoftAuthenticatorAuthenticationMethod' }
            @{ Type = 'phoneAuthenticationMethod' }
            @{ Type = 'fido2AuthenticationMethod' }
            @{ Type = 'softwareOathAuthenticationMethod' }
            @{ Type = 'windowsHelloForBusinessAuthenticationMethod' }
            @{ Type = 'platformCredentialAuthenticationMethod' }
        ) {
            $phoneType = if ($Type -eq 'phoneAuthenticationMethod') { 'mobile' } else { '' }
            $result = Invoke-MethodSummary -Method @((Get-FakeMethod -Type 'passwordAuthenticationMethod'), (Get-FakeMethod -Type $Type -PhoneType $phoneType))
            $result.IsRegistered | Should -BeTrue
            $result.MfaMethods | Should -Not -BeNullOrEmpty
        }

        It 'lists each method name once' {
            $result = Invoke-MethodSummary -Method @(
                Get-FakeMethod -Type 'phoneAuthenticationMethod' -PhoneType 'mobile'
                Get-FakeMethod -Type 'phoneAuthenticationMethod' -PhoneType 'office'
                Get-FakeMethod -Type 'fido2AuthenticationMethod'
            )
            $result.MfaMethods | Should -Be 'Phone, FIDO2 security key / passkey'
            $result.UsableMfaMethods | Should -Be 'Phone (mobile), Phone (office), FIDO2 security key / passkey'
            $result.UnusableMfaMethods | Should -Be ''
        }
    }

    Describe 'Method usability under the authentication methods policy (pure)' {
        BeforeAll {
            $script:MobilePhone = Get-FakeMethod -Type 'phoneAuthenticationMethod' -PhoneType 'mobile'
            $script:Password = Get-FakeMethod -Type 'passwordAuthenticationMethod'
            # A new tenant: SMS and Voice disabled, everything else enabled for all users.
            $script:PhoneOff = @{ Sms = @{ state = 'disabled' }; Voice = @{ state = 'disabled' } }
            $script:UnknownFlag = 'Unknown authentication method type – check method usability manually'
            $script:MigrationFlag = 'Authentication methods policy migration incomplete – check method usability manually'
        }

        It 'SMS disabled (Voice disabled too, as in a new tenant) -> a phone-only user is not registered' {
            $result = Invoke-MethodSummary -Method @($script:Password, $script:MobilePhone) -Policy (Build-FakeMethodsPolicy -Setting $script:PhoneOff)
            $result.IsRegistered | Should -BeFalse
            $result.MfaMethods | Should -Be 'Phone'
            $result.UsableMfaMethods | Should -Be ''
            $result.UnusableMfaMethods | Should -Be 'Phone (mobile)'
            $result.OnlyDisabled | Should -BeTrue
            $result.ReviewFlags | Should -BeNullOrEmpty
        }

        It 'SMS enabled for a group the user is in -> registered; a user outside the group -> not registered' {
            $policy = Build-FakeMethodsPolicy -Setting @{ Sms = @{ state = 'enabled'; includeTargets = @(Get-FakeTarget 'g-sms') }; Voice = @{ state = 'disabled' } }
            $member = Invoke-MethodSummary -Method @($script:MobilePhone) -Policy $policy -GroupId @('g-sms')
            $member.IsRegistered | Should -BeTrue
            $member.UsableMfaMethods | Should -Be 'Phone (mobile)'
            $outsider = Invoke-MethodSummary -Method @($script:MobilePhone) -Policy $policy -GroupId @('g-other')
            $outsider.IsRegistered | Should -BeFalse
            $outsider.UnusableMfaMethods | Should -Be 'Phone (mobile)'
        }

        It 'SMS enabled, but the user is in excludeTargets -> not registered (exclusion wins over all_users)' {
            $policy = Build-FakeMethodsPolicy -Setting @{ Sms = @{ state = 'enabled'; excludeTargets = @(Get-FakeTarget 'g-no-sms') }; Voice = @{ state = 'disabled' } }
            $result = Invoke-MethodSummary -Method @($script:MobilePhone) -Policy $policy -GroupId @('g-no-sms')
            $result.IsRegistered | Should -BeFalse
            $result.UnusableMfaMethods | Should -Be 'Phone (mobile)'
            # The same user, not in the excluded group:
            (Invoke-MethodSummary -Method @($script:MobilePhone) -Policy $policy).IsRegistered | Should -BeTrue
        }

        It 'a phone counts when Voice is enabled, even with SMS off (mobile and office phone)' {
            $policy = Build-FakeMethodsPolicy -Setting @{ Sms = @{ state = 'disabled' }; Voice = @{ state = 'enabled' } }
            $mobile = Invoke-MethodSummary -Method @($script:MobilePhone) -Policy $policy
            $mobile.IsRegistered | Should -BeTrue
            $mobile.ReviewFlags | Should -BeNullOrEmpty
            $office = Invoke-MethodSummary -Method @(Get-FakeMethod -Type 'phoneAuthenticationMethod' -PhoneType 'office') -Policy $policy
            $office.IsRegistered | Should -BeTrue
        }

        It 'an office phone does not count through SMS (calls only)' {
            $policy = Build-FakeMethodsPolicy -Setting @{ Sms = @{ state = 'enabled' }; Voice = @{ state = 'disabled' } }
            $result = Invoke-MethodSummary -Method @(Get-FakeMethod -Type 'phoneAuthenticationMethod' -PhoneType 'office') -Policy $policy
            $result.IsRegistered | Should -BeFalse
            $result.UnusableMfaMethods | Should -Be 'Phone (office)'
        }

        It 'an alternate mobile phone counts through SMS only with a review flag, and through Voice without one' {
            $alternate = Get-FakeMethod -Type 'phoneAuthenticationMethod' -PhoneType 'alternateMobile'
            $smsOnly = Invoke-MethodSummary -Method @($alternate) -Policy (Build-FakeMethodsPolicy -Setting @{ Voice = @{ state = 'disabled' } })
            $smsOnly.IsRegistered | Should -BeTrue
            $smsOnly.ReviewFlags | Should -Be @('Alternate mobile phone counted through SMS only – check method usability manually')
            $voice = Invoke-MethodSummary -Method @($alternate) -Policy (Build-FakeMethodsPolicy -Setting @{ Sms = @{ state = 'disabled' } })
            $voice.IsRegistered | Should -BeTrue
            $voice.ReviewFlags | Should -BeNullOrEmpty
        }

        It 'Microsoft Authenticator enabled for all_users -> registered; disabled -> not registered' {
            $authenticator = Get-FakeMethod -Type 'microsoftAuthenticatorAuthenticationMethod'
            $policy = Build-FakeMethodsPolicy -Setting (@{ MicrosoftAuthenticator = @{ state = 'enabled'; includeTargets = @(Get-FakeTarget 'all_users') } } + $script:PhoneOff)
            $result = Invoke-MethodSummary -Method @($script:Password, $authenticator) -Policy $policy
            $result.IsRegistered | Should -BeTrue
            $result.UsableMfaMethods | Should -Be 'Microsoft Authenticator'
            $off = Invoke-MethodSummary -Method @($authenticator) -Policy (Build-FakeMethodsPolicy -Setting @{ MicrosoftAuthenticator = @{ state = 'disabled' } })
            $off.IsRegistered | Should -BeFalse
            $off.UnusableMfaMethods | Should -Be 'Microsoft Authenticator'
        }

        It 'a target that names the user directly includes (and excludes) that user' {
            $policy = Build-FakeMethodsPolicy -Setting @{ Fido2 = @{ includeTargets = @(Get-FakeTarget -Id 'u1' -TargetType 'user') } }
            $key = Get-FakeMethod -Type 'fido2AuthenticationMethod'
            (Invoke-MethodSummary -Method @($key) -Policy $policy -UserId 'u1').IsRegistered | Should -BeTrue
            (Invoke-MethodSummary -Method @($key) -Policy $policy -UserId 'u2').IsRegistered | Should -BeFalse
            $excluded = Build-FakeMethodsPolicy -Setting @{ Fido2 = @{ excludeTargets = @(Get-FakeTarget -Id 'u1' -TargetType 'user') } }
            (Invoke-MethodSummary -Method @($key) -Policy $excluded -UserId 'u1').IsRegistered | Should -BeFalse
        }

        It 'Windows Hello for Business and platform credential always count: the policy has no setting for them' {
            $policy = Build-FakeMethodsPolicy -Setting @{ Fido2 = @{ state = 'disabled' }; MicrosoftAuthenticator = @{ state = 'disabled' }; SoftwareOath = @{ state = 'disabled' }; Sms = @{ state = 'disabled' }; Voice = @{ state = 'disabled' } }
            foreach ($type in 'windowsHelloForBusinessAuthenticationMethod', 'platformCredentialAuthenticationMethod') {
                $result = Invoke-MethodSummary -Method @(Get-FakeMethod -Type $type) -Policy $policy
                $result.IsRegistered | Should -BeTrue -Because $type
                $result.ReviewFlags | Should -BeNullOrEmpty
            }
        }

        It 'an unknown type (<Type>) is counted as usable, with a warning and a review flag' -ForEach @(
            @{ Type = 'externalAuthenticationMethod' }
            @{ Type = 'qrCodePinAuthenticationMethod' }
            @{ Type = 'resourceAccountKeyAuthenticationMethod' }
            @{ Type = 'someFutureAuthenticationMethod' }
        ) {
            $result = Invoke-MethodSummary -Method @($script:Password, (Get-FakeMethod -Type $Type)) -Policy (Build-FakeMethodsPolicy -Setting $script:PhoneOff)
            $result.IsRegistered | Should -BeTrue
            $result.MfaMethods | Should -Be "$Type (unknown type)"
            $result.UsableMfaMethods | Should -Be "$Type (unknown type)"
            $result.ReviewFlags | Should -Be @($script:UnknownFlag)
            $result.Warnings | Should -HaveCount 1
            $result.Warnings[0] | Should -BeLike "$Type (unknown type) is not a method type the tool knows*"
        }

        It 'a phone with an unknown phoneType is counted, with the unknown-type flag' {
            $result = Invoke-MethodSummary -Method @(Get-FakeMethod -Type 'phoneAuthenticationMethod' -PhoneType 'satellite') -Policy (Build-FakeMethodsPolicy -Setting $script:PhoneOff)
            $result.IsRegistered | Should -BeTrue
            $result.UsableMfaMethods | Should -Be 'Phone (satellite)'
            $result.ReviewFlags | Should -Be @($script:UnknownFlag)
        }

        It 'a method whose setting is missing from the policy is counted, with a review flag' {
            $result = Invoke-MethodSummary -Method @(Get-FakeMethod -Type 'fido2AuthenticationMethod') -Policy (Build-FakeMethodsPolicy -Remove 'Fido2')
            $result.IsRegistered | Should -BeTrue
            $result.ReviewFlags | Should -Be @('Method setting missing from the authentication methods policy – check method usability manually')
            $result.Warnings[0] | Should -BeLike '*no fido2AuthenticationMethodConfiguration setting*'
        }

        It 'migration not complete (<State>) -> the migration flag, only when the verdict depends on a disabled method' -ForEach @(
            @{ State = 'preMigration' }
            @{ State = 'migrationInProgress' }
        ) {
            $policy = Build-FakeMethodsPolicy -MigrationState $State -Setting $script:PhoneOff
            $phoneOnly = Invoke-MethodSummary -Method @($script:MobilePhone) -Policy $policy
            $phoneOnly.IsRegistered | Should -BeFalse
            $phoneOnly.ReviewFlags | Should -Be @($script:MigrationFlag)
            # A usable method as well: the disabled phone does not decide the verdict.
            $withAuthenticator = Invoke-MethodSummary -Method @($script:MobilePhone, (Get-FakeMethod -Type 'microsoftAuthenticatorAuthenticationMethod')) -Policy $policy
            $withAuthenticator.IsRegistered | Should -BeTrue
            $withAuthenticator.UnusableMfaMethods | Should -Be 'Phone (mobile)'
            $withAuthenticator.ReviewFlags | Should -BeNullOrEmpty
        }

        It 'migration complete -> no migration flag' {
            $result = Invoke-MethodSummary -Method @($script:MobilePhone) -Policy (Build-FakeMethodsPolicy -Setting $script:PhoneOff)
            $result.ReviewFlags | Should -BeNullOrEmpty
        }

        It 'FF-2: migration state <Case> -> unknown: no migration flag, the verdict still follows the policy' -ForEach @(
            @{ Case = 'missing'; Build = @{ OmitMigrationState = $true } }
            @{ Case = 'null'; Build = @{ MigrationState = $null } }
            @{ Case = 'empty'; Build = @{ MigrationState = '' } }
            @{ Case = 'unknownFutureValue'; Build = @{ MigrationState = 'unknownFutureValue' } }
        ) {
            $policy = Build-FakeMethodsPolicy -Setting $script:PhoneOff @Build
            $result = Invoke-MethodSummary -Method @($script:MobilePhone) -Policy $policy
            $result.IsRegistered | Should -BeFalse
            $result.UnusableMfaMethods | Should -Be 'Phone (mobile)'
            $result.ReviewFlags | Should -BeNullOrEmpty
        }

        It 'FF-2: Get-MfaMigrationStatus "<State>" -> <Expected>' -ForEach @(
            @{ State = 'preMigration'; Expected = 'Incomplete' }
            @{ State = 'migrationInProgress'; Expected = 'Incomplete' }
            @{ State = 'migrationComplete'; Expected = 'Complete' }
            @{ State = 'premigration'; Expected = 'Incomplete' }
            @{ State = ' migrationComplete '; Expected = 'Complete' }
            @{ State = 'unknownFutureValue'; Expected = 'Unknown' }
            @{ State = ''; Expected = 'Unknown' }
            @{ State = $null; Expected = 'Unknown' }
        ) {
            InModuleScope MfaAuditTool -Parameters @{ S = $State } { param($S) Get-MfaMigrationStatus -State $S } | Should -Be $Expected
        }

        It 'FF-2: Format-MfaMigrationState "<State>" -> "<Expected>"' -ForEach @(
            @{ State = 'preMigration'; Expected = 'preMigration' }
            @{ State = 'migrationInProgress'; Expected = 'migrationInProgress' }
            @{ State = 'migrationComplete'; Expected = 'migrationComplete' }
            @{ State = ''; Expected = 'unknown' }
            @{ State = $null; Expected = 'unknown' }
            @{ State = 'unknownFutureValue'; Expected = "unknown (Graph returned 'unknownFutureValue')" }
        ) {
            InModuleScope MfaAuditTool -Parameters @{ S = $State } { param($S) Format-MfaMigrationState -State $S } | Should -Be $Expected
        }

        It 'FF-2: ConvertTo-MfaMethodsPolicy takes the state from <Case>' -ForEach @(
            @{ Case = 'the explicit read when the full reply lacks it'; Full = @{ OmitMigrationState = $true }; Select = @{ policyMigrationState = 'preMigration' }; State = 'preMigration'; Source = 'select'; Status = 'Incomplete' }
            @{ Case = 'the explicit read over the full reply'; Full = @{ MigrationState = 'migrationComplete' }; Select = @{ policyMigrationState = 'migrationInProgress' }; State = 'migrationInProgress'; Source = 'select'; Status = 'Incomplete' }
            @{ Case = 'the full reply when the explicit read has null'; Full = @{ MigrationState = 'migrationComplete' }; Select = @{ policyMigrationState = $null }; State = 'migrationComplete'; Source = 'policy'; Status = 'Complete' }
            @{ Case = 'the full reply when the explicit read was refused'; Full = @{ MigrationState = 'preMigration' }; Select = $null; State = 'preMigration'; Source = 'policy'; Status = 'Incomplete' }
            @{ Case = 'neither (both missing)'; Full = @{ OmitMigrationState = $true }; Select = @{}; State = ''; Source = ''; Status = 'Unknown' }
            @{ Case = 'neither (both null)'; Full = @{ MigrationState = $null }; Select = @{ policyMigrationState = $null }; State = ''; Source = ''; Status = 'Unknown' }
        ) {
            $full = Build-FakeMethodsPolicy @Full
            $result = InModuleScope MfaAuditTool -Parameters @{ P = $full; S = $Select } { param($P, $S) ConvertTo-MfaMethodsPolicy -Policy $P -MigrationStateReply $S }
            $result.MigrationState | Should -Be $State
            $result.MigrationStateSource | Should -Be $Source
            $result.MigrationStatus | Should -Be $Status
        }

        It 'ConvertTo-MfaMethodsPolicy lists only groups of enabled settings the tool uses, never all_users' {
            $policy = Build-FakeMethodsPolicy -Setting @{
                Sms   = @{ includeTargets = @(Get-FakeTarget 'g-sms'); excludeTargets = @(Get-FakeTarget 'g-no-sms') }
                Voice = @{ state = 'disabled'; includeTargets = @(Get-FakeTarget 'g-voice') }
                Email = @{ includeTargets = @(Get-FakeTarget 'g-email') }
                Fido2 = @{ includeTargets = @((Get-FakeTarget -Id 'u9' -TargetType 'user')) }
            }
            $result = InModuleScope MfaAuditTool -Parameters @{ P = $policy } { param($P) ConvertTo-MfaMethodsPolicy -Policy $P }
            @($result.GroupIds | Sort-Object) | Should -Be @('g-no-sms', 'g-sms')
            $result.MigrationState | Should -Be 'migrationComplete'
            $result.Configurations.Keys | Should -Contain 'smsAuthenticationMethodConfiguration'
        }

        It 'ConvertTo-MfaMethodsPolicy stops when Graph returns no method settings' {
            { InModuleScope MfaAuditTool { ConvertTo-MfaMethodsPolicy -Policy @{ id = 'authenticationMethodsPolicy'; authenticationMethodConfigurations = @() } } } |
                Should -Throw -ExpectedMessage '*no authentication method settings*Nothing was changed*'
            { InModuleScope MfaAuditTool { ConvertTo-MfaMethodsPolicy -Policy $null } } | Should -Throw -ExpectedMessage '*no authentication method settings*'
        }
    }

    Describe 'Summary.txt method usability lines (pure)' {
        BeforeAll {
            # A minimal report row and tenant policy, with only what Get-MfaSummary reads.
            function Get-SummaryRow {
                param([string]$Usable = '', [string]$Unusable = '', [string]$Flag = '', [bool]$InScope = $true)
                return [pscustomobject]@{
                    InScope = $InScope; Verdict = 'Unprotected'; CaCoverage = 'None'; ReviewFlag = $Flag
                    UsableMfaMethods = $Usable; UnusableMfaMethods = $Unusable
                }
            }
            function Get-SummaryText {
                param([object[]]$Row, [AllowNull()][object]$MigrationState = 'migrationComplete', [datetime]$Today = '2026-12-16')
                $tenantPolicy = [pscustomobject]@{
                    SecurityDefaultsEnabled = $false; MfaPolicies = @(); ReportOnlyMfaPolicyNames = @()
                    MethodsPolicy = [pscustomobject]@{ MigrationState = $MigrationState }
                }
                return InModuleScope MfaAuditTool -Parameters @{ R = $Row; T = $tenantPolicy; D = $Today } {
                    param($R, $T, $D)
                    $summary = Get-MfaSummary -Row $R -TenantPolicy $T -Today $D
                    (Format-MfaSummary -Summary $summary -Title 'MFA report' -TenantDomain 'contoso-lab.onmicrosoft.com' -RunId 'x') -join "`n"
                }
            }
            $script:SummaryRows = @(
                Get-SummaryRow -Unusable 'Phone (mobile)'
                Get-SummaryRow -Unusable 'Phone (mobile)' -InScope $false
                Get-SummaryRow -Usable 'Phone (mobile)'
                Get-SummaryRow -Usable 'Microsoft Authenticator' -Unusable 'Phone (mobile)'
                Get-SummaryRow -Usable 'externalAuthenticationMethod (unknown type)' -Flag 'Unknown authentication method type – check method usability manually'
                Get-SummaryRow
            )
        }

        It 'counts users whose only registered MFA methods are disabled by policy, and users to check by hand' {
            $text = Get-SummaryText -Row $script:SummaryRows
            $text | Should -Match 'AUTHENTICATION METHODS POLICY'
            $text | Should -Match 'Migration state\s+migrationComplete'
            $text | Should -Match 'Only MFA methods disabled by policy\s+2\s+\(1 in scope;'
            $text | Should -Match 'Method usability to check by hand\s+1\s+\(1 in scope;'
            $text | Should -Not -Match 'WARNING'
        }

        It 'says so when the policy migration is not complete (<State>)' -ForEach @(
            @{ State = 'preMigration' }
            @{ State = 'migrationInProgress' }
        ) {
            $rows = @(Get-SummaryRow -Unusable 'Phone (mobile)' -Flag 'Authentication methods policy migration incomplete – check method usability manually')
            $text = Get-SummaryText -Row $rows -MigrationState $State
            $text | Should -Match "Migration state\s+$State"
            $text | Should -Match 'WARNING: the migration to the authentication methods policy is not complete'
            $text | Should -Match '1 user\(s\) whose verdict depends on such a'
        }

        It 'FF-2: migration state <Case> -> "<Shown>", with no WARNING' -ForEach @(
            @{ Case = 'null'; State = $null; Shown = 'unknown' }
            @{ Case = 'empty (missing)'; State = ''; Shown = 'unknown' }
            @{ Case = 'unknownFutureValue'; State = 'unknownFutureValue'; Shown = "unknown (Graph returned 'unknownFutureValue')" }
        ) {
            $text = Get-SummaryText -Row @(Get-SummaryRow -Unusable 'Phone (mobile)') -MigrationState $State
            $text | Should -Match "Migration state\s+$([regex]::Escape($Shown))(\r?\n|$)"
            $text | Should -Not -Match 'WARNING'
            $text | Should -Not -Match 'not given'
        }

        It 'FF-2: a tenant policy without MethodsPolicy at all shows "unknown", with no WARNING' {
            $tenantPolicy = [pscustomobject]@{ SecurityDefaultsEnabled = $false; MfaPolicies = @(); ReportOnlyMfaPolicyNames = @() }
            $text = InModuleScope MfaAuditTool -Parameters @{ R = @(Get-SummaryRow -Unusable 'Phone (mobile)'); T = $tenantPolicy } {
                param($R, $T)
                $summary = Get-MfaSummary -Row $R -TenantPolicy $T -Today '2026-12-22'
                (Format-MfaSummary -Summary $summary -Title 'MFA report' -TenantDomain 'contoso-lab.onmicrosoft.com' -RunId 'x') -join "`n"
            }
            $text | Should -Match 'Migration state\s+unknown'
            $text | Should -Not -Match 'WARNING'
        }

        It 'warns about phone-only users from 2027-02-01, the SMS and voice retirement, and not before' {
            Get-SummaryText -Row $script:SummaryRows -Today '2027-01-31' | Should -Not -Match 'retired'
            $text = Get-SummaryText -Row $script:SummaryRows -Today '2027-02-01'
            $text | Should -Match 'WARNING: Microsoft-provided SMS and voice authentication is retired from 2027-02-01'
            $text | Should -Match '1 user\(s\) \(1 in scope\)'
        }
    }

    Describe 'Scope rules Get-MfaScope (pure)' {
        It '<Label>' -ForEach @(
            @{ Label = 'enabled member -> in scope'; Enabled = $true; Type = 'Member'; Upn = 'a@contoso.com'; InScope = $true; Reason = '' }
            @{ Label = 'disabled -> Disabled'; Enabled = $false; Type = 'Member'; Upn = 'a@contoso.com'; InScope = $false; Reason = 'Disabled' }
            @{ Label = 'guest -> Guest'; Enabled = $true; Type = 'Guest'; Upn = 'a@contoso.com'; InScope = $false; Reason = 'Guest' }
            @{ Label = 'excluded (any letter case) -> Excluded: reason'; Enabled = $true; Type = 'Member'; Upn = 'BreakGlass01@contoso.com'; InScope = $false; Reason = 'Excluded: Emergency access' }
            @{ Label = 'disabled and excluded -> both reasons'; Enabled = $false; Type = 'Member'; Upn = 'breakglass01@contoso.com'; InScope = $false; Reason = 'Disabled; Excluded: Emergency access' }
        ) {
            $user = @{ id = 'x'; userPrincipalName = $Upn; accountEnabled = $Enabled; userType = $Type }
            $result = InModuleScope MfaAuditTool -Parameters @{ U = $user } {
                param($U)
                Get-MfaScope -User $U -Exclusion @{ 'breakglass01@contoso.com' = 'Emergency access' }
            }
            $result.InScope | Should -Be $InScope
            $result.OutOfScopeReason | Should -Be $Reason
        }
    }

    Describe 'Exclusion list Import-MfaExclusionList' {
        BeforeAll {
            Mock Write-Warning -ModuleName MfaAuditTool -MockWith { }
            Mock Write-Host -ModuleName MfaAuditTool -MockWith { }
        }

        It 'loads UPN -> reason, ignoring letter case on lookup' {
            $path = Add-ExclusionFile -Line @('UserPrincipalName,Reason', 'breakglass01@contoso.com,Emergency access', 'svc-sync@contoso.com,Directory sync')
            $list = InModuleScope MfaAuditTool -Parameters @{ P = $path } { param($P) Import-MfaExclusionList -Path $P }
            $list.Count | Should -Be 2
            $list['BREAKGLASS01@contoso.com'] | Should -Be 'Emergency access'
        }

        It 'loads the shipped sample file (samples\exclusions.sample.csv) with no warning' {
            $sample = Join-Path -Path $PSScriptRoot -ChildPath '..' -AdditionalChildPath 'samples', 'exclusions.sample.csv'
            $list = InModuleScope MfaAuditTool -Parameters @{ Path = $sample } { param($Path) Import-MfaExclusionList -Path $Path }
            $list.Count | Should -Be 5
            $list['breakglass01@contoso-lab.onmicrosoft.com'] | Should -Be 'Emergency access'
            $list['svc-sync@contoso-lab.onmicrosoft.com'] | Should -Be 'Directory sync'
            Should -Invoke Write-Warning -ModuleName MfaAuditTool -Times 0 -Exactly
        }

        It 'stops when a column is missing' {
            $path = Add-ExclusionFile -Line @('UPN,Reason', 'a@contoso.com,x')
            { InModuleScope MfaAuditTool -Parameters @{ P = $path } { param($P) Import-MfaExclusionList -Path $P } } |
                Should -Throw -ExpectedMessage '*must have the columns UserPrincipalName,Reason*Missing: UserPrincipalName*'
        }

        It 'stops on a blank or malformed UPN' {
            foreach ($badLine in ',Reason only', 'not-an-upn,Oops') {
                $path = Add-ExclusionFile -Line @('UserPrincipalName,Reason', $badLine)
                { InModuleScope MfaAuditTool -Parameters @{ P = $path } { param($P) Import-MfaExclusionList -Path $P } } |
                    Should -Throw -ExpectedMessage '*data row 1*'
            }
        }

        It 'allows an empty file or a header-only file, with a warning' {
            foreach ($lines in @(, @('')), @(, @('UserPrincipalName,Reason'))) {
                $path = Add-ExclusionFile -Line $lines
                $list = InModuleScope MfaAuditTool -Parameters @{ P = $path } { param($P) Import-MfaExclusionList -Path $P }
                $list.Count | Should -Be 0
            }
            Should -Invoke Write-Warning -ModuleName MfaAuditTool -Times 2 -Exactly -ParameterFilter { $Message -like '*EMPTY*' }
        }

        It 'warns about a blank reason and a duplicate UPN' {
            $path = Add-ExclusionFile -Line @('UserPrincipalName,Reason', 'a@contoso.com,', 'A@contoso.com,Again')
            $list = InModuleScope MfaAuditTool -Parameters @{ P = $path } { param($P) Import-MfaExclusionList -Path $P }
            $list['a@contoso.com'] | Should -Be '(no reason given)'
            Should -Invoke Write-Warning -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter { $Message -like '*has no reason*' }
            Should -Invoke Write-Warning -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter { $Message -like '*listed twice*' }
        }
    }

    Describe 'Mode 1 - Report (end to end against the fake tenant)' {
        BeforeAll { Enable-FakeGraphMock }

        BeforeEach {
            $script:GrantedScopes = $script:AllScopes
            $t = Build-FakeTenant
            $t.OperatorRoles = @($script:RoleId.GlobalReader)
            Add-FakeUser -Tenant $t -Id 'u1' -Upn "alice@$($script:Domain)" -State 'enforced' -MethodTypes @('passwordAuthenticationMethod', 'microsoftAuthenticatorAuthenticationMethod')
            Add-FakeUser -Tenant $t -Id 'u2' -Upn "bob@$($script:Domain)" -MethodTypes @('phoneAuthenticationMethod')
            Add-FakeUser -Tenant $t -Id 'u3' -Upn "carol@$($script:Domain)" -MethodTypes @('passwordAuthenticationMethod', 'emailAuthenticationMethod')
            Add-FakeUser -Tenant $t -Id 'u4' -Upn "dave@$($script:Domain)" -MethodTypes @('fido2AuthenticationMethod')
            Add-FakeUser -Tenant $t -Id 'u5' -Upn "erin@$($script:Domain)" -State 'enabled'
            Add-FakeUser -Tenant $t -Id 'u6' -Upn "guest_fabrikam.com#EXT#@$($script:Domain)" -UserType 'Guest'
            Add-FakeUser -Tenant $t -Id 'u7' -Upn "leaver@$($script:Domain)" -Enabled $false
            Add-FakeUser -Tenant $t -Id 'u8' -Upn "breakglass01@$($script:Domain)" -MethodTypes @('fido2AuthenticationMethod')
            $t.GroupMembers['g-pilot'] = @('u2')
            $t.CaPolicies = @(
                (Build-FakeCaPolicy -Name 'Require MFA - pilot group' -IncludeUsers @() -IncludeGroups @('g-pilot'))
                (Build-FakeCaPolicy -Name 'Require MFA outside trusted locations' -ExcludeUsers @('u4', 'u8') -ExtraConditions @{ locations = @{ includeLocations = @('All'); excludeLocations = @('AllTrusted') } })
                (Build-FakeCaPolicy -Name 'Microsoft-managed: Multifactor authentication for all users' -State 'enabledForReportingButNotEnforced')
            )
            $script:Fake = $t
            $script:Exclusions = Add-ExclusionFile -Line @('UserPrincipalName,Reason', "breakglass01@$($script:Domain),Emergency access", "ghost@$($script:Domain),Old account")
        }

        It 'writes MfaReport.csv with every user, the right columns and the right verdicts' {
            Invoke-ToolRun @{ Mode = 'Report'; ExclusionListPath = $script:Exclusions } | Should -Be 0

            $csv = Get-LastRunFile -Name 'MfaReport.csv'
            $csv | Should -Not -BeNullOrEmpty
            (Get-Content -LiteralPath $csv -TotalCount 1) | Should -Be '"UserPrincipalName","DisplayName","UserId","AccountEnabled","UserType","InScope","OutOfScopeReason","PerUserMfaState","MfaMethods","UsableMfaMethods","UnusableMfaMethods","IsRegistered","SecurityDefaults","CaCoverage","CaPolicies","EnforcedBy","Verdict","ReviewFlag"'

            $rows = @(Import-Csv -LiteralPath $csv)
            $rows.Count | Should -Be 8
            $byId = @{}
            foreach ($row in $rows) { $byId[$row.UserId] = $row }

            $byId['u1'].Verdict | Should -Be 'Protected'
            $byId['u1'].EnforcedBy | Should -Be 'PerUser'
            $byId['u2'].Verdict | Should -Be 'Protected'
            $byId['u2'].CaCoverage | Should -Be 'Full'
            $byId['u2'].EnforcedBy | Should -Be 'ConditionalAccess'
            $byId['u3'].Verdict | Should -Be 'Unprotected'
            $byId['u3'].CaCoverage | Should -Be 'Partial'
            $byId['u3'].ReviewFlag | Should -Be 'Partial CA coverage - manual review'
            $byId['u3'].MfaMethods | Should -Be ''
            $byId['u2'].UsableMfaMethods | Should -Be 'Phone (mobile)'
            $byId['u2'].UnusableMfaMethods | Should -Be ''
            $byId['u4'].Verdict | Should -Be 'Registered, not enforced'
            $byId['u4'].CaCoverage | Should -Be 'None'
            $byId['u5'].Verdict | Should -Be 'Enforced, not registered'
            $byId['u6'].OutOfScopeReason | Should -Be 'Guest'
            $byId['u7'].OutOfScopeReason | Should -Be 'Disabled'
            $byId['u8'].OutOfScopeReason | Should -Be 'Excluded: Emergency access'
            @($rows | Where-Object { $_.InScope -eq 'True' }).Count | Should -Be 5
        }

        It 'writes Summary.txt with counts, coverage % and the CA picture' {
            $null = Invoke-ToolRun @{ Mode = 'Report'; ExclusionListPath = $script:Exclusions }
            $summary = Get-Content -LiteralPath (Get-LastRunFile -Name 'Summary.txt') -Raw

            $summary | Should -Match 'Total users\s+8'
            $summary | Should -Match 'In scope\s+5'
            # (Protected alice + bob, Enforced-not-registered erin) / 5 in scope = 60 %
            $summary | Should -Match 'IN-SCOPE MFA COVERAGE\s+60\.0 %'
            $summary | Should -Match 'Protected\s+2\s+2'
            $summary | Should -Match 'Security Defaults\s+Off'
            $summary | Should -Match 'Enabled CA policies requiring MFA\s+2'
            $summary | Should -Match 'Report-only CA policies requiring MFA'
            $summary | Should -Match 'Users with Partial CA coverage\s+5'
        }

        It 'makes no change, warns about unknown exclusion entries and logs every step' {
            $null = Invoke-ToolRun @{ Mode = 'Report'; ExclusionListPath = $script:Exclusions }

            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            Should -Invoke Write-Warning -ModuleName MfaAuditTool -ParameterFilter { $Message -like "*ghost@$($script:Domain) matches no user*" }
            $log = Get-LastRunLog
            $log | Should -Match '\[STEP\] Reading tenant-wide MFA settings'
            $log | Should -Match '\[DETAIL\] carol@'
            $log | Should -Match 'Report complete. Nothing was changed'
        }

        It 'only looks up groups and roles when an MFA policy uses them' {
            $null = Invoke-ToolRun @{ Mode = 'Report' }
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 8 -Exactly -ParameterFilter { $Uri -like '*/checkMemberGroups' }
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Uri -like '*roleAssignments*' }
        }

        It 'TC-05: with Security Defaults on, every user counts as enforced' {
            $script:Fake.SecurityDefaults = $true
            $null = Invoke-ToolRun @{ Mode = 'Report' }
            $rows = @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'MfaReport.csv'))
            @($rows | Where-Object { $_.EnforcedBy -notlike '*SecurityDefaults*' }).Count | Should -Be 0
            @($rows | Where-Object { $_.Verdict -in 'Registered, not enforced', 'Unprotected' }).Count | Should -Be 0
        }

        It 'reads the authentication methods policy once per run, and its migration state once by name (FF-2)' {
            $null = Invoke-ToolRun @{ Mode = 'Report' }
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter { $Method -eq 'GET' -and $Uri -eq 'v1.0/policies/authenticationMethodsPolicy' }
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter { $Method -eq 'GET' -and $Uri -eq 'v1.0/policies/authenticationMethodsPolicy?$select=policyMigrationState' }
            $log = Get-LastRunLog
            $log | Should -Match '\[INFO\] Authentication methods policy migration state: migrationComplete'
            $log | Should -Match '\[DETAIL\] Migration state source: the explicit read'
        }

        It 'SMS and Voice disabled: a phone-only user under full CA is "Enforced, not registered"; Summary.txt counts the user' {
            $script:Fake.MethodsPolicy = Build-FakeMethodsPolicy -Setting @{ Sms = @{ state = 'disabled' }; Voice = @{ state = 'disabled' } }
            Invoke-ToolRun @{ Mode = 'Report'; ExclusionListPath = $script:Exclusions } | Should -Be 0
            $bob = @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'MfaReport.csv')) | Where-Object { $_.UserId -eq 'u2' }
            $bob.Verdict | Should -Be 'Enforced, not registered'
            $bob.IsRegistered | Should -Be 'False'
            $bob.MfaMethods | Should -Be 'Phone'
            $bob.UsableMfaMethods | Should -Be ''
            $bob.UnusableMfaMethods | Should -Be 'Phone (mobile)'
            $bob.ReviewFlag | Should -Be ''
            $summary = Get-Content -LiteralPath (Get-LastRunFile -Name 'Summary.txt') -Raw
            $summary | Should -Match 'Only MFA methods disabled by policy\s+1\s+\(1 in scope;'
        }

        It 'SMS enabled for a group: the group is looked up per user, and its phone-only member counts as registered' {
            $script:Fake.MethodsPolicy = Build-FakeMethodsPolicy -Setting @{ Sms = @{ includeTargets = @(Get-FakeTarget 'g-sms') }; Voice = @{ state = 'disabled' } }
            $script:Fake.GroupMembers['g-sms'] = @('u2')
            $null = Invoke-ToolRun @{ Mode = 'Report' }
            $bob = @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'MfaReport.csv')) | Where-Object { $_.UserId -eq 'u2' }
            $bob.Verdict | Should -Be 'Protected'
            $bob.UsableMfaMethods | Should -Be 'Phone (mobile)'
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 8 -Exactly -ParameterFilter { $Uri -like '*/checkMemberGroups' -and $Body.groupIds -contains 'g-sms' -and $Body.groupIds -contains 'g-pilot' }
        }

        It 'FF-2: migration state <State> (value present): logged, the phone-only user is flagged and Summary.txt warns' -ForEach @(
            @{ State = 'preMigration' }
            @{ State = 'migrationInProgress' }
        ) {
            $script:Fake.MethodsPolicy = Build-FakeMethodsPolicy -MigrationState $State -Setting @{ Sms = @{ state = 'disabled' }; Voice = @{ state = 'disabled' } }
            Invoke-ToolRun @{ Mode = 'Report' } | Should -Be 0
            $rows = @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'MfaReport.csv'))
            ($rows | Where-Object { $_.UserId -eq 'u2' }).ReviewFlag | Should -Be 'Authentication methods policy migration incomplete – check method usability manually'
            ($rows | Where-Object { $_.UserId -eq 'u3' }).ReviewFlag | Should -Be 'Partial CA coverage - manual review'
            ($rows | Where-Object { $_.UserId -eq 'u1' }).ReviewFlag | Should -Not -Match 'migration'   # Authenticator is usable
            $summary = Get-Content -LiteralPath (Get-LastRunFile -Name 'Summary.txt') -Raw
            $summary | Should -Match "Migration state\s+$State"
            $summary | Should -Match 'WARNING: the migration to the authentication methods policy is not complete'
            $log = Get-LastRunLog
            $log | Should -Match "\[INFO\] Authentication methods policy migration state: $State"
            $log | Should -Match "\[WARNING\] The authentication methods policy migration is not complete \($State\)"
            Should -Invoke Write-Warning -ModuleName MfaAuditTool -ParameterFilter { $Message -like "*migration is not complete ($State)*" }
        }

        It 'FF-2: migration state migrationComplete (value present): logged, no WARNING, no migration flag' {
            $script:Fake.MethodsPolicy = Build-FakeMethodsPolicy -MigrationState 'migrationComplete' -Setting @{ Sms = @{ state = 'disabled' }; Voice = @{ state = 'disabled' } }
            Invoke-ToolRun @{ Mode = 'Report' } | Should -Be 0
            $bob = @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'MfaReport.csv')) | Where-Object { $_.UserId -eq 'u2' }
            $bob.ReviewFlag | Should -Be ''
            $bob.IsRegistered | Should -Be 'False'
            Get-LastRunLog | Should -Match '\[INFO\] Authentication methods policy migration state: migrationComplete'
            Get-LastRunLog | Should -Not -Match '\[WARNING\][^\n]*migration'
            Get-Content -LiteralPath (Get-LastRunFile -Name 'Summary.txt') -Raw | Should -Not -Match 'WARNING'
            Should -Invoke Write-Warning -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Message -like '*migration*' }
        }

        It 'FF-2: migration state <Case>: INFO "unknown", no WARNING, no migration flag, verdicts unchanged' -ForEach @(
            @{ Case = 'missing from both reads'; Build = @{ OmitMigrationState = $true } }
            @{ Case = 'null in both reads'; Build = @{ MigrationState = $null } }
        ) {
            $script:Fake.MethodsPolicy = Build-FakeMethodsPolicy -Setting @{ Sms = @{ state = 'disabled' }; Voice = @{ state = 'disabled' } } @Build
            Invoke-ToolRun @{ Mode = 'Report' } | Should -Be 0

            $rows = @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'MfaReport.csv'))
            $bob = $rows | Where-Object { $_.UserId -eq 'u2' }
            $bob.ReviewFlag | Should -Be ''
            $bob.IsRegistered | Should -Be 'False'
            $bob.Verdict | Should -Be 'Enforced, not registered'   # as with the state migrationComplete
            @($rows | Where-Object { $_.ReviewFlag -match 'migration' }).Count | Should -Be 0

            $log = Get-LastRunLog
            $log | Should -Match '\[INFO\] Authentication methods policy migration state: unknown(\r?\n|$)'
            $log | Should -Match '\[DETAIL\] Migration state source: neither read'
            $log | Should -Not -Match '\[WARNING\][^\n]*migration'
            $log | Should -Not -Match 'not given'
            Should -Invoke Write-Warning -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Message -like '*migration*' }

            $summary = Get-Content -LiteralPath (Get-LastRunFile -Name 'Summary.txt') -Raw
            $summary | Should -Match 'Migration state\s+unknown'
            $summary | Should -Not -Match 'WARNING'
        }

        It 'FF-2: migration state unknownFutureValue: INFO "unknown" with the value, no WARNING, no migration flag' {
            $script:Fake.MethodsPolicy = Build-FakeMethodsPolicy -MigrationState 'unknownFutureValue' -Setting @{ Sms = @{ state = 'disabled' }; Voice = @{ state = 'disabled' } }
            Invoke-ToolRun @{ Mode = 'Report' } | Should -Be 0
            (@(Import-Csv -LiteralPath (Get-LastRunFile -Name 'MfaReport.csv')) | Where-Object { $_.UserId -eq 'u2' }).ReviewFlag | Should -Be ''
            Get-LastRunLog | Should -Match "\[INFO\] Authentication methods policy migration state: unknown \(Graph returned 'unknownFutureValue'\)"
            Should -Invoke Write-Warning -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Message -like '*migration*' }
        }

        It 'FF-2: the explicit read supplies the state when the full reply lacks it' {
            $script:Fake.MethodsPolicy = Build-FakeMethodsPolicy -OmitMigrationState -Setting @{ Sms = @{ state = 'disabled' }; Voice = @{ state = 'disabled' } }
            $script:Fake.MigrationStateReply = @{ policyMigrationState = 'preMigration' }
            Invoke-ToolRun @{ Mode = 'Report' } | Should -Be 0
            (@(Import-Csv -LiteralPath (Get-LastRunFile -Name 'MfaReport.csv')) | Where-Object { $_.UserId -eq 'u2' }).ReviewFlag | Should -Be 'Authentication methods policy migration incomplete – check method usability manually'
            Get-LastRunLog | Should -Match '\[INFO\] Authentication methods policy migration state: preMigration'
            Get-LastRunLog | Should -Match '\[DETAIL\] Migration state source: the explicit read'
        }

        It 'FF-2: Graph refuses the explicit read (HTTP 400): the run goes on with the full reply (<Case>)' -ForEach @(
            @{ Case = 'value present'; Build = @{ MigrationState = 'migrationInProgress' }; Shown = 'migrationInProgress' }
            @{ Case = 'value missing'; Build = @{ OmitMigrationState = $true }; Shown = 'unknown' }
        ) {
            $script:Fake.MethodsPolicy = Build-FakeMethodsPolicy @Build
            $script:Fake.MigrationStateError = 400
            Invoke-ToolRun @{ Mode = 'Report' } | Should -Be 0
            Get-LastRunFile -Name 'MfaReport.csv' | Should -Not -BeNullOrEmpty
            $log = Get-LastRunLog
            $log | Should -Match '\[DETAIL\] Graph refused the explicit read of the migration state; using the full policy reply\. .*HTTP 400'
            $log | Should -Match "\[INFO\] Authentication methods policy migration state: $Shown(\r?\n|$)"
        }

        It 'FF-2: any other error on the explicit read stops the run, like every read: exit 1, no report' {
            $script:Fake.MigrationStateError = 403
            Invoke-ToolRun @{ Mode = 'Report' } | Should -Be 1
            Get-LastRunFile -Name 'MfaReport.csv' | Should -BeNullOrEmpty
            Get-LastRunLog | Should -Match 'Run stopped: Graph GET v1\.0/policies/authenticationMethodsPolicy\?\$select=policyMigrationState failed\. HTTP 403'
            Should -Invoke Disconnect-MgGraph -ModuleName MfaAuditTool -Times 1 -Exactly
        }

        It 'a review flag from CA and one from the methods policy are joined with "; "' {
            $script:Fake.Methods['u3'] = @(@{ '@odata.type' = '#microsoft.graph.externalAuthenticationMethod'; id = 'ext-1' })
            $null = Invoke-ToolRun @{ Mode = 'Report' }
            $carol = @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'MfaReport.csv')) | Where-Object { $_.UserId -eq 'u3' }
            $carol.ReviewFlag | Should -Be 'Partial CA coverage - manual review; Unknown authentication method type – check method usability manually'
            $carol.Verdict | Should -Be 'Registered, not enforced'
            Should -Invoke Write-Warning -ModuleName MfaAuditTool -ParameterFilter { $Message -like "carol@*externalAuthenticationMethod (unknown type) is not a method type the tool knows*" }
        }

        It 'a failed read of the authentication methods policy stops the run: exit 1, no report' {
            $script:Fake.MethodsPolicyError = 403
            Invoke-ToolRun @{ Mode = 'Report' } | Should -Be 1
            Get-LastRunFile -Name 'MfaReport.csv' | Should -BeNullOrEmpty
            Get-LastRunLog | Should -Match 'Run stopped: Graph GET v1\.0/policies/authenticationMethodsPolicy failed\. HTTP 403'
            Should -Invoke Disconnect-MgGraph -ModuleName MfaAuditTool -Times 1 -Exactly
        }

        It 'a methods policy reply without method settings stops the run: exit 1, no report' {
            $script:Fake.MethodsPolicy = @{ id = 'authenticationMethodsPolicy'; policyMigrationState = 'migrationComplete' }
            Invoke-ToolRun @{ Mode = 'Report' } | Should -Be 1
            Get-LastRunFile -Name 'MfaReport.csv' | Should -BeNullOrEmpty
            Get-LastRunLog | Should -Match 'Run stopped: Graph returned no authentication method settings'
        }
    }

    Describe 'Guard Test-MfaGuard (pure)' {
        It '<Label>' -ForEach @(
            @{ Label = 'plain user, nothing else applies -> allowed'; Target = 'Enforced'; Sd = $false; Ca = 'None'; Excl = ''; Role = $false; Ga = $false; Allowed = $true; Reason = '' }
            @{ Label = 'TC-05: Security Defaults on -> skipped'; Target = 'Enforced'; Sd = $true; Ca = 'None'; Excl = ''; Role = $false; Ga = $true; Allowed = $false; Reason = '*Security Defaults*' }
            @{ Label = 'TC-08: Full CA coverage -> skipped'; Target = 'Enabled'; Sd = $false; Ca = 'Full'; Excl = ''; Role = $false; Ga = $true; Allowed = $false; Reason = '*Conditional Access*' }
            @{ Label = 'TC-08: Partial CA coverage -> skipped'; Target = 'Enforced'; Sd = $false; Ca = 'Partial'; Excl = ''; Role = $false; Ga = $true; Allowed = $false; Reason = '*Conditional Access*' }
            @{ Label = 'TC-09: excluded -> never changed, even for a restore'; Target = 'Disabled'; Sd = $false; Ca = 'None'; Excl = 'Emergency access'; Role = $false; Ga = $true; Allowed = $false; Reason = '*exclusion list*' }
            @{ Label = 'admin target, operator not Global Administrator -> skipped'; Target = 'Enforced'; Sd = $false; Ca = 'None'; Excl = ''; Role = $true; Ga = $false; Allowed = $false; Reason = '*Global Administrator*' }
            @{ Label = 'admin target, operator Global Administrator -> allowed'; Target = 'Enforced'; Sd = $false; Ca = 'None'; Excl = ''; Role = $true; Ga = $true; Allowed = $true; Reason = '' }
            @{ Label = 'restore to Disabled under Security Defaults -> allowed'; Target = 'Disabled'; Sd = $true; Ca = 'None'; Excl = ''; Role = $false; Ga = $false; Allowed = $true; Reason = '' }
            @{ Label = 'restore to Disabled under CA -> allowed'; Target = 'Disabled'; Sd = $false; Ca = 'Full'; Excl = ''; Role = $false; Ga = $false; Allowed = $true; Reason = '' }
            @{ Label = 'restore to Disabled, admin target, operator not GA -> skipped'; Target = 'Disabled'; Sd = $false; Ca = 'None'; Excl = ''; Role = $true; Ga = $false; Allowed = $false; Reason = '*Global Administrator*' }
        ) {
            $result = InModuleScope MfaAuditTool -Parameters $_ {
                param($Target, $Sd, $Ca, $Excl, $Role, $Ga)
                Test-MfaGuard -TargetState $Target -SecurityDefaultsEnabled $Sd -CaCoverage $Ca -CaPolicies 'P' -ExclusionReason $Excl -UserHoldsRole $Role -OperatorIsGlobalAdministrator $Ga
            }
            $result.Allowed | Should -Be $Allowed
            if ($Reason) { $result.Reason | Should -BeLike $Reason }
        }

        It 'warns (but allows) a restore to Disabled when SD or CA also applies' {
            $result = InModuleScope MfaAuditTool { Test-MfaGuard -TargetState Disabled -SecurityDefaultsEnabled $false -CaCoverage Partial -UserHoldsRole $false -OperatorIsGlobalAdministrator $true }
            $result.Allowed | Should -BeTrue
            $result.Warning | Should -BeLike '*Restoring per-user MFA to Disabled is allowed*'
        }
    }

    Describe 'Mode 2 - EnforceUser (end to end against the fake tenant)' {
        BeforeAll { Enable-FakeGraphMock }

        BeforeEach {
            $script:GrantedScopes = $script:AllScopes
            $t = Build-FakeTenant
            Add-FakeUser -Tenant $t -Id 'u1' -Upn "adele@$($script:Domain)" -MethodTypes @('microsoftAuthenticatorAuthenticationMethod')
            Add-FakeUser -Tenant $t -Id 'u2' -Upn "bob@$($script:Domain)"
            Add-FakeUser -Tenant $t -Id 'u3' -Upn "breakglass01@$($script:Domain)" -MethodTypes @('fido2AuthenticationMethod')
            Add-FakeUser -Tenant $t -Id 'u4' -Upn "helpdesk-admin@$($script:Domain)" -Roles @($script:RoleId.UserAdministrator)
            $script:Fake = $t
            $script:Exclusions = Add-ExclusionFile -Line @('UserPrincipalName,Reason', "breakglass01@$($script:Domain),Emergency access")
            $script:Adele = "adele@$($script:Domain)"
        }

        It 'TC-07: changes only the named user, after a snapshot, and logs the change' {
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele; ExclusionListPath = $script:Exclusions } | Should -Be 0

            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter {
                $Method -eq 'PATCH' -and $Uri -eq 'beta/users/u1/authentication/requirements' -and $Body.perUserMfaState -eq 'enforced'
            }
            $script:Fake.PerUserState['u1'] | Should -Be 'enforced'
            $script:Fake.PerUserState['u2'] | Should -Be 'disabled'

            $snapshotFile = Get-LastRunFile -Name 'Snapshot-*.csv'
            $snapshot = @(Import-Csv -LiteralPath $snapshotFile)
            $snapshot.Count | Should -Be 1
            $snapshot[0].UserPrincipalName | Should -Be $script:Adele
            $snapshot[0].PerUserMfaState | Should -Be 'disabled'
            $snapshot[0].TenantId | Should -Be $script:TenantId
            (Get-Item -LiteralPath $snapshotFile).Name | Should -Be "Snapshot-$($snapshot[0].RunId).csv"

            $log = @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'ChangeLog.csv'))
            $log.Count | Should -Be 1
            $log[0].Result | Should -Be 'Success'
            $log[0].OldState | Should -Be 'disabled'
            $log[0].NewState | Should -Be 'enforced'
            $log[0].Mode | Should -Be 'EnforceUser'
            $log[0].Operator | Should -Be "admin@$($script:Domain)"
            Get-LastRunLog | Should -Match 'Done and verified'
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter { $Method -eq 'GET' -and $Uri -eq 'v1.0/policies/authenticationMethodsPolicy' }
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter { $Method -eq 'GET' -and $Uri -eq 'v1.0/policies/authenticationMethodsPolicy?$select=policyMigrationState' }
        }

        It 'TC-07: ChangeLog.csv has the agreed columns and an ISO 8601 UTC timestamp, and appends across runs' {
            $null = Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele; ExclusionListPath = $script:Exclusions }
            $changeLog = Get-LastRunFile -Name 'ChangeLog.csv'
            # A second run writing to the same tenant folder appends one more row.
            $null = Invoke-MfaAuditToolRun -Mode EnforceUser -TenantId $script:Domain -UserPrincipalName "bob@$($script:Domain)" -ExclusionListPath $script:Exclusions -OutputPath $script:OutputPath

            (Get-Content -LiteralPath $changeLog -TotalCount 1) | Should -Be '"TimestampUtc","RunId","Operator","TenantId","TenantDomain","Mode","UserPrincipalName","UserId","OldState","NewState","Result","Message"'
            $rows = @(Import-Csv -LiteralPath $changeLog)
            $rows.Count | Should -Be 2
            foreach ($row in $rows) { $row.TimestampUtc | Should -Match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$' }
            $rows[1].UserPrincipalName | Should -Be "bob@$($script:Domain)"
            $rows[1].TenantDomain | Should -Be $script:Domain
        }

        It 'TC-08: a user targeted by an MFA Conditional Access policy (<Coverage>) is skipped, no PATCH' -ForEach @(
            @{ Coverage = 'Full'; Extra = @{} }
            @{ Coverage = 'Partial'; Extra = @{ platforms = @{ includePlatforms = @('iOS') } } }
        ) {
            $script:Fake.CaPolicies = @(Build-FakeCaPolicy -Name 'CA MFA' -IncludeUsers @('u1') -ExtraConditions $Extra)

            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele; ExclusionListPath = $script:Exclusions } | Should -Be 1

            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            Should -Invoke Write-Warning -ModuleName MfaAuditTool -ParameterFilter { $Message -like '*must not be stacked on Conditional Access*' }
            $log = @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'ChangeLog.csv'))
            $log[0].Result | Should -Be 'Skipped'
            $log[0].Message | Should -BeLike "*$Coverage coverage*"
            Get-LastRunFile -Name 'Snapshot-*.csv' | Should -BeNullOrEmpty
        }

        It 'TC-05: with Security Defaults on, nothing is enforced and a warning is shown' {
            $script:Fake.SecurityDefaults = $true
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele; ExclusionListPath = $script:Exclusions } | Should -Be 1
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            Should -Invoke Write-Warning -ModuleName MfaAuditTool -ParameterFilter { $Message -like '*must not be combined with Security Defaults*' }
        }

        It 'TC-09: an excluded user is refused with a clear message, no PATCH' {
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = "BreakGlass01@$($script:Domain)"; ExclusionListPath = $script:Exclusions } | Should -Be 1
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            Get-LastRunLog | Should -Match 'Refused: breakglass01@.* is on the exclusion list \(Emergency access\)'
            $script:Fake.PerUserState['u3'] | Should -Be 'disabled'
        }

        It 'FF-3 / TC-09: with the list, an excluded user is refused for a restore too (-TargetState Disabled), no PATCH' {
            $script:Fake.PerUserState['u3'] = 'enforced'
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = "breakglass01@$($script:Domain)"; TargetState = 'Disabled'; ExclusionListPath = $script:Exclusions } | Should -Be 1
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            Get-LastRunLog | Should -Match 'Refused: breakglass01@.* is on the exclusion list \(Emergency access\)'
            (Import-Csv -LiteralPath (Get-LastRunFile -Name 'ChangeLog.csv')).Result | Should -Be 'Skipped'
            $script:Fake.PerUserState['u3'] | Should -Be 'enforced'
        }

        It 'TC-14: an unknown UPN gives a clear error and no PATCH' {
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = "nobody@$($script:Domain)"; ExclusionListPath = $script:Exclusions } | Should -Be 1
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            Get-LastRunLog | Should -Match "User nobody@$([regex]::Escape($script:Domain)) was not found"
        }

        It 'TC-16: restore with -TargetState Disabled sends perUserMfaState "disabled", with a warning' {
            $script:Fake.PerUserState['u1'] = 'enforced'

            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele; TargetState = 'Disabled'; ExclusionListPath = $script:Exclusions } | Should -Be 0

            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter {
                $Method -eq 'PATCH' -and $Uri -eq 'beta/users/u1/authentication/requirements' -and $Body.perUserMfaState -eq 'disabled'
            }
            Should -Invoke Write-Warning -ModuleName MfaAuditTool -ParameterFilter { $Message -like '*only to restore a user*' }
            $script:Fake.PerUserState['u1'] | Should -Be 'disabled'
            (Import-Csv -LiteralPath (Get-LastRunFile -Name 'Snapshot-*.csv')).PerUserMfaState | Should -Be 'enforced'
        }

        It 'TC-16: a restore to Disabled is allowed even when Conditional Access covers the user' {
            $script:Fake.PerUserState['u1'] = 'enabled'
            $script:Fake.CaPolicies = @(Build-FakeCaPolicy)
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele; TargetState = 'Disabled'; ExclusionListPath = $script:Exclusions } | Should -Be 0
            $script:Fake.PerUserState['u1'] | Should -Be 'disabled'
        }

        It 'skips a user who holds an admin role unless the operator is a Global Administrator' {
            $script:Fake.OperatorRoles = @($script:RoleId.AuthenticationPolicyAdministrator, $script:RoleId.GlobalReader)
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = "helpdesk-admin@$($script:Domain)"; ExclusionListPath = $script:Exclusions } | Should -Be 1
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }

            $script:Fake.OperatorRoles = @($script:RoleId.GlobalAdministrator)
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = "helpdesk-admin@$($script:Domain)"; ExclusionListPath = $script:Exclusions } | Should -Be 0
            $script:Fake.PerUserState['u4'] | Should -Be 'enforced'
        }

        It 'Authentication Policy Administrator + Global Reader can change a non-admin user' {
            $script:Fake.OperatorRoles = @($script:RoleId.AuthenticationPolicyAdministrator, $script:RoleId.GlobalReader)
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele; TargetState = 'Enabled'; ExclusionListPath = $script:Exclusions } | Should -Be 0
            $script:Fake.PerUserState['u1'] | Should -Be 'enabled'
        }

        It 'reports "No change needed" when the user is already at the target state' {
            $script:Fake.PerUserState['u1'] = 'enforced'
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele; ExclusionListPath = $script:Exclusions } | Should -Be 0
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            (Import-Csv -LiteralPath (Get-LastRunFile -Name 'ChangeLog.csv')).Message | Should -Be 'No change needed'
        }

        It '-WhatIf shows the change, logs it as WhatIf, and changes nothing' {
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele; WhatIf = $true; ExclusionListPath = $script:Exclusions } | Should -Be 0
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            (Import-Csv -LiteralPath (Get-LastRunFile -Name 'ChangeLog.csv')).Result | Should -Be 'WhatIf'
            Get-LastRunFile -Name 'Snapshot-*.csv' | Should -BeNullOrEmpty
            Get-LastRunFile -Name 'RunLog.txt' | Should -Not -BeNullOrEmpty
        }

        It 'returns exit code 2 and logs Failed when the change is rejected' {
            Mock Invoke-MfaGraphRequest -ModuleName MfaAuditTool -ParameterFilter { $Method -eq 'PATCH' } -MockWith { throw 'Graph PATCH failed. HTTP 403 (Authorization_RequestDenied): Insufficient privileges.' }
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele; ExclusionListPath = $script:Exclusions } | Should -Be 2
            $log = Import-Csv -LiteralPath (Get-LastRunFile -Name 'ChangeLog.csv')
            $log.Result | Should -Be 'Failed'
            $log.Message | Should -BeLike '*Insufficient privileges*'
        }

        It 'returns exit code 2 when the state does not read back as changed' {
            Mock Invoke-MfaGraphRequest -ModuleName MfaAuditTool -ParameterFilter { $Method -eq 'PATCH' } -MockWith { }
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele; ExclusionListPath = $script:Exclusions } | Should -Be 2
            Should -Invoke Start-Sleep -ModuleName MfaAuditTool -Times 2 -Exactly -ParameterFilter { $Seconds -eq 5 }
            (Import-Csv -LiteralPath (Get-LastRunFile -Name 'ChangeLog.csv')).Message | Should -BeLike "*reads 'disabled' instead of 'enforced'*"
        }
    }

    Describe 'Target selection Get-MfaEnforcementTarget (pure)' {
        BeforeAll {
            # Report rows with just the fields the selection reads.
            function Build-Row {
                param([string]$Id, [bool]$InScope = $true, [string]$State = 'disabled', [string]$Ca = 'None')
                [pscustomobject]@{ UserId = $Id; UserPrincipalName = "$Id@x.test"; InScope = $InScope; PerUserMfaState = $State; CaCoverage = $Ca; CaPolicies = $(if ($Ca -ne 'None') { 'P1' } else { '' }) }
            }
            $script:Rows = @(
                (Build-Row -Id 'plain')
                (Build-Row -Id 'enabled' -State 'enabled')
                (Build-Row -Id 'enforced' -State 'enforced')
                (Build-Row -Id 'outofscope' -InScope $false)
                (Build-Row -Id 'cafull' -Ca 'Full')
                (Build-Row -Id 'capartial' -Ca 'Partial')
                (Build-Row -Id 'admin')
            )
        }

        It 'targets in-scope users whose per-user MFA is disabled and who are not covered by CA' {
            $result = InModuleScope MfaAuditTool -Parameters @{ Rows = $script:Rows } {
                param($Rows)
                Get-MfaEnforcementTarget -Row $Rows -SecurityDefaultsEnabled $false -OperatorIsGlobalAdministrator $true -RoleHolderId @('admin')
            }
            @($result.Targets.UserId) | Should -Be @('plain', 'admin')
            @($result.Skipped.Row.UserId) | Should -Be @('cafull', 'capartial')
            @($result.Skipped.Reason) | ForEach-Object { $_ | Should -BeLike '*Conditional Access*' }
        }

        It 'never looks at users already Enabled/Enforced or out of scope (no target, no skip row)' {
            $result = InModuleScope MfaAuditTool -Parameters @{ Rows = $script:Rows } {
                param($Rows)
                Get-MfaEnforcementTarget -Row $Rows -SecurityDefaultsEnabled $false -OperatorIsGlobalAdministrator $true
            }
            $seen = @($result.Targets.UserId) + @($result.Skipped.Row.UserId)
            $seen | Should -Not -Contain 'enabled'
            $seen | Should -Not -Contain 'enforced'
            $seen | Should -Not -Contain 'outofscope'
        }

        It 'skips admin-role holders when the operator is not a Global Administrator' {
            $result = InModuleScope MfaAuditTool -Parameters @{ Rows = $script:Rows } {
                param($Rows)
                Get-MfaEnforcementTarget -Row $Rows -SecurityDefaultsEnabled $false -OperatorIsGlobalAdministrator $false -RoleHolderId @('admin')
            }
            @($result.Targets.UserId) | Should -Be @('plain')
            ($result.Skipped | Where-Object { $_.Row.UserId -eq 'admin' }).Reason | Should -BeLike '*Only a Global Administrator*'
        }

        It 'TC-05: with Security Defaults on, nobody is a target' {
            $result = InModuleScope MfaAuditTool -Parameters @{ Rows = $script:Rows } {
                param($Rows)
                Get-MfaEnforcementTarget -Row $Rows -SecurityDefaultsEnabled $true -OperatorIsGlobalAdministrator $true
            }
            @($result.Targets).Count | Should -Be 0
        }

        It 'returns empty lists for an empty tenant' {
            $result = InModuleScope MfaAuditTool { Get-MfaEnforcementTarget -Row @() -SecurityDefaultsEnabled $false -OperatorIsGlobalAdministrator $true }
            @($result.Targets).Count | Should -Be 0
            @($result.Skipped).Count | Should -Be 0
        }
    }

    Describe 'Typed confirmation Confirm-MfaTypedDomain' {
        BeforeAll {
            Mock Write-Host -ModuleName MfaAuditTool -MockWith { }
            Mock Write-Warning -ModuleName MfaAuditTool -MockWith { }
        }

        It 'TC-11: answer <Answer> -> <Expected>' -ForEach @(
            @{ Answer = 'contoso-lab.onmicrosoft.com'; Expected = $true }
            @{ Answer = '  CONTOSO-LAB.onmicrosoft.COM  '; Expected = $true }
            @{ Answer = 'contoso-lab'; Expected = $false }
            @{ Answer = 'fabrikam-lab.onmicrosoft.com'; Expected = $false }
            @{ Answer = 'yes'; Expected = $false }
            @{ Answer = ''; Expected = $false }
        ) {
            Mock Read-Host -ModuleName MfaAuditTool -MockWith { $Answer }.GetNewClosure()
            InModuleScope MfaAuditTool { Confirm-MfaTypedDomain -Domain 'contoso-lab.onmicrosoft.com' -UserCount 3 } | Should -Be $Expected
        }

        It 'TC-11: a session that cannot ask (non-interactive) means no' {
            Mock Read-Host -ModuleName MfaAuditTool -MockWith { throw 'PowerShell is in NonInteractive mode.' }
            InModuleScope MfaAuditTool { Confirm-MfaTypedDomain -Domain 'contoso-lab.onmicrosoft.com' -UserCount 3 } | Should -BeFalse
        }

        It 'shows the domain to type in the prompt' {
            Mock Read-Host -ModuleName MfaAuditTool -MockWith { '' }
            $null = InModuleScope MfaAuditTool { Confirm-MfaTypedDomain -Domain 'contoso-lab.onmicrosoft.com' -UserCount 3 }
            Should -Invoke Read-Host -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter { $Prompt -like '*(contoso-lab.onmicrosoft.com)*' }
        }
    }

    Describe 'Mode 3 - EnforceAll (end to end against the fake tenant)' {
        BeforeAll {
            Enable-FakeGraphMock
        }

        BeforeEach {
            $script:GrantedScopes = $script:AllScopes
            $t = Build-FakeTenant
            Add-FakeUser -Tenant $t -Id 'u1' -Upn "alice@$($script:Domain)" -MethodTypes @('passwordAuthenticationMethod', 'microsoftAuthenticatorAuthenticationMethod')
            Add-FakeUser -Tenant $t -Id 'u2' -Upn "bob@$($script:Domain)"
            Add-FakeUser -Tenant $t -Id 'u3' -Upn "carol@$($script:Domain)" -State 'enforced' -MethodTypes @('fido2AuthenticationMethod')
            Add-FakeUser -Tenant $t -Id 'u4' -Upn "dave@$($script:Domain)" -State 'enabled'
            Add-FakeUser -Tenant $t -Id 'u5' -Upn "erin@$($script:Domain)" -MethodTypes @('phoneAuthenticationMethod')
            Add-FakeUser -Tenant $t -Id 'u6' -Upn "frank@$($script:Domain)"
            Add-FakeUser -Tenant $t -Id 'u7' -Upn "helpdesk-admin@$($script:Domain)" -Roles @($script:RoleId.UserAdministrator)
            Add-FakeUser -Tenant $t -Id 'u8' -Upn "breakglass01@$($script:Domain)" -MethodTypes @('fido2AuthenticationMethod')
            Add-FakeUser -Tenant $t -Id 'u9' -Upn "guest_fabrikam.com#EXT#@$($script:Domain)" -UserType 'Guest'
            Add-FakeUser -Tenant $t -Id 'u10' -Upn "leaver@$($script:Domain)" -Enabled $false
            $t.GroupMembers['g-pilot'] = @('u5')
            $t.CaPolicies = @(
                (Build-FakeCaPolicy -Name 'Require MFA - pilot group' -IncludeUsers @() -IncludeGroups @('g-pilot'))
                (Build-FakeCaPolicy -Name 'Require MFA - remote access' -IncludeUsers @('u6') -ExtraConditions @{ locations = @{ includeLocations = @('All'); excludeLocations = @('AllTrusted') } })
            )
            $script:Fake = $t
            $script:Exclusions = Add-ExclusionFile -Line @('UserPrincipalName,Reason', "breakglass01@$($script:Domain),Emergency access", "ghost@$($script:Domain),Old account")
            $script:EnforceAll = @{ Mode = 'EnforceAll'; ExclusionListPath = $script:Exclusions }
            Mock Read-Host -ModuleName MfaAuditTool -MockWith { $script:Domain }
        }

        It 'TC-10: -WhatIf writes the WhatIf plan CSV and the report, asks nothing and changes nothing' {
            Invoke-ToolRun ($script:EnforceAll + @{ WhatIf = $true }) | Should -Be 0

            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            Should -Invoke Read-Host -ModuleName MfaAuditTool -Times 0 -Exactly

            $planFile = Get-LastRunFile -Name 'WhatIf-*.csv'
            $planFile | Should -Not -BeNullOrEmpty
            $plan = @(Import-Csv -LiteralPath $planFile)
            @($plan.UserId) | Should -Be @('u1', 'u2', 'u7')
            @($plan.NewState | Select-Object -Unique) | Should -Be @('enforced')
            @($plan.PerUserMfaState | Select-Object -Unique) | Should -Be @('disabled')

            Get-LastRunFile -Name 'MfaReport.csv' | Should -Not -BeNullOrEmpty
            Get-LastRunFile -Name 'Snapshot-*.csv' | Should -BeNullOrEmpty
            Get-LastRunFile -Name 'MfaReport-After.csv' | Should -BeNullOrEmpty

            $log = @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'ChangeLog.csv'))
            @($log | Where-Object Result -EQ 'WhatIf').UserId | Should -Be @('u1', 'u2', 'u7')
            @($log | Where-Object Result -EQ 'Skipped').UserId | Should -Be @('u5', 'u6')
            $log.Count | Should -Be 5
        }

        It 'method usability changes verdicts only, not the targets: with SMS and Voice off the -WhatIf plan is the same' {
            $script:Fake.MethodsPolicy = Build-FakeMethodsPolicy -Setting @{ Sms = @{ state = 'disabled' }; Voice = @{ state = 'disabled' } }
            Invoke-ToolRun ($script:EnforceAll + @{ WhatIf = $true }) | Should -Be 0
            @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'WhatIf-*.csv')).UserId | Should -Be @('u1', 'u2', 'u7')
            $erin = @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'MfaReport.csv')) | Where-Object { $_.UserId -eq 'u5' }
            $erin.Verdict | Should -Be 'Enforced, not registered'
            $erin.UnusableMfaMethods | Should -Be 'Phone (mobile)'
        }

        It 'TC-11: a wrong typed domain ("<Answer>") cancels the run with no change' -ForEach @(
            @{ Answer = 'contoso.com' }
            @{ Answer = '' }
            @{ Answer = 'y' }
        ) {
            Mock Read-Host -ModuleName MfaAuditTool -MockWith { $Answer }.GetNewClosure()

            Invoke-ToolRun $script:EnforceAll | Should -Be 1

            Should -Invoke Read-Host -ModuleName MfaAuditTool -Times 1 -Exactly
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            Get-LastRunLog | Should -Match 'Cancelled: the confirmation did not match'
            Get-LastRunFile -Name 'Snapshot-*.csv' | Should -BeNullOrEmpty
            foreach ($id in 'u1', 'u2', 'u7') { $script:Fake.PerUserState[$id] | Should -Be 'disabled' }
        }

        It 'TC-12: after the typed confirmation it changes only the targets, then writes the after-report' {
            Mock Read-Host -ModuleName MfaAuditTool -MockWith { "  $($script:Domain.ToUpper()) " }

            Invoke-ToolRun $script:EnforceAll | Should -Be 0
            # The authentication methods policy is read in the before and in the after read.
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 2 -Exactly -ParameterFilter { $Method -eq 'GET' -and $Uri -eq 'v1.0/policies/authenticationMethodsPolicy' }
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 2 -Exactly -ParameterFilter { $Method -eq 'GET' -and $Uri -eq 'v1.0/policies/authenticationMethodsPolicy?$select=policyMigrationState' }

            # Exactly the three targets were changed, each to 'enforced'.
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 3 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            foreach ($id in 'u1', 'u2', 'u7') {
                Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter {
                    $Method -eq 'PATCH' -and $Uri -eq "beta/users/$id/authentication/requirements" -and $Body.perUserMfaState -eq 'enforced'
                }
            }
            # Everyone else is untouched: already enforced/enabled, CA-covered, excluded, guest, sign-in blocked.
            $script:Fake.PerUserState['u3'] | Should -Be 'enforced'
            $script:Fake.PerUserState['u4'] | Should -Be 'enabled'
            foreach ($id in 'u5', 'u6', 'u8', 'u9', 'u10') { $script:Fake.PerUserState[$id] | Should -Be 'disabled' }

            # The snapshot holds the targets' old state.
            $snapshot = @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'Snapshot-*.csv'))
            @($snapshot.UserId) | Should -Be @('u1', 'u2', 'u7')
            @($snapshot.PerUserMfaState | Select-Object -Unique) | Should -Be @('disabled')

            # The after-report reads the tenant again.
            $afterCsv = Get-LastRunFile -Name 'MfaReport-After.csv'
            $afterCsv | Should -Not -BeNullOrEmpty
            $after = @{}
            foreach ($row in Import-Csv -LiteralPath $afterCsv) { $after[$row.UserId] = $row }
            $after.Count | Should -Be 10
            $after['u1'].PerUserMfaState | Should -Be 'enforced'
            $after['u1'].Verdict | Should -Be 'Protected'
            $after['u2'].Verdict | Should -Be 'Enforced, not registered'
            $after['u7'].EnforcedBy | Should -Be 'PerUser'
            $afterSummary = Get-Content -LiteralPath (Get-LastRunFile -Name 'Summary-After.txt') -Raw
            $afterSummary | Should -Match 'MFA report \(after changes\)'
            Get-LastRunFile -Name 'Summary.txt' | Should -Not -BeNullOrEmpty

            $log = @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'ChangeLog.csv'))
            @($log | Where-Object Result -EQ 'Success').UserId | Should -Be @('u1', 'u2', 'u7')
            @($log | Where-Object Result -EQ 'Skipped').UserId | Should -Be @('u5', 'u6')
            ($log | Where-Object Result -EQ 'Success' | Select-Object -First 1).Mode | Should -Be 'EnforceAll'
            Get-LastRunLog | Should -Match 'Changed and verified: 3 \| Failed: 0 \| Not verified: 0 \| Skipped by the guard: 2'
        }

        It 'TC-09: an excluded user is never changed and gets no ChangeLog row' {
            Invoke-ToolRun $script:EnforceAll | Should -Be 0
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' -and $Uri -like 'beta/users/u8/*' }
            @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'ChangeLog.csv')).UserId | Should -Not -Contain 'u8'
        }

        It 'warns once (not again in the after-check) about exclusion entries that match no user' {
            Invoke-ToolRun $script:EnforceAll | Should -Be 0
            Should -Invoke Write-Warning -ModuleName MfaAuditTool -Times 1 -Exactly -ParameterFilter { $Message -like '*ghost@*matches no user*' }
        }

        It 'TC-05: with Security Defaults on it stops before asking and changes nothing' {
            $script:Fake.SecurityDefaults = $true
            Invoke-ToolRun $script:EnforceAll | Should -Be 1
            Should -Invoke Read-Host -ModuleName MfaAuditTool -Times 0 -Exactly
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            Should -Invoke Write-Warning -ModuleName MfaAuditTool -ParameterFilter { $Message -like '*Security Defaults is ON*' }
            Get-LastRunFile -Name 'MfaReport.csv' | Should -Not -BeNullOrEmpty
        }

        It 'skips admin-role users when the operator is Authentication Policy Administrator + Global Reader' {
            $script:Fake.OperatorRoles = @($script:RoleId.AuthenticationPolicyAdministrator, $script:RoleId.GlobalReader)

            Invoke-ToolRun $script:EnforceAll | Should -Be 0

            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 2 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            $script:Fake.PerUserState['u7'] | Should -Be 'disabled'
            $skip = Import-Csv -LiteralPath (Get-LastRunFile -Name 'ChangeLog.csv') | Where-Object UserId -EQ 'u7'
            $skip.Result | Should -Be 'Skipped'
            $skip.Message | Should -BeLike '*Only a Global Administrator*'
        }

        It 'does not ask anything when no user needs a change' {
            foreach ($id in 'u1', 'u2', 'u7') { $script:Fake.PerUserState[$id] = 'enforced' }
            Invoke-ToolRun $script:EnforceAll | Should -Be 0
            Should -Invoke Read-Host -ModuleName MfaAuditTool -Times 0 -Exactly
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            Get-LastRunLog | Should -Match 'No user needs per-user MFA'
        }

        It 'keeps going after one failed change, logs it as Failed and returns exit code 2' {
            Mock Invoke-MfaGraphRequest -ModuleName MfaAuditTool -ParameterFilter { $Method -eq 'PATCH' -and $Uri -like 'beta/users/u2/*' } -MockWith {
                throw 'Graph PATCH failed. HTTP 400 (badRequest): Something went wrong.'
            }

            Invoke-ToolRun $script:EnforceAll | Should -Be 2

            $script:Fake.PerUserState['u1'] | Should -Be 'enforced'
            $script:Fake.PerUserState['u2'] | Should -Be 'disabled'
            $script:Fake.PerUserState['u7'] | Should -Be 'enforced'
            $log = @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'ChangeLog.csv'))
            ($log | Where-Object UserId -EQ 'u2').Result | Should -Be 'Failed'
            ($log | Where-Object UserId -EQ 'u2').Message | Should -BeLike '*HTTP 400*'
            Get-LastRunFile -Name 'MfaReport-After.csv' | Should -Not -BeNullOrEmpty
        }

        It 'returns exit code 2 when a change does not show in the after-check' {
            # Graph accepts the change for u1 but the state never changes.
            Mock Invoke-MfaGraphRequest -ModuleName MfaAuditTool -ParameterFilter { $Method -eq 'PATCH' -and $Uri -like 'beta/users/u1/*' } -MockWith { }

            Invoke-ToolRun $script:EnforceAll | Should -Be 2

            $u1 = @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'ChangeLog.csv') | Where-Object UserId -EQ 'u1')
            @($u1.Result) | Should -Be @('Success', 'Failed')
            $u1[1].Message | Should -BeLike "After-check: per-user MFA reads 'disabled'*"
            Get-LastRunLog | Should -Match 'Not verified: 1'
        }

        It 'runs with an empty exclusion list, after a clear warning' {
            $empty = Add-ExclusionFile -Line @('UserPrincipalName,Reason')
            Invoke-ToolRun @{ Mode = 'EnforceAll'; ExclusionListPath = $empty; WhatIf = $true } | Should -Be 0
            Should -Invoke Write-Warning -ModuleName MfaAuditTool -ParameterFilter { $Message -like '*EMPTY*' }
            # With no exclusions, breakglass01 becomes a target too.
            @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'WhatIf-*.csv')).UserId | Should -Contain 'u8'
        }

        It 'refuses to run without -ExclusionListPath' {
            Invoke-ToolRun @{ Mode = 'EnforceAll' } | Should -Be 1
            Should -Invoke Connect-MgGraph -ModuleName MfaAuditTool -Times 0 -Exactly
        }
    }

    Describe 'Entry script Invoke-MfaAuditTool.ps1 parameters' {
        BeforeAll {
            $script:Entry = Get-Command -Name (Join-Path -Path $PSScriptRoot -ChildPath '..' -AdditionalChildPath 'Invoke-MfaAuditTool.ps1')
            $script:RunFunction = Get-Command -Name Invoke-MfaAuditToolRun -Module MfaAuditTool
        }

        It 'has no -Force parameter, so the EnforceAll confirmation cannot be bypassed' {
            $script:Entry.Parameters.Keys | Should -Not -Contain 'Force'
            $script:RunFunction.Parameters.Keys | Should -Not -Contain 'Force'
        }

        It 'offers exactly the three modes, and -Mode and -TenantId are mandatory' {
            $modeParam = $script:Entry.Parameters['Mode']
            ($modeParam.Attributes | Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] }).ValidValues | Should -Be @('Report', 'EnforceUser', 'EnforceAll')
            ($modeParam.Attributes | Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] }).Mandatory | Should -BeTrue
            ($script:Entry.Parameters['TenantId'].Attributes | Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] }).Mandatory | Should -BeTrue
        }

        It 'supports -WhatIf' {
            $script:Entry.Parameters.Keys | Should -Contain 'WhatIf'
        }

        It 'FF-3: the entry script exits 1 for an EnforceUser restore without -ExclusionListPath, before sign-in' {
            # A separate PowerShell process, so the script's own Import-Module
            # -Force and exit cannot touch this session. Connect-MgGraph is
            # replaced by a function that fails loudly: no real sign-in can happen.
            $output = Join-Path -Path $TestDrive -ChildPath 'entry-ff3'
            $command = @"
function global:Connect-MgGraph { throw 'TEST: sign-in must not be attempted' }
& '$($script:Entry.Source)' -Mode EnforceUser -TenantId contoso-lab.onmicrosoft.com -UserPrincipalName adele@contoso-lab.onmicrosoft.com -TargetState Disabled -OutputPath '$output' *> `$null
exit `$LASTEXITCODE
"@
            $null = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -Command $command
            $LASTEXITCODE | Should -Be 1
            $log = Get-ChildItem -LiteralPath $output -Recurse -Filter 'RunLog.txt' | Get-Content -Raw
            $log | Should -Match '-ExclusionListPath is required with -Mode EnforceUser'
            $log | Should -Match 'Stopped before sign-in\. Nothing was read or changed\.'
            $log | Should -Not -Match 'TEST: sign-in'
        }

        It 'defaults -OutputPath to .\MfaAuditTool-Output' {
            # A script's default values are not in Get-Command's output, so read
            # the default from the script's own parameter block.
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Entry.Source, [ref]$null, [ref]$null)
            $outputParam = $ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'OutputPath' }
            $outputParam.DefaultValue.Value | Should -Be '.\MfaAuditTool-Output'
        }

        It 'starts <Name> with the project header, version 1.1.2 of 2026-12-23' -ForEach @(
            @{ Name = 'MfaAuditTool.psm1' }
            @{ Name = 'Invoke-MfaAuditTool.ps1' }
            @{ Name = 'tests/MfaAuditTool.Tests.ps1' }
        ) {
            $lines = @(Get-Content -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath '..' -AdditionalChildPath $Name) -TotalCount 7)
            $lines | Should -Be @('<#', '.SYNOPSIS', '    MFA Audit Tool', '    Version 1.1.2', '    2026-12-23', '    Author: Elias Karam', '    Academic project — lab use only.')
        }

        It 'has the same version in the headers and in $Script:ToolVersion' {
            InModuleScope MfaAuditTool { $Script:ToolVersion } | Should -Be '1.1.2'
        }
    }
}

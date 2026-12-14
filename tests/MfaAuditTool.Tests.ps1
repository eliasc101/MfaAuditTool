<#
.SYNOPSIS
    MFA Audit Tool
    Version 1.0.0
    2026-12-14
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
    Other blocks cover method classification, exclusion CSV checks, scope rules,
    the wrong-tenant check and the ChangeLog.csv format.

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
    # Builds a small tenant. Tests change its parts before running the tool.
    function Build-FakeTenant {
        $tenant = @{
            OperatorRoles    = @($script:RoleId.GlobalAdministrator)
            SecurityDefaults = $false
            CaPolicies       = @()
            Users            = [ordered]@{}   # id -> user object
            PerUserState     = @{}            # id -> disabled | enabled | enforced
            Methods          = @{}            # id -> @odata.type list
            GroupMembers     = @{}            # group id -> user ids (transitive)
            RoleAssignments  = @{}            # user id -> role template ids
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
            [string[]]$MethodTypes = @('passwordAuthenticationMethod'),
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
        $Tenant.Methods[$Id] = @($MethodTypes | ForEach-Object { "#microsoft.graph.$_" })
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
                return @($t.Methods[$Matches[1]] | ForEach-Object { @{ '@odata.type' = $_; id = [guid]::NewGuid().ToString() } })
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
            $null = Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = "adele@$($script:Domain)"; UseDeviceCode = $true; WhatIf = $true }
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
            if ($Mode -eq 'EnforceAll') { $parameters.ExclusionListPath = $exclusions }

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
            $result = InModuleScope MfaAuditTool {
                Get-MfaMethodSummary -MethodType @(
                    '#microsoft.graph.passwordAuthenticationMethod'
                    '#microsoft.graph.emailAuthenticationMethod'
                    '#microsoft.graph.temporaryAccessPassAuthenticationMethod'
                )
            }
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
            $result = InModuleScope MfaAuditTool -Parameters @{ T = "#microsoft.graph.$Type" } {
                param($T)
                Get-MfaMethodSummary -MethodType @('#microsoft.graph.passwordAuthenticationMethod', $T)
            }
            $result.IsRegistered | Should -BeTrue
            $result.MfaMethods | Should -Not -BeNullOrEmpty
        }

        It 'lists each method name once' {
            $result = InModuleScope MfaAuditTool {
                Get-MfaMethodSummary -MethodType @('#microsoft.graph.phoneAuthenticationMethod', '#microsoft.graph.phoneAuthenticationMethod', '#microsoft.graph.fido2AuthenticationMethod')
            }
            $result.MfaMethods | Should -Be 'Phone, FIDO2 security key / passkey'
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
            (Get-Content -LiteralPath $csv -TotalCount 1) | Should -Be '"UserPrincipalName","DisplayName","UserId","AccountEnabled","UserType","InScope","OutOfScopeReason","PerUserMfaState","MfaMethods","IsRegistered","SecurityDefaults","CaCoverage","CaPolicies","EnforcedBy","Verdict","ReviewFlag"'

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
        }

        It 'TC-07: ChangeLog.csv has the agreed columns and an ISO 8601 UTC timestamp, and appends across runs' {
            $null = Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele }
            $changeLog = Get-LastRunFile -Name 'ChangeLog.csv'
            # A second run writing to the same tenant folder appends one more row.
            $null = Invoke-MfaAuditToolRun -Mode EnforceUser -TenantId $script:Domain -UserPrincipalName "bob@$($script:Domain)" -OutputPath $script:OutputPath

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

            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele } | Should -Be 1

            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            Should -Invoke Write-Warning -ModuleName MfaAuditTool -ParameterFilter { $Message -like '*must not be stacked on Conditional Access*' }
            $log = @(Import-Csv -LiteralPath (Get-LastRunFile -Name 'ChangeLog.csv'))
            $log[0].Result | Should -Be 'Skipped'
            $log[0].Message | Should -BeLike "*$Coverage coverage*"
            Get-LastRunFile -Name 'Snapshot-*.csv' | Should -BeNullOrEmpty
        }

        It 'TC-05: with Security Defaults on, nothing is enforced and a warning is shown' {
            $script:Fake.SecurityDefaults = $true
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele } | Should -Be 1
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            Should -Invoke Write-Warning -ModuleName MfaAuditTool -ParameterFilter { $Message -like '*must not be combined with Security Defaults*' }
        }

        It 'TC-09: an excluded user is refused with a clear message, no PATCH' {
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = "BreakGlass01@$($script:Domain)"; ExclusionListPath = $script:Exclusions } | Should -Be 1
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            Get-LastRunLog | Should -Match 'Refused: breakglass01@.* is on the exclusion list \(Emergency access\)'
            $script:Fake.PerUserState['u3'] | Should -Be 'disabled'
        }

        It 'TC-14: an unknown UPN gives a clear error and no PATCH' {
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = "nobody@$($script:Domain)" } | Should -Be 1
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            Get-LastRunLog | Should -Match "User nobody@$([regex]::Escape($script:Domain)) was not found"
        }

        It 'TC-16: restore with -TargetState Disabled sends perUserMfaState "disabled", with a warning' {
            $script:Fake.PerUserState['u1'] = 'enforced'

            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele; TargetState = 'Disabled' } | Should -Be 0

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
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele; TargetState = 'Disabled' } | Should -Be 0
            $script:Fake.PerUserState['u1'] | Should -Be 'disabled'
        }

        It 'skips a user who holds an admin role unless the operator is a Global Administrator' {
            $script:Fake.OperatorRoles = @($script:RoleId.AuthenticationPolicyAdministrator, $script:RoleId.GlobalReader)
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = "helpdesk-admin@$($script:Domain)" } | Should -Be 1
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }

            $script:Fake.OperatorRoles = @($script:RoleId.GlobalAdministrator)
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = "helpdesk-admin@$($script:Domain)" } | Should -Be 0
            $script:Fake.PerUserState['u4'] | Should -Be 'enforced'
        }

        It 'Authentication Policy Administrator + Global Reader can change a non-admin user' {
            $script:Fake.OperatorRoles = @($script:RoleId.AuthenticationPolicyAdministrator, $script:RoleId.GlobalReader)
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele; TargetState = 'Enabled' } | Should -Be 0
            $script:Fake.PerUserState['u1'] | Should -Be 'enabled'
        }

        It 'reports "No change needed" when the user is already at the target state' {
            $script:Fake.PerUserState['u1'] = 'enforced'
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele } | Should -Be 0
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            (Import-Csv -LiteralPath (Get-LastRunFile -Name 'ChangeLog.csv')).Message | Should -Be 'No change needed'
        }

        It '-WhatIf shows the change, logs it as WhatIf, and changes nothing' {
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele; WhatIf = $true } | Should -Be 0
            Should -Invoke Invoke-MfaGraphRequest -ModuleName MfaAuditTool -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
            (Import-Csv -LiteralPath (Get-LastRunFile -Name 'ChangeLog.csv')).Result | Should -Be 'WhatIf'
            Get-LastRunFile -Name 'Snapshot-*.csv' | Should -BeNullOrEmpty
            Get-LastRunFile -Name 'RunLog.txt' | Should -Not -BeNullOrEmpty
        }

        It 'returns exit code 2 and logs Failed when the change is rejected' {
            Mock Invoke-MfaGraphRequest -ModuleName MfaAuditTool -ParameterFilter { $Method -eq 'PATCH' } -MockWith { throw 'Graph PATCH failed. HTTP 403 (Authorization_RequestDenied): Insufficient privileges.' }
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele } | Should -Be 2
            $log = Import-Csv -LiteralPath (Get-LastRunFile -Name 'ChangeLog.csv')
            $log.Result | Should -Be 'Failed'
            $log.Message | Should -BeLike '*Insufficient privileges*'
        }

        It 'returns exit code 2 when the state does not read back as changed' {
            Mock Invoke-MfaGraphRequest -ModuleName MfaAuditTool -ParameterFilter { $Method -eq 'PATCH' } -MockWith { }
            Invoke-ToolRun @{ Mode = 'EnforceUser'; UserPrincipalName = $script:Adele } | Should -Be 2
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

        It 'defaults -OutputPath to .\MfaAuditTool-Output' {
            # A script's default values are not in Get-Command's output, so read
            # the default from the script's own parameter block.
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Entry.Source, [ref]$null, [ref]$null)
            $outputParam = $ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'OutputPath' }
            $outputParam.DefaultValue.Value | Should -Be '.\MfaAuditTool-Output'
        }
    }
}

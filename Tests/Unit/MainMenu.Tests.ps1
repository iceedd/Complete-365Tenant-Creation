#Requires -Version 7.0
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.6.0' }

<#
.SYNOPSIS
    Unit tests for the menu helpers in Main-Menu.ps1
.DESCRIPTION
    No tenant and no Microsoft Graph connection is needed. Main-Menu.ps1 starts
    the menu when it runs, so the functions under test are lifted out of it by
    name via the PowerShell parser.
#>

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Variables set in Pester BeforeAll/BeforeEach blocks are read in the It blocks')]
param()

BeforeAll {
    $menuPath = (Resolve-Path (Join-Path $PSScriptRoot '../../Main-Menu.ps1')).Path

    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($menuPath, [ref]$null, [ref]$parseErrors)
    if ($parseErrors) { throw "Main-Menu.ps1 has parse errors: $($parseErrors[0].Message)" }

    $functionNames = @(
        'Get-EntraLicenseLevel'
        'Test-ScriptNeedsEntraP1'
        'Write-RunLog'
        'Get-RunLogTenant'
        'Test-ConditionalAccessPoliciesExist'
        'Test-AdminAccountsExist'
    )
    $definitions = @($ast.FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in $functionNames
            }, $true))
    $missing = @($functionNames | Where-Object { $_ -notin $definitions.Name })
    if ($missing) { throw "Main-Menu.ps1 no longer defines: $($missing -join ', ')" }
    foreach ($definition in $definitions) { . ([scriptblock]::Create($definition.Extent.Text)) }

    function New-Sku {
        param([string]$Part, [string[]]$Plans, [string]$Status = 'Enabled', [string]$PlanStatus = 'Success')
        [pscustomobject]@{
            SkuPartNumber    = $Part
            CapabilityStatus = $Status
            ConsumedUnits    = 1
            PrepaidUnits     = [pscustomobject]@{ Enabled = 1 }
            ServicePlans     = @($Plans | ForEach-Object {
                    [pscustomobject]@{ ServicePlanName = $_; ProvisioningStatus = $PlanStatus }
                })
        }
    }
}

Describe 'Get-EntraLicenseLevel' {
    It 'finds P1 but not P2 in Business Premium (SPB carries AAD_PREMIUM only)' {
        $level = Get-EntraLicenseLevel -SubscribedSkus @(New-Sku 'SPB' @('EXCHANGE_S_STANDARD', 'AAD_PREMIUM', 'INTUNE_A'))
        $level.Checked | Should -BeTrue
        $level.P1 | Should -BeTrue
        $level.P2 | Should -BeFalse
    }

    It 'finds neither in Business Standard (O365_BUSINESS_PREMIUM has no Entra premium plan)' {
        $level = Get-EntraLicenseLevel -SubscribedSkus @(New-Sku 'O365_BUSINESS_PREMIUM' @('EXCHANGE_S_STANDARD', 'TEAMS1'))
        $level.P1 | Should -BeFalse
        $level.P2 | Should -BeFalse
    }

    It 'treats a P2 plan as P1 as well, whatever the SKU is called' {
        $level = Get-EntraLicenseLevel -SubscribedSkus @(New-Sku 'SOME_FUTURE_E5_SKU' @('AAD_PREMIUM_P2'))
        $level.P1 | Should -BeTrue
        $level.P2 | Should -BeTrue
    }

    It 'counts a subscription in its grace period (Warning)' {
        (Get-EntraLicenseLevel -SubscribedSkus @(New-Sku 'SPB' @('AAD_PREMIUM') -Status 'Warning')).P1 | Should -BeTrue
    }

    It 'ignores suspended subscriptions and disabled plans' {
        $skus = @(
            New-Sku 'SPE_E5' @('AAD_PREMIUM', 'AAD_PREMIUM_P2') -Status 'Suspended'
            New-Sku 'SPB' @('AAD_PREMIUM') -PlanStatus 'Disabled'
        )
        $level = Get-EntraLicenseLevel -SubscribedSkus $skus
        $level.P1 | Should -BeFalse
        $level.P2 | Should -BeFalse
    }

    It 'reports Checked = false when the licences cannot be read' {
        function Get-MgSubscribedSku { throw 'Insufficient privileges' }
        $level = Get-EntraLicenseLevel
        $level.Checked | Should -BeFalse
        $level.P1 | Should -BeFalse
    }
}

Describe 'Test-ScriptNeedsEntraP1' {
    It 'gates <Path>' -ForEach @(
        @{ Path = 'entra/CA-Policies.ps1' }
        @{ Path = 'entra/Security-Groups.ps1' }
        @{ Path = 'Intune/Device-Groups.ps1' }
    ) {
        Test-ScriptNeedsEntraP1 -ScriptPath $Path | Should -BeTrue
    }

    It 'does not gate Admin-Creation (it uses no PIM or other P1/P2 feature)' {
        Test-ScriptNeedsEntraP1 -ScriptPath 'entra/Admin-Creation.ps1' | Should -BeFalse
    }
}

Describe 'Run log' {
    BeforeEach {
        $script:RunLogPath = Join-Path $TestDrive ("run-{0}.log" -f [guid]::NewGuid())
        $Global:TenantConnection = $null
    }
    AfterAll { $Global:TenantConnection = $null }

    It 'writes one timestamped line per event' {
        Write-RunLog 'Running' 'entra/CA-Policies.ps1'
        Write-RunLog 'Finished' 'entra/CA-Policies.ps1'
        $lines = @(Get-Content $script:RunLogPath)
        $lines.Count | Should -Be 2
        $lines[0] | Should -Match '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{2}:\d{2}  Running   entra/CA-Policies\.ps1$'
        $lines[1] | Should -Match '  Finished  entra/CA-Policies\.ps1$'
    }

    It 'does nothing when no log could be opened' {
        $script:RunLogPath = $null
        { Write-RunLog 'Running' 'x' } | Should -Not -Throw
    }

    It 'names the tenant, tenant ID and account' {
        $Global:TenantConnection = @{ OrgName = 'Contoso'; TenantId = 'tid-1'; Account = 'admin@contoso.onmicrosoft.com' }
        Get-RunLogTenant | Should -Be 'tenant=Contoso (tid-1)  account=admin@contoso.onmicrosoft.com'
    }

    It 'says when no tenant is connected' {
        Get-RunLogTenant | Should -Be 'tenant=(not connected)'
    }
}

Describe 'Menu script paths' {
    It 'every script the menu offers exists in the repo (the menu pulls it by this path)' {
        $repoRoot = Split-Path $menuPath
        $paths = @([regex]::Matches((Get-Content $menuPath -Raw), 'Invoke-GitHubScript -ScriptPath "([^"]+)"') |
                ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        $paths.Count | Should -BeGreaterThan 20
        @($paths | Where-Object { -not (Test-Path (Join-Path $repoRoot $_) -PathType Leaf) }) | Should -BeNullOrEmpty
    }
}

Describe 'Completion checks' {
    BeforeAll {
        function Get-MgIdentityConditionalAccessPolicy { param([switch]$All, $ErrorAction) }
        function Get-MgUser { param($Filter, $ErrorAction) }
    }

    It 'counts CA-Policies.ps1 policies left in report-only (its default)' {
        Mock Get-MgIdentityConditionalAccessPolicy { @([pscustomobject]@{ DisplayName = 'C002 - MFA Required for All Users'; State = 'enabledForReportingButNotEnforced' }) }
        Test-ConditionalAccessPoliciesExist | Should -BeTrue
    }

    It 'ignores other policies and disabled ones' {
        Mock Get-MgIdentityConditionalAccessPolicy { @(
                [pscustomobject]@{ DisplayName = 'Require MFA for admins'; State = 'enabled' }
                [pscustomobject]@{ DisplayName = 'C006 - Block Legacy Authentication'; State = 'disabled' }
            ) }
        Test-ConditionalAccessPoliciesExist | Should -BeFalse
    }

    It 'needs all four admin accounts' {
        Mock Get-MgUser { @('BITS-Admin-Cloud', 'BITS-Admin-HD', 'BITS-Admin-BG01') | ForEach-Object { [pscustomobject]@{ DisplayName = $_ } } }
        Test-AdminAccountsExist | Should -BeFalse
        Mock Get-MgUser { @('BITS-Admin-Cloud', 'BITS-Admin-HD', 'BITS-Admin-BG01', 'BITS-Admin-BG02') | ForEach-Object { [pscustomobject]@{ DisplayName = $_ } } }
        Test-AdminAccountsExist | Should -BeTrue
    }
}

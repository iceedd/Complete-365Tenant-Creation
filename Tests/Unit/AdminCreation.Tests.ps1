#Requires -Version 7.0
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.6.0' }

<#
.SYNOPSIS
    Unit tests for password generation and account definitions in entra/Admin-Creation.ps1
.DESCRIPTION
    No tenant is needed. The functions under test are lifted out of the script
    by name via the PowerShell parser, because the script runs when loaded.
#>

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Variables set in Pester BeforeAll/BeforeEach blocks are read in the It blocks')]
param()

BeforeAll {
    $path = (Resolve-Path (Join-Path $PSScriptRoot '../../entra/Admin-Creation.ps1')).Path
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$parseErrors)
    if ($parseErrors) { throw "Admin-Creation.ps1 has parse errors: $($parseErrors[0].Message)" }
    $names = @('New-SecurePassword', 'Get-AdminAccountDefinitions')
    $definitions = @($ast.FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in $names
            }, $true))
    $definitions.Count | Should -Be $names.Count
    foreach ($definition in $definitions) { . ([scriptblock]::Create($definition.Extent.Text)) }
}

Describe 'New-SecurePassword' {
    It 'is <Length> characters with upper, lower, digit and special' -ForEach @(@{ Length = 12 }, @{ Length = 18 }) {
        foreach ($n in 1..50) {
            $password = New-SecurePassword -Length $Length
            $password.Length | Should -Be $Length
            $password | Should -MatchExactly '[A-Z]'
            $password | Should -MatchExactly '[a-z]'
            $password | Should -Match '\d'
            $password | Should -Match '[^A-Za-z0-9]'
        }
    }

    It 'uses only the allowed characters (no look-alikes such as I, J, Q, j, q)' {
        foreach ($n in 1..50) {
            New-SecurePassword -Length 18 | Should -MatchExactly '^[ABCDEFGHKLMNOPRSTUVWXYZabcdefghiklmnoprstuvwxyz0-9!@#$%^&*()_+\-=\[\]{}|;:,.<>?]+$'
        }
    }

    It 'does not repeat across runs' {
        $passwords = 1..200 | ForEach-Object { New-SecurePassword -Length 18 }
        @($passwords | Select-Object -Unique).Count | Should -Be 200
    }

    It 'does not use Get-Random' {
        (Get-Command New-SecurePassword).Definition | Should -Not -Match 'Get-Random'
    }
}

Describe 'Get-AdminAccountDefinitions' {
    BeforeEach { $script:RunConfig = @{ NamePrefix = ''; GroupNamePrefix = '' } }

    It 'puts BG01 and BG02 on the initial onmicrosoft domain and the rest on the default domain' {
        $accounts = Get-AdminAccountDefinitions -DefaultDomain 'contoso.co.uk' -InitialDomain 'contoso.onmicrosoft.com'
        ($accounts | Where-Object Role -eq 'BG01').UPN | Should -Be 'BITS-Admin-BG01@contoso.onmicrosoft.com'
        ($accounts | Where-Object Role -eq 'BG02').UPN | Should -Be 'BITS-Admin-BG02@contoso.onmicrosoft.com'
        ($accounts | Where-Object Role -eq 'Cloud').UPN | Should -Be 'BITS-Admin-Cloud@contoso.co.uk'
        ($accounts | Where-Object Role -eq 'HD').UPN | Should -Be 'BITS-Admin-HD@contoso.co.uk'
    }

    It 'remembers the old default-domain UPN of a break-glass account only' {
        $accounts = Get-AdminAccountDefinitions -DefaultDomain 'contoso.co.uk' -InitialDomain 'contoso.onmicrosoft.com'
        ($accounts | Where-Object Role -eq 'BG02').LegacyUPN | Should -Be 'BITS-Admin-BG02@contoso.co.uk'
        ($accounts | Where-Object Role -eq 'Cloud').LegacyUPN | Should -BeNullOrEmpty
    }

    It 'keeps each domain when a name prefix is applied' {
        $script:RunConfig = @{ NamePrefix = 'E2E-'; GroupNamePrefix = 'E2E-' }
        $accounts = Get-AdminAccountDefinitions -DefaultDomain 'contoso.co.uk' -InitialDomain 'contoso.onmicrosoft.com'
        ($accounts | Where-Object Role -eq 'BG01').UPN | Should -Be 'E2E-BITS-Admin-BG01@contoso.onmicrosoft.com'
        ($accounts | Where-Object Role -eq 'BG01').LegacyUPN | Should -Be 'E2E-BITS-Admin-BG01@contoso.co.uk'
        ($accounts | Where-Object Role -eq 'HD').UPN | Should -Be 'E2E-BITS-Admin-HD@contoso.co.uk'
    }

    It 'uses the default domain for everything when the tenant has only its onmicrosoft domain' {
        $accounts = Get-AdminAccountDefinitions -DefaultDomain 'contoso.onmicrosoft.com' -InitialDomain 'contoso.onmicrosoft.com'
        @($accounts | Where-Object { $_.UPN -notlike '*@contoso.onmicrosoft.com' }).Count | Should -Be 0
        @($accounts | Where-Object { $_.LegacyUPN }).Count | Should -Be 0
    }
}

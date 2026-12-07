#Requires -Version 7.0
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.6.0' }

<#
.SYNOPSIS
    Unit tests for the re-run assignment helpers in the Intune scripts
.DESCRIPTION
    Get-GraphCollection and Add-MissingAssignment are copied into each Intune
    script (each script is pulled from GitHub on its own). Every copy is lifted
    out by name and run against a stubbed Invoke-MgGraphRequest, so the copies
    cannot drift apart unnoticed. No tenant is needed.
#>

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '',
    Justification = 'Variables set in Pester BeforeAll/BeforeEach blocks are read in the It blocks')]
param()

BeforeDiscovery {
    $scripts = @(
        'Intune/Compliance-Policies.ps1'
        'Intune/App-Protection-Policies.ps1'
        'Intune/Configuration-Policies.ps1'
        'Intune/WAU-Deployment.ps1'
    ) | ForEach-Object { @{ Script = $_ } }
}

Describe 'Assignment helpers in <Script>' -ForEach $scripts {
    BeforeAll {
        $path = (Resolve-Path (Join-Path $PSScriptRoot "../../$Script")).Path
        $parseErrors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$parseErrors)
        if ($parseErrors) { throw "$Script has parse errors: $($parseErrors[0].Message)" }
        $names = @('Get-GraphCollection', 'Add-MissingAssignment')
        $definitions = @($ast.FindAll({
                    param($node)
                    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in $names
                }, $true))
        $definitions.Count | Should -Be 2
        foreach ($definition in $definitions) { . ([scriptblock]::Create($definition.Extent.Text)) }

        function Invoke-MgGraphRequest { param($Uri, $Method, $Body, $ErrorAction) }
    }

    It 'follows nextLink past the first page' {
        Mock Invoke-MgGraphRequest -ParameterFilter { $Uri -eq 'https://g/list' } { @{ value = @(@{ id = '1' }); '@odata.nextLink' = 'https://g/list?page=2' } }
        Mock Invoke-MgGraphRequest -ParameterFilter { $Uri -eq 'https://g/list?page=2' } { @{ value = @(@{ id = '2' }) } }
        @(Get-GraphCollection -Uri 'https://g/list').id | Should -Be @('1', '2')
    }

    It 'adds only the groups that have no assignment, include or exclude' {
        Mock Invoke-MgGraphRequest -ParameterFilter { $Method -eq 'GET' } {
            @{ value = @(
                    @{ target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'g-included' } }
                    @{ target = @{ '@odata.type' = '#microsoft.graph.exclusionGroupAssignmentTarget'; groupId = 'g-excluded' } }
                    @{ target = @{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } }
                ) }
        }
        Mock Invoke-MgGraphRequest -ParameterFilter { $Method -eq 'POST' } { @{ id = 'new' } }

        $wanted = @('g-included', 'g-excluded', 'g-new') | ForEach-Object {
            @{ target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = $_ } }
        }
        Add-MissingAssignment -AssignmentsUri 'https://g/p/assignments' -Wanted $wanted | Should -Be 1

        Should -Invoke Invoke-MgGraphRequest -ParameterFilter { $Method -eq 'POST' } -Times 1 -Exactly
        Should -Invoke Invoke-MgGraphRequest -ParameterFilter { $Method -eq 'POST' -and $Body -match 'g-new' } -Times 1 -Exactly
        Should -Invoke Invoke-MgGraphRequest -ParameterFilter { $Method -in 'PATCH', 'DELETE' } -Times 0 -Exactly
    }

    It 'changes nothing when every group is already assigned' {
        Mock Invoke-MgGraphRequest -ParameterFilter { $Method -eq 'GET' } { @{ value = @(@{ target = @{ groupId = 'g1' } }) } }
        Mock Invoke-MgGraphRequest -ParameterFilter { $Method -eq 'POST' } { }
        Add-MissingAssignment -AssignmentsUri 'https://g/p/assignments' -Wanted @(@{ target = @{ groupId = 'g1' } }) | Should -Be 0
        Should -Invoke Invoke-MgGraphRequest -ParameterFilter { $Method -eq 'POST' } -Times 0 -Exactly
    }

    It 'does nothing with no wanted groups' {
        Mock Invoke-MgGraphRequest -ParameterFilter { $Method -eq 'GET' } { @{ value = @() } }
        Add-MissingAssignment -AssignmentsUri 'https://g/p/assignments' -Wanted @() | Should -Be 0
    }
}

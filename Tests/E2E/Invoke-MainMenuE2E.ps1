#Requires -Version 7.0

<#
.SYNOPSIS
    End-to-end test: drives Main-Menu.ps1 itself against the M365 test tenant.
.DESCRIPTION
    The other E2E tests run each script directly with -NonInteractive. This
    one runs the code only the menu has, the way an engineer meets it:

      1. Loads Main-Menu.ps1 (everything except the final Start-AutomationHub
         call) and points its live pull at the commit under test
      2. Starts the run log and checks it was written
      3. Pulls every script the menu offers from that commit and checks each
         one downloads and parses
      4. Reads the tenant's licences with the menu's capability check
      5. Opens the Entra menu and picks option 2 (CA-Policies). The menu must
         run the script only when its Security Groups gate is open. The
         script is answered "compare only", so it reads and changes nothing
      6. Runs CA-Policies through the menu again, choosing "create" this
         time and answering N (or blank) to every question. It must ask the
         mode question again (nothing carried over from step 5) and change
         nothing
      7. Checks the tenant has no new or changed Conditional Access policy,
         named location or group, and Security Defaults is as it was
      8. Checks the run log has a Running and a Finished line for each run
         and no Failed line

    Every answer is N, blank or "compare only", so this test creates and
    deletes nothing. Read-Host is replaced by a stub that answers from rules
    and records each question. Set-ServiceScopes is stubbed because it asks
    for a delegated (signed-in user) permission, which an app-only CI
    connection cannot get.

    The menu runs without Set-StrictMode and with the default error
    preference, so the menu steps here run the same way.
.EXAMPLE
    ./Invoke-MainMenuE2E.ps1 -TenantId $env:M365_TENANT_ID -AppId $env:M365_APP_ID -CertificateThumbprint $env:CERT_THUMBPRINT -Ref $env:GITHUB_SHA
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $TenantId,
    [Parameter(Mandatory)] [string] $AppId,
    [Parameter(Mandatory)] [string] $CertificateThumbprint,
    # The branch or commit the menu pulls scripts from
    [Parameter(Mandatory)] [string] $Ref,
    [string] $Repo = 'iceedd/Complete-365Tenant-Creation'
)

$RepoRoot = $PSScriptRoot | Split-Path | Split-Path
$CAScript = 'entra/CA-Policies.ps1'
$failures = 0

function Write-Result {
    param([bool]$Pass, [string]$Message)
    if ($Pass) { Write-Host "  PASS  $Message" -ForegroundColor Green }
    else       { Write-Host "  FAIL  $Message" -ForegroundColor Red; $script:failures++ }
}

function Get-AllPages {
    param([string]$Uri)
    while ($Uri) {
        $page = Invoke-MgGraphRequest -Uri $Uri -Method GET -ErrorAction Stop
        foreach ($item in @($page['value'])) { $item }
        $Uri = $page['@odata.nextLink']
    }
}

function Get-TenantSnapshot {
    $policies = @{}
    foreach ($p in Get-AllPages 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies') {
        $policies[$p['id']] = @{ Name = $p['displayName']; Stamp = "$($p['state'])|$($p['modifiedDateTime'])" }
    }
    $locations = @{}
    foreach ($l in Get-AllPages 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/namedLocations') {
        $locations[$l['id']] = @{ Name = $l['displayName']; Stamp = [string]$l['modifiedDateTime'] }
    }
    $groups = @{}
    foreach ($g in Get-AllPages 'https://graph.microsoft.com/v1.0/groups?$select=id,displayName&$top=999') {
        $groups[$g['id']] = @{ Name = $g['displayName']; Stamp = '' }
    }
    $defaults = Invoke-MgGraphRequest -Method GET -ErrorAction Stop `
        -Uri 'https://graph.microsoft.com/v1.0/policies/identitySecurityDefaultsEnforcementPolicy'
    return @{ Policies = $policies; Locations = $locations; Groups = $groups; SecurityDefaults = [bool]$defaults['isEnabled'] }
}

function Get-AddedOrChanged {
    # Objects deleted just before this job may still be listed in "before"
    # (directory lag), so only additions and changes count
    param([hashtable]$Before, [hashtable]$After)
    foreach ($id in $After.Keys) {
        if (!$Before.ContainsKey($id)) { "added: $($After[$id].Name)" }
        elseif ($Before[$id].Stamp -ne $After[$id].Stamp) { "changed: $($After[$id].Name)" }
    }
}

# ============================================================================
# Connect
# ============================================================================
Write-Host "`n== Connecting to test tenant (app-only) ==" -ForegroundColor Cyan
Connect-MgGraph -ClientId $AppId -TenantId $TenantId `
    -CertificateThumbprint $CertificateThumbprint -NoWelcome -ErrorAction Stop
$ctx = Get-MgContext
if ($ctx.AuthType -ne 'AppOnly') { throw "Expected AppOnly auth, got $($ctx.AuthType)" }
Write-Host "  Connected to tenant $($ctx.TenantId)" -ForegroundColor Green

# Answers for every Read-Host the menu and its scripts ask, recorded in order
$Global:MenuE2E = @{
    Prompts     = [System.Collections.Generic.List[string]]::new()
    MenuChoices = [System.Collections.Generic.Queue[string]]::new()
    ModeAnswer  = ''
}
function global:Read-Host {
    param([Parameter(Position = 0)] [object] $Prompt, [switch] $AsSecureString, [switch] $MaskInput)
    $text = ([string]$Prompt).Trim()
    $Global:MenuE2E.Prompts.Add($text)
    if ($Global:MenuE2E.Prompts.Count -gt 300) { throw 'Over 300 prompts - the menu looks stuck in a loop' }
    $answer = switch -Regex ($text) {
        '^Select option$' { if ($Global:MenuE2E.MenuChoices.Count) { $Global:MenuE2E.MenuChoices.Dequeue() } else { '0' }; break }
        'Choose 1 or 2'   { $Global:MenuE2E.ModeAnswer; break }
        '\(1 or 2\)'      { '1'; break }
        '\([Yy]/[Nn]\)'   { 'N'; break }
        default           { '' }
    }
    Write-Host "  [answered '$answer'] $text" -ForegroundColor DarkGray
    return $answer
}

try {
    # ========================================================================
    # 1. Load the menu
    # ========================================================================
    Write-Host "`n== Loading Main-Menu.ps1 ==" -ForegroundColor Cyan
    $parseErrors = $null
    $menuAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $RepoRoot 'Main-Menu.ps1'), [ref]$null, [ref]$parseErrors)
    if ($parseErrors) { throw "Main-Menu.ps1 has parse errors: $($parseErrors[0].Message)" }
    $lastStatement = $menuAst.EndBlock.Statements[-1]
    if ($lastStatement.Extent.Text.Trim() -ne 'Start-AutomationHub') {
        throw "Main-Menu.ps1 no longer ends with Start-AutomationHub - update this test"
    }
    # The CI runner has no console: "Press any key" waits block forever there,
    # so every key wait in the menu and in each script it downloads is swapped
    # for one that returns Enter straight away.
    $keyWait = '$Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")'
    function global:Read-E2EKey { [pscustomobject]@{ Character = [char]13; VirtualKeyCode = 13 } }
    $menuText = $menuAst.Extent.Text.Substring(0, $lastStatement.Extent.StartOffset - $menuAst.Extent.StartOffset)
    . ([scriptblock]::Create($menuText.Replace($keyWait, '(Read-E2EKey)')))
    $downloadScript = ${function:Get-GitHubScript}
    function Get-GitHubScript {
        param([string]$ScriptPath, [string]$Branch = $Global:GitHubBranch)
        $content = & $downloadScript -ScriptPath $ScriptPath -Branch $Branch
        if ($content -is [string]) { $content.Replace($keyWait, '(Read-E2EKey)') } else { $content }
    }

    $Global:GitHubRepo = $Repo
    $Global:GitHubBranch = $Ref
    $Global:TenantConnection = @{ OrgName = 'E2E'; TenantId = $ctx.TenantId; Account = "app $AppId" }
    function Set-ServiceScopes { param([string]$Service) return $true }
    # The CI runner has no console, so Clear-Host throws "The handle is invalid"
    function Clear-Host { }
    Write-Host "  Loaded; scripts come from $Repo@$Ref" -ForegroundColor Green

    # ========================================================================
    # 2. Run log
    # ========================================================================
    Start-RunLog
    Write-Result ([bool]$RunLogPath -and (Test-Path $RunLogPath)) "Run log created ($RunLogPath)"

    # ========================================================================
    # 3. Every script the menu offers downloads from this commit and parses
    # ========================================================================
    Write-Host "`n== Pulling every menu script from $Ref ==" -ForegroundColor Cyan
    $menuText = Get-Content (Join-Path $RepoRoot 'Main-Menu.ps1') -Raw
    $menuScripts = @([regex]::Matches($menuText, 'Invoke-GitHubScript -ScriptPath "([^"]+)"') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
    Write-Result ($menuScripts.Count -gt 0) "Found $($menuScripts.Count) scripts in the menu"
    foreach ($path in $menuScripts) {
        $content = Get-GitHubScript -ScriptPath $path
        $scriptErrors = $null
        if ($content) { $null = [System.Management.Automation.Language.Parser]::ParseInput([string]$content, [ref]$null, [ref]$scriptErrors) }
        Write-Result ([bool]$content -and !$scriptErrors) "$path downloads and parses"
    }

    # ========================================================================
    # 4. Licence check by capability
    # ========================================================================
    Write-Host "`n== Licence check ==" -ForegroundColor Cyan
    $licence = Get-EntraLicenseLevel
    Write-Result ([bool]$licence.Checked) "Tenant licences read"
    Write-Result ([bool]$licence.P1) "Entra ID P1 found (the test tenant has it; CA-Policies needs it)"

    $before = Get-TenantSnapshot

    # ========================================================================
    # 5. Entra menu -> option 2, answered "compare only"
    # ========================================================================
    Write-Host "`n== Entra menu: option 2 (CA-Policies), compare only ==" -ForegroundColor Cyan
    $Global:MenuE2E.MenuChoices.Enqueue('2')
    $Global:MenuE2E.MenuChoices.Enqueue('0')
    $Global:MenuE2E.ModeAnswer = ''
    Show-EntraMenu

    $steps = $Global:CompletedSteps
    Write-Result ($steps -is [hashtable] -and $steps.Count -eq 8 -and @($steps.Values | Where-Object { $_ -isnot [bool] }).Count -eq 0) `
        "Menu completion checks ran against the tenant (8 yes/no results)"
    $gateOpen = [bool]$steps['SecurityGroups']
    $menuRanCA = $Global:ScriptCache.ContainsKey($CAScript)
    $modeAsked = @($Global:MenuE2E.Prompts | Where-Object { $_ -match 'Choose 1 or 2' }).Count
    if ($gateOpen) {
        Write-Result ($menuRanCA -and $modeAsked -eq 1) "Security Groups done, so the menu ran CA-Policies and it asked compare or create"
    }
    else {
        Write-Result (!$menuRanCA -and $modeAsked -eq 0) "Security Groups not done, so the menu refused to run CA-Policies"
    }
    Write-Result ($Global:MenuE2E.MenuChoices.Count -eq 0) "Menu took both choices and returned"

    # ========================================================================
    # 6. CA-Policies through the menu again: create, then decline everything
    # ========================================================================
    Write-Host "`n== CA-Policies through the menu: create, decline every change ==" -ForegroundColor Cyan
    $Global:MenuE2E.ModeAnswer = '2'
    $askedBefore = $Global:MenuE2E.Prompts.Count
    $null = Invoke-GitHubScript -ScriptPath $CAScript
    $newPrompts = @($Global:MenuE2E.Prompts | Select-Object -Skip $askedBefore)
    Write-Result ($Global:ScriptCache.ContainsKey($CAScript)) "CA-Policies pulled from GitHub and cached"
    Write-Result (@($newPrompts | Where-Object { $_ -match 'Choose 1 or 2' }).Count -eq 1) "Asked compare or create again (nothing carried over from the last run)"
    Write-Host "  Questions asked and declined: $(@($newPrompts | Where-Object { $_ -match '\([Yy]/[Nn]\)' }) -join ' | ')" -ForegroundColor Gray

    # ========================================================================
    # 7. Nothing changed in the tenant
    # ========================================================================
    Write-Host "`n== Tenant unchanged ==" -ForegroundColor Cyan
    $after = Get-TenantSnapshot
    foreach ($kind in 'Policies', 'Locations', 'Groups') {
        $diff = @(Get-AddedOrChanged -Before $before[$kind] -After $after[$kind])
        Write-Result ($diff.Count -eq 0) "No $kind added or changed$(if ($diff) { ': ' + ($diff -join '; ') })"
    }
    Write-Result ($before.SecurityDefaults -eq $after.SecurityDefaults) "Security Defaults unchanged ($($after.SecurityDefaults))"

    # ========================================================================
    # 8. Run log lines
    # ========================================================================
    Write-Host "`n== Run log ==" -ForegroundColor Cyan
    $log = @(Get-Content $RunLogPath)
    $expectedRuns = 1 + [int]$menuRanCA
    $running = @($log | Where-Object { $_ -match "\sRunning\s+$([regex]::Escape($CAScript))\s" }).Count
    $finished = @($log | Where-Object { $_ -match "\sFinished\s+$([regex]::Escape($CAScript))$" }).Count
    Write-Result ($log.Count -gt 0 -and $log[0] -match '\sStarted\s+menu v') "Run log starts with the menu version"
    Write-Result ($running -eq $expectedRuns -and $finished -eq $expectedRuns) "Run log has $expectedRuns Running and Finished line(s) for CA-Policies (found $running / $finished)"
    Write-Result (@($log | Where-Object { $_ -match '\sFailed\s' }).Count -eq 0) "Run log has no Failed line"
}
catch {
    Write-Result $false "Unexpected error: $($_.Exception.Message)"
}
finally {
    Remove-Item Function:\global:Read-Host -ErrorAction SilentlyContinue
    Remove-Item Function:\global:Read-E2EKey -ErrorAction SilentlyContinue
    Remove-Variable -Name MenuE2E -Scope Global -ErrorAction SilentlyContinue
    $null = Disconnect-MgGraph -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "E2E test summary: $failures failure(s)"
if ($failures -gt 0) { exit 1 }

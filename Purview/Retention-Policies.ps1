#Requires -Version 7.0

<#
.SYNOPSIS
    Configures Microsoft Purview retention policies and labels
.DESCRIPTION
    Manages data retention policies with prerequisite checks for Purview roles.
    Includes preview mode and auto-fix for common issues.
.AUTHOR
    BITS
.VERSION
    2.1 - Non-interactive mode (-NonInteractive/-ConfigFile) for unattended
          E2E testing.
.PARAMETER NonInteractive
    Run unattended: skip the Purview role interactive elevation, the Y/N
    confirmation, and all "press any key" pauses. Used by CI E2E tests.
.PARAMETER ConfigFile
    Optional JSON file overriding run behaviour. Supported keys:
      NamePrefix (string) prefixed to the policy and rule name, e.g. "E2E-"
                 — lets E2E tests create/verify/delete a throwaway prefixed
                 policy instead of the real tenant's default policy.
.PARAMETER ResultPath
    Optional path to write a JSON results summary, so a CI runner can assert
    on the outcome.
#>

param(
    [switch] $NonInteractive,
    [string] $ConfigFile,
    [string] $ResultPath
)

$script:NonInteractive = [bool]$NonInteractive

$script:RunConfig = @{
    NamePrefix = ''
}

if ($ConfigFile) {
    if (!(Test-Path $ConfigFile)) {
        Write-Host "Config file not found: $ConfigFile" -ForegroundColor Red
        if ($script:NonInteractive) { exit 2 } else { return }
    }
    try {
        $userConfig = Get-Content $ConfigFile -Raw | ConvertFrom-Json -AsHashtable
        foreach ($key in @($script:RunConfig.Keys)) {
            if ($userConfig.ContainsKey($key)) { $script:RunConfig[$key] = $userConfig[$key] }
        }
        Write-Host "Loaded config from $ConfigFile" -ForegroundColor Gray
    }
    catch {
        Write-Host "Failed to parse config file: $($_.Exception.Message)" -ForegroundColor Red
        if ($script:NonInteractive) { exit 2 } else { return }
    }
}

# ============================================================================
# CONFIGURATION
# ============================================================================

$RequiredModules = @(
    'Microsoft.Graph.Authentication',
    'Microsoft.Graph.Identity.DirectoryManagement',
    'ExchangeOnlineManagement'
)

$RequiredGraphScopes = @(
    "Directory.Read.All",
    "RoleManagement.Read.Directory"
)

# Entra built-in roles that can manage retention policies (template IDs from
# Microsoft's built-in roles reference). Records Management is a Purview role
# group, not an Entra role, so it cannot be checked here.
$PurviewRoles = @{
    "Compliance Administrator" = "17315797-102d-40b4-93e0-432062caca18"
    "Compliance Data Administrator" = "e6d1a23a-da11-4be4-9570-befc86d067a7"
    "Global Administrator" = "62e90394-69f5-4237-9190-012177145e10"
}

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

function Initialize-ScriptModules {
    Write-Host "   Checking required modules..." -ForegroundColor Yellow

    # ExchangeOnlineManagement 3.7.2+ is required for -DisableWAM on Connect-IPPSSession
    $minEXOVersion = [Version]"3.7.2"

    try {
        foreach ($Module in $RequiredModules) {
            try {
                $needsMinVersion = ($Module -eq 'ExchangeOnlineManagement')
                $installed = Get-Module -ListAvailable -Name $Module | Sort-Object Version -Descending | Select-Object -First 1

                if (!$installed -or ($needsMinVersion -and $installed.Version -lt $minEXOVersion)) {
                    Write-Host "   Installing $Module..." -ForegroundColor Yellow
                    Install-Module $Module -Force -Scope CurrentUser -AllowClobber -ErrorAction Stop
                }

                $loaded = Get-Module -Name $Module
                if (!$loaded -or ($needsMinVersion -and $loaded.Version -lt $minEXOVersion)) {
                    if ($needsMinVersion) {
                        Import-Module $Module -MinimumVersion $minEXOVersion -Force -ErrorAction Stop
                    } else {
                        Import-Module $Module -Force -ErrorAction Stop
                    }
                }
                Write-Host "   $Module ready" -ForegroundColor Green
            }
            catch {
                Write-Host "   Failed to initialize ${Module}: $($_.Exception.Message)" -ForegroundColor Red
                return $false
            }
        }
        Write-Host "   All modules ready!" -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host "   Module initialization error: $($_.Exception.Message)" -ForegroundColor Red
        return $false
    }
}

# ============================================================================
# PREREQUISITES WITH ROLE CHECK
# ============================================================================

function Test-Prerequisites {
    <#
    .SYNOPSIS
        Verify all prerequisites including Purview role assignments
    #>

    Write-Host ""
    Write-Host "   PREREQUISITES CHECK" -ForegroundColor Yellow
    Write-Host ("   " + "-" * 50) -ForegroundColor Gray

    # Check Graph connection
    Write-Host "   Checking Microsoft Graph connection..." -ForegroundColor Gray
    $context = Get-MgContext
    if (!$context) {
        Write-Host "   Not connected to Microsoft Graph" -ForegroundColor Red
        Write-Host "   Please connect using the main menu first" -ForegroundColor Yellow
        return @{ Success = $false }
    }
    Write-Host "   Connected as: $($context.Account)" -ForegroundColor Green

    # Check and request scopes
    Write-Host "   Checking required permissions..." -ForegroundColor Gray
    # @() wrap: Where-Object returns $null when nothing matches and a bare scalar
    # (no .Count) when exactly one item matches — either case throws under
    # Set-StrictMode
    $missingScopes = @($RequiredGraphScopes | Where-Object { $_ -notin $context.Scopes })

    if ($missingScopes.Count -gt 0) {
        # App-only tokens carry fixed app-role permissions and unattended runs
        # can't consent interactively — warn and continue; individual
        # operations that lack permission will fail with their own clear
        # errors (same pattern as Security/Web-Filtering.ps1, confirmed live
        # there: interactive elevation under app-only cert auth throws "A
        # window handle must be configured" and can corrupt the process-wide
        # Graph SDK connection state).
        if ($context.AuthType -eq 'AppOnly' -or $script:NonInteractive) {
            Write-Host "   Missing scopes (continuing unattended): $($missingScopes -join ', ')" -ForegroundColor Yellow
        }
        else {
            Write-Host "   Missing scopes: $($missingScopes -join ', ')" -ForegroundColor Yellow
            Write-Host "   Requesting additional permissions..." -ForegroundColor Yellow

            try {
                $allScopes = ($context.Scopes + $missingScopes) | Select-Object -Unique
                Connect-MgGraph -Scopes $allScopes -NoWelcome -ErrorAction Stop
                Write-Host "   Permissions updated" -ForegroundColor Green
                $context = Get-MgContext
            }
            catch {
                Write-Host "   Could not get required permissions: $($_.Exception.Message)" -ForegroundColor Red
                return @{ Success = $false }
            }
        }
    }
    else {
        Write-Host "   All required permissions present" -ForegroundColor Green
    }

    # Check Purview/Compliance role
    Write-Host "   Checking Purview role assignments..." -ForegroundColor Gray
    if ($context.AuthType -eq 'AppOnly' -or $script:NonInteractive) {
        # Directory role assignments belong to the signed-in user, not an
        # app-only service principal — $context.Account is blank under
        # app-only auth, so Get-MgUser -Filter "userPrincipalName eq ''"
        # would just fail to find anyone. App-only permissions come from the
        # app registration's API permissions instead; trust Connect-IPPSSession
        # and the actual retention cmdlets to fail with their own clear
        # errors if permissions are truly insufficient.
        Write-Host "   Skipping interactive role check (app-only/unattended)" -ForegroundColor Yellow
        $roleResult = @{ Success = $true; RoleName = "AppOnly (skipped)" }
    }
    else {
        $roleResult = Test-PurviewRole -UserEmail $context.Account
    }

    if (!$roleResult.Success) {
        return @{ Success = $false }
    }

    Write-Host ""
    return @{
        Success = $true
        UserEmail = $context.Account
        PurviewRole = $roleResult.RoleName
    }
}

function Test-PurviewRole {
    param([string]$UserEmail)

    # Invoke-MgGraphRequest only: it is in Microsoft.Graph.Authentication, which
    # this script already loads (Get-MgUser and the role cmdlets are not)
    try {
        $user = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/users/$([uri]::EscapeDataString($UserEmail))?`$select=id" -ErrorAction Stop
        $uri = "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments?`$filter=principalId eq '$($user['id'])'"
        $heldRoleIds = @()
        while ($uri) {
            $page = Invoke-MgGraphRequest -Method GET -Uri $uri -ErrorAction Stop
            $heldRoleIds += @($page['value'] | ForEach-Object { $_['roleDefinitionId'] })
            $uri = $page['@odata.nextLink']
        }

        foreach ($roleName in $PurviewRoles.Keys) {
            if ($PurviewRoles[$roleName] -in $heldRoleIds) {
                Write-Host "   User has '$roleName' role" -ForegroundColor Green
                return @{ Success = $true; RoleName = $roleName }
            }
        }

        Write-Host "   No role found that can manage retention policies" -ForegroundColor Red
        Write-Host ""
        Write-Host "   One of these Entra roles is needed:" -ForegroundColor Yellow
        foreach ($roleName in $PurviewRoles.Keys) { Write-Host "     - $roleName" -ForegroundColor Gray }
        Write-Host "   To assign one: Microsoft Entra admin center > Roles and administrators," -ForegroundColor Gray
        Write-Host "   add your account, then wait 5-10 minutes for it to take effect." -ForegroundColor Gray
    }
    catch {
        Write-Host "   Could not check your roles: $($_.Exception.Message)" -ForegroundColor Red
    }

    # Only direct Entra role assignments are visible here
    Write-Host ""
    Write-Host "   Not checked: roles given through a group, or a Purview role group" -ForegroundColor Yellow
    Write-Host "   such as Records Management." -ForegroundColor Yellow
    $answer = Read-Host "   Continue anyway? (Y/N)"
    if ($answer -like "Y*") {
        return @{ Success = $true; RoleName = "Not confirmed (engineer chose to continue)" }
    }
    return @{ Success = $false; MissingRole = $true }
}

function Connect-SecurityCompliance {
    Write-Host "   Connecting to Security & Compliance Center..." -ForegroundColor Yellow

    try {
        # Probe for an active IPPS session by calling a Purview cmdlet.
        # Get-ConnectionInformation only checks Exchange Online connections,
        # not IPPS. NOTE: Get-RetentionCompliancePolicy has no -ResultSize
        # parameter (confirmed live — passing it throws a parameter-binding
        # error that this probe then misreads as "not connected").
        $null = Get-RetentionCompliancePolicy -ErrorAction Stop | Select-Object -First 1
        Write-Host "   Already connected to Security & Compliance" -ForegroundColor Green
        return $true
    }
    catch {
        # Not connected — attempt fresh IPPS connection
    }

    if ($script:NonInteractive) {
        # The parameterless Connect-IPPSSession below is interactive-only —
        # on a headless CI runner it opens a browser and hangs until the
        # job times out (confirmed live). Unattended callers must establish
        # the IPPS session themselves (app-only cert auth) before running
        # this script; if the probe above failed, fail fast instead.
        Write-Host "   No active Security & Compliance session, and interactive sign-in is unavailable unattended" -ForegroundColor Red
        Write-Host "   Connect with Connect-IPPSSession (app-only cert auth) before running this script non-interactively" -ForegroundColor Yellow
        return $false
    }

    try {
        # -DisableWAM avoids the MSAL/Web Account Manager broker crash
        # (NullReferenceException in RuntimeBroker) when Graph is connected
        # in the same session. Requires ExchangeOnlineManagement 3.7.2+.
        Connect-IPPSSession -DisableWAM -ErrorAction Stop
        Write-Host "   Connected to Security & Compliance Center" -ForegroundColor Green
        return $true
    }
    catch {
        Write-Host "   Failed to connect to Security & Compliance: $($_.Exception.Message)" -ForegroundColor Red

        # Provide helpful troubleshooting
        if ($_.Exception.Message -like "*Access denied*" -or $_.Exception.Message -like "*Forbidden*") {
            Write-Host ""
            Write-Host "   ACCESS DENIED - This usually means:" -ForegroundColor Yellow
            Write-Host "   1. Your account lacks the required Purview role" -ForegroundColor Gray
            Write-Host "   2. The role was just assigned and hasn't propagated yet" -ForegroundColor Gray
            Write-Host "   3. The tenant doesn't have the required license" -ForegroundColor Gray
            Write-Host ""
            Write-Host "   Try these steps:" -ForegroundColor Yellow
            Write-Host "   - Wait 10-15 minutes if you just got the role assigned" -ForegroundColor Gray
            Write-Host "   - Sign out and sign back in completely" -ForegroundColor Gray
            Write-Host "   - Verify your role in Entra admin center" -ForegroundColor Gray
        }

        return $false
    }
}

# ============================================================================
# DATA FUNCTIONS
# ============================================================================

function Get-RetentionPolicyDefinitions {
    return @(
        @{
            Name = "$($script:RunConfig.NamePrefix)7 Year Archive"
            Description = "Retain Exchange mailboxes and Microsoft 365 Group content for 7 years"
            RetentionDays = 2555
            Action = "Keep"
            Locations = @("Exchange", "Microsoft 365 Groups")
            RuleName = "$($script:RunConfig.NamePrefix)7 Year Archive Rule"
            RuleComment = "Keep content for 7 years (2555 days)"
        }
    )
}

# ============================================================================
# PREVIEW MODE
# ============================================================================

function Show-RetentionPreview {
    param([array]$Policies)

    Write-Host ""
    Write-Host ("=" * 70) -ForegroundColor Cyan
    Write-Host "  PREVIEW: Retention Policies" -ForegroundColor Cyan
    Write-Host ("=" * 70) -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  The following retention policies will be created:" -ForegroundColor White
    Write-Host ""

    foreach ($policy in $Policies) {
        Write-Host "  Policy: $($policy.Name)" -ForegroundColor Yellow
        Write-Host "  ----------------------------------------" -ForegroundColor Gray
        Write-Host "    Description:      $($policy.Description)" -ForegroundColor White
        Write-Host "    Retention Period: $($policy.RetentionDays) days ($([math]::Round($policy.RetentionDays / 365, 1)) years)" -ForegroundColor White
        Write-Host "    Action:           $($policy.Action) (archive, don't delete)" -ForegroundColor White
        Write-Host "    Locations:        $($policy.Locations -join ', ')" -ForegroundColor White
        Write-Host "    Status:           Enabled" -ForegroundColor White
        Write-Host ""
    }

    Write-Host "  Note: Policies can take up to 24 hours to fully propagate." -ForegroundColor Gray
    Write-Host ""
}

# ============================================================================
# POLICY CREATION
# ============================================================================

function New-RetentionPolicyWithRule {
    param([hashtable]$PolicyConfig)

    $policyName = $PolicyConfig.Name
    $newRule = {
        $null = New-RetentionComplianceRule `
            -Name $PolicyConfig.RuleName `
            -Policy $policyName `
            -RetentionDuration $PolicyConfig.RetentionDays `
            -RetentionComplianceAction $PolicyConfig.Action `
            -Comment $PolicyConfig.RuleComment `
            -ErrorAction Stop
    }

    try {
        # Check if policy already exists
        $existingPolicy = Get-RetentionCompliancePolicy -Identity $policyName -ErrorAction SilentlyContinue

        if ($existingPolicy) {
            # A policy without its rule retains nothing (e.g. an earlier run
            # created the policy and then failed on the rule), so add it
            if (@(Get-RetentionComplianceRule -Policy $policyName -ErrorAction Stop).Count -eq 0) {
                Write-Host "     Already exists but has no retention rule - adding it..." -ForegroundColor Yellow
                try {
                    & $newRule
                    Write-Host "     Retention rule added" -ForegroundColor Green
                }
                catch {
                    # A rule made moments ago can be slow to show up under -Policy;
                    # if it exists by name, nothing is missing
                    if (!(Get-RetentionComplianceRule -Identity $PolicyConfig.RuleName -ErrorAction SilentlyContinue)) { throw }
                    Write-Host "     Retention rule already present" -ForegroundColor Yellow
                }
            }
            else {
                Write-Host "     Already exists (skipped)" -ForegroundColor Yellow
            }
            return @{ Success = $true; Skipped = $true; Policy = $existingPolicy }
        }

        # Create the retention policy
        Write-Host "     Creating policy..." -ForegroundColor Gray
        $policy = New-RetentionCompliancePolicy `
            -Name $policyName `
            -Comment $PolicyConfig.Description `
            -ExchangeLocation All `
            -ModernGroupLocation All `
            -Enabled $true `
            -ErrorAction Stop

        # Create the retention rule
        Write-Host "     Creating retention rule..." -ForegroundColor Gray
        & $newRule

        Write-Host "     Created successfully" -ForegroundColor Green
        return @{ Success = $true; Skipped = $false; Policy = $policy }
    }
    catch {
        Write-Host "     Failed: $($_.Exception.Message)" -ForegroundColor Red
        return @{ Success = $false; Error = $_.Exception.Message }
    }
}

function Write-Result-File {
    param([hashtable]$Result)
    if (!$ResultPath) { return }
    $Result | ConvertTo-Json -Depth 10 | Set-Content -Path $ResultPath -Encoding UTF8
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================

function Start-RetentionPolicies {
    # Header
    Write-Host ""
    Write-Host ("=" * 70) -ForegroundColor Cyan
    Write-Host "  PURVIEW RETENTION POLICIES" -ForegroundColor Cyan
    Write-Host ("=" * 70) -ForegroundColor Cyan
    Write-Host "  Creates data retention and archival policies" -ForegroundColor Gray
    Write-Host ""

    # Step 1: Prerequisites
    Write-Host "  STEP 1: Prerequisites" -ForegroundColor Yellow
    $prereqResult = Test-Prerequisites

    if (!$prereqResult.Success) {
        Write-Host ""
        Write-Host "  Prerequisites not met. Please resolve issues and try again." -ForegroundColor Red
        Write-Host ""
        Write-Result-File -Result @{ Success = $false; Error = "Prerequisites not met" }
        if ($script:NonInteractive) { return }
        Write-Host "  Press any key to return to menu..." -ForegroundColor Gray
        try { $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown") } catch { Start-Sleep -Seconds 2 }
        return
    }

    # Step 2: Connect to Security & Compliance
    Write-Host ""
    Write-Host "  STEP 2: Connecting to Purview" -ForegroundColor Yellow
    Write-Host ("   " + "-" * 50) -ForegroundColor Gray

    if (!(Connect-SecurityCompliance)) {
        Write-Host ""
        Write-Host "  Failed to connect to Security & Compliance Center." -ForegroundColor Red
        Write-Host ""
        Write-Result-File -Result @{ Success = $false; Error = "Failed to connect to Security & Compliance Center" }
        if ($script:NonInteractive) { return }
        Write-Host "  Press any key to return to menu..." -ForegroundColor Gray
        try { $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown") } catch { Start-Sleep -Seconds 2 }
        return
    }

    # Step 3: Load policy definitions
    Write-Host ""
    Write-Host "  STEP 3: Loading Policy Definitions" -ForegroundColor Yellow
    Write-Host ("   " + "-" * 50) -ForegroundColor Gray

    $policies = Get-RetentionPolicyDefinitions
    Write-Host "   Loaded $($policies.Count) policy definitions" -ForegroundColor Green

    # Step 4: Preview
    Write-Host ""
    Write-Host "  STEP 4: Preview" -ForegroundColor Yellow
    Show-RetentionPreview -Policies $policies

    # Confirmation
    if (!$script:NonInteractive) {
        Write-Host "  [Y] Proceed with creation  [N] Cancel" -ForegroundColor Gray
        Write-Host ""
        $confirm = Read-Host "  Create these retention policies? (Y/N)"

        if ($confirm -notlike "Y*") {
            Write-Host ""
            Write-Host "  Cancelled by user" -ForegroundColor Yellow
            Write-Host ""
            Write-Result-File -Result @{ Success = $false; Error = "Cancelled by user" }
            Write-Host "  Press any key to return to menu..." -ForegroundColor Gray
            try { $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown") } catch { Start-Sleep -Seconds 2 }
            return
        }
    }

    # Step 5: Execute
    Write-Host ""
    Write-Host "  STEP 5: Creating Policies" -ForegroundColor Yellow
    Write-Host ("   " + "-" * 50) -ForegroundColor Gray

    $results = @{
        Created = @()
        Skipped = @()
        Failed = @()
    }

    foreach ($policy in $policies) {
        Write-Host "   $($policy.Name)..." -ForegroundColor White

        $result = New-RetentionPolicyWithRule -PolicyConfig $policy

        if ($result.Success) {
            if ($result.Skipped) {
                $results.Skipped += $policy.Name
            }
            else {
                $results.Created += $policy.Name
            }
        }
        else {
            $results.Failed += @{ Name = $policy.Name; Error = $result.Error }
        }

        Start-Sleep -Milliseconds 500
    }

    # Step 6: Summary
    Write-Host ""
    Write-Host ("=" * 70) -ForegroundColor Cyan
    Write-Host "  SUMMARY" -ForegroundColor Cyan
    Write-Host ("=" * 70) -ForegroundColor Cyan
    Write-Host ""

    Write-Host "  Created: $($results.Created.Count)" -ForegroundColor Green
    Write-Host "  Skipped (existing): $($results.Skipped.Count)" -ForegroundColor Yellow
    Write-Host "  Failed: $($results.Failed.Count)" -ForegroundColor $(if ($results.Failed.Count -gt 0) { "Red" } else { "Green" })
    Write-Host ""

    if ($results.Created.Count -gt 0) {
        Write-Host "  Created Policies:" -ForegroundColor Green
        foreach ($name in $results.Created) {
            Write-Host "    - $name" -ForegroundColor White
        }
        Write-Host ""
    }

    if ($results.Failed.Count -gt 0) {
        Write-Host "  Failed Policies:" -ForegroundColor Red
        foreach ($fail in $results.Failed) {
            Write-Host "    - $($fail.Name): $($fail.Error)" -ForegroundColor Red
        }
        Write-Host ""
    }

    # Important notes
    Write-Host "  IMPORTANT:" -ForegroundColor Yellow
    Write-Host "    - Policies can take up to 24 hours to fully propagate" -ForegroundColor Gray
    Write-Host "    - Content already in mailboxes will be scanned and retained" -ForegroundColor Gray
    Write-Host "    - This is ARCHIVE retention, not deletion" -ForegroundColor Gray
    Write-Host ""

    Write-Host "  Next Steps:" -ForegroundColor Yellow
    Write-Host "    1. Verify policies in Microsoft Purview portal" -ForegroundColor Gray
    Write-Host "    2. Check policy status after 24 hours" -ForegroundColor Gray
    Write-Host "    3. Consider adding Sensitivity Labels (Phase 2)" -ForegroundColor Gray
    Write-Host ""

    Write-Result-File -Result @{
        Success = ($results.Failed.Count -eq 0)
        Created = $results.Created
        Skipped = $results.Skipped
        Failed  = $results.Failed
    }

    if ($script:NonInteractive) { return }
    Write-Host "  Press any key to return to menu..." -ForegroundColor Gray
    try { $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown") } catch { Start-Sleep -Seconds 2 }
}

# ============================================================================
# ENTRY POINT
# ============================================================================

try {
    if (!(Initialize-ScriptModules)) {
        Write-Host "Failed to initialize required modules. Exiting." -ForegroundColor Red
        Write-Result-File -Result @{ Success = $false; Error = "Failed to initialize required modules" }
        if ($script:NonInteractive) { exit 1 } else { return }
    }

    Start-RetentionPolicies
}
catch {
    Write-Host "Script execution failed: $($_.Exception.Message)" -ForegroundColor Red
    Write-Result-File -Result @{ Success = $false; Error = $_.Exception.Message }
    if ($script:NonInteractive) { exit 1 }
}

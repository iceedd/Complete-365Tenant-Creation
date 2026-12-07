#Requires -Version 7.0

<#
.SYNOPSIS
    Creates Intune App Protection (MAM) policies for Android and iOS BYOD devices
.DESCRIPTION
    Creates Android and iOS app protection policies scoped to the core Microsoft
    365 mobile apps (Outlook, Teams, OneDrive, Word, Excel, PowerPoint,
    SharePoint), assigned to an auto-created CA-BYOD-Mobile group with the
    NoMFA Exclusion Group excluded (break-glass accounts). These are what
    makes entra/CA-Policies.ps1's C009 (BYOD Android and iOS App Protection)
    actually enforceable — C009's "require app protection policy" grant
    control only evaluates true for an app covered by a real app protection
    policy; without one, that control can never be satisfied.
.AUTHOR
    BITS
.VERSION
    1.1 - Fix policy assignment: confirmed live that Intune app protection
          (MAM) policies reject "All Licensed Users" as an assignment target
          ("Unsupported AssignmentTarget" 400 - only GroupAssignmentTarget
          and ExclusionGroupTarget are accepted, unlike device-based policy
          types). Assigns to an auto-created CA-BYOD-Mobile group instead —
          populate its membership with users who have BYOD mobile devices.
    1.0 - Initial version: Android + iOS app protection policies and
          targeted apps.
.PARAMETER NonInteractive
    Run unattended: skip the Y/N confirmation and all "press any key" pauses.
    Used by CI E2E tests.
.PARAMETER ConfigFile
    Optional JSON file overriding run behaviour. Supported keys:
      NamePrefix           (string) prefixed to every policy's displayName,
                           e.g. "E2E-" — lets E2E tests create/verify/delete
                           only throwaway prefixed policies
      GroupNamePrefix      (string) prefixed to the group names this script
                           looks up/creates (NoMFA Exclusion Group,
                           CA-BYOD-Mobile)
      AutoCreateBYODGroup  (bool) default true — auto-create the
                           CA-BYOD-Mobile group (the assignment target) if
                           missing. Required: without it there is no valid
                           assignment target and the run fails.
.PARAMETER ResultPath
    Optional path to write a JSON results summary, so a CI runner can assert
    on the outcome.
#>

param(
    [switch] $NonInteractive,
    [string] $ConfigFile,
    [string] $ResultPath
)

# ============================================================================
# CONFIGURATION
# ============================================================================

$script:NonInteractive = [bool]$NonInteractive

# Run-behaviour config — overridable via -ConfigFile JSON
$script:RunConfig = @{
    NamePrefix          = ''
    GroupNamePrefix     = ''
    AutoCreateBYODGroup = $true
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

$RequiredModules = @(
    'Microsoft.Graph.Authentication',
    'Microsoft.Graph.Groups',
    'Microsoft.Graph.Identity.DirectoryManagement'
)

$RequiredScopes = @(
    'DeviceManagementApps.ReadWrite.All',
    'Group.ReadWrite.All',
    'Directory.Read.All'
)

# ============================================================================
# HELPER FUNCTIONS (fallback if shared helpers not loaded)
# ============================================================================

function Initialize-ScriptModules {
    Write-Host "   Checking required modules..." -ForegroundColor Yellow

    try {
        foreach ($Module in $RequiredModules) {
            try {
                if (!(Get-Module -ListAvailable -Name $Module)) {
                    Write-Host "   Installing $Module..." -ForegroundColor Yellow
                    Install-Module $Module -Force -Scope CurrentUser -AllowClobber -ErrorAction Stop
                }
                if (!(Get-Module -Name $Module)) {
                    Import-Module $Module -Force -ErrorAction Stop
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
# PREREQUISITES
# ============================================================================

function Test-OrCreateGroup {
    <#
    .SYNOPSIS
        Looks up a security group by (prefixed) name and offers/attempts to
        create it empty if missing. Interactive: prompts Y/N. Non-interactive:
        creates automatically unless $AutoCreate is $false.
    #>
    param(
        [Parameter(Mandatory)][string]$GroupName,
        [Parameter(Mandatory)][string]$Description,
        [Parameter(Mandatory)][string]$RequiredForText,
        [bool]$AutoCreate = $true
    )

    try {
        $group = Get-MgGroup -Filter "displayName eq '$GroupName'" -ErrorAction SilentlyContinue

        if ($group) {
            Write-Host "   $GroupName found (ID: $($group.Id))" -ForegroundColor Green
            return @{ Success = $true; GroupId = $group.Id }
        }

        Write-Host "   $GroupName not found" -ForegroundColor Yellow
        Write-Host ""
        Write-Host "   $RequiredForText" -ForegroundColor Yellow
        Write-Host ""

        if ($script:NonInteractive) {
            if (!$AutoCreate) {
                Write-Host "   Auto-create disabled for $GroupName - cannot proceed" -ForegroundColor Yellow
                return @{ Success = $false }
            }
            Write-Host "   Non-interactive mode: creating $GroupName automatically" -ForegroundColor Gray
        }
        else {
            Write-Host "   [Y] Create $GroupName now  [N] Skip" -ForegroundColor Gray
            $confirm = Read-Host "   Create the group? (Y/N)"

            if ($confirm -notlike "Y*") {
                Write-Host "   Skipped - create $GroupName manually first if you need it" -ForegroundColor Yellow
                return @{ Success = $false }
            }
        }

        Write-Host "   Creating $GroupName..." -ForegroundColor Yellow

        $groupParams = @{
            DisplayName     = $GroupName
            Description     = $Description
            MailEnabled     = $false
            MailNickname    = ($GroupName -replace '[^a-zA-Z0-9]', '')
            SecurityEnabled = $true
        }

        $newGroup = New-MgGroup -BodyParameter $groupParams -ErrorAction Stop
        Write-Host "   Created $GroupName (ID: $($newGroup.Id))" -ForegroundColor Green
        Write-Host "   IMPORTANT: populate this group's membership as appropriate!" -ForegroundColor Yellow

        return @{ Success = $true; GroupId = $newGroup.Id; Created = $true }
    }
    catch {
        Write-Host "   Error with ${GroupName}: $($_.Exception.Message)" -ForegroundColor Red
        return @{ Success = $false; Error = $_.Exception.Message }
    }
}

function Test-Prerequisites {
    <#
    .SYNOPSIS
        Verify Graph connectivity/permissions, resolve the CA-BYOD-Mobile
        group (the policy assignment target - required, since Intune app
        protection policies only accept group-based assignment targets, not
        "All Users") and the NoMFA Exclusion Group (optional, used as an
        assignment exclusion).
    #>

    Write-Host ""
    Write-Host "   PREREQUISITES CHECK" -ForegroundColor Yellow
    Write-Host ("   " + "-" * 40) -ForegroundColor Gray

    Write-Host "   Checking Microsoft Graph connection..." -ForegroundColor Gray
    $context = Get-MgContext
    if (!$context) {
        Write-Host "   Not connected to Microsoft Graph" -ForegroundColor Red
        Write-Host "   Please connect using the main menu first" -ForegroundColor Yellow
        return @{ Success = $false }
    }
    Write-Host "   Connected as: $($context.Account)" -ForegroundColor Green

    Write-Host "   Checking required permissions..." -ForegroundColor Gray
    # @() wrap: Where-Object returns $null when nothing matches and a bare
    # scalar (no .Count) when exactly one item matches — either case throws
    # under Set-StrictMode
    $missingScopes = @($RequiredScopes | Where-Object { $_ -notin $context.Scopes })

    if ($missingScopes.Count -gt 0) {
        if ($context.AuthType -eq 'AppOnly' -or $script:NonInteractive) {
            Write-Host "   Missing scopes (continuing unattended): $($missingScopes -join ', ')" -ForegroundColor Yellow
        }
        else {
            Write-Host "   Missing scopes: $($missingScopes -join ', ')" -ForegroundColor Yellow
            Write-Host "   Attempting to request additional permissions..." -ForegroundColor Yellow
            try {
                $allScopes = ($context.Scopes + $missingScopes) | Select-Object -Unique
                Connect-MgGraph -Scopes $allScopes -NoWelcome -ErrorAction Stop
                Write-Host "   Permissions updated" -ForegroundColor Green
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

    $groupPrefix = $script:RunConfig.GroupNamePrefix

    Write-Host "   Checking for CA-BYOD-Mobile group (required - policy assignment target)..." -ForegroundColor Gray
    $byodResult = Test-OrCreateGroup -GroupName "${groupPrefix}CA-BYOD-Mobile" `
        -Description "Users with BYOD Android/iOS devices in scope for app protection policy - populate with real users" `
        -RequiredForText "This group is the assignment target for the Android/iOS app protection policies - Intune app protection policies only accept group-based assignment targets, not All Users." `
        -AutoCreate $script:RunConfig.AutoCreateBYODGroup
    if (!$byodResult.Success) {
        return @{ Success = $false }
    }
    $byodGroupId = $byodResult.GroupId

    Write-Host "   Checking for NoMFA Exclusion Group (optional)..." -ForegroundColor Gray
    $noMfaGroup = Get-MgGroup -Filter "displayName eq '${groupPrefix}NoMFA Exclusion Group'" -ErrorAction SilentlyContinue
    $noMfaGroupId = $null
    if ($noMfaGroup) {
        Write-Host "   ${groupPrefix}NoMFA Exclusion Group found (ID: $($noMfaGroup.Id))" -ForegroundColor Green
        $noMfaGroupId = $noMfaGroup.Id
    }
    else {
        Write-Host "   ${groupPrefix}NoMFA Exclusion Group not found - policies will be assigned with no break-glass exclusion" -ForegroundColor Yellow
    }

    Write-Host ""
    return @{ Success = $true; ByodGroupId = $byodGroupId; NoMfaGroupId = $noMfaGroupId }
}

# ============================================================================
# DATA FUNCTIONS
# ============================================================================

function Get-TenantInfo {
    try {
        $org = Get-MgOrganization | Select-Object -First 1
        return @{
            TenantId         = $org.Id
            OrganizationName = $org.DisplayName
        }
    }
    catch {
        Write-Host "   Failed to get tenant info: $($_.Exception.Message)" -ForegroundColor Red
        return $null
    }
}

function Get-PolicyDefinitions {
    <#
    .SYNOPSIS
        Android + iOS app protection policy definitions, each scoped to the
        core Microsoft 365 mobile apps and a conservative BYOD-appropriate
        settings baseline (app-level PIN, managed-app-only data transfer,
        blocked backup/save-as/print, 90-day offline wipe). Deliberately
        stops short of enumerating every optional MAM setting — matches this
        repo's existing pattern of a defensible baseline over an exhaustive
        one (e.g. the trimmed Windows compliance policy in
        Compliance-Policies.ps1).
    #>
    param([string]$NamePrefix = '')

    $androidApps = @(
        @{ mobileAppIdentifier = @{ '@odata.type' = '#microsoft.graph.androidMobileAppIdentifier'; packageId = 'com.microsoft.office.outlook' } }
        @{ mobileAppIdentifier = @{ '@odata.type' = '#microsoft.graph.androidMobileAppIdentifier'; packageId = 'com.microsoft.teams' } }
        @{ mobileAppIdentifier = @{ '@odata.type' = '#microsoft.graph.androidMobileAppIdentifier'; packageId = 'com.microsoft.skydrive' } }
        @{ mobileAppIdentifier = @{ '@odata.type' = '#microsoft.graph.androidMobileAppIdentifier'; packageId = 'com.microsoft.office.word' } }
        @{ mobileAppIdentifier = @{ '@odata.type' = '#microsoft.graph.androidMobileAppIdentifier'; packageId = 'com.microsoft.office.excel' } }
        @{ mobileAppIdentifier = @{ '@odata.type' = '#microsoft.graph.androidMobileAppIdentifier'; packageId = 'com.microsoft.office.powerpoint' } }
        @{ mobileAppIdentifier = @{ '@odata.type' = '#microsoft.graph.androidMobileAppIdentifier'; packageId = 'com.microsoft.sharepoint' } }
    )
    $iosApps = @(
        @{ mobileAppIdentifier = @{ '@odata.type' = '#microsoft.graph.iosMobileAppIdentifier'; bundleId = 'com.microsoft.Office.Outlook' } }
        @{ mobileAppIdentifier = @{ '@odata.type' = '#microsoft.graph.iosMobileAppIdentifier'; bundleId = 'com.microsoft.skype.teams' } }
        @{ mobileAppIdentifier = @{ '@odata.type' = '#microsoft.graph.iosMobileAppIdentifier'; bundleId = 'com.microsoft.skydrive' } }
        @{ mobileAppIdentifier = @{ '@odata.type' = '#microsoft.graph.iosMobileAppIdentifier'; bundleId = 'com.microsoft.Office.Word' } }
        @{ mobileAppIdentifier = @{ '@odata.type' = '#microsoft.graph.iosMobileAppIdentifier'; bundleId = 'com.microsoft.Office.Excel' } }
        @{ mobileAppIdentifier = @{ '@odata.type' = '#microsoft.graph.iosMobileAppIdentifier'; bundleId = 'com.microsoft.Office.Powerpoint' } }
        @{ mobileAppIdentifier = @{ '@odata.type' = '#microsoft.graph.iosMobileAppIdentifier'; bundleId = 'com.microsoft.sharepoint' } }
    )

    # Settings shared by both platform schemas
    $commonSettings = @{
        periodOfflineBeforeAccessCheck                 = 'PT12H'
        periodOnlineBeforeAccessCheck                  = 'PT30M'
        allowedInboundDataTransferSources              = 'managedApps'
        allowedOutboundDataTransferDestinations        = 'managedApps'
        organizationalCredentialsRequired              = $false
        allowedOutboundClipboardSharingLevel           = 'managedAppsWithPasteIn'
        allowedOutboundClipboardSharingExceptionLength = 0
        dataBackupBlocked                              = $true
        deviceComplianceRequired                       = $false
        managedBrowserToOpenLinksRequired              = $true
        saveAsBlocked                                  = $true
        periodOfflineBeforeWipeIsEnforced              = 'P90D'
        pinRequired                                    = $true
        maximumPinRetries                              = 5
        simplePinBlocked                               = $true
        minimumPinLength                               = 6
        disableAppPinIfDevicePinIsSet                  = $true
        contactSyncBlocked                             = $false
        printBlocked                                   = $true
        fingerprintBlocked                             = $false
        notificationRestriction                        = 'allow'
    }

    $androidPolicy = @{
        '@odata.type'        = '#microsoft.graph.androidManagedAppProtection'
        displayName          = "${NamePrefix}Android App Protection Policy"
        description          = 'BYOD app protection for Android - required for C009 (BYOD Android and iOS App Protection) "require app protection policy" grant control to be enforceable.'
        Platform             = 'Android'
        Apps                 = $androidApps
        screenCaptureBlocked = $true
    }
    foreach ($key in $commonSettings.Keys) { $androidPolicy[$key] = $commonSettings[$key] }

    $iosPolicy = @{
        '@odata.type'              = '#microsoft.graph.iosManagedAppProtection'
        displayName                = "${NamePrefix}iOS App Protection Policy"
        description                = 'BYOD app protection for iOS - required for C009 (BYOD Android and iOS App Protection) "require app protection policy" grant control to be enforceable.'
        Platform                   = 'iOS'
        Apps                       = $iosApps
        faceIdBlocked              = $false
        thirdPartyKeyboardsBlocked = $true
    }
    foreach ($key in $commonSettings.Keys) { $iosPolicy[$key] = $commonSettings[$key] }

    return @($androidPolicy, $iosPolicy)
}

# ============================================================================
# PREVIEW MODE
# ============================================================================

function Show-PolicyPreview {
    param(
        [array]$Policies,
        [string]$ByodGroupId,
        [string]$NoMfaGroupId
    )

    Write-Host ""
    Write-Host ("=" * 70) -ForegroundColor Cyan
    Write-Host "  PREVIEW: App Protection Policies" -ForegroundColor Cyan
    Write-Host ("=" * 70) -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  The following $($Policies.Count) app protection policies will be created:" -ForegroundColor White
    Write-Host ""

    Write-Host "  # | Policy Name                      | Platform | Apps" -ForegroundColor Yellow
    Write-Host "  --|-----------------------------------|----------|------" -ForegroundColor Gray

    $index = 1
    foreach ($policy in $Policies) {
        $name = $policy.displayName
        if ($name.Length -gt 33) { $name = $name.Substring(0, 30) + "..." }
        Write-Host ("  {0,2} | {1,-33} | {2,-8} | {3}" -f $index, $name, $policy.Platform, $policy.Apps.Count) -ForegroundColor White
        $index++
    }

    Write-Host ""
    Write-Host "  All policies will:" -ForegroundColor Yellow
    Write-Host "    - Be assigned to the CA-BYOD-Mobile group" -ForegroundColor Gray
    if ($NoMfaGroupId) {
        Write-Host "    - Exclude the NoMFA Exclusion Group (break-glass accounts)" -ForegroundColor Gray
    }
    else {
        Write-Host "    - Have NO break-glass exclusion (NoMFA Exclusion Group not found)" -ForegroundColor Red
    }
    Write-Host "    - Require an app-level PIN and block backup/save-as/print" -ForegroundColor Gray
    Write-Host ""

    Write-Host "  CA-BYOD-Mobile Group ID: $ByodGroupId" -ForegroundColor Gray
    Write-Host ""
}

# ============================================================================
# POLICY CREATION
# ============================================================================

# Every item from a Graph list call, following @odata.nextLink past the first page
function Get-GraphCollection {
    param([string]$Uri)
    while ($Uri) {
        $page = Invoke-MgGraphRequest -Uri $Uri -Method GET -ErrorAction Stop
        foreach ($item in @($page['value'])) { $item }
        $Uri = $page['@odata.nextLink']
    }
}

# Adds an assignment for each wanted group the item has no assignment for yet
# (include or exclude). Each one is created on its own, so assignments an
# engineer has added or changed are never touched. Returns the number added.
function Add-MissingAssignment {
    param([string]$AssignmentsUri, [hashtable[]]$Wanted = @())
    $assignedGroupIds = @(Get-GraphCollection -Uri $AssignmentsUri | ForEach-Object { $_['target']['groupId'] })
    $added = 0
    foreach ($assignment in $Wanted) {
        if ($assignment.target.groupId -in $assignedGroupIds) { continue }
        $null = Invoke-MgGraphRequest -Uri $AssignmentsUri -Method POST -Body ($assignment | ConvertTo-Json -Depth 10) -ErrorAction Stop
        $added++
    }
    return $added
}

function New-AppProtectionPolicy {
    param(
        [hashtable]$PolicyDefinition,
        [string]$ByodGroupId,
        [string]$NoMfaGroupId
    )

    $policyName = $PolicyDefinition.displayName
    $endpoint = if ($PolicyDefinition.Platform -eq 'Android') { 'androidManagedAppProtections' } else { 'iosManagedAppProtections' }
    $baseUri = "https://graph.microsoft.com/beta/deviceAppManagement/$endpoint"

    try {
        $existingPolicy = Get-GraphCollection -Uri $baseUri | Where-Object { $_.displayName -eq $policyName } | Select-Object -First 1

        # Clean policy definition - strip our own bookkeeping keys (Platform,
        # Apps) plus any server-managed fields before sending to Graph
        $cleanPolicy = $PolicyDefinition.Clone()
        $fieldsToRemove = @('Platform', 'Apps', 'id', 'createdDateTime', 'lastModifiedDateTime', 'version', '@odata.context')
        foreach ($field in $fieldsToRemove) {
            if ($cleanPolicy.ContainsKey($field)) { $cleanPolicy.Remove($field) }
        }

        $policyId = $null
        $skipped = $false
        $warnings = @()
        $added = 0
        if ($existingPolicy) {
            # Re-apply settings on an already-existing policy so a repo
            # change actually reaches tenants that already had it created -
            # same convention as Compliance-Policies.ps1's New-CompliancePolicy.
            # Assignments are only added to further down, never moved or removed.
            try {
                $null = Invoke-MgGraphRequest -Uri "$baseUri('$($existingPolicy.id)')" -Method PATCH -Body ($cleanPolicy | ConvertTo-Json -Depth 20) -ErrorAction Stop
                Write-Host "     Already exists - settings re-applied" -ForegroundColor Yellow
            }
            catch {
                Write-Host "     Already exists - could not re-apply settings: $($_.Exception.Message)" -ForegroundColor Yellow
                $warnings += "settings not re-applied: $($_.Exception.Message)"
            }
            $policyId = $existingPolicy.id
            $skipped = $true
        }
        else {
            $newPolicy = Invoke-MgGraphRequest -Uri $baseUri -Method POST -Body ($cleanPolicy | ConvertTo-Json -Depth 20) -ErrorAction Stop
            Write-Host "     Created successfully (ID: $($newPolicy.id))" -ForegroundColor Green
            $policyId = $newPolicy.id
        }

        # Reconcile targeted apps every run (idempotent replace) - which apps
        # a policy protects is treated as a setting, same as everything else
        if ($PolicyDefinition.Apps.Count -gt 0) {
            try {
                $targetAppsBody = @{ apps = @($PolicyDefinition.Apps) } | ConvertTo-Json -Depth 10
                $null = Invoke-MgGraphRequest -Uri "$baseUri('$policyId')/targetApps" -Method POST -Body $targetAppsBody -ErrorAction Stop
                Write-Host "     Targeted $($PolicyDefinition.Apps.Count) app(s)" -ForegroundColor Green
            }
            catch {
                Write-Host "     Failed to target apps: $($_.Exception.Message)" -ForegroundColor Yellow
            }
        }

        if ($skipped) {
            # Add the CA-BYOD-Mobile include and NoMFA exclusion if the policy
            # has neither for that group yet (e.g. the group was created after
            # the first run). Anything an engineer changed is left alone.
            try {
                $wanted = @()
                if ($ByodGroupId) {
                    $wanted += @{
                        '@odata.type' = '#microsoft.graph.targetedManagedAppPolicyAssignment'
                        target        = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = $ByodGroupId }
                    }
                }
                if ($NoMfaGroupId) {
                    $wanted += @{
                        '@odata.type' = '#microsoft.graph.targetedManagedAppPolicyAssignment'
                        target        = @{ '@odata.type' = '#microsoft.graph.exclusionGroupAssignmentTarget'; groupId = $NoMfaGroupId }
                    }
                }
                $added = Add-MissingAssignment -AssignmentsUri "$baseUri('$policyId')/assignments" -Wanted $wanted
                if ($added -gt 0) { Write-Host "     Added $added missing group assignment(s)" -ForegroundColor Green }
            }
            catch {
                Write-Host "     Could not check assignments: $($_.Exception.Message)" -ForegroundColor Yellow
                $warnings += "assignments not checked: $($_.Exception.Message)"
            }
        }
        else {
            # Assign: the CA-BYOD-Mobile group, excluding the NoMFA Exclusion
            # Group if it exists. Intune app protection (MAM) policies only
            # accept group-based assignment targets - "All Licensed Users" is
            # rejected outright with "Unsupported AssignmentTarget" (confirmed
            # live), unlike device-based policy types (compliance/config).
            # Each assignment entry needs its own @odata.type discriminator
            # (targetedManagedAppPolicyAssignment) - Graph rejects the request
            # with a bare 400 if it's left off, since assignments is a
            # polymorphic collection (confirmed live).
            if (!$ByodGroupId) {
                Write-Host "     Assignment skipped: no CA-BYOD-Mobile group ID available" -ForegroundColor Yellow
            }
            else {
                $assignments = @(@{
                    '@odata.type' = '#microsoft.graph.targetedManagedAppPolicyAssignment'
                    target        = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = $ByodGroupId }
                })
                if ($NoMfaGroupId) {
                    $assignments += @{
                        '@odata.type' = '#microsoft.graph.targetedManagedAppPolicyAssignment'
                        target        = @{ '@odata.type' = '#microsoft.graph.exclusionGroupAssignmentTarget'; groupId = $NoMfaGroupId }
                    }
                }
                try {
                    # -SkipHttpErrorCheck: Invoke-MgGraphRequest's normal
                    # -ErrorAction Stop path throws a bare HttpRequestException
                    # with no response body attached (confirmed live: both
                    # $_.ErrorDetails and $_.Exception.InnerException were $null
                    # for a real 400 here) - there is no way to see *why* a
                    # failure happened without this. With it, the call never
                    # throws; the parsed response is returned either way, so a
                    # Graph error comes back as a normal hashtable with an
                    # 'error' key instead of an exception.
                    $assignResponse = Invoke-MgGraphRequest -Uri "$baseUri('$policyId')/assign" -Method POST -Body (@{ assignments = $assignments } | ConvertTo-Json -Depth 10) -SkipHttpErrorCheck -ErrorAction Stop
                    if ($assignResponse -is [hashtable] -and $assignResponse.ContainsKey('error')) {
                        Write-Host "     Assignment failed: $($assignResponse.error.code) - $($assignResponse.error.message)" -ForegroundColor Yellow
                    }
                    else {
                        Write-Host "     Assigned to CA-BYOD-Mobile group$(if ($NoMfaGroupId) { ' (NoMFA Exclusion Group excluded)' })" -ForegroundColor Green
                    }
                }
                catch {
                    Write-Host "     Assignment failed: $($_.Exception.Message)" -ForegroundColor Yellow
                }
            }
        }

        return @{ Success = $true; PolicyId = $policyId; Skipped = $skipped; AssignmentsAdded = $added; Warning = ($warnings -join '; ') }
    }
    catch {
        Write-Host "     Failed: $($_.Exception.Message)" -ForegroundColor Red
        return @{ Success = $false; Error = $_.Exception.Message }
    }
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================

function Start-AppProtectionPolicyCreation {
    Write-Host ""
    Write-Host ("=" * 70) -ForegroundColor Cyan
    Write-Host "  INTUNE APP PROTECTION POLICIES" -ForegroundColor Cyan
    Write-Host ("=" * 70) -ForegroundColor Cyan
    Write-Host "  Creates Android/iOS MAM policies for BYOD app protection" -ForegroundColor Gray
    Write-Host ""

    # Step 1: Prerequisites
    Write-Host "  STEP 1: Prerequisites" -ForegroundColor Yellow
    $prereqResult = Test-Prerequisites
    if (!$prereqResult.Success) {
        Write-Host ""
        Write-Host "  Prerequisites not met. Please resolve issues and try again." -ForegroundColor Red
        if ($ResultPath) {
            @{ Success = $false; Error = 'Prerequisites not met' } | ConvertTo-Json | Set-Content -Path $ResultPath -Encoding UTF8
        }
        if (!$script:NonInteractive) {
            Write-Host ""
            Write-Host "  Press any key to return to menu..." -ForegroundColor Gray
            try { $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown") } catch { Start-Sleep -Seconds 2 }
        }
        return
    }
    $byodGroupId = $prereqResult.ByodGroupId
    $noMfaGroupId = $prereqResult.NoMfaGroupId

    # Step 2: Load data
    Write-Host "  STEP 2: Loading Data" -ForegroundColor Yellow
    Write-Host ("   " + "-" * 40) -ForegroundColor Gray

    $tenantInfo = Get-TenantInfo
    if (!$tenantInfo) {
        Write-Host "   Failed to get tenant information" -ForegroundColor Red
        if ($ResultPath) {
            @{ Success = $false; Error = 'Failed to get tenant information' } | ConvertTo-Json | Set-Content -Path $ResultPath -Encoding UTF8
        }
        if (!$script:NonInteractive) {
            Write-Host ""
            Write-Host "  Press any key to return to menu..." -ForegroundColor Gray
            try { $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown") } catch { Start-Sleep -Seconds 2 }
        }
        return
    }
    Write-Host "   Tenant: $($tenantInfo.OrganizationName)" -ForegroundColor Green

    $policies = Get-PolicyDefinitions -NamePrefix $script:RunConfig.NamePrefix
    Write-Host "   Loaded $($policies.Count) policy definitions" -ForegroundColor Green

    # Step 3: Preview
    Write-Host ""
    Write-Host "  STEP 3: Preview" -ForegroundColor Yellow
    Show-PolicyPreview -Policies $policies -ByodGroupId $byodGroupId -NoMfaGroupId $noMfaGroupId

    # Confirmation (skipped in unattended mode)
    if ($script:NonInteractive) {
        Write-Host "  Non-interactive mode: proceeding without confirmation" -ForegroundColor Gray
    }
    else {
        Write-Host "  [Y] Proceed with creation  [N] Cancel" -ForegroundColor Gray
        Write-Host ""
        $confirm = Read-Host "  Create these app protection policies? (Y/N)"

        if ($confirm -notlike "Y*") {
            Write-Host ""
            Write-Host "  Cancelled by user" -ForegroundColor Yellow
            Write-Host ""
            Write-Host "  Press any key to return to menu..." -ForegroundColor Gray
            try { $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown") } catch { Start-Sleep -Seconds 2 }
            return
        }
    }

    # Step 4: Execute
    Write-Host ""
    Write-Host "  STEP 4: Creating Policies" -ForegroundColor Yellow
    Write-Host ("   " + "-" * 40) -ForegroundColor Gray

    $results = @{
        Created = @()
        Skipped = @()
        AssignmentsAdded = @()
        Warnings = @()
        Failed  = @()
    }

    foreach ($policy in $policies) {
        Write-Host "   $($policy.displayName)..." -ForegroundColor White

        $result = New-AppProtectionPolicy -PolicyDefinition $policy -ByodGroupId $byodGroupId -NoMfaGroupId $noMfaGroupId

        if ($result.Success) {
            if ($result.Skipped) {
                $results.Skipped += $policy.displayName
                if ($result['AssignmentsAdded']) { $results.AssignmentsAdded += "$($policy.displayName) ($($result['AssignmentsAdded']) group(s))" }
                if ($result['Warning']) { $results.Warnings += "$($policy.displayName) - $($result['Warning'])" }
            }
            else {
                $results.Created += $policy.displayName
            }
        }
        else {
            $results.Failed += @{ Name = $policy.displayName; Error = $result.Error }
        }

        Start-Sleep -Milliseconds 500
    }

    # Step 5: Summary
    Write-Host ""
    Write-Host ("=" * 70) -ForegroundColor Cyan
    Write-Host "  SUMMARY" -ForegroundColor Cyan
    Write-Host ("=" * 70) -ForegroundColor Cyan
    Write-Host ""

    Write-Host "  Created: $($results.Created.Count)" -ForegroundColor Green
    Write-Host "  Already existed: $($results.Skipped.Count)" -ForegroundColor Yellow
    Write-Host "  Failed: $($results.Failed.Count)" -ForegroundColor $(if ($results.Failed.Count -gt 0) { "Red" } else { "Green" })
    Write-Host ""

    if ($results.AssignmentsAdded.Count -gt 0) {
        Write-Host "  Missing group assignments added:" -ForegroundColor Green
        foreach ($line in $results.AssignmentsAdded) { Write-Host "    - $line" -ForegroundColor White }
        Write-Host ""
    }

    if ($results.Warnings.Count -gt 0) {
        Write-Host "  Warnings (check these in the Intune admin center):" -ForegroundColor Yellow
        foreach ($line in $results.Warnings) { Write-Host "    - $line" -ForegroundColor Yellow }
        Write-Host ""
    }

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

    if (!$noMfaGroupId) {
        Write-Host "  IMPORTANT:" -ForegroundColor Red
        Write-Host "    - No NoMFA Exclusion Group found - policies apply to ALL users with no break-glass exclusion" -ForegroundColor Yellow
        Write-Host "    - Create the group and re-run this script to add the exclusion" -ForegroundColor Yellow
        Write-Host ""
    }

    Write-Host "  Next Steps:" -ForegroundColor Yellow
    Write-Host "    1. Verify policies in Intune admin center (Apps > App protection policies)" -ForegroundColor Gray
    Write-Host "    2. Run entra/CA-Policies.ps1 if C009 (BYOD Android and iOS App Protection) isn't created yet" -ForegroundColor Gray
    Write-Host "    3. Test on a pilot Android/iOS device enrolled in company portal" -ForegroundColor Gray
    Write-Host ""

    # Machine-readable results for CI runners
    if ($ResultPath) {
        @{
            Success = ($results.Failed.Count -eq 0)
            Created = @($results.Created)
            Skipped = @($results.Skipped)
            AssignmentsAdded = @($results.AssignmentsAdded)
            Warnings = @($results.Warnings)
            Failed  = @($results.Failed)
        } | ConvertTo-Json -Depth 5 | Set-Content -Path $ResultPath -Encoding UTF8
        Write-Host "  Results written to $ResultPath" -ForegroundColor Gray
    }

    if (!$script:NonInteractive) {
        Write-Host ""
        Write-Host "  Press any key to return to menu..." -ForegroundColor Gray
        try { $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown") } catch { Start-Sleep -Seconds 2 }
    }
}

# ============================================================================
# ENTRY POINT
# ============================================================================

try {
    if (!(Initialize-ScriptModules)) {
        Write-Host "Failed to initialize required modules. Exiting." -ForegroundColor Red
        return
    }

    Start-AppProtectionPolicyCreation
}
catch {
    Write-Host "Script execution failed: $($_.Exception.Message)" -ForegroundColor Red
}

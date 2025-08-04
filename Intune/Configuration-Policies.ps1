#Requires -Version 7.0

<#
.SYNOPSIS
    Creates comprehensive Intune configuration policies with full settings
.DESCRIPTION
    Creates 17 production-ready configuration policies using exported settings data
.AUTHOR
    CB
.VERSION
    1.0
#>

# Required Modules
$RequiredModules = @(
    'Microsoft.Graph.Authentication',
    'Microsoft.Graph.DeviceManagement',
    'Microsoft.Graph.Groups',
    'Microsoft.Graph.Identity.DirectoryManagement'
)
# Policy assignment configuration
function Get-PolicyAssignments {
    return @{
        "Default Web Pages" = @("Windows Devices (Autopilot)")
        "Defender Configuration" = @("Windows Devices (Autopilot)")
        "Disable UAC for Quickassist" = @("Windows Devices (Autopilot)")
        "Edge Update Policy" = @("Windows Devices (Autopilot)")
        "EDR Policy" = @("Windows Devices (Autopilot)")
        "Enable Bitlocker" = @("Windows Devices (Autopilot)")
        "Enable Built-in Administrator Account" = @("Windows Devices (Autopilot)")
        "LAPS" = @("Windows Devices (Autopilot)")
        "Office Updates Configuration" = @("Windows Devices (Autopilot)")
        "OneDrive Configuration" = @("Windows Devices (Autopilot)")
        "Outlook Configuration" = @("Windows Devices (Autopilot)")
        "Power Options" = @("Windows Devices (Autopilot)")
        "Prevent Users From Unenrolling Devices" = @("Windows Devices (Autopilot)", "Corporate Owned Devices")
        "Sharepoint File Sync" = @("Windows Devices (Autopilot)")
        "System Services" = @("Windows Devices (Autopilot)")
        "Tamper Protection" = @("Windows Devices (Autopilot)")
        "Web Sign-in Policy" = @("Windows Devices (Autopilot)")
    }
}
# Auto-install and import required modules
function Initialize-Modules {
    Write-Host "🔧 Checking required modules..." -ForegroundColor Yellow
    
    foreach ($Module in $RequiredModules) {
        if (!(Get-Module -ListAvailable -Name $Module)) {
            Write-Host "Installing $Module..." -ForegroundColor Yellow
            Install-Module $Module -Force -Scope CurrentUser -AllowClobber
        }
        if (!(Get-Module -Name $Module)) {
            Write-Host "Importing $Module..." -ForegroundColor Yellow
            Import-Module $Module -Force
        }
    }
    Write-Host "✅ Modules ready!" -ForegroundColor Green
}

# Get tenant information for dynamic substitution
function Get-TenantInfo {
    try {
        $org = Get-MgOrganization | Select-Object -First 1
        $domain = $org.VerifiedDomains | Where-Object { $_.IsDefault -eq $true } | Select-Object -ExpandProperty Name
        $tenantName = ($domain -split '\.')[0]
        
        return @{
            TenantId = $org.Id
            Domain = $domain
            TenantName = $tenantName
            SharePointUrl = "https://$tenantName.sharepoint.com/"
        }
    }
    catch {
        Write-Error "Failed to get tenant info: $($_.Exception.Message)"
        return $null
    }
}

# Get device group ID by name
function Get-DeviceGroupId {
    param([string]$GroupName)
    
    try {
        $group = Get-MgGroup -Filter "displayName eq '$GroupName'" -ErrorAction Stop
        if ($group) {
            return $group.Id
        } else {
            Write-Warning "Device group '$GroupName' not found"
            return $null
        }
    }
    catch {
        Write-Error "Failed to resolve group '$GroupName': $($_.Exception.Message)"
        return $null
    }
}

# Substitute dynamic values in policy settings
function Update-PolicyDynamicValues {
    param(
        [hashtable]$Policy,
        [hashtable]$TenantInfo,
        [string]$LapsAdminName = "BLadmin"
    )
    
    # Convert policy to JSON for easier string replacement
    $policyJson = $Policy | ConvertTo-Json -Depth 20
    
    # Replace SharePoint URLs
    $policyJson = $policyJson -replace "https://contoso\.sharepoint\.com/", $TenantInfo.SharePointUrl
    
    # Replace LAPS admin names
    $policyJson = $policyJson -replace '"BLadmin"', "`"$LapsAdminName`""
    
    # Replace tenant ID placeholders (if any)
    $policyJson = $policyJson -replace 'tenantId=', "tenantId=$($TenantInfo.TenantId)"
    
    # Convert back to hashtable
    return $policyJson | ConvertFrom-Json -AsHashtable
}

# Policy assignment configuration
function Get-PolicyDefinitions {
    try {
        # Try multiple path resolution methods for flexibility
        $jsonContent = $null
        
        # Method 1: Try current script directory
        $scriptPath = Split-Path -Parent $MyInvocation.ScriptName
        $jsonPath = Join-Path $scriptPath "AllPolicies_Complete.json"
        
        if (Test-Path $jsonPath) {
            Write-Host "  📁 Loading policies from: $jsonPath" -ForegroundColor Gray
            $jsonContent = Get-Content $jsonPath -Raw | ConvertFrom-Json -AsHashtable
        }
        else {
            # Method 2: Try relative path from execution location
            $alternativePath = ".\AllPolicies_Complete.json"
            if (Test-Path $alternativePath) {
                Write-Host "  📁 Loading policies from: $alternativePath" -ForegroundColor Gray
                $jsonContent = Get-Content $alternativePath -Raw | ConvertFrom-Json -AsHashtable
            }
            else {
                # Method 3: Try GitHub download as fallback
                Write-Host "  🌐 JSON file not found locally, attempting GitHub download..." -ForegroundColor Yellow
                $url = "https://raw.githubusercontent.com/$Global:GitHubRepo/$Global:GitHubBranch/Intune/AllPolicies_Complete.json"
                $jsonContent = Invoke-RestMethod -Uri $url -ErrorAction Stop | ConvertFrom-Json -AsHashtable
                Write-Host "  ✅ Downloaded policies from GitHub" -ForegroundColor Green
            }
        }
        
        if ($jsonContent -and $jsonContent.Count -gt 0) {
            Write-Host "  ✅ Loaded $($jsonContent.Count) policy definitions" -ForegroundColor Green
            return $jsonContent
        }
        else {
            throw "No policies found in JSON content"
        }
    }
    catch {
        Write-Error "Failed to load policy definitions: $($_.Exception.Message)"
        Write-Host "  💡 Ensure AllPolicies_Complete.json is in the same directory as this script" -ForegroundColor Yellow
        return @()
    }
}

# Create configuration policy with assignments
function New-ConfigurationPolicy {
    param(
        [hashtable]$PolicyDefinition,
        [hashtable]$TenantInfo,
        [string]$LapsAdminName,
        [string[]]$DeviceGroupIds = @()
    )
    
    try {
        # Check if policy already exists
        $existingPolicy = Invoke-MgGraphRequest -Uri "https://graph.microsoft.com/beta/deviceManagement/configurationPolicies" -Method GET | 
            Select-Object -ExpandProperty value | Where-Object { $_.name -eq $PolicyDefinition.name }
        
        if ($existingPolicy) {
            Write-Host "⚠️  Policy '$($PolicyDefinition.name)' already exists" -ForegroundColor Yellow
            return $existingPolicy
        }
        
        # Update dynamic values
        $updatedPolicy = Update-PolicyDynamicValues -Policy $PolicyDefinition -TenantInfo $TenantInfo -LapsAdminName $LapsAdminName
        
        # Create the policy
        $newPolicy = Invoke-MgGraphRequest -Uri "https://graph.microsoft.com/beta/deviceManagement/configurationPolicies" -Method POST -Body ($updatedPolicy | ConvertTo-Json -Depth 20)
        
        Write-Host "✅ Created: $($PolicyDefinition.name)" -ForegroundColor Green
        Write-Host "   Policy ID: $($newPolicy.id)" -ForegroundColor Gray
        Write-Host "   Settings: $($updatedPolicy.settings.Count)" -ForegroundColor Gray
        
        # Assign to device groups
        if ($DeviceGroupIds.Count -gt 0) {
            $assignmentBody = @{
                assignments = @()
            }
            
            foreach ($groupId in $DeviceGroupIds) {
                if ($groupId) {
                    $assignmentBody.assignments += @{
                        target = @{
                            "@odata.type" = "#microsoft.graph.groupAssignmentTarget"
                            groupId = $groupId
                        }
                    }
                }
            }
            
            if ($assignmentBody.assignments.Count -gt 0) {
                Invoke-MgGraphRequest -Uri "https://graph.microsoft.com/beta/deviceManagement/configurationPolicies('$($newPolicy.id)')/assign" -Method POST -Body ($assignmentBody | ConvertTo-Json -Depth 10)
                Write-Host "   Assigned to $($assignmentBody.assignments.Count) device groups" -ForegroundColor Gray
            }
        }
        
        return $newPolicy
    }
    catch {
        Write-Error "❌ Failed to create policy '$($PolicyDefinition.name)': $($_.Exception.Message)"
        return $null
    }
}

# Main execution function
function Start-ConfigurationPolicyCreation {
    Write-Host "`n🚀 Creating Intune Configuration Policies..." -ForegroundColor Cyan
    Write-Host "=" * 60 -ForegroundColor Cyan
    
    # Verify connection
    $context = Get-MgContext
    if (!$context) {
        Write-Error "❌ Not connected to Microsoft Graph. Please connect first."
        return
    }
    
    # Get tenant information
    $tenantInfo = Get-TenantInfo
    if (!$tenantInfo) {
        Write-Error "❌ Failed to get tenant information"
        return
    }
    
    Write-Host "✅ Connected to: $($tenantInfo.Domain)" -ForegroundColor Green
    Write-Host "   SharePoint URL: $($tenantInfo.SharePointUrl)" -ForegroundColor Gray
    
    # Get LAPS admin name from user
    $lapsAdminName = Read-Host "Enter LAPS local admin name (default: BLadmin)"
    if ([string]::IsNullOrWhiteSpace($lapsAdminName)) {
        $lapsAdminName = "BLadmin"
    }
    
    # Get policy definitions
    $policies = Get-PolicyDefinitions
    $assignments = Get-PolicyAssignments
    
    Write-Host "`n📋 Found $($policies.Count) policy definitions" -ForegroundColor Yellow
    
    # Resolve device group IDs
    Write-Host "`n🔍 Resolving device groups..." -ForegroundColor Yellow
    $groupCache = @{}
    
    foreach ($assignment in $assignments.GetEnumerator()) {
        foreach ($groupName in $assignment.Value) {
            if (!$groupCache.ContainsKey($groupName)) {
                $groupId = Get-DeviceGroupId -GroupName $groupName
                $groupCache[$groupName] = $groupId
                if ($groupId) {
                    Write-Host "   ✅ $groupName" -ForegroundColor Green
                } else {
                    Write-Host "   ⚠️  $groupName (not found)" -ForegroundColor Yellow
                }
            }
        }
    }
    
    # Create policies
    Write-Host "`n⚙️  Creating configuration policies..." -ForegroundColor Yellow
    $createdPolicies = @()
    $failedPolicies = @()
    
    foreach ($policy in $policies) {
        Write-Host "`n📋 Creating: $($policy.name)" -ForegroundColor White
        
        # Get device group IDs for this policy
        $deviceGroupIds = @()
        if ($assignments.ContainsKey($policy.name)) {
            foreach ($groupName in $assignments[$policy.name]) {
                $groupId = $groupCache[$groupName]
                if ($groupId) {
                    $deviceGroupIds += $groupId
                }
            }
        }
        
        $result = New-ConfigurationPolicy -PolicyDefinition $policy -TenantInfo $tenantInfo -LapsAdminName $lapsAdminName -DeviceGroupIds $deviceGroupIds
        
        if ($result) {
            $createdPolicies += $result
        } else {
            $failedPolicies += $policy.name
        }
        
        # Small delay to avoid throttling
        Start-Sleep -Milliseconds 500
    }
    
    # Summary
    Write-Host "`n" + "=" * 60 -ForegroundColor Cyan
    Write-Host "📊 SUMMARY" -ForegroundColor Cyan
    Write-Host "=" * 60 -ForegroundColor Cyan
    Write-Host "✅ Successfully created: $($createdPolicies.Count) policies" -ForegroundColor Green
    
    if ($failedPolicies.Count -gt 0) {
        Write-Host "❌ Failed to create: $($failedPolicies.Count) policies" -ForegroundColor Red
        foreach ($failed in $failedPolicies) {
            Write-Host "   - $failed" -ForegroundColor Red
        }
    }
    
    Write-Host "`n💡 Next Steps:" -ForegroundColor Yellow
    Write-Host "   1. Verify policies in Intune admin center" -ForegroundColor Gray
    Write-Host "   2. Check policy assignments to device groups" -ForegroundColor Gray
    Write-Host "   3. Monitor policy deployment status" -ForegroundColor Gray
    Write-Host "   4. Test on pilot devices before full rollout" -ForegroundColor Gray
    
    Write-Host "`n🔧 Key Configurations Applied:" -ForegroundColor Yellow
    Write-Host "   - BitLocker encryption with 30-day LAPS rotation" -ForegroundColor Gray
    Write-Host "   - OneDrive Known Folder Move" -ForegroundColor Gray  
    Write-Host "   - Edge browser policies with SharePoint homepage" -ForegroundColor Gray
    Write-Host "   - Defender and EDR configurations" -ForegroundColor Gray
    Write-Host "   - Power management and system services" -ForegroundColor Gray
    
    return $createdPolicies
}

# Initialize and run
try {
    Initialize-Modules
    $results = Start-ConfigurationPolicyCreation
    
    if ($results) {
        Write-Host "`n🎉 Configuration policy creation completed!" -ForegroundColor Green
        Write-Host "📋 Created $($results.Count) policies with full settings" -ForegroundColor Green
    }
}
catch {
    Write-Error "❌ Script execution failed: $($_.Exception.Message)"
}

# ▼ CB | BITS 365 Automation | v1.0 | "Smarter not Harder"

#Requires -Version 7.0

<#
.SYNOPSIS
    End-to-end test: runs Purview/Retention-Policies.ps1 unattended against
    the dedicated M365 test tenant and verifies the retention policy/rule it
    creates.
.DESCRIPTION
    Connects to both Microsoft Graph and Security & Compliance (IPPS) with
    certificate-based app-only auth — the real script's Connect-SecurityCompliance
    probes for an already-active IPPS session before attempting its own
    (parameterless, interactive-only) Connect-IPPSSession call, so this test
    establishes that session itself first. Then:
      1. Writes a throwaway config file with NamePrefix = "E2E-", so the real
         script creates/verifies/deletes a throwaway prefixed policy and rule
         instead of the tenant's real default policy
      2. Runs Purview/Retention-Policies.ps1 non-interactively — the real
         script, same file the menu calls
      3. Verifies the policy and rule exist via Get-RetentionCompliancePolicy /
         Get-RetentionComplianceRule with the expected settings
      4. Re-runs the script to prove idempotency (second run must skip the
         already-existing policy, not create a duplicate)
      5. Deletes the rule and policy in a finally block that always runs, so
         cleanup happens even on failure
.EXAMPLE
    ./Invoke-RetentionPoliciesE2E.ps1 -TenantId $env:M365_TENANT_ID -TenantDomain $env:M365_TENANT_DOMAIN -AppId $env:M365_APP_ID -CertificateThumbprint $env:CERT_THUMBPRINT
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $TenantId,
    [Parameter(Mandatory)] [string] $TenantDomain,
    [Parameter(Mandatory)] [string] $AppId,
    [Parameter(Mandatory)] [string] $CertificateThumbprint
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot   = $PSScriptRoot | Split-Path | Split-Path
$E2EPrefix  = "E2E-"
$PolicyName = "${E2EPrefix}7 Year Archive"
$RuleName   = "${E2EPrefix}7 Year Archive Rule"

$RPConfigPath = Join-Path ([IO.Path]::GetTempPath()) "retention-e2e-config-$([guid]::NewGuid().ToString('n')).json"
$ResultPath   = Join-Path ([IO.Path]::GetTempPath()) "retention-e2e-result-$([guid]::NewGuid().ToString('n')).json"

@{ NamePrefix = $E2EPrefix } | ConvertTo-Json -Depth 5 | Set-Content -Path $RPConfigPath -Encoding UTF8

$failures = 0

function Write-Result {
    param([bool]$Pass, [string]$Message)
    if ($Pass) { Write-Host "  PASS  $Message" -ForegroundColor Green }
    else       { Write-Host "  FAIL  $Message" -ForegroundColor Red; $script:failures++ }
}

function Wait-ForRetentionRule {
    <#
    .SYNOPSIS
        Polls Get-RetentionComplianceRule with backoff — matches the
        Exchange Online / Security & Compliance replication lag confirmed
        elsewhere in this repo's E2E tests (e.g. Anti-Phishing, Shared-MB).
    #>
    param([string]$Identity, [int]$MaxAttempts = 6, [int]$DelaySeconds = 10)

    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        $rule = Get-RetentionComplianceRule -Identity $Identity -ErrorAction SilentlyContinue
        if ($rule) { return $rule }
        if ($attempt -lt $MaxAttempts) { Start-Sleep -Seconds $DelaySeconds }
    }
    return $null
}

# ============================================================================
# Connect — both Graph (for the script's own prerequisite check) and IPPS
# (Security & Compliance) so Connect-SecurityCompliance's probe finds an
# already-active session instead of attempting its own interactive-only call.
# ============================================================================
Write-Host "`n== Connecting to test tenant (Security & Compliance + Graph, app-only) ==" -ForegroundColor Cyan

# Connect Graph first (known-working) to check the app's Entra directory role
# assignments before attempting IPPS. Per Microsoft's own app-only-auth docs
# (learn.microsoft.com/powershell/exchange/app-only-auth-powershell-v2), the
# roles that grant Exchange Online PowerShell access (Exchange Administrator,
# Exchange Recipient Administrator, Helpdesk Administrator) are NOT the same
# set that grant Security & Compliance PowerShell access (Compliance
# Administrator, Security Administrator, Security Reader, Global Reader,
# Global Administrator). If this app only has an EXO-only role, Connect-EXO
# works but Connect-IPPSSession fails — plausibly explaining the "Object
# reference not set" crash inside NewEXOModule.ProcessRecord() seen on every
# prior attempt (token acquisition always succeeded; only RBAC/session-module
# construction failed).
Connect-MgGraph -ClientId $AppId -TenantId $TenantId `
    -CertificateThumbprint $CertificateThumbprint -NoWelcome -ErrorAction Stop
$ctx = Get-MgContext
if (!$ctx) { throw "Failed to establish Graph context" }
Write-Host "  Connected to Graph tenant $($ctx.TenantId)" -ForegroundColor Green

# Confirmed root cause of a prior recurring "Object reference not set to an
# instance of an object" crash inside Connect-IPPSSession's internal module
# construction: the roles that grant Exchange Online PowerShell access
# (Exchange Administrator, Exchange Recipient Administrator, Helpdesk
# Administrator) are NOT the same set that grant Security & Compliance
# PowerShell access (Compliance Administrator, Security Administrator,
# Security Reader, Global Reader, Global Administrator) — see
# learn.microsoft.com/powershell/exchange/app-only-auth-powershell-v2. If the
# app only has an EXO-only role, the token carries no Compliance RBAC info
# and Connect-IPPSSession's session-module construction null-refs. Check this
# up front so a missing role produces a clear error instead of a cryptic crash.
$sccRoles = 'Compliance Administrator', 'Security Administrator', 'Security Reader', 'Global Reader', 'Global Administrator'
$sp = Get-MgServicePrincipal -Filter "appId eq '$AppId'" -ErrorAction Stop
$assignedRoles = (Get-MgRoleManagementDirectoryRoleAssignment -Filter "principalId eq '$($sp.Id)'" -ExpandProperty "roleDefinition" -ErrorAction Stop).RoleDefinition.DisplayName
if (!(@($assignedRoles) | Where-Object { $_ -in $sccRoles })) {
    throw "The test app's service principal ($($sp.Id)) has no Security & Compliance-capable Entra role (needs one of: $($sccRoles -join ', ')). Assigned roles: $(@($assignedRoles) -join ', '). Connect-IPPSSession will fail with a null-reference crash without one — assign a role in the Entra admin center before re-running."
}

# DEBUG: two prior attempts after the Compliance Administrator role
# assignment still crashed identically in Connect-IPPSSession, despite the
# preflight check above finding the role via Graph. Directory role
# assignment != what's actually inside the token IPPS receives, so acquire
# the same v1 ADAL-style token IPPS uses directly (client-credentials +
# cert JWT assertion, resource https://ps.compliance.protection.outlook.com)
# and inspect its "wids" claim for the Compliance Administrator role
# template ID (17315797-102d-40b4-93e0-432062caca18, per
# learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference)
# to see definitively whether the role is actually present in the token.
function ConvertTo-Base64Url {
    param([byte[]]$Bytes)
    [Convert]::ToBase64String($Bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=')
}
try {
    $cert = Get-Item "Cert:\CurrentUser\My\$CertificateThumbprint"
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
    $now = [DateTimeOffset]::UtcNow
    $header  = @{ alg = 'RS256'; typ = 'JWT'; x5t = (ConvertTo-Base64Url $cert.GetCertHash()) } | ConvertTo-Json -Compress
    $payload = @{
        aud = "https://login.microsoftonline.com/$TenantId/oauth2/token"
        iss = $AppId; sub = $AppId; jti = [guid]::NewGuid().ToString()
        nbf = $now.ToUnixTimeSeconds(); exp = $now.AddMinutes(10).ToUnixTimeSeconds()
    } | ConvertTo-Json -Compress
    $unsigned  = (ConvertTo-Base64Url ([Text.Encoding]::UTF8.GetBytes($header))) + '.' + (ConvertTo-Base64Url ([Text.Encoding]::UTF8.GetBytes($payload)))
    $signature = $rsa.SignData([Text.Encoding]::UTF8.GetBytes($unsigned), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $assertion = "$unsigned." + (ConvertTo-Base64Url $signature)

    $tokenResponse = Invoke-RestMethod -Method Post -Uri "https://login.microsoftonline.com/$TenantId/oauth2/token" -Body @{
        client_id             = $AppId
        client_assertion_type = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
        client_assertion      = $assertion
        grant_type            = 'client_credentials'
        resource              = 'https://ps.compliance.protection.outlook.com'
    } -ErrorAction Stop

    $tokenParts = $tokenResponse.access_token.Split('.')
    $payloadB64 = $tokenParts[1].Replace('-', '+').Replace('_', '/')
    switch ($payloadB64.Length % 4) { 2 { $payloadB64 += '==' } 3 { $payloadB64 += '=' } }
    $claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payloadB64)) | ConvertFrom-Json
    Write-Host "DEBUG IPPS token wids claim: $(@($claims.wids) -join ', ')" -ForegroundColor Magenta
    Write-Host "DEBUG IPPS token roles claim: $(@($claims.roles) -join ', ')" -ForegroundColor Magenta
    Write-Host "DEBUG Compliance Administrator template ID (17315797-102d-40b4-93e0-432062caca18) present in wids: $(@($claims.wids) -contains '17315797-102d-40b4-93e0-432062caca18')" -ForegroundColor Magenta
}
catch {
    Write-Host "DEBUG Could not acquire/decode diagnostic IPPS token: $($_.Exception.Message)" -ForegroundColor Magenta
}

# -DisableWAM is for the interactive WAM/RuntimeBroker conflict between a
# delegated Connect-MgGraph and Connect-IPPSSession in the same session (see
# the project notes) — it doesn't apply to app-only certificate auth, where WAM (an
# interactive Windows Account Manager broker) never enters the picture at
# all. Microsoft's own documented example for unattended cert-based
# Connect-IPPSSession omits it.
Connect-IPPSSession -AppId $AppId -CertificateThumbprint $CertificateThumbprint `
    -Organization $TenantDomain -ErrorAction Stop -ShowBanner:$false
$null = Get-RetentionCompliancePolicy -ResultSize 1 -ErrorAction Stop
Write-Host "  Connected to Security & Compliance Center" -ForegroundColor Green

# Pre-clean any stray leftovers from a previous run's incomplete cleanup.
Write-Host "`n== Pre-cleaning any stray E2E policy/rule ==" -ForegroundColor Cyan
try {
    if (Get-RetentionComplianceRule -Identity $RuleName -ErrorAction SilentlyContinue) {
        Remove-RetentionComplianceRule -Identity $RuleName -Confirm:$false -ErrorAction Stop
        Write-Host "  Removed stray rule $RuleName" -ForegroundColor Gray
    }
}
catch { Write-Host "  (no stray rule to remove, or removal failed: $($_.Exception.Message))" -ForegroundColor Gray }
try {
    if (Get-RetentionCompliancePolicy -Identity $PolicyName -ErrorAction SilentlyContinue) {
        Remove-RetentionCompliancePolicy -Identity $PolicyName -Confirm:$false -ErrorAction Stop
        Write-Host "  Removed stray policy $PolicyName" -ForegroundColor Gray
    }
}
catch { Write-Host "  (no stray policy to remove, or removal failed: $($_.Exception.Message))" -ForegroundColor Gray }

try {
    # ========================================================================
    # Execute the real script, unattended, in this session
    # ========================================================================
    Write-Host "`n== Running Retention-Policies.ps1 (non-interactive) ==" -ForegroundColor Cyan
    & (Join-Path $RepoRoot 'Purview/Retention-Policies.ps1') `
        -NonInteractive -ConfigFile $RPConfigPath -ResultPath $ResultPath

    # ========================================================================
    # Assert on the script's own reported results
    # ========================================================================
    Write-Host "`n== Verifying script results ==" -ForegroundColor Cyan
    if (!(Test-Path $ResultPath)) {
        Write-Result $false "Script produced no results file — it likely aborted early"
    }
    else {
        $result = Get-Content $ResultPath -Raw | ConvertFrom-Json -AsHashtable
        Write-Result ([bool]$result.Success -and (@($result.Created) -contains $PolicyName)) `
            "Script reported success and created $PolicyName"
        foreach ($fail in @($result.Failed)) {
            Write-Host "        failed policy: $($fail.Name) — $($fail.Error)" -ForegroundColor Red
        }
    }

    # ========================================================================
    # Independently verify tenant state
    # ========================================================================
    Write-Host "`n== Verifying created retention policy/rule in tenant ==" -ForegroundColor Cyan
    $policy = Get-RetentionCompliancePolicy -Identity $PolicyName -ErrorAction SilentlyContinue
    Write-Result ([bool]$policy) "$PolicyName exists"
    if ($policy) {
        Write-Result ($policy.Enabled -eq $true) "$PolicyName is enabled"
    }

    $rule = Wait-ForRetentionRule -Identity $RuleName
    Write-Result ([bool]$rule) "$RuleName exists"
    if ($rule) {
        Write-Result ($rule.RetentionDuration -eq 2555) "$RuleName has the expected retention duration (2555 days)"
        Write-Result ($rule.RetentionComplianceAction -eq 'Keep') "$RuleName has the expected retention action (Keep)"
    }

    # ========================================================================
    # Idempotency: a second run must skip the already-existing policy
    # ========================================================================
    Write-Host "`n== Verifying idempotency (second run skips) ==" -ForegroundColor Cyan
    & (Join-Path $RepoRoot 'Purview/Retention-Policies.ps1') `
        -NonInteractive -ConfigFile $RPConfigPath -ResultPath $ResultPath

    $second = Get-Content $ResultPath -Raw | ConvertFrom-Json -AsHashtable
    Write-Result ([bool]$second.Success -and @($second.Created).Count -eq 0 -and (@($second.Skipped) -contains $PolicyName)) `
        "Second run created nothing and skipped the already-existing policy"
}
finally {
    # ========================================================================
    # Cleanup — always runs
    # ========================================================================
    Write-Host "`n== Cleaning up E2E retention policy/rule ==" -ForegroundColor Cyan
    try {
        if (Get-RetentionComplianceRule -Identity $RuleName -ErrorAction SilentlyContinue) {
            Remove-RetentionComplianceRule -Identity $RuleName -Confirm:$false -ErrorAction Stop
            Write-Host "  Deleted rule $RuleName" -ForegroundColor Gray
        }
    }
    catch {
        Write-Host "  WARNING: could not delete rule $($RuleName): $($_.Exception.Message)" -ForegroundColor Yellow
    }
    try {
        if (Get-RetentionCompliancePolicy -Identity $PolicyName -ErrorAction SilentlyContinue) {
            Remove-RetentionCompliancePolicy -Identity $PolicyName -Confirm:$false -ErrorAction Stop
            Write-Host "  Deleted policy $PolicyName" -ForegroundColor Gray
        }
    }
    catch {
        Write-Host "  WARNING: could not delete policy $($PolicyName): $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Host "  Manually delete the '$PolicyName' retention policy in the test tenant" -ForegroundColor Yellow
    }

    Remove-Item $RPConfigPath, $ResultPath -ErrorAction SilentlyContinue
    try { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue } catch {}
    try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch {}
}

# ============================================================================
# Summary
# ============================================================================
Write-Host ""
Write-Host ("=" * 60)
Write-Host "E2E test summary: $failures failure(s)"
Write-Host ("=" * 60)

if ($failures -gt 0) { exit 1 }
exit 0

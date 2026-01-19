<#
.SYNOPSIS
    Deploys Conditional Access Policies for FedRAMP/SCUBA/CIS compliance

.DESCRIPTION
    This script deploys conditional access policies to an Entra ID tenant in GCC Moderate.
    Policies are initially set to report-only mode for testing.

.PARAMETER PolicyPath
    Path to the folder containing policy JSON files

.PARAMETER EnablePolicies
    Switch to enable policies immediately (default: report-only)

.PARAMETER ExcludeBreakGlassGroup
    Object ID of the break-glass account exclusion group

.EXAMPLE
    .\Deploy-CAPolicies.ps1 -PolicyPath ".\Policies" -ExcludeBreakGlassGroup "12345678-1234-1234-1234-123456789012"

.NOTES
    Requires Microsoft.Graph.Identity.SignIns module
    Requires Policy.ReadWrite.ConditionalAccess permission
    GCC Moderate uses commercial cloud: Connect-MgGraph (no -Environment parameter)
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$PolicyPath = "$PSScriptRoot\Policies",

    [Parameter(Mandatory = $false)]
    [switch]$EnablePolicies,

    [Parameter(Mandatory = $false)]
    [string]$ExcludeBreakGlassGroup,

    [Parameter(Mandatory = $false)]
    [string[]]$ExcludeBreakGlassUsers
)

#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Identity.SignIns

# Error handling
$ErrorActionPreference = 'Stop'

# Logging function
function Write-Log {
    param(
        [string]$Message,
        [ValidateSet('INFO', 'WARNING', 'ERROR', 'SUCCESS')]
        [string]$Level = 'INFO'
    )
    
    $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $color = switch ($Level) {
        'INFO' { 'Cyan' }
        'WARNING' { 'Yellow' }
        'ERROR' { 'Red' }
        'SUCCESS' { 'Green' }
    }
    Write-Host "[$timestamp] [$Level] $Message" -ForegroundColor $color
}

# Check if connected to Microsoft Graph
function Test-MgGraphConnection {
    try {
        $context = Get-MgContext
        if ($null -eq $context) {
            return $false
        }
        
        # Check if connected to GCC Moderate (USGov)
        if ($context.Environment -ne 'USGov') {
            Write-Log "Warning: Not connected to GCC Moderate environment. Current: $($context.Environment)" -Level WARNING
        }
        
        return $true
    }
    catch {
        return $false
    }
}

# Main script
try {
    Write-Log 'Starting Conditional Access Policy Deployment' -Level INFO
    Write-Log 'Target: GCC Moderate Environment' -Level INFO
    
    # Verify connection
    if (-not (Test-MgGraphConnection)) {
        Write-Log 'Not connected to Microsoft Graph. Connecting...' -Level WARNING
        Write-Log 'GCC Moderate uses the commercial cloud endpoint' -Level INFO
        Connect-MgGraph -Scopes 'Policy.ReadWrite.ConditionalAccess', 'Policy.Read.All', 'Directory.Read.All'
    }
    
    $context = Get-MgContext
    Write-Log "Connected as: $($context.Account)" -Level SUCCESS
    Write-Log "Environment: $($context.Environment)" -Level INFO
    
    # Verify policy path exists
    if (-not (Test-Path -Path $PolicyPath)) {
        throw "Policy path not found: $PolicyPath"
    }
    
    # Get all policy JSON files
    $policyFiles = Get-ChildItem -Path $PolicyPath -Filter '*.json'
    Write-Log "Found $($policyFiles.Count) policy files" -Level INFO
    
    if ($policyFiles.Count -eq 0) {
        throw "No policy files found in $PolicyPath"
    }
    
    # Get existing policies to avoid duplicates
    $existingPolicies = Get-MgIdentityConditionalAccessPolicy -All
    Write-Log "Found $($existingPolicies.Count) existing policies" -Level INFO
    
    $deployedCount = 0
    $skippedCount = 0
    $errorCount = 0
    
    foreach ($file in $policyFiles) {
        try {
            Write-Log "Processing: $($file.Name)" -Level INFO
            
            # Read and parse JSON
            $policyJson = Get-Content -Path $file.FullName -Raw | ConvertFrom-Json
            
            # Check if policy already exists
            $existingPolicy = $existingPolicies | Where-Object { $_.DisplayName -eq $policyJson.displayName }
            
            if ($existingPolicy) {
                Write-Log "Policy '$($policyJson.displayName)' already exists. Skipping..." -Level WARNING
                $skippedCount++
                continue
            }
            
            # Add break-glass exclusions
            if ($ExcludeBreakGlassGroup) {
                if (-not $policyJson.conditions.users.excludeGroups) {
                    $policyJson.conditions.users.excludeGroups = @()
                }
                $policyJson.conditions.users.excludeGroups += $ExcludeBreakGlassGroup
                Write-Log 'Added break-glass group exclusion' -Level INFO
            }
            
            if ($ExcludeBreakGlassUsers) {
                if (-not $policyJson.conditions.users.excludeUsers) {
                    $policyJson.conditions.users.excludeUsers = @()
                }
                $policyJson.conditions.users.excludeUsers += $ExcludeBreakGlassUsers
                Write-Log 'Added break-glass user exclusions' -Level INFO
            }
            
            # Set policy state
            if ($EnablePolicies) {
                $policyJson.state = 'enabled'
                Write-Log 'Policy will be ENABLED' -Level WARNING
            }
            else {
                $policyJson.state = 'enabledForReportingButNotEnforced'
                Write-Log 'Policy will be in REPORT-ONLY mode' -Level INFO
            }
            
            # Convert back to hashtable for API
            $policyParams = @{
                DisplayName   = $policyJson.displayName
                State         = $policyJson.state
                Conditions    = $policyJson.conditions
                GrantControls = $policyJson.grantControls
            }
            
            if ($policyJson.sessionControls) {
                $policyParams.SessionControls = $policyJson.sessionControls
            }
            
            # Create policy
            $newPolicy = New-MgIdentityConditionalAccessPolicy -BodyParameter $policyParams
            Write-Log "Created: $($newPolicy.DisplayName) (ID: $($newPolicy.Id))" -Level SUCCESS
            $deployedCount++
            
            Start-Sleep -Milliseconds 500  # Rate limiting
        }
        catch {
            Write-Log "Error processing $($file.Name): $($_.Exception.Message)" -Level ERROR
            $errorCount++
        }
    }
    
    # Summary
    Write-Log "`n=== Deployment Summary ===" -Level INFO
    Write-Log "Policies Deployed: $deployedCount" -Level SUCCESS
    Write-Log "Policies Skipped: $skippedCount" -Level WARNING
    Write-Log "Errors: $errorCount" -Level $(if ($errorCount -gt 0) { 'ERROR' } else { 'INFO' })
    
    if ($deployedCount -gt 0 -and -not $EnablePolicies) {
        Write-Log "`nIMPORTANT: Policies are in REPORT-ONLY mode." -Level WARNING
        Write-Log 'Monitor sign-in logs for impact before enabling with -EnablePolicies switch' -Level WARNING
        Write-Log 'Review: https://entra.microsoft.com/#view/Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies' -Level INFO
    }
    
    Write-Log "`nDeployment completed successfully!" -Level SUCCESS
}
catch {
    Write-Log "Fatal error: $($_.Exception.Message)" -Level ERROR
    exit 1
}

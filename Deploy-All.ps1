<#
.SYNOPSIS
    Master deployment script for Entra ID compliance configuration

.DESCRIPTION
    Orchestrates the complete deployment of FedRAMP, SCUBA, and CIS compliant
    configurations for Microsoft Entra ID.
    
    Compatible with: Commercial/Public Cloud, GCC Moderate, GCC High, GCC DoD
    
    Deployment order:
    1. Baseline tenant configuration
    2. Password policies
    3. External collaboration settings
    4. Conditional Access policies
    5. SCUBA controls
    6. Compliance testing

.PARAMETER SkipPrerequisites
    Skip prerequisite checks

.PARAMETER EnablePolicies
    Enable CA policies immediately (default: report-only)

.PARAMETER ExcludeBreakGlassGroup
    Object ID of break-glass account exclusion group

.PARAMETER WhatIf
    Show what would be done without making changes

.EXAMPLE
    .\Deploy-All.ps1 -ExcludeBreakGlassGroup "12345678-1234-1234-1234-123456789012"

.EXAMPLE
    .\Deploy-All.ps1 -WhatIf

.NOTES
    Requires Microsoft.Graph PowerShell modules
    Requires Global Administrator or equivalent permissions
    Defaults to commercial cloud endpoint (also used by GCC Moderate)
    For GCC High/DoD, use: Connect-MgGraph -Environment USGov
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [switch]$SkipPrerequisites,
    
    [Parameter(Mandatory = $false)]
    [switch]$EnablePolicies,
    
    [Parameter(Mandatory = $false)]
    [string]$ExcludeBreakGlassGroup,
    
    [Parameter(Mandatory = $false)]
    [string[]]$ExcludeBreakGlassUsers,
    
    [Parameter(Mandatory = $false)]
    [switch]$WhatIf,
    
    [Parameter(Mandatory = $false)]
    [switch]$SkipComplianceTest
)

$ErrorActionPreference = 'Stop'
$WarningPreference = 'Continue'

# Script configuration
$script:DeploymentLog = @()
$script:DeploymentErrors = @()

function Write-Log {
    param(
        [string]$Message,
        [ValidateSet('INFO', 'WARNING', 'ERROR', 'SUCCESS', 'HEADER')]
        [string]$Level = 'INFO'
    )
    
    $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $color = switch ($Level) {
        'INFO' { 'Cyan' }
        'WARNING' { 'Yellow' }
        'ERROR' { 'Red' }
        'SUCCESS' { 'Green' }
        'HEADER' { 'Magenta' }
    }
    
    $logEntry = "[$timestamp] [$Level] $Message"
    Write-Host $logEntry -ForegroundColor $color
    
    $script:DeploymentLog += $logEntry
}

function Write-Header {
    param([string]$Title)
    
    Write-Host "`n" -NoNewline
    Write-Host '=' * 80 -ForegroundColor Magenta
    Write-Host " $Title" -ForegroundColor Magenta
    Write-Host '=' * 80 -ForegroundColor Magenta
    Write-Host ''
}

function Test-Prerequisites {
    Write-Header 'Checking Prerequisites'
    
    $allGood = $true
    
    # Check PowerShell version
    Write-Log 'Checking PowerShell version...' -Level INFO
    if ($PSVersionTable.PSVersion.Major -lt 7) {
        Write-Log "PowerShell 7+ required. Current: $($PSVersionTable.PSVersion)" -Level ERROR
        $allGood = $false
    }
    else {
        Write-Log "PowerShell version: $($PSVersionTable.PSVersion)" -Level SUCCESS
    }
    
    # Check required modules
    $requiredModules = @(
        'Microsoft.Graph.Authentication',
        'Microsoft.Graph.Identity.SignIns',
        'Microsoft.Graph.Identity.DirectoryManagement',
        'Microsoft.Graph.Users'
    )
    
    Write-Log 'Checking required modules...' -Level INFO
    foreach ($module in $requiredModules) {
        $installedModule = Get-Module -ListAvailable -Name $module
        
        if ($installedModule) {
            Write-Log "✓ $module (v$($installedModule.Version))" -Level SUCCESS
        }
        else {
            Write-Log "✗ $module not installed" -Level ERROR
            Write-Log "Install with: Install-Module $module -Scope CurrentUser" -Level WARNING
            $allGood = $false
        }
    }
    
    # Check Graph connection
    Write-Log 'Checking Microsoft Graph connection...' -Level INFO
    try {
        $context = Get-MgContext
        
        if ($null -eq $context) {
            Write-Log 'Not connected to Microsoft Graph' -Level WARNING
            return $allGood
        }
        
        Write-Log "Connected as: $($context.Account)" -Level SUCCESS
        Write-Log "Environment: $($context.Environment)" -Level INFO
        
        # Inform about environment (not a warning, just informational)
        if ($context.Environment -eq 'Global') {
            Write-Log 'Connected to: Commercial/Public Cloud (also used by GCC Moderate)' -Level INFO
        }
        elseif ($context.Environment -like '*USGov*') {
            Write-Log 'Connected to: US Government Cloud (GCC High/DoD)' -Level INFO
        }
        
        # Check required scopes
        $requiredScopes = @(
            'Policy.ReadWrite.ConditionalAccess',
            'Policy.Read.All',
            'Directory.ReadWrite.All',
            'Organization.ReadWrite.All'
        )
        
        $missingScopes = @()
        foreach ($scope in $requiredScopes) {
            if ($context.Scopes -notcontains $scope) {
                $missingScopes += $scope
            }
        }
        
        if ($missingScopes.Count -gt 0) {
            Write-Log 'Missing required permissions:' -Level WARNING
            foreach ($scope in $missingScopes) {
                Write-Log "  - $scope" -Level WARNING
            }
            $allGood = $false
        }
    }
    catch {
        Write-Log "Error checking Graph connection: $($_.Exception.Message)" -Level ERROR
        $allGood = $false
    }
    
    return $allGood
}

function Invoke-DeploymentStep {
    param(
        [string]$StepName,
        [string]$ScriptPath,
        [hashtable]$Parameters = @{}
    )
    
    Write-Header $StepName
    
    try {
        if (-not (Test-Path -Path $ScriptPath)) {
            throw "Script not found: $ScriptPath"
        }
        
        Write-Log "Executing: $ScriptPath" -Level INFO
        
        # Add WhatIf if specified
        if ($WhatIf -and -not $Parameters.ContainsKey('WhatIf')) {
            $Parameters['WhatIf'] = $true
        }
        
        & $ScriptPath @Parameters
        
        Write-Log "$StepName completed successfully" -Level SUCCESS
        return $true
    }
    catch {
        Write-Log "Error in ${StepName}: $($_.Exception.Message)" -Level ERROR
        $script:DeploymentErrors += [PSCustomObject]@{
            Step  = $StepName
            Error = $_.Exception.Message
            Time  = Get-Date
        }
        return $false
    }
}

function Connect-MgGraphWithScopes {
    Write-Header 'Connecting to Microsoft Graph'
    
    try {
        $scopes = @(
            'Policy.ReadWrite.ConditionalAccess',
            'Policy.Read.All',
            'Policy.ReadWrite.Authorization',
            'Directory.ReadWrite.All',
            'Organization.ReadWrite.All',
            'RoleManagement.ReadWrite.Directory',
            'User.Read.All'
        )
        
        Write-Log 'Connecting to Microsoft Graph...' -Level INFO
        Write-Log 'Required permissions will be requested' -Level INFO
        Write-Log 'For GCC High/DoD: Use Connect-MgGraph -Environment USGov' -Level INFO
        
        Connect-MgGraph -Scopes $scopes
        
        $context = Get-MgContext
        Write-Log "Successfully connected as: $($context.Account)" -Level SUCCESS
        Write-Log "Environment: $($context.Environment)" -Level SUCCESS
        
        return $true
    }
    catch {
        Write-Log "Failed to connect: $($_.Exception.Message)" -Level ERROR
        return $false
    }
}

function Show-DeploymentSummary {
    Write-Header 'Deployment Summary'
    
    $successCount = ($script:DeploymentLog | Where-Object { $_ -like '*SUCCESS*' }).Count
    $errorCount = $script:DeploymentErrors.Count
    $warningCount = ($script:DeploymentLog | Where-Object { $_ -like '*WARNING*' }).Count
    
    Write-Host 'Deployment Statistics:' -ForegroundColor Cyan
    Write-Host "  Successful steps: $successCount" -ForegroundColor Green
    Write-Host "  Warnings: $warningCount" -ForegroundColor Yellow
    Write-Host "  Errors: $errorCount" -ForegroundColor $(if ($errorCount -gt 0) { 'Red' } else { 'Green' })
    
    if ($script:DeploymentErrors.Count -gt 0) {
        Write-Host "`nErrors encountered:" -ForegroundColor Red
        foreach ($deploymentError in $script:DeploymentErrors) {
            Write-Host "  [$($deploymentError.Step)] $($deploymentError.Error)" -ForegroundColor Red
        }
    }
    
    # Export log
    $logPath = Join-Path $PSScriptRoot 'Logs'
    if (-not (Test-Path -Path $logPath)) {
        New-Item -ItemType Directory -Path $logPath -Force | Out-Null
    }
    
    $timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $logFile = Join-Path $logPath "Deployment-$timestamp.log"
    $script:DeploymentLog | Out-File -FilePath $logFile
    
    Write-Log "Deployment log saved to: $logFile" -Level INFO
}

# ===== Main Deployment =====
try {
    $startTime = Get-Date
    
    Write-Host @'
╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║          Entra ID Compliance Configuration Deployment                        ║
║                                                                              ║
║          FedRAMP | SCUBA | CIS Benchmarks                                    ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
'@ -ForegroundColor Cyan
    
    Write-Host ''
    Write-Log "Deployment started at: $startTime" -Level INFO
    
    if ($WhatIf) {
        Write-Log 'Running in WhatIf mode - NO CHANGES will be made' -Level WARNING
    }
    
    # Step 0: Prerequisites
    if (-not $SkipPrerequisites) {
        $prereqsPassed = Test-Prerequisites
        
        if (-not $prereqsPassed) {
            Write-Log 'Prerequisites not met. Please address the issues above.' -Level ERROR
            Write-Log 'Use -SkipPrerequisites to bypass checks (not recommended)' -Level WARNING
            exit 1
        }
    }
    else {
        Write-Log 'Skipping prerequisite checks (not recommended)' -Level WARNING
    }
    
    # Check/establish connection
    $context = Get-MgContext
    if ($null -eq $context) {
        $connected = Connect-MgGraphWithScopes
        if (-not $connected) {
            Write-Log 'Failed to connect to Microsoft Graph. Exiting.' -Level ERROR
            exit 1
        }
    }
    
    # Display break-glass configuration
    if ($ExcludeBreakGlassGroup -or $ExcludeBreakGlassUsers) {
        Write-Log "`nBreak-Glass Configuration:" -Level INFO
        
        # Validate that the provided resources exist
        if ($ExcludeBreakGlassGroup) {
            Write-Log '  Validating break-glass group...' -Level INFO
            try {
                $group = Get-MgGroup -GroupId $ExcludeBreakGlassGroup -ErrorAction Stop
                Write-Log "  ✓ Group: $($group.DisplayName) ($ExcludeBreakGlassGroup)" -Level SUCCESS
            }
            catch {
                Write-Log "  ✗ Group not found: $ExcludeBreakGlassGroup" -Level ERROR
                Write-Log '  Create the group first or provide a valid Object ID' -Level ERROR
                exit 1
            }
        }
        
        if ($ExcludeBreakGlassUsers) {
            Write-Log '  Validating break-glass users...' -Level INFO
            foreach ($userId in $ExcludeBreakGlassUsers) {
                try {
                    $user = Get-MgUser -UserId $userId -ErrorAction Stop
                    Write-Log "  ✓ User: $($user.UserPrincipalName) ($userId)" -Level SUCCESS
                }
                catch {
                    Write-Log "  ✗ User not found: $userId" -Level ERROR
                    Write-Log '  Create the user first or provide a valid Object ID' -Level ERROR
                    exit 1
                }
            }
        }
    }
    else {
        Write-Log "`n" -Level ERROR
        Write-Host '═' * 80 -ForegroundColor Red
        Write-Log 'CRITICAL: No break-glass accounts configured!' -Level ERROR
        Write-Host '═' * 80 -ForegroundColor Red
        Write-Host ''
        Write-Host 'Deploying Conditional Access policies without break-glass account exclusions' -ForegroundColor Yellow
        Write-Host 'can LOCK YOU OUT of your tenant if policies are misconfigured or enabled.' -ForegroundColor Yellow
        Write-Host ''
        Write-Host 'Break-glass accounts are EXISTING accounts/groups that will be excluded from CA policies.' -ForegroundColor Cyan
        Write-Host ''
        Write-Host 'Setup instructions:' -ForegroundColor Cyan
        Write-Host '  1. Create 2+ dedicated break-glass user accounts in Entra ID:' -ForegroundColor White
        Write-Host '     • Use strong, unique passwords stored offline' -ForegroundColor Gray
        Write-Host '     • Assign Global Administrator role' -ForegroundColor Gray
        Write-Host '     • Example: bg-admin01@yourtenant.onmicrosoft.com' -ForegroundColor Gray
        Write-Host ''
        Write-Host '  2. (Recommended) Create an Azure AD group for these accounts:' -ForegroundColor White
        Write-Host "     New-MgGroup -DisplayName 'Break-Glass Accounts' -MailEnabled:`$false -SecurityEnabled:`$true" -ForegroundColor Gray
        Write-Host ''
        Write-Host '  3. Get the Object ID of the group or users:' -ForegroundColor White
        Write-Host "     Get-MgGroup -Filter `"displayName eq 'Break-Glass Accounts'`" | Select-Object Id" -ForegroundColor Gray
        Write-Host "     Get-MgUser -Filter `"startsWith(userPrincipalName,'bg-')`" | Select-Object Id,UserPrincipalName" -ForegroundColor Gray
        Write-Host ''
        Write-Host '  4. Rerun this script with:' -ForegroundColor White
        Write-Host "     -ExcludeBreakGlassGroup '<GroupObjectId>'" -ForegroundColor Gray
        Write-Host '     OR' -ForegroundColor Gray
        Write-Host "     -ExcludeBreakGlassUsers @('<User1ObjectId>','<User2ObjectId>')" -ForegroundColor Gray
        Write-Host ''
        Write-Host 'Reference: https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access' -ForegroundColor Cyan
        Write-Host ''
        
        if (-not $WhatIf) {
            $confirmation = Read-Host "Type 'I UNDERSTAND THE RISKS' to continue without break-glass accounts"
            if ($confirmation -ne 'I UNDERSTAND THE RISKS') {
                Write-Log 'Deployment cancelled. Configure break-glass accounts and try again.' -Level ERROR
                exit 1
            }
            Write-Log 'Proceeding without break-glass accounts (NOT RECOMMENDED)' -Level WARNING
        }
        else {
            Write-Log 'WhatIf mode: Skipping break-glass confirmation' -Level INFO
        }
    }
    
    Write-Log "`nStarting configuration deployment..." -Level INFO
    Start-Sleep -Seconds 2
    
    # Step 1: Baseline Configuration
    Invoke-DeploymentStep `
        -StepName 'Step 1: Baseline Security Configuration' `
        -ScriptPath "$PSScriptRoot\TenantConfiguration\Set-BaselineConfig.ps1" `
        -Parameters @{}
    
    # Step 2: Password Policies
    Invoke-DeploymentStep `
        -StepName 'Step 2: Password Policies (FedRAMP 180 days)' `
        -ScriptPath "$PSScriptRoot\TenantConfiguration\Set-PasswordPolicies.ps1" `
        -Parameters @{ PasswordValidityPeriodDays = 180 }
    
    # Step 3: External Collaboration
    Invoke-DeploymentStep `
        -StepName 'Step 3: External Collaboration Settings' `
        -ScriptPath "$PSScriptRoot\TenantConfiguration\Set-ExternalCollaboration.ps1" `
        -Parameters @{ GuestAccessLevel = 'MostRestrictive' }
    
    # Step 4: Conditional Access Policies
    $caParams = @{}
    if ($EnablePolicies) {
        $caParams['EnablePolicies'] = $true
    }
    if ($ExcludeBreakGlassGroup) {
        $caParams['ExcludeBreakGlassGroup'] = $ExcludeBreakGlassGroup
    }
    if ($ExcludeBreakGlassUsers) {
        $caParams['ExcludeBreakGlassUsers'] = $ExcludeBreakGlassUsers
    }
    
    Invoke-DeploymentStep `
        -StepName 'Step 4: Conditional Access Policies' `
        -ScriptPath "$PSScriptRoot\ConditionalAccess\Deploy-CAPolicies.ps1" `
        -Parameters $caParams
    
    # Step 5: SCUBA Controls
    Invoke-DeploymentStep `
        -StepName 'Step 5: SCUBA Baseline Controls' `
        -ScriptPath "$PSScriptRoot\SCUBA\Set-SCUBAControls.ps1" `
        -Parameters @{}
    
    # Step 6: Compliance Testing (if not WhatIf)
    if (-not $WhatIf -and -not $SkipComplianceTest) {
        Start-Sleep -Seconds 3
        
        Invoke-DeploymentStep `
            -StepName 'Step 6: Compliance Testing' `
            -ScriptPath "$PSScriptRoot\Audit\Test-Compliance.ps1" `
            -Parameters @{ Framework = 'All'; OutputFormat = 'JSON' }
    }
    else {
        Write-Log 'Skipping compliance testing (WhatIf mode or explicitly skipped)' -Level INFO
    }
    
    # Summary
    $endTime = Get-Date
    $duration = $endTime - $startTime
    
    Show-DeploymentSummary
    
    Write-Header 'Next Steps'
    
    Write-Host '1. Review Conditional Access Policies:' -ForegroundColor Cyan
    Write-Host '   https://entra.microsoft.com/#view/Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade' -ForegroundColor White
    
    if (-not $EnablePolicies) {
        Write-Host "`n2. Monitor Report-Only Mode:" -ForegroundColor Cyan
        Write-Host '   - Review sign-in logs for CA policy impact' -ForegroundColor White
        Write-Host '   - Test with pilot users' -ForegroundColor White
        Write-Host '   - Enable policies when ready: .\Deploy-All.ps1 -EnablePolicies' -ForegroundColor White
    }
    
    Write-Host "`n3. Complete Manual Configurations:" -ForegroundColor Cyan
    Write-Host '   - Configure Password Protection in Azure Portal' -ForegroundColor White
    Write-Host '   - Set up Privileged Identity Management (PIM)' -ForegroundColor White
    Write-Host '   - Enable Self-Service Password Reset (SSPR)' -ForegroundColor White
    Write-Host '   - Configure diagnostic settings and log retention' -ForegroundColor White
    
    Write-Host "`n4. Run SCUBA Assessment:" -ForegroundColor Cyan
    Write-Host '   Install-Module ScubaGear' -ForegroundColor White
    Write-Host '   .\SCUBA\Set-SCUBAControls.ps1 -RunScubaGear' -ForegroundColor White
    
    Write-Host "`n5. Generate Compliance Report:" -ForegroundColor Cyan
    Write-Host '   .\Audit\Export-ComplianceReport.ps1 -IncludeSignInLogs -IncludeRiskDetections' -ForegroundColor White
    
    Write-Host "`n6. Ongoing Monitoring:" -ForegroundColor Cyan
    Write-Host '   - Weekly: Review Identity Protection dashboard' -ForegroundColor White
    Write-Host '   - Monthly: Run compliance tests and review guest access' -ForegroundColor White
    Write-Host '   - Quarterly: Full compliance review and policy updates' -ForegroundColor White
    
    Write-Host "`n" -NoNewline
    Write-Host '═' * 80 -ForegroundColor Green
    Write-Host " Deployment completed in $($duration.TotalMinutes.ToString('F2')) minutes" -ForegroundColor Green
    Write-Host '═' * 80 -ForegroundColor Green
    Write-Host ''
    
    if ($script:DeploymentErrors.Count -gt 0) {
        Write-Log 'Deployment completed with errors. Review the log for details.' -Level WARNING
        exit 1
    }
    else {
        Write-Log 'Deployment completed successfully!' -Level SUCCESS
        exit 0
    }
}
catch {
    Write-Log "Fatal deployment error: $($_.Exception.Message)" -Level ERROR
    Write-Log "Stack trace: $($_.ScriptStackTrace)" -Level ERROR
    
    Show-DeploymentSummary
    
    exit 1
}

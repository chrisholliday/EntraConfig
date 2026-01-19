<#
.SYNOPSIS
    Exports comprehensive compliance report for Entra ID tenant

.DESCRIPTION
    Generates detailed compliance reports including:
    - Conditional Access policies status
    - User and admin accounts
    - Guest users and external access
    - Sign-in logs analysis
    - Risk detections
    - Compliance scoring

.PARAMETER OutputPath
    Path to save the report

.PARAMETER IncludeSignInLogs
    Include sign-in log analysis (last 30 days)

.PARAMETER IncludeRiskDetections
    Include Identity Protection risk detections

.EXAMPLE
    .\Export-ComplianceReport.ps1 -OutputPath ".\Reports" -IncludeSignInLogs

.NOTES
    Requires Microsoft.Graph modules
    GCC Moderate uses commercial cloud: Connect-MgGraph
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutputPath = "$PSScriptRoot\..\Reports",
    
    [Parameter(Mandatory = $false)]
    [switch]$IncludeSignInLogs,
    
    [Parameter(Mandatory = $false)]
    [switch]$IncludeRiskDetections,
    
    [Parameter(Mandatory = $false)]
    [int]$SignInLogDays = 30
)

#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Reports, Microsoft.Graph.Users

$ErrorActionPreference = 'Stop'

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

function Test-MgGraphConnection {
    try {
        $context = Get-MgContext
        return ($null -ne $context)
    }
    catch {
        return $false
    }
}

function Get-TenantInfo {
    Write-Log "Gathering tenant information..." -Level INFO
    
    try {
        $org = Get-MgOrganization
        
        return [PSCustomObject]@{
            TenantId           = $org.Id
            DisplayName        = $org.DisplayName
            TenantType         = $org.TenantType
            VerifiedDomains    = ($org.VerifiedDomains | Where-Object { $_.IsDefault }).Name
            CreatedDateTime    = $org.CreatedDateTime
            SecurityComplianceNotificationEmails = $org.SecurityComplianceNotificationMails -join '; '
        }
    }
    catch {
        Write-Log "Error gathering tenant info: $($_.Exception.Message)" -Level ERROR
        return $null
    }
}

function Get-ConditionalAccessReport {
    Write-Log "Analyzing Conditional Access policies..." -Level INFO
    
    try {
        $policies = Get-MgIdentityConditionalAccessPolicy -All
        
        $report = foreach ($policy in $policies) {
            [PSCustomObject]@{
                DisplayName     = $policy.DisplayName
                State           = $policy.State
                CreatedDateTime = $policy.CreatedDateTime
                ModifiedDateTime = $policy.ModifiedDateTime
                IncludeUsers    = ($policy.Conditions.Users.IncludeUsers -join '; ')
                IncludeApps     = ($policy.Conditions.Applications.IncludeApplications -join '; ')
                GrantControls   = ($policy.GrantControls.BuiltInControls -join '; ')
                ClientAppTypes  = ($policy.Conditions.ClientAppTypes -join '; ')
            }
        }
        
        return $report
    }
    catch {
        Write-Log "Error gathering CA policies: $($_.Exception.Message)" -Level ERROR
        return $null
    }
}

function Get-UserReport {
    Write-Log "Analyzing user accounts..." -Level INFO
    
    try {
        $users = Get-MgUser -All -Property Id, DisplayName, UserPrincipalName, AccountEnabled, CreatedDateTime, UserType, SignInActivity
        
        $report = foreach ($user in $users) {
            [PSCustomObject]@{
                DisplayName          = $user.DisplayName
                UserPrincipalName    = $user.UserPrincipalName
                AccountEnabled       = $user.AccountEnabled
                UserType             = $user.UserType
                CreatedDateTime      = $user.CreatedDateTime
                LastSignInDateTime   = $user.SignInActivity.LastSignInDateTime
                LastNonInteractiveSignInDateTime = $user.SignInActivity.LastNonInteractiveSignInDateTime
            }
        }
        
        return $report
    }
    catch {
        Write-Log "Error gathering user info: $($_.Exception.Message)" -Level ERROR
        return $null
    }
}

function Get-AdminRolesReport {
    Write-Log "Analyzing privileged role assignments..." -Level INFO
    
    try {
        $adminRoles = @(
            'Global Administrator',
            'Privileged Role Administrator',
            'Security Administrator',
            'Compliance Administrator',
            'User Administrator',
            'Exchange Administrator',
            'SharePoint Administrator',
            'Application Administrator'
        )
        
        $report = foreach ($roleName in $adminRoles) {
            $role = Get-MgDirectoryRole -Filter "displayName eq '$roleName'"
            
            if ($role) {
                $members = Get-MgDirectoryRoleMember -DirectoryRoleId $role.Id
                
                foreach ($member in $members) {
                    $user = Get-MgUser -UserId $member.Id -ErrorAction SilentlyContinue
                    
                    if ($user) {
                        [PSCustomObject]@{
                            RoleName          = $roleName
                            DisplayName       = $user.DisplayName
                            UserPrincipalName = $user.UserPrincipalName
                            UserType          = $user.UserType
                            AccountEnabled    = $user.AccountEnabled
                        }
                    }
                }
            }
        }
        
        return $report
    }
    catch {
        Write-Log "Error gathering admin roles: $($_.Exception.Message)" -Level ERROR
        return $null
    }
}

function Get-GuestUserReport {
    Write-Log "Analyzing guest users..." -Level INFO
    
    try {
        $guests = Get-MgUser -All -Filter "userType eq 'Guest'" -Property Id, DisplayName, UserPrincipalName, CreatedDateTime, SignInActivity, AccountEnabled
        
        $report = foreach ($guest in $guests) {
            [PSCustomObject]@{
                DisplayName        = $guest.DisplayName
                UserPrincipalName  = $guest.UserPrincipalName
                CreatedDateTime    = $guest.CreatedDateTime
                LastSignIn         = $guest.SignInActivity.LastSignInDateTime
                AccountEnabled     = $guest.AccountEnabled
                DaysSinceCreated   = ((Get-Date) - $guest.CreatedDateTime).Days
            }
        }
        
        return $report
    }
    catch {
        Write-Log "Error gathering guest users: $($_.Exception.Message)" -Level ERROR
        return $null
    }
}

function Get-SignInLogReport {
    param([int]$Days)
    
    Write-Log "Analyzing sign-in logs (last $Days days)..." -Level INFO
    
    try {
        $startDate = (Get-Date).AddDays(-$Days)
        
        # Get failed sign-ins
        $failedSignIns = Get-MgAuditLogSignIn -Filter "createdDateTime ge $($startDate.ToString('yyyy-MM-dd')) and status/errorCode ne 0" -Top 1000
        
        $report = [PSCustomObject]@{
            TotalFailedSignIns = ($failedSignIns | Measure-Object).Count
            FailedByUser       = $failedSignIns | Group-Object UserPrincipalName | Select-Object -First 10 Name, Count
            FailedByApp        = $failedSignIns | Group-Object AppDisplayName | Select-Object -First 10 Name, Count
            FailedByLocation   = $failedSignIns | Group-Object Location | Select-Object -First 10 Name, Count
        }
        
        return $report
    }
    catch {
        Write-Log "Error gathering sign-in logs: $($_.Exception.Message)" -Level ERROR
        return $null
    }
}

function Get-RiskDetectionReport {
    Write-Log "Analyzing risk detections..." -Level INFO
    
    try {
        $riskDetections = Get-MgRiskDetection -Top 1000
        
        $report = [PSCustomObject]@{
            TotalDetections       = ($riskDetections | Measure-Object).Count
            HighRiskDetections    = ($riskDetections | Where-Object { $_.RiskLevel -eq 'high' } | Measure-Object).Count
            MediumRiskDetections  = ($riskDetections | Where-Object { $_.RiskLevel -eq 'medium' } | Measure-Object).Count
            LowRiskDetections     = ($riskDetections | Where-Object { $_.RiskLevel -eq 'low' } | Measure-Object).Count
            RiskByType            = $riskDetections | Group-Object RiskEventType | Select-Object Name, Count
        }
        
        return $report
    }
    catch {
        Write-Log "Error gathering risk detections: $($_.Exception.Message)" -Level ERROR
        return $null
    }
}

function Export-ReportToExcel {
    param(
        [hashtable]$Data,
        [string]$Path
    )
    
    try {
        # Check if ImportExcel module is available
        $importExcelModule = Get-Module -ListAvailable -Name ImportExcel
        
        if ($importExcelModule) {
            Import-Module ImportExcel
            
            foreach ($key in $Data.Keys) {
                if ($Data[$key]) {
                    $Data[$key] | Export-Excel -Path $Path -WorksheetName $key -AutoSize -TableName $key
                }
            }
            
            Write-Log "Excel report exported to: $Path" -Level SUCCESS
        }
        else {
            Write-Log "ImportExcel module not installed. Exporting to CSV instead." -Level WARNING
            
            foreach ($key in $Data.Keys) {
                if ($Data[$key]) {
                    $csvPath = $Path -replace '\.xlsx$', "-$key.csv"
                    $Data[$key] | Export-Csv -Path $csvPath -NoTypeInformation
                    Write-Log "CSV exported: $csvPath" -Level INFO
                }
            }
        }
    }
    catch {
        Write-Log "Error exporting report: $($_.Exception.Message)" -Level ERROR
    }
}

# ===== Main Script =====
try {
    Write-Log "=== Compliance Report Generation ===" -Level INFO
    
    # Create output directory
    if (-not (Test-Path -Path $OutputPath)) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    }
    
    # Verify connection
    if (-not (Test-MgGraphConnection)) {
        Write-Log "Connecting to Microsoft Graph..." -Level INFO
        
        $scopes = @(
            "Policy.Read.All",
            "Directory.Read.All",
            "RoleManagement.Read.Directory",
            "User.Read.All",
            "AuditLog.Read.All",
            "IdentityRiskEvent.Read.All"
        )
        
        Connect-MgGraph -Scopes $scopes
    }
    
    $context = Get-MgContext
    Write-Log "Connected as: $($context.Account)" -Level SUCCESS
    
    # Collect data
    $reportData = @{}
    
    $reportData['TenantInfo'] = Get-TenantInfo
    $reportData['ConditionalAccess'] = Get-ConditionalAccessReport
    $reportData['Users'] = Get-UserReport
    $reportData['AdminRoles'] = Get-AdminRolesReport
    $reportData['GuestUsers'] = Get-GuestUserReport
    
    if ($IncludeSignInLogs) {
        $reportData['SignInLogs'] = Get-SignInLogReport -Days $SignInLogDays
    }
    
    if ($IncludeRiskDetections) {
        $reportData['RiskDetections'] = Get-RiskDetectionReport
    }
    
    # Export report
    $timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $reportPath = Join-Path $OutputPath "EntraID-ComplianceReport-$timestamp.xlsx"
    
    Export-ReportToExcel -Data $reportData -Path $reportPath
    
    # Generate summary
    Write-Log "`n=== Report Summary ===" -Level INFO
    Write-Log "Tenant: $($reportData['TenantInfo'].DisplayName)" -Level INFO
    
    if ($reportData['Users']) {
        $totalUsers = ($reportData['Users'] | Measure-Object).Count
        $enabledUsers = ($reportData['Users'] | Where-Object { $_.AccountEnabled }).Count
        Write-Log "Users: $totalUsers total, $enabledUsers enabled" -Level INFO
    }
    
    if ($reportData['GuestUsers']) {
        $totalGuests = ($reportData['GuestUsers'] | Measure-Object).Count
        Write-Log "Guest Users: $totalGuests" -Level INFO
    }
    
    if ($reportData['ConditionalAccess']) {
        $totalPolicies = ($reportData['ConditionalAccess'] | Measure-Object).Count
        $enabledPolicies = ($reportData['ConditionalAccess'] | Where-Object { $_.State -eq 'enabled' }).Count
        Write-Log "CA Policies: $totalPolicies total, $enabledPolicies enabled" -Level INFO
    }
    
    if ($reportData['AdminRoles']) {
        $adminCount = ($reportData['AdminRoles'] | Measure-Object).Count
        Write-Log "Privileged Role Assignments: $adminCount" -Level INFO
    }
    
    Write-Log "`nReport generation completed successfully!" -Level SUCCESS
    Write-Log "Report location: $reportPath" -Level INFO
    
    Write-Log "`nTo install ImportExcel module for better Excel exports:" -Level INFO
    Write-Log "Install-Module -Name ImportExcel -Scope CurrentUser" -Level INFO
}
catch {
    Write-Log "Fatal error: $($_.Exception.Message)" -Level ERROR
    exit 1
}

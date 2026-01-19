<#
.SYNOPSIS
    Tests compliance with FedRAMP, SCUBA, and CIS benchmarks

.DESCRIPTION
    Performs compliance checks against security frameworks:
    - FedRAMP baseline controls
    - SCUBA (CISA) baseline
    - CIS Microsoft 365 Benchmarks

.PARAMETER Framework
    Which framework to test against

.PARAMETER OutputFormat
    Output format for results (Console, JSON, CSV)

.EXAMPLE
    .\Test-Compliance.ps1 -Framework SCUBA -OutputFormat JSON

.NOTES
    Requires Microsoft.Graph modules
    GCC Moderate uses commercial cloud: Connect-MgGraph
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet('All', 'FedRAMP', 'SCUBA', 'CIS')]
    [string]$Framework = 'All',
    
    [Parameter(Mandatory = $false)]
    [ValidateSet('Console', 'JSON', 'CSV', 'HTML')]
    [string]$OutputFormat = 'Console',
    
    [Parameter(Mandatory = $false)]
    [string]$OutputPath = "$PSScriptRoot\..\Reports"
)

#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Identity.DirectoryManagement

$ErrorActionPreference = 'Stop'

# Test results collection
$script:TestResults = @()

function Write-Log {
    param(
        [string]$Message,
        [ValidateSet('INFO', 'WARNING', 'ERROR', 'SUCCESS', 'FAIL')]
        [string]$Level = 'INFO'
    )
    
    $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $color = switch ($Level) {
        'INFO' { 'Cyan' }
        'WARNING' { 'Yellow' }
        'ERROR' { 'Red' }
        'SUCCESS' { 'Green' }
        'FAIL' { 'Red' }
    }
    Write-Host "[$timestamp] [$Level] $Message" -ForegroundColor $color
}

function Add-TestResult {
    param(
        [string]$Framework,
        [string]$ControlId,
        [string]$ControlName,
        [ValidateSet('Pass', 'Fail', 'Manual', 'NotApplicable')]
        [string]$Status,
        [string]$Details,
        [string]$Remediation = ''
    )
    
    $script:TestResults += [PSCustomObject]@{
        Timestamp    = Get-Date
        Framework    = $Framework
        ControlId    = $ControlId
        ControlName  = $ControlName
        Status       = $Status
        Details      = $Details
        Remediation  = $Remediation
    }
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

function Test-ConditionalAccessPolicies {
    Write-Log "Testing Conditional Access Policies..." -Level INFO
    
    try {
        $caPolicies = Get-MgIdentityConditionalAccessPolicy -All
        
        # Test for required policies
        $requiredPolicies = @(
            @{ Name = 'CA001-Require-MFA-AllUsers'; Control = 'MFA for all users' },
            @{ Name = 'CA002-Block-Legacy-Auth'; Control = 'Block legacy authentication' },
            @{ Name = 'CA003-Require-Compliant-Device'; Control = 'Device compliance' },
            @{ Name = 'CA004-Require-MFA-Admins'; Control = 'MFA for administrators' }
        )
        
        foreach ($policy in $requiredPolicies) {
            $found = $caPolicies | Where-Object { $_.DisplayName -like "*$($policy.Name)*" }
            
            if ($found) {
                if ($found.State -eq 'enabled') {
                    Add-TestResult -Framework 'FedRAMP' -ControlId 'AC-2' `
                        -ControlName $policy.Control `
                        -Status 'Pass' `
                        -Details "Policy '$($policy.Name)' is enabled"
                }
                else {
                    Add-TestResult -Framework 'FedRAMP' -ControlId 'AC-2' `
                        -ControlName $policy.Control `
                        -Status 'Fail' `
                        -Details "Policy '$($policy.Name)' exists but is not enabled" `
                        -Remediation "Enable the policy or remove report-only mode"
                }
            }
            else {
                Add-TestResult -Framework 'FedRAMP' -ControlId 'AC-2' `
                    -ControlName $policy.Control `
                    -Status 'Fail' `
                    -Details "Policy '$($policy.Name)' not found" `
                    -Remediation "Deploy the required conditional access policy"
            }
        }
    }
    catch {
        Write-Log "Error testing CA policies: $($_.Exception.Message)" -Level ERROR
    }
}

function Test-LegacyAuthentication {
    Write-Log "Testing Legacy Authentication..." -Level INFO
    
    try {
        $caPolicies = Get-MgIdentityConditionalAccessPolicy -All
        $legacyAuthPolicy = $caPolicies | Where-Object { 
            $_.DisplayName -like '*Legacy*' -or 
            $_.Conditions.ClientAppTypes -contains 'exchangeActiveSync' -or
            $_.Conditions.ClientAppTypes -contains 'other'
        }
        
        if ($legacyAuthPolicy -and $legacyAuthPolicy.GrantControls.BuiltInControls -contains 'block') {
            Add-TestResult -Framework 'SCUBA' -ControlId 'MS.AAD.1.1v1' `
                -ControlName 'Legacy Authentication' `
                -Status 'Pass' `
                -Details 'Legacy authentication is blocked via Conditional Access'
        }
        else {
            Add-TestResult -Framework 'SCUBA' -ControlId 'MS.AAD.1.1v1' `
                -ControlName 'Legacy Authentication' `
                -Status 'Fail' `
                -Details 'Legacy authentication blocking not configured' `
                -Remediation 'Deploy CA002-Block-Legacy-Auth policy'
        }
    }
    catch {
        Write-Log "Error testing legacy auth: $($_.Exception.Message)" -Level ERROR
    }
}

function Test-MFAEnforcement {
    Write-Log "Testing MFA Enforcement..." -Level INFO
    
    try {
        $caPolicies = Get-MgIdentityConditionalAccessPolicy -All
        $mfaPolicy = $caPolicies | Where-Object { 
            $_.GrantControls.BuiltInControls -contains 'mfa' -and
            $_.Conditions.Users.IncludeUsers -contains 'All'
        }
        
        if ($mfaPolicy -and $mfaPolicy.State -eq 'enabled') {
            Add-TestResult -Framework 'FedRAMP' -ControlId 'IA-2(1)' `
                -ControlName 'Multi-Factor Authentication' `
                -Status 'Pass' `
                -Details 'MFA is enforced for all users'
        }
        else {
            Add-TestResult -Framework 'FedRAMP' -ControlId 'IA-2(1)' `
                -ControlName 'Multi-Factor Authentication' `
                -Status 'Fail' `
                -Details 'MFA not enforced for all users' `
                -Remediation 'Enable CA001-Require-MFA-AllUsers policy'
        }
    }
    catch {
        Write-Log "Error testing MFA: $($_.Exception.Message)" -Level ERROR
    }
}

function Test-SecurityDefaults {
    Write-Log "Testing Security Defaults..." -Level INFO
    
    try {
        $securityDefaults = Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy
        
        if ($securityDefaults.IsEnabled -eq $false) {
            Add-TestResult -Framework 'SCUBA' -ControlId 'MS.AAD.3.1v1' `
                -ControlName 'Security Defaults' `
                -Status 'Pass' `
                -Details 'Security defaults disabled (replaced by CA policies)'
        }
        else {
            Add-TestResult -Framework 'SCUBA' -ControlId 'MS.AAD.3.1v1' `
                -ControlName 'Security Defaults' `
                -Status 'Fail' `
                -Details 'Security defaults should be disabled when using CA' `
                -Remediation 'Run Set-BaselineConfig.ps1 to disable security defaults'
        }
    }
    catch {
        Write-Log "Error testing security defaults: $($_.Exception.Message)" -Level ERROR
    }
}

function Test-GuestAccess {
    Write-Log "Testing Guest Access Restrictions..." -Level INFO
    
    try {
        $authPolicy = Get-MgPolicyAuthorizationPolicy
        
        $guestAccessOk = $true
        $issues = @()
        
        if ($authPolicy.AllowInvitesFrom -ne 'adminsAndGuestInviters' -and 
            $authPolicy.AllowInvitesFrom -ne 'adminsGuestInvitersAndAllMembers') {
            $guestAccessOk = $false
            $issues += 'Guest invitations not restricted to admins'
        }
        
        if ($authPolicy.AllowEmailVerifiedUsersToJoinOrganization -eq $true) {
            $guestAccessOk = $false
            $issues += 'Self-service signup is enabled'
        }
        
        if ($guestAccessOk) {
            Add-TestResult -Framework 'FedRAMP' -ControlId 'AC-20' `
                -ControlName 'External Collaboration' `
                -Status 'Pass' `
                -Details 'Guest access properly restricted'
        }
        else {
            Add-TestResult -Framework 'FedRAMP' -ControlId 'AC-20' `
                -ControlName 'External Collaboration' `
                -Status 'Fail' `
                -Details ($issues -join '; ') `
                -Remediation 'Run Set-ExternalCollaboration.ps1'
        }
    }
    catch {
        Write-Log "Error testing guest access: $($_.Exception.Message)" -Level ERROR
    }
}

function Test-GlobalAdministrators {
    Write-Log "Testing Global Administrator Count..." -Level INFO
    
    try {
        $globalAdminRole = Get-MgDirectoryRole -Filter "displayName eq 'Global Administrator'"
        
        if ($globalAdminRole) {
            $globalAdmins = Get-MgDirectoryRoleMember -DirectoryRoleId $globalAdminRole.Id
            $adminCount = ($globalAdmins | Measure-Object).Count
            
            if ($adminCount -ge 2 -and $adminCount -le 4) {
                Add-TestResult -Framework 'SCUBA' -ControlId 'MS.AAD.4.3v1' `
                    -ControlName 'Global Administrators' `
                    -Status 'Pass' `
                    -Details "Global Admin count: $adminCount (recommended: 2-4)"
            }
            elseif ($adminCount -lt 2) {
                Add-TestResult -Framework 'SCUBA' -ControlId 'MS.AAD.4.3v1' `
                    -ControlName 'Global Administrators' `
                    -Status 'Fail' `
                    -Details "Only $adminCount Global Admin(s) - minimum 2 required" `
                    -Remediation 'Assign at least 2 Global Administrator accounts'
            }
            else {
                Add-TestResult -Framework 'SCUBA' -ControlId 'MS.AAD.4.3v1' `
                    -ControlName 'Global Administrators' `
                    -Status 'Fail' `
                    -Details "$adminCount Global Admins - exceeds recommended maximum of 4" `
                    -Remediation 'Reduce Global Admin count using least privilege principle'
            }
        }
    }
    catch {
        Write-Log "Error testing Global Admins: $($_.Exception.Message)" -Level ERROR
    }
}

function Test-PasswordPolicy {
    Write-Log "Testing Password Policy..." -Level INFO
    
    try {
        $domains = Get-MgDomain
        $defaultDomain = $domains | Where-Object { $_.IsDefault -eq $true }
        $domain = Get-MgDomain -DomainId $defaultDomain.Id
        
        if ($domain.PasswordValidityPeriodInDays -le 180) {
            Add-TestResult -Framework 'FedRAMP' -ControlId 'IA-5(1)' `
                -ControlName 'Password Expiration' `
                -Status 'Pass' `
                -Details "Password expiration: $($domain.PasswordValidityPeriodInDays) days"
        }
        else {
            Add-TestResult -Framework 'FedRAMP' -ControlId 'IA-5(1)' `
                -ControlName 'Password Expiration' `
                -Status 'Fail' `
                -Details "Password expiration exceeds 180 days (FedRAMP requirement)" `
                -Remediation 'Run Set-PasswordPolicies.ps1 with -PasswordValidityPeriodDays 180'
        }
    }
    catch {
        Write-Log "Error testing password policy: $($_.Exception.Message)" -Level ERROR
    }
}

function Test-RiskPolicies {
    Write-Log "Testing Risk-Based Policies..." -Level INFO
    
    try {
        $caPolicies = Get-MgIdentityConditionalAccessPolicy -All
        
        # Test sign-in risk policy
        $signInRiskPolicy = $caPolicies | Where-Object { 
            $_.Conditions.SignInRiskLevels.Count -gt 0
        }
        
        if ($signInRiskPolicy) {
            Add-TestResult -Framework 'SCUBA' -ControlId 'MS.AAD.3.7v1' `
                -ControlName 'Sign-in Risk Policy' `
                -Status 'Pass' `
                -Details 'Sign-in risk policy configured'
        }
        else {
            Add-TestResult -Framework 'SCUBA' -ControlId 'MS.AAD.3.7v1' `
                -ControlName 'Sign-in Risk Policy' `
                -Status 'Fail' `
                -Details 'Sign-in risk policy not found' `
                -Remediation 'Deploy CA006-Sign-In-Risk-Policy'
        }
        
        # Test user risk policy
        $userRiskPolicy = $caPolicies | Where-Object { 
            $_.Conditions.UserRiskLevels.Count -gt 0
        }
        
        if ($userRiskPolicy) {
            Add-TestResult -Framework 'SCUBA' -ControlId 'MS.AAD.3.8v1' `
                -ControlName 'User Risk Policy' `
                -Status 'Pass' `
                -Details 'User risk policy configured'
        }
        else {
            Add-TestResult -Framework 'SCUBA' -ControlId 'MS.AAD.3.8v1' `
                -ControlName 'User Risk Policy' `
                -Status 'Fail' `
                -Details 'User risk policy not found' `
                -Remediation 'Deploy CA007-User-Risk-Policy'
        }
    }
    catch {
        Write-Log "Error testing risk policies: $($_.Exception.Message)" -Level ERROR
    }
}

function Export-Results {
    param(
        [string]$Format,
        [string]$Path
    )
    
    if (-not (Test-Path -Path $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
    
    $timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    
    switch ($Format) {
        'JSON' {
            $fileName = "ComplianceReport-$timestamp.json"
            $filePath = Join-Path $Path $fileName
            $script:TestResults | ConvertTo-Json -Depth 10 | Out-File -FilePath $filePath
            Write-Log "Report exported to: $filePath" -Level SUCCESS
        }
        'CSV' {
            $fileName = "ComplianceReport-$timestamp.csv"
            $filePath = Join-Path $Path $fileName
            $script:TestResults | Export-Csv -Path $filePath -NoTypeInformation
            Write-Log "Report exported to: $filePath" -Level SUCCESS
        }
        'HTML' {
            $fileName = "ComplianceReport-$timestamp.html"
            $filePath = Join-Path $Path $fileName
            
            $html = $script:TestResults | ConvertTo-Html -Title "Compliance Report" -PreContent "<h1>Entra ID Compliance Report</h1><p>Generated: $(Get-Date)</p>"
            $html | Out-File -FilePath $filePath
            Write-Log "Report exported to: $filePath" -Level SUCCESS
        }
    }
}

# ===== Main Script =====
try {
    Write-Log "=== Compliance Testing ===" -Level INFO
    Write-Log "Framework: $Framework" -Level INFO
    Write-Log "Output Format: $OutputFormat" -Level INFO
    
    # Verify connection
    if (-not (Test-MgGraphConnection)) {
        Write-Log "Connecting to Microsoft Graph..." -Level INFO
        Connect-MgGraph -Scopes @(
            "Policy.Read.All",
            "Directory.Read.All",
            "RoleManagement.Read.Directory"
        )
    }
    
    $context = Get-MgContext
    Write-Log "Connected as: $($context.Account)" -Level SUCCESS
    
    # Run tests based on framework
    if ($Framework -eq 'All' -or $Framework -eq 'FedRAMP') {
        Write-Log "`nTesting FedRAMP Controls..." -Level INFO
        Test-MFAEnforcement
        Test-PasswordPolicy
        Test-GuestAccess
        Test-ConditionalAccessPolicies
    }
    
    if ($Framework -eq 'All' -or $Framework -eq 'SCUBA') {
        Write-Log "`nTesting SCUBA Baseline..." -Level INFO
        Test-LegacyAuthentication
        Test-SecurityDefaults
        Test-GlobalAdministrators
        Test-RiskPolicies
    }
    
    if ($Framework -eq 'All' -or $Framework -eq 'CIS') {
        Write-Log "`nTesting CIS Benchmarks..." -Level INFO
        # CIS tests overlap with FedRAMP and SCUBA
        Test-MFAEnforcement
        Test-GuestAccess
        Test-SecurityDefaults
    }
    
    # Summary
    $passCount = ($script:TestResults | Where-Object { $_.Status -eq 'Pass' }).Count
    $failCount = ($script:TestResults | Where-Object { $_.Status -eq 'Fail' }).Count
    $manualCount = ($script:TestResults | Where-Object { $_.Status -eq 'Manual' }).Count
    $totalCount = $script:TestResults.Count
    
    Write-Log "`n=== Test Results Summary ===" -Level INFO
    Write-Log "Total Tests: $totalCount" -Level INFO
    Write-Log "Passed: $passCount" -Level SUCCESS
    Write-Log "Failed: $failCount" -Level $(if ($failCount -gt 0) { 'FAIL' } else { 'INFO' })
    Write-Log "Manual Review: $manualCount" -Level WARNING
    
    # Display failed tests
    if ($failCount -gt 0) {
        Write-Log "`nFailed Tests:" -Level ERROR
        $failedTests = $script:TestResults | Where-Object { $_.Status -eq 'Fail' }
        foreach ($test in $failedTests) {
            Write-Log "  [$($test.Framework)] $($test.ControlId) - $($test.ControlName)" -Level ERROR
            Write-Log "    Issue: $($test.Details)" -Level ERROR
            if ($test.Remediation) {
                Write-Log "    Fix: $($test.Remediation)" -Level WARNING
            }
        }
    }
    
    # Export results
    if ($OutputFormat -ne 'Console') {
        Export-Results -Format $OutputFormat -Path $OutputPath
    }
    
    Write-Log "`nCompliance testing completed" -Level SUCCESS
    
    # Exit code based on results
    if ($failCount -gt 0) {
        exit 1
    }
}
catch {
    Write-Log "Fatal error: $($_.Exception.Message)" -Level ERROR
    exit 1
}

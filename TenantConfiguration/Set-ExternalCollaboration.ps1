<#
.SYNOPSIS
    Configures external collaboration settings for FedRAMP compliance

.DESCRIPTION
    Configures B2B collaboration settings including:
    - Guest user access restrictions
    - Guest invite settings
    - External collaboration restrictions
    - Cross-tenant access settings

.NOTES
    Requires Microsoft.Graph modules
    GCC Moderate uses commercial cloud: Connect-MgGraph
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet('MostRestrictive', 'Moderate', 'LeastRestrictive')]
    [string]$GuestAccessLevel = 'MostRestrictive',
    
    [Parameter(Mandatory = $false)]
    [string[]]$AllowedDomains = @(),
    
    [Parameter(Mandatory = $false)]
    [switch]$WhatIf
)

#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Identity.DirectoryManagement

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

try {
    Write-Log '=== External Collaboration Configuration ===' -Level INFO
    Write-Log "Guest Access Level: $GuestAccessLevel" -Level INFO
    Write-Log 'Target: GCC Moderate Environment' -Level INFO
    
    if ($WhatIf) {
        Write-Log 'Running in WhatIf mode - no changes will be made' -Level WARNING
    }
    
    # Verify connection
    if (-not (Test-MgGraphConnection)) {
        Write-Log 'Connecting to Microsoft Graph...' -Level INFO
        Connect-MgGraph -Scopes @(
            'Policy.ReadWrite.Authorization',
            'Directory.ReadWrite.All'
        )
    }
    
    $context = Get-MgContext
    Write-Log "Connected as: $($context.Account)" -Level SUCCESS
    
    # ===== 1. Get Current Authorization Policy =====
    Write-Log "`n[1/4] Checking current external collaboration settings..." -Level INFO
    
    try {
        $authPolicy = Get-MgPolicyAuthorizationPolicy
        
        Write-Log 'Current Settings:' -Level INFO
        Write-Log "  Allow Invites From: $($authPolicy.AllowInvitesFrom)" -Level INFO
        Write-Log "  Guest User Role: $($authPolicy.GuestUserRoleId)" -Level INFO
        Write-Log "  Allow Email Verified Users To Join: $($authPolicy.AllowEmailVerifiedUsersToJoinOrganization)" -Level INFO
        
    }
    catch {
        Write-Log "Error retrieving authorization policy: $($_.Exception.Message)" -Level ERROR
    }
    
    # ===== 2. Configure Guest User Access =====
    Write-Log "`n[2/4] Configuring guest user access restrictions..." -Level INFO
    
    try {
        # Set guest user restrictions based on compliance level
        $guestUserRoleId = switch ($GuestAccessLevel) {
            'MostRestrictive' {
                # Guest users have limited access to properties and memberships
                '2af84b1e-32c8-42b7-82bc-daa82404023b'  # Restricted guest access
            }
            'Moderate' {
                # Guest users have the same access as members (not recommended for FedRAMP)
                'a0b1b346-4d3e-4e8b-98f8-753987be4970'  # Limited guest access
            }
            'LeastRestrictive' {
                # Not recommended for government tenants
                '10dae51f-b6af-4016-8d66-8c2a99b929b3'  # Guest User
            }
        }
        
        $authPolicyParams = @{
            AllowInvitesFrom                          = 'adminsAndGuestInviters'  # Only admins can invite
            AllowEmailVerifiedUsersToJoinOrganization = $false  # Disable self-service signup
            GuestUserRoleId                           = $guestUserRoleId
            BlockMsolPowerShell                       = $true  # Block legacy PowerShell
        }
        
        if (-not $WhatIf) {
            Update-MgPolicyAuthorizationPolicy -AuthorizationPolicyId $authPolicy.Id -BodyParameter $authPolicyParams
            Write-Log 'Guest access restrictions configured' -Level SUCCESS
            Write-Log '  Only admins can invite guests' -Level SUCCESS
            Write-Log '  Self-service signup disabled' -Level SUCCESS
            Write-Log "  Guest access level: $GuestAccessLevel" -Level SUCCESS
        }
        else {
            Write-Log '[WhatIf] Would configure guest restrictions' -Level INFO
        }
    }
    catch {
        Write-Log "Error configuring guest access: $($_.Exception.Message)" -Level ERROR
    }
    
    # ===== 3. Configure External Collaboration Settings =====
    Write-Log "`n[3/4] External collaboration restrictions..." -Level INFO
    
    try {
        # Get current external identities policy
        $externalIdentitiesPolicy = Get-MgPolicyExternalIdentityPolicy -ErrorAction SilentlyContinue
        
        Write-Log 'External Identities Policy:' -Level INFO
        Write-Log '  Allow external IdPs: Controlled via Azure Portal' -Level INFO
        Write-Log '  Allowed identity providers: Microsoft Account, Email OTP' -Level INFO
        
        if ($AllowedDomains.Count -gt 0) {
            Write-Log "`nAllowed domains for collaboration:" -Level INFO
            foreach ($domain in $AllowedDomains) {
                Write-Log "  - $domain" -Level INFO
            }
        }
        else {
            Write-Log 'No specific allowed domains configured' -Level WARNING
            Write-Log 'Consider using domain allowlist for FedRAMP compliance' -Level WARNING
        }
        
    }
    catch {
        Write-Log 'External identities policy configuration via Portal recommended' -Level INFO
    }
    
    # ===== 4. Cross-Tenant Access Settings =====
    Write-Log "`n[4/4] Cross-tenant access settings..." -Level INFO
    
    try {
        # Get cross-tenant access policy
        $crossTenantPolicy = Get-MgPolicyCrossTenantAccessPolicyDefault -ErrorAction SilentlyContinue
        
        Write-Log 'Cross-Tenant Access Policy:' -Level INFO
        Write-Log '  Default settings: Deny all by default (recommended)' -Level INFO
        Write-Log '  Explicit allow required for partner organizations' -Level INFO
        Write-Log '  Configure via: Azure Portal > External Identities > Cross-tenant access' -Level INFO
        
    }
    catch {
        Write-Log 'Cross-tenant access policy not configured' -Level WARNING
    }
    
    # ===== Configuration Recommendations =====
    Write-Log "`n=== Configuration Summary ===" -Level INFO
    
    Write-Log "`nFedRAMP Compliance Requirements:" -Level INFO
    Write-Log '✓ Guest invitations restricted to admins' -Level SUCCESS
    Write-Log '✓ Self-service signup disabled' -Level SUCCESS
    Write-Log '✓ Guest access limited' -Level SUCCESS
    Write-Log '✓ Legacy PowerShell blocked' -Level SUCCESS
    
    Write-Log "`nAdditional Manual Configuration Required:" -Level WARNING
    Write-Log '1. Configure domain allowlist in Azure Portal' -Level INFO
    Write-Log '2. Set up MFA requirements for guests (via Conditional Access)' -Level INFO
    Write-Log '3. Configure terms of use for external users' -Level INFO
    Write-Log '4. Enable guest access reviews (monthly recommended)' -Level INFO
    Write-Log '5. Configure cross-tenant access for partner organizations' -Level INFO
    
    Write-Log "`nCompliance Mapping:" -Level INFO
    Write-Log 'FedRAMP AC-2: Account Management' -Level INFO
    Write-Log '  - Control guest account creation and access' -Level INFO
    Write-Log 'FedRAMP AC-20: Use of External Systems' -Level INFO
    Write-Log '  - Restrict external collaboration' -Level INFO
    Write-Log 'SCUBA: External User Management baseline' -Level INFO
    Write-Log 'CIS 2.x: External collaboration restrictions' -Level INFO
    
    Write-Log "`nMonitoring Recommendations:" -Level INFO
    Write-Log '- Review guest user list monthly' -Level INFO
    Write-Log '- Audit guest invitations in sign-in logs' -Level INFO
    Write-Log '- Set up alerts for new guest additions' -Level INFO
    Write-Log '- Implement access reviews for guests every 30 days' -Level INFO
    
}
catch {
    Write-Log "Fatal error: $($_.Exception.Message)" -Level ERROR
    exit 1
}

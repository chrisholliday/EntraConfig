# Break-Glass Account Configuration Guide

## Overview

Break-glass (emergency access) accounts are critical for maintaining access to your Entra ID tenant in case of emergency situations such as:

- Conditional Access policy misconfigurations that lock out administrators
- MFA service outages
- Identity provider failures
- Primary admin account compromise

## FedRAMP & SCUBA Requirements

- **FedRAMP AC-2**: Requires emergency access accounts
- **SCUBA MS.AAD.4.3v1**: Recommends 2-4 Global Administrators
- **CIS Benchmark 1.1.1**: Emergency access accounts should be excluded from conditional access

## Break-Glass Account Setup

### Step 1: Create Break-Glass Accounts

Create **TWO** dedicated break-glass accounts:

```powershell
# Connect to GCC Moderate (uses commercial cloud endpoint)
Connect-MgGraph -Scopes "User.ReadWrite.All", "Directory.ReadWrite.All"

# Create first break-glass account
$breakGlass1 = New-MgUser -AccountEnabled:$true `
    -DisplayName "Break Glass Account 1" `
    -MailNickname "breakglass1" `
    -UserPrincipalName "breakglass1@yourtenant.onmicrosoft.us" `
    -PasswordProfile @{
        ForceChangePasswordNextSignIn = $false
        Password = "<STRONG-COMPLEX-PASSWORD>"
    }

# Create second break-glass account
$breakGlass2 = New-MgUser -AccountEnabled:$true `
    -DisplayName "Break Glass Account 2" `
    -MailNickname "breakglass2" `
    -UserPrincipalName "breakglass2@yourtenant.onmicrosoft.us" `
    -PasswordProfile @{
        ForceChangePasswordNextSignIn = $false
        Password = "<STRONG-COMPLEX-PASSWORD>"
    }

Write-Host "Break-Glass Account 1 ID: $($breakGlass1.Id)"
Write-Host "Break-Glass Account 2 ID: $($breakGlass2.Id)"
```

### Step 2: Assign Global Administrator Role

```powershell
# Get Global Administrator role
$globalAdminRole = Get-MgDirectoryRole -Filter "displayName eq 'Global Administrator'"

# If not activated, activate the role
if (-not $globalAdminRole) {
    $roleTemplate = Get-MgDirectoryRoleTemplate -Filter "displayName eq 'Global Administrator'"
    $globalAdminRole = New-MgDirectoryRole -RoleTemplateId $roleTemplate.Id
}

# Assign Global Admin to break-glass accounts
New-MgDirectoryRoleMemberByRef -DirectoryRoleId $globalAdminRole.Id -BodyParameter @{
    "@odata.id" = "https://graph.microsoft.us/v1.0/users/$($breakGlass1.Id)"
}

New-MgDirectoryRoleMemberByRef -DirectoryRoleId $globalAdminRole.Id -BodyParameter @{
    "@odata.id" = "https://graph.microsoft.us/v1.0/users/$($breakGlass2.Id)"
}
```

### Step 3: Configure Account Properties

```powershell
# Ensure accounts are cloud-only (not synced)
# Disable password expiration
Update-MgUser -UserId $breakGlass1.Id -PasswordPolicies "DisablePasswordExpiration"
Update-MgUser -UserId $breakGlass2.Id -PasswordPolicies "DisablePasswordExpiration"
```

### Step 4: Create Exclusion Group (Recommended)

```powershell
# Create a group for break-glass accounts
$breakGlassGroup = New-MgGroup -DisplayName "Break-Glass-Accounts" `
    -MailEnabled:$false `
    -SecurityEnabled:$true `
    -MailNickname "breakglassaccounts" `
    -Description "Emergency access accounts - excluded from Conditional Access"

# Add members to group
New-MgGroupMember -GroupId $breakGlassGroup.Id -DirectoryObjectId $breakGlass1.Id
New-MgGroupMember -GroupId $breakGlassGroup.Id -DirectoryObjectId $breakGlass2.Id

Write-Host "Break-Glass Group ID: $($breakGlassGroup.Id)"
Write-Host "Use this ID with -ExcludeBreakGlassGroup parameter in Deploy-All.ps1"
```

### Step 5: Register MFA Methods (Required)

**Microsoft now requires MFA for administrative portal access**. Break-glass accounts must have MFA registered to access Azure/Microsoft 365 portals.

```powershell
# MFA registration must be completed interactively
# Sign in to https://aka.ms/mfasetup with each break-glass account

# Register these methods:
# 1. Microsoft Authenticator (passwordless/push)
# 2. Phone number (backup)
# 3. FIDO2 security key (recommended)

# CRITICAL: Document the MFA recovery information
# - Save QR codes/seeds for Authenticator
# - Store FIDO2 keys in secure physical location
# - Document backup phone numbers
```

**Important**: After MFA registration, break-glass accounts will still work in emergencies because they are excluded from MFA **enforcement** via Conditional Access policies.

## Best Practices

### Modern Break-Glass Approach (2025+)

**The balance**: Break-glass accounts need to be both **compliant** (MFA registered for portal access) and **accessible** (can bypass MFA in emergencies).

**How it works**:

1. ✅ MFA methods registered on accounts (satisfies Microsoft portal requirements)
2. ✅ Conditional Access policies exclude these accounts from MFA enforcement
3. ✅ Normal use: Portal access works with MFA registration
4. ✅ Emergency use: Can sign in with password only (CA exclusion allows bypass)
5. ✅ Monitoring: Alerts trigger on any sign-in activity

This approach satisfies both Microsoft's security requirements AND maintains emergency access capability.

### Account Configuration

1. **Cloud-only accounts**: Never sync from on-premises
2. **Strong passwords**: Use 20+ character passwords with complexity
3. **MFA registered but CA-excluded**: Register MFA methods (required by Microsoft), but exclude from MFA enforcement via Conditional Access policies to allow emergency access
4. **No PIM**: Assign permanent Global Admin (exception to PIM rule)
5. **Disable password expiration**: Prevents lockout due to expired password
6. **Generic naming**: Use non-descriptive names (e.g., "breakglass1" not "admin-emergency")
7. **Microsoft Authenticator**: Register passwordless/MFA methods for compliance, rely on CA exclusions for emergency bypass

### Password Management

1. **Physical storage**: Write passwords on paper, store in secure safe
2. **Split knowledge**: Store password parts in separate locations
3. **Dual custody**: Require two people to access
4. **Sealed envelopes**: Tamper-evident storage
5. **Regular rotation**: Change passwords quarterly
6. **Document changes**: Log all password changes

### MFA Registration (Current Requirement)

**Important**: Microsoft now requires MFA registration for all administrative accounts accessing Azure/Microsoft 365 portals.

1. **Register MFA methods**:
   - Microsoft Authenticator app (passwordless capable)
   - Phone number as backup
   - FIDO2 security key (recommended)

2. **Store MFA recovery**:
   - Document MFA seed/QR codes securely
   - Store FIDO2 keys in secure location
   - Keep backup phone numbers documented

3. **Critical**: Exclude break-glass accounts from MFA **enforcement** via Conditional Access
   - MFA is registered for portal access compliance
   - CA policies allow emergency access without MFA challenge
   - This provides both compliance AND emergency access capability

### Monitoring & Alerting

```powershell
# Set up alerts for break-glass account usage
# Create alert rule in Azure Monitor for sign-ins by these accounts
```

Configure alerts for:

- Any sign-in activity
- Password changes
- Permission changes
- Account modifications

### Conditional Access Exclusions (CRITICAL)

**Essential for Emergency Access**: Break-glass accounts MUST be excluded from all Conditional Access policies, especially MFA enforcement policies.

When deploying CA policies, always exclude break-glass accounts:

```powershell
.\Deploy-All.ps1 -ExcludeBreakGlassGroup "<GROUP-OBJECT-ID>"
```

Or exclude specific users:

```powershell
.\Deploy-All.ps1 -ExcludeBreakGlassUsers @("<USER1-ID>", "<USER2-ID>")
```

**Why This Works**:

- Break-glass accounts have MFA registered (Microsoft portal requirement)
- CA policies exclude them from MFA enforcement (emergency access)
- Normal admin portal access: MFA registration satisfies Microsoft requirements
- Emergency access: Can sign in with just password due to CA exclusion
- Best of both worlds: Compliant AND accessible in emergencies

### Testing Break-Glass Access

**Test quarterly** with these specific scenarios:

#### Test 1: Normal Portal Access (With MFA)

1. Sign in to <https://entra.microsoft.com> with break-glass account
2. Complete MFA challenge (proves MFA is registered and working)
3. Verify access to admin portals
4. Verify Global Admin permissions
5. Sign out

#### Test 2: Emergency Access (Without MFA - Password Only)

1. **Critical test**: Sign in with password only, leveraging CA exclusions
2. This simulates emergency scenario (MFA service down, device unavailable, etc.)
3. Verify CA policies allow sign-in without MFA prompt
4. Verify full Global Admin access
5. Test ability to modify CA policies
6. Sign out immediately
7. Review audit logs

#### Test 3: CA Policy Verification

```powershell
# Verify exclusions in CA policies
$policies = Get-MgIdentityConditionalAccessPolicy -All

foreach ($policy in $policies) {
    if ($policy.Conditions.Users.ExcludeGroups -contains "<BREAK-GLASS-GROUP-ID>") {
        Write-Host "✓ $($policy.DisplayName) - Break-glass excluded" -ForegroundColor Green
    } else {
        Write-Host "✗ $($policy.DisplayName) - Break-glass NOT excluded" -ForegroundColor Red
    }
}
```

## Emergency Usage Procedure

### When to Use

- All admin accounts locked out
- MFA service failure affecting administrators
- Conditional Access misconfiguration
- Identity provider outage
- Other authentication system failures

### Emergency Access Steps

1. **Retrieve credentials**: Access secure storage (requires dual custody)
2. **Document emergency**: Note time, reason, personnel involved
3. **Sign in**: Use break-glass account
4. **Resolve issue**:
   - Disable problematic CA policy
   - Reset admin account
   - Fix configuration error
5. **Restore normal operations**: Re-enable policies once resolved
6. **Change password**: Rotate break-glass password immediately
7. **Document incident**: Complete incident report
8. **Review and improve**: Analyze root cause

## Compliance Documentation

### Required Documentation

1. **Account Inventory**:
   - UPN of each break-glass account
   - Object IDs
   - Creation date
   - Last password change

2. **Access Procedures**:
   - Physical location of credentials
   - Dual custody requirements
   - Authorization process

3. **Testing Records**:
   - Test schedule (quarterly)
   - Test results and findings
   - Issues identified and resolved

4. **Usage Log**:
   - Date/time of access
   - Person(s) accessing
   - Reason for access
   - Actions taken
   - Post-incident review

### Audit Trail

Break-glass account activity appears in:

- **Sign-in logs**: Monitor for any authentication
- **Audit logs**: Track administrative actions
- **Azure Monitor**: Configure alerts for usage

Review monthly:

```powershell
# Check sign-in activity for break-glass accounts
$startDate = (Get-Date).AddDays(-30)
$signIns = Get-MgAuditLogSignIn -Filter "userPrincipalName eq 'breakglass1@yourtenant.onmicrosoft.us' and createdDateTime ge $($startDate.ToString('yyyy-MM-dd'))"

if ($signIns.Count -gt 0) {
    Write-Host "WARNING: Break-glass account used in last 30 days!" -ForegroundColor Red
    $signIns | Select-Object CreatedDateTime, UserPrincipalName, IPAddress, Location
}
```

## Security Considerations

### Risks

1. **Over-privileged**: Global Admin with no restrictions
2. **CA exclusions**: Can bypass MFA enforcement in emergencies (by design)
3. **Persistent**: Permanent access vs. time-limited PIM
4. **Credential exposure**: If password compromised, MFA is only defense

### Mitigations

1. **Physical security**: Credentials AND MFA devices in secure location
2. **Monitoring**: Immediate alerts on any usage
3. **Regular audits**: Quarterly reviews and testing
4. **Minimal count**: Only 2 accounts
5. **Exclusive use**: Never use for routine tasks
6. **MFA registered**: Provides defense-in-depth despite CA exclusions
7. **Strong passwords**: 20+ characters with complexity
8. **Network monitoring**: Alert on sign-ins from unusual locations

## Compliance Checklist

- [ ] Two break-glass accounts created
- [ ] Both accounts assigned Global Administrator
- [ ] Accounts are cloud-only (not synced)
- [ ] Password expiration disabled
- [ ] Strong complex passwords set (20+ characters)
- [ ] **MFA methods registered** (Microsoft Authenticator, phone, FIDO2)
- [ ] **MFA recovery codes/seeds documented and secured**
- [ ] Passwords stored physically in secure location
- [ ] MFA devices/keys stored in secure location
- [ ] Exclusion group created
- [ ] **All CA policies exclude break-glass group/accounts** (especially MFA enforcement)
- [ ] Verified emergency sign-in works with password only (CA exclusion functional)
- [ ] Monitoring alerts configured for any usage
- [ ] Testing procedure documented
- [ ] Quarterly test schedule established
- [ ] Emergency usage procedure documented
- [ ] Dual custody process defined

## References

- [FedRAMP AC-2: Account Management](https://www.fedramp.gov/)
- [CISA SCUBA MS.AAD.4.3v1](https://github.com/cisagov/ScubaGear)
- [CIS Microsoft 365 Benchmark 1.1.1](https://www.cisecurity.org/benchmark/microsoft_365)
- [Microsoft Break-Glass Guidance](https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access)

---

**Remember**: Break-glass accounts are for emergencies only. Regular use defeats their purpose and increases security risk.

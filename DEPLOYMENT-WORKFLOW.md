# Deployment Workflow

## Visual Deployment Flow

```
┌──────────────────────────────────────────────────────────────────┐
│                   PREPARATION PHASE                              │
└──────────────────────────────────────────────────────────────────┘
                              │
                              ▼
                    ┌─────────────────────┐
                    │ Prerequisites Check │
                    │ - PowerShell 7+     │
                    │ - Graph Modules     │
                    │ - Permissions       │
                    └─────────────────────┘
                              │
                              ▼
                    ┌─────────────────────┐
                    │ Break-Glass Setup   │
                    │ - Create 2 accounts │
                    │ - Secure passwords  │
                    │ - Exclusion group   │
                    └─────────────────────┘
                              │
                              ▼
┌──────────────────────────────────────────────────────────────────┐
│                   DEPLOYMENT PHASE                               │
└──────────────────────────────────────────────────────────────────┘
                              │
                              ▼
                    ┌─────────────────────┐
                    │  Connect to Graph   │
                    │  (Commercial Cloud) │
                    └─────────────────────┘
                              │
              ┌───────────────┼───────────────┐
              ▼               ▼               ▼
    ┌─────────────┐ ┌─────────────┐ ┌─────────────┐
    │   Step 1    │ │   Step 2    │ │   Step 3    │
    │  Baseline   │ │  Password   │ │  External   │
    │   Config    │ │  Policies   │ │   Collab    │
    └─────────────┘ └─────────────┘ └─────────────┘
              │               │               │
              └───────────────┼───────────────┘
                              ▼
                    ┌─────────────────────┐
                    │      Step 4         │
                    │  Conditional Access │
                    │  (Report-Only)      │
                    └─────────────────────┘
                              │
                              ▼
                    ┌─────────────────────┐
                    │      Step 5         │
                    │  SCUBA Controls     │
                    └─────────────────────┘
                              │
                              ▼
                    ┌─────────────────────┐
                    │      Step 6         │
                    │ Compliance Testing  │
                    └─────────────────────┘
                              │
                              ▼
┌──────────────────────────────────────────────────────────────────┐
│                   MONITORING PHASE                               │
│                   (1-2 weeks)                                    │
└──────────────────────────────────────────────────────────────────┘
                              │
                              ▼
                    ┌─────────────────────┐
                    │  Monitor Sign-Ins   │
                    │  Review CA Impact   │
                    │  Test Scenarios     │
                    └─────────────────────┘
                              │
                              ▼
┌──────────────────────────────────────────────────────────────────┐
│                   ACTIVATION PHASE                               │
└──────────────────────────────────────────────────────────────────┘
                              │
                              ▼
                    ┌─────────────────────┐
                    │   Enable Policies   │
                    │   (Production)      │
                    └─────────────────────┘
                              │
                              ▼
┌──────────────────────────────────────────────────────────────────┐
│                   MAINTENANCE PHASE                              │
└──────────────────────────────────────────────────────────────────┘
                              │
        ┌─────────────────────┼─────────────────────┐
        ▼                     ▼                     ▼
  ┌──────────┐         ┌──────────┐         ┌──────────┐
  │  Weekly  │         │ Monthly  │         │Quarterly │
  │ Risky    │         │Compliance│         │  Full    │
  │ Sign-Ins │         │  Tests   │         │Assessment│
  └──────────┘         └──────────┘         └──────────┘
```

## Detailed Step Breakdown

### Step 1: Baseline Configuration

**Script**: `TenantConfiguration/Set-BaselineConfig.ps1`

**Actions**:

- ✓ Disable Security Defaults (replaced by CA)
- ✓ Configure authentication methods
- ✓ Set smart lockout thresholds
- ✓ Prepare password protection

**Compliance**: FedRAMP AC-7, SCUBA MS.AAD.3.1v1

**Duration**: ~2 minutes

---

### Step 2: Password Policies

**Script**: `TenantConfiguration/Set-PasswordPolicies.ps1`

**Actions**:

- ✓ Set password expiration to 180 days (FedRAMP)
- ✓ Configure notification window (14 days)
- ✓ Document complexity requirements

**Compliance**: FedRAMP IA-5(1), SCUBA MS.AAD.5.2v1, CIS 1.3

**Duration**: ~1 minute

---

### Step 3: External Collaboration

**Script**: `TenantConfiguration/Set-ExternalCollaboration.ps1`

**Actions**:

- ✓ Restrict guest invitations to admins only
- ✓ Disable self-service signup
- ✓ Set most restrictive guest permissions
- ✓ Block legacy PowerShell

**Compliance**: FedRAMP AC-2, AC-20, SCUBA MS.AAD.3.3v1

**Duration**: ~2 minutes

---

### Step 4: Conditional Access Policies

**Script**: `ConditionalAccess/Deploy-CAPolicies.ps1`

**Deploys 8 Policies**:

1. **CA001-Require-MFA-AllUsers**
   - Enforces MFA for all users
   - FedRAMP IA-2(1), SCUBA MS.AAD.2.1v1

2. **CA002-Block-Legacy-Auth**
   - Blocks Exchange ActiveSync and other legacy protocols
   - SCUBA MS.AAD.1.1v1

3. **CA003-Require-Compliant-Device**
   - Requires device compliance or domain join
   - FedRAMP AC-2, CIS controls

4. **CA004-Require-MFA-Admins**
   - Enforces MFA for 14 privileged roles
   - SCUBA MS.AAD.2.2v1

5. **CA005-Block-Unknown-Locations**
   - Requires MFA from untrusted locations
   - FedRAMP SC-7

6. **CA006-Sign-In-Risk-Policy**
   - MFA for high/medium risk sign-ins
   - SCUBA MS.AAD.3.7v1

7. **CA007-User-Risk-Policy**
   - Password change + MFA for high user risk
   - SCUBA MS.AAD.3.8v1

8. **CA008-Block-Countries**
   - Template for geo-blocking (customize as needed)

**Initial State**: Report-only (enabledForReportingButNotEnforced)

**Duration**: ~5 minutes

---

### Step 5: SCUBA Controls

**Script**: `SCUBA/Set-SCUBAControls.ps1`

**Actions**:

- ✓ Validates SCUBA baseline implementation
- ✓ Maps controls to MS.AAD.x.xv1 format
- ✓ Identifies manual configuration requirements
- ✓ Optional: Run ScubaGear assessment

**Compliance**: All CISA SCUBA controls for Azure AD

**Duration**: ~3 minutes

---

### Step 6: Compliance Testing

**Script**: `Audit/Test-Compliance.ps1`

**Tests**:

- ✓ Conditional Access policy deployment
- ✓ Legacy authentication blocking
- ✓ MFA enforcement
- ✓ Security defaults status
- ✓ Guest access restrictions
- ✓ Global administrator count
- ✓ Password policy settings
- ✓ Risk-based policies

**Output**: JSON report with pass/fail status

**Duration**: ~5 minutes

---

## Timeline

### Full Deployment

```
Preparation:     30-60 minutes (break-glass setup, reading docs)
Deployment:      15-20 minutes (automated)
Monitoring:      1-2 weeks (review sign-in logs)
Activation:      5 minutes (enable policies)
───────────────────────────────────────────────────────
Total Time:      1-2 weeks including monitoring
Hands-on Time:   ~1.5 hours
```

### Re-deployment (Updates)

```
Review changes:  15 minutes
Deploy updates:  5-10 minutes
Testing:         3-5 days
───────────────────────────────────────────────────────
Total Time:      3-5 days
Hands-on Time:   ~30 minutes
```

## Command Reference

### Initial Deployment

```powershell
# Test run
.\Deploy-All.ps1 -WhatIf

# Deploy (report-only)
.\Deploy-All.ps1 -ExcludeBreakGlassGroup "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"

# Enable policies
.\Deploy-All.ps1 -EnablePolicies -ExcludeBreakGlassGroup "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
```

### Individual Components

```powershell
# Just baseline
.\TenantConfiguration\Set-BaselineConfig.ps1

# Just passwords  
.\TenantConfiguration\Set-PasswordPolicies.ps1 -PasswordValidityPeriodDays 180

# Just CA policies
.\ConditionalAccess\Deploy-CAPolicies.ps1 -ExcludeBreakGlassGroup "xxx"
```

### Testing & Reporting

```powershell
# Run compliance tests
.\Audit\Test-Compliance.ps1 -Framework All -OutputFormat JSON

# Generate report
.\Audit\Export-ComplianceReport.ps1 -IncludeSignInLogs -IncludeRiskDetections

# SCUBA assessment
.\SCUBA\Set-SCUBAControls.ps1 -RunScubaGear
```

## Rollback Procedures

### If Policies Lock Out Users

1. **Use Break-Glass Account**

   ```powershell
   # Sign in with break-glass account
   # Navigate to: https://entra.microsoft.com
   ```

2. **Disable Problematic Policy**

   ```powershell
   Connect-MgGraph
   
   # Get policy
   $policy = Get-MgIdentityConditionalAccessPolicy -Filter "displayName eq 'PolicyName'"
   
   # Disable it
   Update-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $policy.Id -State "disabled"
   ```

3. **Review and Fix**
   - Check sign-in logs for impact
   - Identify issue
   - Update policy
   - Re-test in report-only mode

### Complete Rollback

```powershell
# Disable all CA policies
$policies = Get-MgIdentityConditionalAccessPolicy -All
foreach ($policy in $policies) {
    Update-MgIdentityConditionalAccessPolicy `
        -ConditionalAccessPolicyId $policy.Id `
        -State "disabled"
}

# Optionally delete policies
foreach ($policy in $policies) {
    Remove-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $policy.Id
}
```

## Success Criteria

### Deployment Success

- ✅ All scripts execute without errors
- ✅ Break-glass accounts excluded from all CA policies
- ✅ Compliance tests show >90% pass rate
- ✅ No user lockouts during report-only phase

### Production Success

- ✅ All policies enabled and enforcing
- ✅ MFA registration >95%
- ✅ Legacy auth blocked (0 attempts)
- ✅ Sign-in success rate >98%
- ✅ ScubaGear assessment passes all automated checks

## Troubleshooting Decision Tree

```
Issue: Policy not applying
│
├─ Check: Is policy enabled?
│  ├─ No → Enable policy or remove report-only mode
│  └─ Yes → Continue
│
├─ Check: Are users/apps in scope?
│  ├─ No → Adjust conditions
│  └─ Yes → Continue
│
├─ Check: Are there exclusions?
│  ├─ Yes → Verify exclusions are correct
│  └─ No → Continue
│
└─ Check: Sign-in logs
   ├─ Shows CA applied → Issue may be elsewhere
   └─ CA not in logs → Contact Microsoft support
```

## Best Practices Checklist

Before deployment:

- [ ] Read all documentation
- [ ] Create break-glass accounts
- [ ] Test in dev/test tenant if available
- [ ] Document current configuration
- [ ] Notify users of upcoming changes
- [ ] Schedule during maintenance window

During deployment:

- [ ] Use WhatIf mode first
- [ ] Deploy to report-only initially
- [ ] Monitor continuously
- [ ] Test with pilot group
- [ ] Document any issues

After deployment:

- [ ] Generate compliance report
- [ ] Review sign-in logs
- [ ] Test break-glass access
- [ ] Update documentation
- [ ] Schedule regular reviews

---

**Remember**: Start with report-only mode, monitor carefully, enable gradually.

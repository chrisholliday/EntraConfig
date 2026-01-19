# Quick Start Guide

## Prerequisites

1. **PowerShell 7+**

   ```powershell
   # Check version
   $PSVersionTable.PSVersion
   
   # Install PowerShell 7 if needed (Windows)
   winget install Microsoft.PowerShell
   ```

2. **Microsoft Graph PowerShell SDK**

   ```powershell
   Install-Module Microsoft.Graph -Scope CurrentUser -Repository PSGallery -Force
   ```

3. **Permissions Required**
   - Global Administrator or equivalent
   - Or specific roles: Security Administrator, Conditional Access Administrator

## Initial Setup

### 1. Connect to GCC Moderate

```powershell
# Navigate to the project folder
cd /path/to/EntraConfig

# Connect to GCC Moderate environment
# Note: GCC Moderate uses the commercial cloud (Global) endpoint
Connect-MgGraph -Scopes @(
    "Policy.ReadWrite.ConditionalAccess",
    "Policy.Read.All", 
    "Directory.ReadWrite.All",
    "Organization.ReadWrite.All"
)

# Verify connection
Get-MgContext
# Environment should show: Global
```

### 2. Set Up Break-Glass Accounts (CRITICAL)

Before deploying any policies, create break-glass accounts:

```powershell
# Follow the BREAK-GLASS-GUIDE.md
# This creates emergency access accounts excluded from CA policies
```

**Why this matters**: Without break-glass accounts, a CA policy misconfiguration could lock everyone out of the tenant.

### 3. Test Deployment (WhatIf Mode)

```powershell
# Dry run - see what would happen without making changes
.\Deploy-All.ps1 -WhatIf
```

### 4. Deploy in Report-Only Mode

```powershell
# Deploy all configurations with policies in report-only mode
.\Deploy-All.ps1 -ExcludeBreakGlassGroup "<YOUR-BREAKGLASS-GROUP-ID>"
```

This will:

- ✓ Configure tenant baseline settings
- ✓ Set password policies (180-day expiration)
- ✓ Restrict external collaboration
- ✓ Deploy Conditional Access policies (report-only)
- ✓ Apply SCUBA controls
- ✓ Run compliance tests

### 5. Monitor Report-Only Mode

```powershell
# Generate compliance report
.\Audit\Export-ComplianceReport.ps1 -IncludeSignInLogs

# Review sign-in logs in Azure Portal
# https://entra.microsoft.com > Sign-in logs > Conditional Access
```

**Monitor for 1-2 weeks** to ensure policies won't block legitimate access.

### 6. Enable Policies

Once you've verified no issues in report-only mode:

```powershell
.\Deploy-All.ps1 -EnablePolicies -ExcludeBreakGlassGroup "<YOUR-BREAKGLASS-GROUP-ID>"
```

## Common Tasks

### Run Compliance Check

```powershell
# Test all frameworks
.\Audit\Test-Compliance.ps1 -Framework All -OutputFormat JSON

# Test specific framework
.\Audit\Test-Compliance.ps1 -Framework SCUBA -OutputFormat HTML
```

### Generate Compliance Report

```powershell
.\Audit\Export-ComplianceReport.ps1 -IncludeSignInLogs -IncludeRiskDetections
```

### Deploy Individual Components

```powershell
# Just baseline configuration
.\TenantConfiguration\Set-BaselineConfig.ps1

# Just password policies
.\TenantConfiguration\Set-PasswordPolicies.ps1 -PasswordValidityPeriodDays 180

# Just Conditional Access
.\ConditionalAccess\Deploy-CAPolicies.ps1 -ExcludeBreakGlassGroup "<ID>"
```

### Run SCUBA Assessment

```powershell
# Install ScubaGear
Install-Module ScubaGear -Scope CurrentUser

# Run assessment
.\SCUBA\Set-SCUBAControls.ps1 -RunScubaGear
```

## Troubleshooting

### Connection Issues

```powershell
# Verify you're connected
Get-MgContext | Select-Object Environment

# Should show: Global (GCC Moderate uses commercial cloud)

# If not connected, connect
Disconnect-MgGraph
Connect-MgGraph
```

### Permission Errors

```powershell
# Check current permissions
(Get-MgContext).Scopes

# Reconnect with required permissions
Disconnect-MgGraph
Connect-MgGraph -Scopes @(
    "Policy.ReadWrite.ConditionalAccess",
    "Directory.ReadWrite.All"
)
```

### Policy Conflicts

If policies aren't applying:

1. Check for Security Defaults (must be disabled):

   ```powershell
   Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy
   ```

2. Check for existing policies with same name

3. Review deployment log:

   ```powershell
   Get-Content .\Logs\Deployment-*.log
   ```

## Maintenance Schedule

### Weekly

- Review Identity Protection dashboard
- Check risky sign-ins
- Monitor break-glass account alerts

### Monthly

- Run compliance tests
- Review guest user access
- Audit privileged role assignments
- Review sign-in logs

### Quarterly

- Full compliance assessment
- Test break-glass accounts
- Update CA policies as needed
- Run ScubaGear assessment
- Review and update exclusions

### Annually

- Rotate break-glass passwords
- Review and update security baseline
- Update compliance documentation
- Assess new Azure features

## Getting Help

### Logs Location

```
EntraConfig/
  └── Logs/
      └── Deployment-YYYYMMDD-HHMMSS.log
```

### Reports Location

```
EntraConfig/
  └── Reports/
      ├── ComplianceReport-*.json
      └── EntraID-ComplianceReport-*.xlsx
```

### Documentation

- Main README: [README.md](README.md)
- Break-Glass Guide: [BREAK-GLASS-GUIDE.md](BREAK-GLASS-GUIDE.md)
- SCUBA Baseline: <https://github.com/cisagov/ScubaGear>
- FedRAMP Controls: <https://www.fedramp.gov/>
- CIS Benchmarks: <https://www.cisecurity.org/>

## Next Steps

1. ✓ Complete this quick start
2. Review [BREAK-GLASS-GUIDE.md](BREAK-GLASS-GUIDE.md)
3. Set up monitoring alerts in Azure Monitor
4. Configure diagnostic settings for log retention
5. Enable Privileged Identity Management (PIM)
6. Set up Self-Service Password Reset (SSPR)
7. Document any customizations for your environment

## Important Reminders

- 🔴 **Never** delete break-glass accounts
- 🟡 **Always** test in report-only mode first
- 🟢 **Monitor** policies for at least 1-2 weeks before enabling
- 🔵 **Document** all changes and exceptions
- 🟣 **Review** compliance quarterly

---

For detailed information, see [README.md](README.md)

# Entra ID GCC Moderate Compliance Automation

## Project Summary

This repository contains a complete automation suite for configuring Microsoft Entra ID (Azure AD) tenants in the **GCC Moderate** cloud environment to meet:

- ✅ **FedRAMP** baseline security controls
- ✅ **SCUBA** (CISA Secure Cloud Business Applications) baseline
- ✅ **CIS Microsoft 365 Benchmarks**

## What's Included

### 📋 Conditional Access Policies (8 policies)

Each policy is explicitly mapped to compliance controls across all frameworks:

- **CA001**: MFA for all users → FedRAMP: IA-2, IA-2(1) | SCUBA: MS.AAD.2.1v1 | CIS: 1.1.3, 1.3.1
- **CA002**: Block legacy authentication → FedRAMP: IA-2(8), SC-7 | SCUBA: MS.AAD.1.1v1 | CIS: 1.1.5, 1.3.6
- **CA003**: Require compliant devices → FedRAMP: AC-3, SC-7 | SCUBA: MS.AAD.3.2v1 | CIS: 1.2.1, 6.1.3
- **CA004**: MFA for administrators → FedRAMP: IA-2, AC-2(1) | SCUBA: MS.AAD.2.2v1, MS.AAD.4.1v1 | CIS: 1.1.1, 1.3.1
- **CA005**: Block unknown locations → FedRAMP: AC-3, SC-7 | SCUBA: MS.AAD.3.2v1 | CIS: 1.2.2, 6.1.2
- **CA006**: Sign-in risk policy → FedRAMP: IA-4, IA-8 | SCUBA: MS.AAD.3.7v1 | CIS: 1.3.3
- **CA007**: User risk policy → FedRAMP: IA-4, IA-8 | SCUBA: MS.AAD.3.8v1 | CIS: 1.3.3
- **CA008**: Block specific countries → FedRAMP: SC-7, AC-20 | SCUBA: MS.AAD.3.2v1 | CIS: 6.1.2

**📖 See [CONTROL-MAPPING.md](CONTROL-MAPPING.md) for detailed control mappings, cross-references, and compliance coverage.**

### ⚙️ Tenant Configuration Scripts

- **Set-BaselineConfig.ps1**: Core security settings
- **Set-PasswordPolicies.ps1**: FedRAMP-compliant password policies (180 days)
- **Set-ExternalCollaboration.ps1**: Guest user restrictions

### 🎯 SCUBA Compliance

- **Set-SCUBAControls.ps1**: Implements CISA SCUBA baseline controls
- Automated mapping to MS.AAD.x.xv1 controls
- Optional ScubaGear assessment integration

### 📊 Audit & Reporting

- **Test-Compliance.ps1**: Automated compliance testing
- **Export-ComplianceReport.ps1**: Comprehensive Excel/CSV reports
- Sign-in log analysis
- Risk detection reporting

### 🚀 Deployment

- **Deploy-All.ps1**: Master orchestration script
- Automated deployment with proper sequencing
- Break-glass account exclusions
- WhatIf mode for testing

## Quick Start

```powershell
# 1. Connect to GCC Moderate (commercial cloud endpoint)
Connect-MgGraph

# 2. Test deployment
.\Deploy-All.ps1 -WhatIf

# 3. Deploy in report-only mode
.\Deploy-All.ps1 -ExcludeBreakGlassGroup "<GROUP-ID>"

# 4. Monitor for 1-2 weeks, then enable
.\Deploy-All.ps1 -EnablePolicies -ExcludeBreakGlassGroup "<GROUP-ID>"
```

See **[QUICKSTART.md](QUICKSTART.md)** for detailed instructions.

## Key Features

### 🛡️ Security First

- Break-glass account support
- Report-only mode for safe testing
- Comprehensive monitoring and alerting
- Least privilege principle

### ✅ Compliance Focused

- Maps to specific FedRAMP controls (AC-2, IA-2, IA-5, AC-7, SC-7)
- Implements all SCUBA baseline controls
- Aligns with CIS Benchmarks 1.x and 6.x
- Audit trail and documentation

### 🔄 Automated & Repeatable

- Infrastructure as Code approach
- Idempotent scripts (safe to re-run)
- Version controlled policies
- Automated compliance testing

### 📈 Monitoring & Reporting

- Compliance dashboards
- Automated testing
- Excel/JSON/CSV exports
- Sign-in log analysis

## Compliance Coverage

| Framework | Controls | Status |
|-----------|----------|--------|
| **FedRAMP** | AC-2, AC-7, AC-20, IA-2, IA-5, SC-7 | ✅ Implemented |
| **SCUBA** | MS.AAD.1.1v1 - MS.AAD.7.2v1 | ✅ Implemented |
| **CIS** | 1.x (Authentication), 6.x (Auditing) | ✅ Implemented |

## Documentation

- 📖 **[README.md](README.md)** - Complete documentation
- 🚀 **[QUICKSTART.md](QUICKSTART.md)** - Getting started guide
- 🔑 **[BREAK-GLASS-GUIDE.md](BREAK-GLASS-GUIDE.md)** - Emergency access setup

## Repository Structure

```
EntraConfig/
├── Deploy-All.ps1                    # Master deployment script
├── README.md                         # Full documentation
├── QUICKSTART.md                     # Quick start guide
├── BREAK-GLASS-GUIDE.md             # Break-glass account guide
├── PROJECT-SUMMARY.md               # This file
│
├── ConditionalAccess/
│   ├── Deploy-CAPolicies.ps1        # CA policy deployment
│   └── Policies/
│       ├── CA001-Require-MFA-AllUsers.json
│       ├── CA002-Block-Legacy-Auth.json
│       ├── CA003-Require-Compliant-Device.json
│       ├── CA004-Require-MFA-Admins.json
│       ├── CA005-Block-Unknown-Locations.json
│       ├── CA006-Sign-In-Risk-Policy.json
│       ├── CA007-User-Risk-Policy.json
│       └── CA008-Block-Countries.json
│
├── TenantConfiguration/
│   ├── Set-BaselineConfig.ps1       # Baseline security settings
│   ├── Set-PasswordPolicies.ps1     # Password policy configuration
│   └── Set-ExternalCollaboration.ps1 # Guest user settings
│
├── SCUBA/
│   └── Set-SCUBAControls.ps1        # CISA SCUBA baseline implementation
│
└── Audit/
    ├── Test-Compliance.ps1          # Automated compliance testing
    └── Export-ComplianceReport.ps1  # Compliance reporting
```

## Prerequisites

- PowerShell 7+
- Microsoft.Graph PowerShell modules
- Global Administrator or equivalent permissions
- GCC Moderate tenant access

## Important Notes

⚠️ **Before Deployment:**

1. Create break-glass accounts (see [BREAK-GLASS-GUIDE.md](BREAK-GLASS-GUIDE.md))
2. Test in WhatIf mode
3. Deploy policies in report-only mode first
4. Monitor for 1-2 weeks before enabling

🔒 **Security:**

- All policies support break-glass exclusions
- No credentials stored in code
- Audit logging enabled
- Follows least privilege principle

📅 **Maintenance:**

- Weekly: Review risky sign-ins
- Monthly: Run compliance tests
- Quarterly: Full assessment and updates

## Next Steps After Deployment

1. ✅ Review all Conditional Access policies in Azure Portal
2. ✅ Configure Password Protection in Azure Portal
3. ✅ Set up Privileged Identity Management (PIM)
4. ✅ Enable Self-Service Password Reset (SSPR)
5. ✅ Configure diagnostic settings and log retention
6. ✅ Set up Azure Monitor alerts
7. ✅ Run ScubaGear assessment
8. ✅ Document any exceptions or deviations

## Support & References

- [FedRAMP Security Controls](https://www.fedramp.gov/)
- [CISA SCUBA Project](https://github.com/cisagov/ScubaGear)
- [CIS Microsoft 365 Benchmarks](https://www.cisecurity.org/benchmark/microsoft_365)
- [Microsoft Entra ID Documentation](https://learn.microsoft.com/entra/identity/)

## Important: GCC Moderate Cloud Environment

**GCC Moderate uses the commercial/public cloud infrastructure** (`https://graph.microsoft.com`) with government-specific compliance and data residency requirements.

- **GCC Moderate**: Commercial cloud (Global) - use `Connect-MgGraph` without `-Environment` parameter
- **GCC High/DoD**: USGov cloud - requires `Connect-MgGraph -Environment USGov`

All scripts in this repository are configured for GCC Moderate's commercial cloud endpoints.

## License

This project is provided as-is for government compliance purposes.

## Contributing

When contributing:

1. Test all changes thoroughly
2. Verify compliance mapping
3. Update documentation
4. Follow existing code style
5. Consider impact on existing deployments

---

**Built for security. Designed for compliance. Ready for government cloud.**

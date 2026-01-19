# Conditional Access Policy Control Mapping

This document maps each Conditional Access policy to the specific compliance controls it satisfies across FedRAMP, SCUBA, and CIS frameworks.

## Policy Overview

| Policy ID | Policy Name | FedRAMP | SCUBA | CIS |
|-----------|-------------|---------|-------|-----|
| CA001 | Require-MFA-AllUsers | IA-2, IA-2(1) | MS.AAD.2.1v1 | 1.1.3, 1.3.1 |
| CA002 | Block-Legacy-Auth | IA-2(8), SC-7 | MS.AAD.1.1v1 | 1.1.5, 1.3.6 |
| CA003 | Require-Compliant-Device | AC-3, SC-7 | MS.AAD.3.2v1 | 1.2.1, 6.1.3 |
| CA004 | Require-MFA-Admins | IA-2, IA-2(1), AC-2(1) | MS.AAD.2.2v1, MS.AAD.4.1v1 | 1.1.1, 1.1.2, 1.3.1 |
| CA005 | Block-Unknown-Locations | AC-3, SC-7 | MS.AAD.3.2v1 | 1.2.2, 6.1.2 |
| CA006 | Sign-In-Risk-Policy | IA-4, IA-8 | MS.AAD.3.7v1 | 1.3.3 |
| CA007 | User-Risk-Policy | IA-4, IA-8 | MS.AAD.3.8v1 | 1.3.3 |
| CA008 | Block-Countries | SC-7, AC-20 | MS.AAD.3.2v1 | 6.1.2 |

---

## Detailed Control Mapping

### CA001 - Require MFA for All Users

**Purpose**: Enforce multi-factor authentication for all user sign-ins to protect against credential compromise.

**FedRAMP Controls**:

- **IA-2**: Identification and Authentication (Organizational Users)
  - Requires MFA for network access to privileged and non-privileged accounts
- **IA-2(1)**: Network Access to Privileged Accounts
  - Implements MFA for privileged account access

**SCUBA Controls**:

- **MS.AAD.2.1v1**: Phishing-resistant MFA SHALL be enforced for all users
  - Policy enforces MFA requirement for all users and applications
  - Supports phishing-resistant methods (FIDO2, Windows Hello, Certificate-based auth)

**CIS Benchmarks**:

- **1.1.3**: Ensure multifactor authentication is enabled for all users in administrative roles
- **1.3.1**: Ensure that multi-factor authentication is enabled for all users in all roles

**Implementation**: Requires MFA grant control for all users accessing all cloud applications.

---

### CA002 - Block Legacy Authentication

**Purpose**: Block legacy authentication protocols that don't support MFA, preventing credential-based attacks.

**FedRAMP Controls**:

- **IA-2(8)**: Network Access to Privileged Accounts - Replay Resistant
  - Blocks protocols susceptible to replay attacks (Basic Auth, POP3, IMAP, SMTP)
- **SC-7**: Boundary Protection
  - Controls access at the authentication boundary by blocking insecure protocols

**SCUBA Controls**:

- **MS.AAD.1.1v1**: Legacy authentication SHALL be blocked
  - Blocks Exchange ActiveSync and "other" client types (legacy protocols)
  - Prevents authentication bypass via outdated protocols

**CIS Benchmarks**:

- **1.1.5**: Ensure modern authentication for Exchange Online is enabled
- **1.3.6**: Ensure 'User consent for applications' is set to 'Do not allow user consent'

**Implementation**: Blocks `exchangeActiveSync` and `other` client app types for all users and applications.

---

### CA003 - Require Compliant or Hybrid Joined Device

**Purpose**: Ensure devices accessing corporate resources meet security compliance standards.

**FedRAMP Controls**:

- **AC-3**: Access Enforcement
  - Enforces approved authorizations based on device compliance state
- **SC-7**: Boundary Protection
  - Establishes managed device requirement as boundary protection

**SCUBA Controls**:

- **MS.AAD.3.2v1**: Conditional Access policies SHALL be implemented
  - Implements device-based access control as part of comprehensive CA strategy

**CIS Benchmarks**:

- **1.2.1**: Ensure security defaults is enabled
  - While security defaults are disabled, this policy provides superior device security
- **6.1.3**: Ensure the 'Restrict access to the Microsoft Entra admin center' is set to 'Yes'

**Implementation**: Requires device compliance or hybrid Azure AD join as grant control condition.

---

### CA004 - Require MFA for Admin Roles

**Purpose**: Enforce additional MFA requirements specifically for privileged administrative accounts.

**FedRAMP Controls**:

- **IA-2**: Identification and Authentication (Organizational Users)
  - Uniquely identifies and authenticates privileged users
- **IA-2(1)**: Network Access to Privileged Accounts
  - Implements MFA specifically for privileged/administrative access
- **AC-2(1)**: Account Management - Automated System Account Management
  - Ensures privileged accounts have additional authentication controls

**SCUBA Controls**:

- **MS.AAD.2.2v1**: Phishing-resistant MFA SHALL be required for privileged users
  - Enforces MFA for all administrative/privileged roles
- **MS.AAD.4.1v1**: Highly privileged roles SHALL be cloud-only
  - Works with PIM to ensure privileged access is properly controlled

**CIS Benchmarks**:

- **1.1.1**: Ensure administrative accounts are separate and cloud-only
- **1.1.2**: Ensure two or more global administrators are designated
- **1.3.1**: Ensure that multi-factor authentication is enabled for all users in all roles

**Implementation**: Targets privileged directory roles with MFA requirement. Includes:

- Global Administrator
- Application Administrator
- Authentication Administrator
- Billing Administrator
- Cloud Application Administrator
- Conditional Access Administrator
- Exchange Administrator
- Helpdesk Administrator
- Password Administrator
- Privileged Authentication Administrator
- Privileged Role Administrator
- Security Administrator
- SharePoint Administrator
- User Administrator

---

### CA005 - Block Unknown/Untrusted Locations

**Purpose**: Restrict access to trusted geographic locations and named network locations.

**FedRAMP Controls**:

- **AC-3**: Access Enforcement
  - Enforces access restrictions based on location attributes
- **SC-7**: Boundary Protection
  - Establishes geographic/network location boundaries for access

**SCUBA Controls**:

- **MS.AAD.3.2v1**: Conditional Access policies SHALL be implemented
  - Location-based access control as part of comprehensive CA strategy

**CIS Benchmarks**:

- **1.2.2**: Ensure sign-in risk policy is enabled
- **6.1.2**: Ensure that only organizationally managed/approved public groups exist

**Implementation**: Blocks access when location conditions don't match trusted/named locations. Requires configuration of:

- Named locations (office networks, VPN endpoints)
- Trusted countries/regions
- Exclusions for break-glass scenarios

---

### CA006 - Sign-In Risk Policy

**Purpose**: Respond to risky sign-in events detected by Azure AD Identity Protection.

**FedRAMP Controls**:

- **IA-4**: Identifier Management
  - Manages user identifiers during risky authentication events
- **IA-8**: Identification and Authentication (Non-Organizational Users)
  - Responds to unusual authentication patterns that may indicate compromised credentials

**SCUBA Controls**:

- **MS.AAD.3.7v1**: Sign-in risk-based policy SHALL be enabled
  - Requires MFA or blocks access for high/medium risk sign-ins
  - Integrates with Azure AD Identity Protection risk detections

**CIS Benchmarks**:

- **1.3.3**: Ensure the 'Password expiration policy' is set to 'On'
  - Risk policies work with password policies to manage credential lifecycle

**Implementation**:

- High risk sign-ins: Block access
- Medium risk sign-ins: Require MFA
- Requires Azure AD P2 license for Identity Protection

---

### CA007 - User Risk Policy

**Purpose**: Respond to users flagged as high-risk by Azure AD Identity Protection.

**FedRAMP Controls**:

- **IA-4**: Identifier Management
  - Manages user identifiers when account compromise is detected
- **IA-8**: Identification and Authentication (Non-Organizational Users)
  - Forces credential change when user account shows compromise indicators

**SCUBA Controls**:

- **MS.AAD.3.8v1**: User risk-based policy SHALL be enabled
  - Requires password change and MFA for high-risk users
  - Integrates with Azure AD Identity Protection user risk detections

**CIS Benchmarks**:

- **1.3.3**: Ensure the 'Password expiration policy' is set to 'On'
  - User risk policies force password change, supplementing expiration policies

**Implementation**:

- High user risk: Require password change + MFA
- Requires Azure AD P2 license for Identity Protection

---

### CA008 - Block High-Risk Countries

**Purpose**: Block access from countries/regions that pose elevated security risks or are outside operational scope.

**FedRAMP Controls**:

- **SC-7**: Boundary Protection
  - Establishes geographic boundaries for system access
- **AC-20**: Use of External Information Systems
  - Controls access from external/foreign locations

**SCUBA Controls**:

- **MS.AAD.3.2v1**: Conditional Access policies SHALL be implemented
  - Geographic restriction as part of comprehensive CA strategy

**CIS Benchmarks**:

- **6.1.2**: Ensure that only organizationally managed/approved public groups exist
  - Geographic restrictions align with organizational security boundaries

**Implementation**: Blocks access from specific countries/regions. Requires configuration of:

- Blocked countries list based on threat intelligence
- Exclusions for authorized international travel
- Break-glass account exclusions

---

## Cross-Reference Matrix

### FedRAMP Control to Policy Mapping

| FedRAMP Control | Description | Policies |
|-----------------|-------------|----------|
| **AC-2** | Account Management | CA004 |
| **AC-2(1)** | Automated System Account Management | CA004 |
| **AC-3** | Access Enforcement | CA003, CA005 |
| **AC-20** | Use of External Information Systems | CA008 |
| **IA-2** | Identification and Authentication | CA001, CA004 |
| **IA-2(1)** | Network Access to Privileged Accounts | CA001, CA004 |
| **IA-2(8)** | Network Access - Replay Resistant | CA002 |
| **IA-4** | Identifier Management | CA006, CA007 |
| **IA-8** | Identification and Authentication (Non-Org Users) | CA006, CA007 |
| **SC-7** | Boundary Protection | CA002, CA003, CA005, CA008 |

### SCUBA Control to Policy Mapping

| SCUBA Control | Description | Policies |
|---------------|-------------|----------|
| **MS.AAD.1.1v1** | Legacy authentication SHALL be blocked | CA002 |
| **MS.AAD.2.1v1** | Phishing-resistant MFA SHALL be enforced for all users | CA001 |
| **MS.AAD.2.2v1** | Phishing-resistant MFA SHALL be required for privileged users | CA004 |
| **MS.AAD.3.2v1** | Conditional Access policies SHALL be implemented | CA003, CA005, CA008 |
| **MS.AAD.3.7v1** | Sign-in risk-based policy SHALL be enabled | CA006 |
| **MS.AAD.3.8v1** | User risk-based policy SHALL be enabled | CA007 |
| **MS.AAD.4.1v1** | Highly privileged roles SHALL be cloud-only | CA004 |

### CIS Benchmark to Policy Mapping

| CIS Control | Description | Policies |
|-------------|-------------|----------|
| **1.1.1** | Ensure administrative accounts are separate and cloud-only | CA004 |
| **1.1.2** | Ensure two or more global administrators are designated | CA004 |
| **1.1.3** | Ensure multifactor authentication is enabled for all users in administrative roles | CA001, CA004 |
| **1.1.5** | Ensure modern authentication for Exchange Online is enabled | CA002 |
| **1.2.1** | Ensure security defaults is enabled (or CA policies) | CA003 |
| **1.2.2** | Ensure sign-in risk policy is enabled | CA005 |
| **1.3.1** | Ensure that multi-factor authentication is enabled for all users in all roles | CA001, CA004 |
| **1.3.3** | Ensure the 'Password expiration policy' is set to 'On' | CA006, CA007 |
| **1.3.6** | Ensure 'User consent for applications' is set to 'Do not allow user consent' | CA002 |
| **6.1.2** | Ensure that only organizationally managed/approved public groups exist | CA005, CA008 |
| **6.1.3** | Ensure the 'Restrict access to the Microsoft Entra admin center' is set to 'Yes' | CA003 |

---

## Compliance Coverage Summary

### FedRAMP Coverage

- ✅ **AC-2**: Account Management (via CA004)
- ✅ **AC-3**: Access Enforcement (via CA003, CA005)
- ✅ **AC-20**: External Systems (via CA008)
- ✅ **IA-2**: Authentication (via CA001, CA004)
- ✅ **IA-4**: Identifier Management (via CA006, CA007)
- ✅ **SC-7**: Boundary Protection (via CA002, CA003, CA005, CA008)

### SCUBA Coverage

- ✅ **MS.AAD.1.1v1**: Legacy auth blocked (via CA002)
- ✅ **MS.AAD.2.1v1**: MFA all users (via CA001)
- ✅ **MS.AAD.2.2v1**: MFA privileged users (via CA004)
- ✅ **MS.AAD.3.2v1**: CA policies implemented (via CA003, CA005, CA008)
- ✅ **MS.AAD.3.7v1**: Sign-in risk policy (via CA006)
- ✅ **MS.AAD.3.8v1**: User risk policy (via CA007)
- ✅ **MS.AAD.4.1v1**: Privileged role controls (via CA004)

### CIS Coverage

- ✅ **Section 1.1**: Administrative account controls (via CA004)
- ✅ **Section 1.2**: Security defaults/authentication (via CA002, CA003, CA005)
- ✅ **Section 1.3**: MFA and authentication policies (via CA001, CA002, CA004, CA006, CA007)
- ✅ **Section 6.1**: Access and auditing (via CA003, CA005, CA008)

---

## Usage

### Viewing Policy Control Mappings

Each policy JSON file includes a `metadata` section with control mappings:

```json
{
    "displayName": "CA001-Require-MFA-AllUsers",
    "metadata": {
        "controls": {
            "fedramp": ["IA-2", "IA-2(1)"],
            "scuba": ["MS.AAD.2.1v1"],
            "cis": ["1.1.3", "1.3.1"]
        }
    }
}
```

### Generating Compliance Reports

Use the audit scripts to generate compliance reports showing control coverage:

```powershell
# Export full compliance report
.\Audit\Export-ComplianceReport.ps1 -OutputPath ".\Reports\Compliance-$(Get-Date -Format 'yyyyMMdd').xlsx"

# Test specific framework compliance
.\Audit\Test-Compliance.ps1 -Framework FedRAMP
.\Audit\Test-Compliance.ps1 -Framework SCUBA
.\Audit\Test-Compliance.ps1 -Framework CIS
```

### Verifying Control Implementation

```powershell
# List all CA policies and their control mappings
Get-MgIdentityConditionalAccessPolicy -All | ForEach-Object {
    [PSCustomObject]@{
        PolicyName = $_.DisplayName
        State = $_.State
        Controls = $_.Metadata.Controls
    }
}
```

---

## Notes

1. **Multiple Controls per Policy**: Many policies satisfy multiple controls across different frameworks. This is by design - comprehensive policies provide efficient coverage.

2. **Policy Dependencies**: Some controls require multiple policies working together:
   - MFA enforcement requires both CA001 (all users) and CA004 (admins)
   - Boundary protection implemented across CA002, CA003, CA005, CA008

3. **P2 License Requirements**: Policies CA006 and CA007 require Azure AD Premium P2 for Identity Protection features.

4. **Customization Required**: Policies CA005 and CA008 require organization-specific configuration of named locations and blocked countries.

5. **Break-Glass Exclusions**: All policies should exclude break-glass emergency access accounts to prevent complete lockout scenarios.

---

## References

- [FedRAMP Security Controls Baseline](https://www.fedramp.gov/assets/resources/documents/FedRAMP_Security_Controls_Baseline.xlsx)
- [CISA SCUBA Project](https://github.com/cisagov/ScubaGear)
- [CIS Microsoft 365 Foundations Benchmark](https://www.cisecurity.org/benchmark/microsoft_365)
- [Microsoft Conditional Access Documentation](https://learn.microsoft.com/entra/identity/conditional-access/)

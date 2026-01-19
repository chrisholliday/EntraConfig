# Security Gaps & Implementation Roadmap

## Executive Summary

This document identifies additional security controls and capabilities needed to **fully secure** a new Entra ID P2 tenant for GCC Moderate compliance. The current implementation provides a strong foundation with Conditional Access policies, tenant configuration, and break-glass procedures. This roadmap addresses gaps and enhances security posture.

---

## Current Implementation Status

### ✅ Implemented

- 8 Conditional Access policies (MFA, legacy auth blocking, device compliance, risk policies)
- Break-glass account guidance
- Password policies (180-day expiration, complexity)
- Guest user restrictions
- Security defaults disabled (replaced by CA)
- Compliance mapping (FedRAMP, SCUBA, CIS)
- Audit and reporting scripts

### ⚠️ Mentioned But Not Automated

- Privileged Identity Management (PIM) configuration
- Self-Service Password Reset (SSPR)
- Named locations for CA policies
- Password protection (custom banned passwords)
- Log Analytics workspace setup
- Monitoring and alerting
- Authentication methods policy details
- Access reviews

### ❌ Not Yet Addressed

- Identity governance automation
- Device management integration (Intune)
- Application governance policies
- Cross-tenant access settings
- Advanced session controls
- Threat protection integration
- Lifecycle workflows
- Continuous access evaluation settings

---

## Gap Analysis by Category

## 1. Identity Governance & PIM (HIGH PRIORITY)

### MS.AAD.2.3v1, MS.AAD.4.2v1, FedRAMP AC-2

**Current State**: PIM mentioned but requires manual configuration  
**Gap**: No automated PIM setup, role assignments, or approval workflows  
**Impact**: Privileged access not time-limited or audited properly

**Required Implementation**:

```powershell
# New script needed: PIM/Configure-PIM.ps1
- Enable PIM for Azure AD roles
- Convert permanent role assignments to eligible
- Configure role settings:
  - Maximum activation duration: 8 hours
  - Require justification
  - Require approval for high-privilege roles
  - Require MFA on activation
  - Enable notification alerts
- Define approvers per role
- Set up access reviews for role assignments
```

**Recommended Roles for PIM**:

- Global Administrator (require dual approval)
- Privileged Role Administrator (require approval)
- Security Administrator (require approval)
- Exchange Administrator
- SharePoint Administrator
- User Administrator
- Authentication Administrator

**Compliance Impact**:

- SCUBA: MS.AAD.2.3v1 (MFA for role activation)
- SCUBA: MS.AAD.4.2v1 (Minimize permanent assignments)
- FedRAMP: AC-2(7) (Privileged user accounts)
- CIS: 1.1.1, 1.1.2

---

## 2. Access Reviews & Governance (HIGH PRIORITY)

### MS.AAD.4.3v1, FedRAMP AC-2(1), CIS 1.1.2

**Current State**: Not implemented  
**Gap**: No automated access reviews for privileged roles, groups, or guest users  
**Impact**: Privilege creep, stale accounts, unused guest access

**Required Implementation**:

```powershell
# New script needed: IdentityGovernance/Configure-AccessReviews.ps1
- Privileged role assignments: Quarterly review
- Security group memberships: Semi-annual review
- Guest user access: Monthly review (SCUBA requirement)
- Application assignments: Semi-annual review
- Reviewers: Role owners, managers, or designated security team
- Auto-remediation: Remove access if not approved within 7 days
```

**Review Schedules**:

- **Monthly**: Guest users, emergency access accounts
- **Quarterly**: Global Admins, privileged roles, sensitive groups
- **Semi-Annual**: Standard users, application access
- **Annual**: Inactive user cleanup

**Compliance Impact**:

- SCUBA: MS.AAD.4.3v1 (Global Admin count monitoring)
- FedRAMP: AC-2(1) (Automated account management)
- FedRAMP: AC-2(3) (Disable inactive accounts)
- CIS: 1.1.2, 6.1.2

---

## 3. Named Locations & Geographic Controls (HIGH PRIORITY)

### Required for CA005, CA008

**Current State**: CA policies reference named locations but none are defined  
**Gap**: CA005 and CA008 cannot function without location configuration  
**Impact**: Location-based policies ineffective

**Required Implementation**:

```powershell
# New script needed: ConditionalAccess/Configure-NamedLocations.ps1
- Create named locations for:
  - Office networks (trusted)
  - VPN endpoints (trusted)
  - Government facilities (trusted)
  - Approved countries (for CA008)
  - Blocked countries (for CA008)
- Configure IP ranges vs. country/region
- Mark trusted locations appropriately
```

**Named Location Examples**:

- `Corporate-Headquarters` (trusted)
- `Office-Branch-1` (trusted)
- `VPN-Gateway` (trusted)
- `Approved-Countries` (USA, Canada, UK, etc.)
- `High-Risk-Countries` (blocked list)

**Compliance Impact**:

- FedRAMP: AC-3, SC-7 (Boundary protection)
- SCUBA: MS.AAD.3.2v1 (CA policy implementation)
- CIS: 1.2.2, 6.1.2

---

## 4. Logging, Monitoring & Alerting (HIGH PRIORITY)

### MS.AAD.7.1v1, MS.AAD.7.2v1, FedRAMP AU-12

**Current State**: Mentioned but not automated  
**Gap**: No diagnostic settings, Log Analytics integration, or automated alerts  
**Impact**: Cannot detect security incidents or meet audit requirements

**Required Implementation**:

```powershell
# New script needed: Monitoring/Configure-DiagnosticSettings.ps1
- Create Log Analytics workspace
- Enable diagnostic settings for:
  - Audit logs (all events) → 1 year retention
  - Sign-in logs (all events) → 1 year retention
  - Provisioning logs → 90 days
  - Risk detections → 1 year
  - Identity Protection → 1 year
- Send to Log Analytics + Storage Account (compliance archive)

# New script needed: Monitoring/Configure-SecurityAlerts.ps1
- High-risk sign-in detected
- High-risk user detected
- Break-glass account used
- Global Admin assignment changed
- CA policy modified or disabled
- Failed MFA attempts (threshold: 5 within 1 hour)
- Legacy authentication attempt
- Mass download/deletion activity
- Impossible travel detected
- Anonymous IP usage
- Password spray attack
- New guest user added
- Privileged role activated
```

**Alert Targets**:

- Email: Security operations team
- Webhook: SIEM/SOAR integration
- Azure Monitor Action Groups

**Compliance Impact**:

- SCUBA: MS.AAD.7.1v1 (Log collection - SHALL requirement)
- SCUBA: MS.AAD.7.2v1 (Risky sign-in investigation)
- FedRAMP: AU-2, AU-3, AU-6, AU-12 (Audit and monitoring)
- CIS: 6.1.1, 6.1.2, 6.1.3

**Retention Requirements**:

- FedRAMP Moderate: 90 days minimum
- NIST guidance: 1 year recommended
- GCC requirements: Consult agency policy

---

## 5. Self-Service Password Reset (SSPR) (MEDIUM PRIORITY)

### MS.AAD.6.1v1, FedRAMP IA-5

**Current State**: Guidance provided, not automated  
**Gap**: SSPR not enabled by default  
**Impact**: Help desk burden, user friction

**Required Implementation**:

```powershell
# New script needed: TenantConfiguration/Configure-SSPR.ps1
- Enable SSPR for: All users (or selected groups for pilot)
- Authentication methods required: 2
- Available methods:
  - ✅ Mobile app notification (Authenticator)
  - ✅ Mobile app code (TOTP)
  - ✅ Email (to alternate address)
  - ✅ Mobile phone (SMS/Call)
  - ❌ Security questions (not recommended for FedRAMP)
  - ❌ Office phone (optional based on policy)
- Registration required: Yes
- Require re-confirmation: Every 180 days
- Notifications:
  - Notify users on password resets: Yes
  - Notify admins when admins reset: Yes
```

**Testing Plan**:

1. Enable for pilot group (IT staff)
2. Monitor usage for 2 weeks
3. Expand to all users
4. Track help desk ticket reduction

**Compliance Impact**:

- SCUBA: MS.AAD.6.1v1 (SSPR SHALL be enabled)
- FedRAMP: IA-5(1) (Password-based authentication)
- CIS: 1.3.4

---

## 6. Password Protection (MEDIUM PRIORITY)

### MS.AAD.3.6v1, FedRAMP IA-5(1)

**Current State**: Custom list prepared but not applied  
**Gap**: Password protection not enforced  
**Impact**: Weak passwords possible despite policies

**Required Implementation**:

```powershell
# New script needed: TenantConfiguration/Configure-PasswordProtection.ps1
- Enable Azure AD Password Protection
- Custom banned password list (government context):
  - Agency name and acronyms
  - Common passwords (Password, Welcome, etc.)
  - Seasonal patterns (Winter2024, etc.)
  - Keyboard patterns (Qwerty, etc.)
  - Federal/government terms
- Enforce for cloud + on-premises (if hybrid)
- Mode: Enforce (not audit)
- Smart lockout coordination
```

**Custom Banned List** (minimum 1000 terms recommended):

```
# Start with Microsoft global list, add custom terms
Password, Welcome, P@ssw0rd
Government, Federal, Agency, Classified
[AgencyName], [AgencyAcronym]
Contract, Contractor, Cleared
Winter, Spring, Summer, Fall
[Year], [Year+1], [Quarter]
Qwerty, Abc123, Admin123
```

**Compliance Impact**:

- SCUBA: MS.AAD.3.6v1 (Password protection SHALL be enabled)
- FedRAMP: IA-5(1) (Password-based authentication)
- NIST 800-63B (Password composition)

---

## 7. Authentication Methods Policy (MEDIUM PRIORITY)

### MS.AAD.3.4v1, FedRAMP IA-2(1)

**Current State**: Basic check only, not configured  
**Gap**: Phishing-resistant MFA methods not prioritized  
**Impact**: Users may use less secure MFA methods

**Required Implementation**:

```powershell
# New script needed: TenantConfiguration/Configure-AuthMethods.ps1
- Configure authentication methods policy:
  
  ✅ ENABLED (Phishing-Resistant):
    - FIDO2 Security Keys (highest security)
    - Windows Hello for Business
    - Certificate-based authentication
  
  ✅ ENABLED (Passwordless):
    - Microsoft Authenticator (passwordless phone sign-in)
  
  ✅ ENABLED (Strong):
    - Microsoft Authenticator (push notifications)
    - Microsoft Authenticator (TOTP)
  
  ⚠️ LIMITED (Backup Only):
    - SMS (specific groups only, not admins)
    - Voice call (specific groups only, not admins)
  
  ❌ DISABLED:
    - Email OTP (except for SSPR)

- Method restrictions:
  - Admins: FIDO2, WHfB, Authenticator only (no SMS/voice)
  - Standard users: All enabled methods
  - Guests: Authenticator, FIDO2
```

**Migration Plan**:

1. Phase 1: Enable all methods, encourage Authenticator
2. Phase 2: FIDO2 rollout for admins
3. Phase 3: Restrict SMS/voice for admins
4. Phase 4: Require phishing-resistant for high-privilege roles

**Compliance Impact**:

- SCUBA: MS.AAD.2.1v1 (Phishing-resistant MFA)
- SCUBA: MS.AAD.3.4v1 (Modern authentication methods)
- FedRAMP: IA-2(1), IA-2(2), IA-2(8)
- NIST 800-63B AAL2/AAL3

---

## 8. Device Management Integration (MEDIUM PRIORITY)

### Required for CA003 effectiveness

**Current State**: CA003 requires device compliance but no Intune policies defined  
**Gap**: Device compliance not enforced  
**Impact**: CA003 ineffective

**Required Implementation**:

```powershell
# New documentation needed: DeviceManagement/INTUNE-INTEGRATION.md
# New script needed: DeviceManagement/Configure-DeviceCompliance.ps1

Device Compliance Policies:
- Windows 10/11:
  - Require BitLocker encryption
  - Require secure boot
  - Require TPM
  - Minimum OS version
  - Antivirus enabled and updated
  - Firewall enabled
  - No jailbreak/root
  
- macOS:
  - Require FileVault encryption
  - System integrity protection enabled
  - Minimum OS version
  - Firewall enabled
  
- iOS/Android:
  - Require device encryption
  - No jailbreak/root
  - Minimum OS version
  - Require app protection policies

Device Registration:
- Azure AD Join (Windows corporate devices)
- Azure AD Hybrid Join (on-prem synced devices)
- Azure AD Registered (BYOD)

Configuration Profiles:
- Password/PIN requirements
- Encryption requirements
- Application restrictions
- Network restrictions
```

**Compliance Impact**:

- FedRAMP: AC-3, SC-7, MP-5 (Media protection)
- SCUBA: MS.AAD.3.2v1 (CA policies)
- CIS: 1.2.1, 3.x (Device management)

---

## 9. Application Governance (MEDIUM PRIORITY)

### FedRAMP AC-2, CIS 2.x

**Current State**: Not addressed  
**Gap**: No app consent policies, app registration controls, or OAuth monitoring  
**Impact**: Risky third-party apps, over-privileged applications

**Required Implementation**:

```powershell
# New script needed: ApplicationGovernance/Configure-AppConsent.ps1
- User consent settings:
  - Disabled for all apps (admin consent only)
  - Or: Allow for verified publishers + low-risk permissions only
- Admin consent workflow:
  - Require justification
  - Multiple approvers for high-risk permissions
  - Reviewers: Security team
- Restrict app registrations:
  - Users: Cannot create apps
  - Only designated developers: Can create apps
- App permission policies:
  - Block risky permissions by default
  - Require review for Mail.Read, Files.Read.All, etc.

# New script needed: ApplicationGovernance/Monitor-AppPermissions.ps1
- Audit OAuth grants quarterly
- Flag over-privileged apps
- Identify unused apps
- Review delegated vs. application permissions
```

**Compliance Impact**:

- FedRAMP: AC-2 (Account management - service accounts)
- CIS: 2.1, 2.2, 2.3 (Application permissions)
- SCUBA: Related to identity foundation

---

## 10. Advanced Session Controls (LOW-MEDIUM PRIORITY)

### Enhancement to existing CA policies

**Current State**: Basic CA policies, no session controls  
**Gap**: No persistent browser restrictions, sign-in frequency limits  
**Impact**: Extended session exposure

**Required Implementation**:

Enhance existing CA policies with session controls:

```json
// CA001 enhancement - Add session controls
"sessionControls": {
    "signInFrequency": {
        "value": 1,
        "type": "days",
        "isEnabled": true
    },
    "persistentBrowser": {
        "mode": "never",
        "isEnabled": true
    },
    "continuousAccessEvaluation": {
        "mode": "strictEnforcement"
    }
}

// CA004 enhancement - Stricter for admins
"sessionControls": {
    "signInFrequency": {
        "value": 4,
        "type": "hours",
        "isEnabled": true
    },
    "persistentBrowser": {
        "mode": "never",
        "isEnabled": true
    }
}
```

**Recommended Session Policies**:

- Standard users: Re-auth every 24 hours
- Administrators: Re-auth every 4-8 hours
- High-risk apps: Re-auth every session
- Persistent browser: Never (force new auth)
- App enforced restrictions: Yes

**Compliance Impact**:

- FedRAMP: AC-12 (Session termination)
- FedRAMP: SC-10 (Network disconnect)

---

## 11. Cross-Tenant Access Settings (LOW PRIORITY)

### For B2B collaboration

**Current State**: External collaboration restricted (good)  
**Gap**: No granular cross-tenant policies  
**Impact**: May block legitimate partner collaboration

**Required Implementation**:

```powershell
# New script needed: TenantConfiguration/Configure-CrossTenantAccess.ps1
- Default settings: Block all (current)
- Specific partner tenants:
  - Whitelist approved government agencies
  - Allow specific users/groups
  - Require MFA from partner
  - Trust MFA claims from partner: Only FedRAMP tenants
  - Require compliant device from partner
- B2B direct connect: Enable for Teams collaboration
- Inbound/outbound settings per partner
```

**Partner Trust Levels**:

- **High Trust** (FedRAMP agencies): Trust MFA, trust device compliance
- **Medium Trust** (commercial partners): Require our MFA, trust device
- **Low Trust** (default): Block or require all controls

**Compliance Impact**:

- FedRAMP: AC-20 (Use of external information systems)
- SCUBA: MS.AAD.3.3v1 (Guest access)

---

## 12. Continuous Access Evaluation (LOW PRIORITY)

### Enhancement feature

**Current State**: Not configured  
**Gap**: Risk events don't trigger immediate session revocation  
**Impact**: Delay in responding to compromised sessions

**Required Implementation**:

```powershell
# New script needed: ConditionalAccess/Configure-CAE.ps1
- Enable Continuous Access Evaluation
- Supported apps: Exchange Online, SharePoint, Teams, Graph
- Triggers:
  - User account disabled
  - Password changed
  - Risk detected
  - Token revoked
  - Location changed
- Response: Immediate session termination (no wait for token expiry)
```

**Compliance Impact**:

- Enhances FedRAMP: IA-4, IA-8 (Identifier management)
- Improves incident response time

---

## 13. Lifecycle Workflows (LOW PRIORITY)

### Entra ID P2 feature

**Current State**: Not implemented  
**Gap**: Manual user lifecycle processes  
**Impact**: Delayed access provisioning/deprovisioning

**Required Implementation**:

```powershell
# New documentation needed: IdentityGovernance/LIFECYCLE-WORKFLOWS.md
# Configure via Azure Portal (limited PowerShell support)

Workflows:
1. **Onboarding (Pre-hire)**:
   - Create account 7 days before start date
   - Assign groups based on department
   - Send welcome email with SSPR setup
   - Trigger MFA registration
   
2. **Onboarding (Day 1)**:
   - Assign licenses
   - Assign applications
   - Add to Teams
   - Notify manager
   
3. **Offboarding (Immediate)**:
   - Disable account
   - Revoke sessions
   - Remove from groups
   - Convert mailbox to shared
   - Notify manager and IT
   
4. **Offboarding (30 days)**:
   - Delete account
   - Archive data
   - Remove licenses
```

**Compliance Impact**:

- FedRAMP: AC-2 (Account management)
- FedRAMP: AC-2(3) (Disable inactive accounts)

---

## 14. Threat Protection Integration (LOW PRIORITY)

### Additional security layers

**Current State**: Identity Protection enabled (for risk policies)  
**Gap**: No integration with Defender for Identity, Defender for Cloud Apps  
**Impact**: Limited visibility into identity-based threats

**Required Implementation**:

```powershell
# New documentation needed: ThreatProtection/DEFENDER-INTEGRATION.md

Microsoft Defender for Identity:
- Install sensors on domain controllers (if hybrid)
- Monitor for:
  - Suspicious authentication activity
  - Lateral movement
  - Domain dominance attempts
  - Credential theft

Microsoft Defender for Cloud Apps:
- Connect Entra ID (automatically connected)
- Configure policies:
  - Anomalous file download
  - Mass deletion
  - Unusual admin activity
  - Risky sign-in from cloud apps
  - Shadow IT discovery

Microsoft Sentinel (SIEM):
- Connect Entra ID data connector
- Use built-in workbooks for identity analytics
- Deploy detection rules for identity threats
```

**Compliance Impact**:

- Enhances FedRAMP: SI-4 (Information system monitoring)
- Improves threat detection and response

---

## 15. Terms of Use (TOU) / Legal Hold (LOW PRIORITY)

### Compliance documentation

**Current State**: Not implemented  
**Gap**: No enforced terms of use acceptance  
**Impact**: Legal risk

**Required Implementation**:

```powershell
# New script needed: TenantConfiguration/Configure-TermsOfUse.ps1
- Create Terms of Use documents:
  - Acceptable Use Policy
  - Data Handling Agreement (for FedRAMP)
  - Bring Your Own Device Agreement
- Require acceptance:
  - On first sign-in
  - Re-acceptance: Annually or on policy change
- Track acceptance in reports
- Apply via CA policy:
  - New CA009: Require TOU acceptance for all users
  - Exclude: Break-glass accounts
```

**Compliance Impact**:

- Organizational policy enforcement
- Legal compliance (agency-specific)

---

## Implementation Priority Matrix

| Priority | Category | Effort | Impact | Timeline |
|----------|----------|--------|--------|----------|
| **P0** | Named Locations | Low | High | Week 1 |
| **P0** | Logging & Diagnostic Settings | Medium | High | Week 1-2 |
| **P1** | PIM Configuration | Medium | High | Week 2-3 |
| **P1** | Security Alerts | Medium | High | Week 2-3 |
| **P1** | Access Reviews | Medium | High | Week 3-4 |
| **P2** | SSPR | Low | Medium | Week 2 |
| **P2** | Password Protection | Low | Medium | Week 2 |
| **P2** | Auth Methods Policy | Medium | Medium | Week 3 |
| **P3** | Device Compliance (Intune) | High | Medium | Month 2 |
| **P3** | Application Governance | Medium | Medium | Month 2 |
| **P3** | Session Controls | Low | Low | Month 2 |
| **P4** | Cross-Tenant Access | Low | Low | Month 3 |
| **P4** | CAE | Low | Low | Month 3 |
| **P4** | Lifecycle Workflows | Medium | Low | Month 3+ |
| **P4** | Threat Protection Integration | High | Low | Month 3+ |
| **P4** | Terms of Use | Low | Low | As needed |

---

## Recommended Implementation Phases

### Phase 1: Critical Foundations (Week 1-2)

**Goal**: Enable logging, monitoring, and complete existing policies

1. ✅ Create Named Locations for CA005/CA008
2. ✅ Configure Log Analytics workspace
3. ✅ Enable diagnostic settings (audit, sign-in logs)
4. ✅ Deploy basic security alerts
5. ✅ Enable SSPR for pilot group
6. ✅ Configure password protection
7. ✅ Test all CA policies with named locations

**Success Criteria**:

- All logs flowing to Log Analytics
- CA005 and CA008 functional
- Basic alerting operational
- SSPR working for IT staff

---

### Phase 2: Privileged Access Management (Week 3-4)

**Goal**: Secure privileged accounts with PIM and access reviews

1. ✅ Configure PIM for Azure AD roles
2. ✅ Convert Global Admins to eligible assignments
3. ✅ Configure role settings (approval, MFA, duration)
4. ✅ Set up monthly access reviews for privileged roles
5. ✅ Set up quarterly access reviews for guests
6. ✅ Configure authentication methods policy
7. ✅ Test PIM workflows with non-production roles

**Success Criteria**:

- Zero permanent Global Admins (except break-glass)
- PIM approval workflows functional
- Access reviews scheduled and tested
- Phishing-resistant MFA prioritized

---

### Phase 3: Enhanced Monitoring & Governance (Month 2)

**Goal**: Mature security operations and governance

1. ✅ Expand security alerts (complete list from section 4)
2. ✅ Configure advanced session controls in CA policies
3. ✅ Deploy application consent policies
4. ✅ Conduct first access review cycle
5. ✅ SSPR rollout to all users
6. ✅ Device compliance policies (if Intune available)
7. ✅ Begin SIEM integration (if required)

**Success Criteria**:

- Comprehensive alerting coverage
- Application governance enforced
- First access review completed
- SSPR adoption >80%
- Device compliance tracked

---

### Phase 4: Advanced Features (Month 3+)

**Goal**: Implement nice-to-have features and optimize

1. ⚠️ Cross-tenant access policies for partners
2. ⚠️ Continuous Access Evaluation
3. ⚠️ Lifecycle workflows for onboarding/offboarding
4. ⚠️ Defender for Identity integration (if hybrid)
5. ⚠️ Defender for Cloud Apps policies
6. ⚠️ Terms of Use enforcement
7. ⚠️ Quarterly compliance review and optimization

**Success Criteria**:

- All P4 features evaluated
- Implemented based on business need
- Full compliance with FedRAMP, SCUBA, CIS
- Optimized policies based on 90-day operational data

---

## Compliance Coverage After Full Implementation

### FedRAMP Controls - Full Coverage

| Control | Description | Current | After Roadmap |
|---------|-------------|---------|---------------|
| AC-2 | Account Management | ⚠️ Partial | ✅ Full (PIM, access reviews) |
| AC-2(1) | Automated Management | ⚠️ Partial | ✅ Full (lifecycle workflows) |
| AC-2(3) | Disable Inactive | ❌ Manual | ✅ Automated (access reviews) |
| AC-2(7) | Privileged Users | ⚠️ Partial | ✅ Full (PIM, approval) |
| AC-3 | Access Enforcement | ✅ Full | ✅ Full |
| AC-7 | Unsuccessful Login | ✅ Full | ✅ Full |
| AC-12 | Session Termination | ❌ None | ✅ Full (session controls, CAE) |
| AC-20 | External Systems | ⚠️ Partial | ✅ Full (cross-tenant policies) |
| AU-2 | Audit Events | ❌ None | ✅ Full (diagnostic settings) |
| AU-3 | Audit Content | ❌ None | ✅ Full (detailed logging) |
| AU-6 | Audit Review | ❌ Manual | ✅ Automated (alerts, SIEM) |
| AU-12 | Audit Generation | ❌ None | ✅ Full (comprehensive logging) |
| IA-2 | Identification/Auth | ✅ Full | ✅ Full |
| IA-2(1) | MFA Network Access | ✅ Full | ✅ Enhanced (phishing-resistant) |
| IA-2(8) | Replay Resistant | ✅ Full | ✅ Full |
| IA-4 | Identifier Management | ⚠️ Partial | ✅ Full (lifecycle, CAE) |
| IA-5 | Authenticator Mgmt | ⚠️ Partial | ✅ Full (password protection, SSPR) |
| IA-5(1) | Password-based Auth | ⚠️ Partial | ✅ Full (protection, complexity) |
| IA-8 | Non-org Users | ⚠️ Partial | ✅ Full (guest governance) |
| SC-7 | Boundary Protection | ✅ Full | ✅ Full |
| SC-10 | Network Disconnect | ❌ None | ✅ Full (session controls) |
| SI-4 | System Monitoring | ❌ None | ⚠️ Partial (alerts, Identity Protection) |

---

### SCUBA Baseline - Full Coverage

| Control | Description | Current | After Roadmap |
|---------|-------------|---------|---------------|
| MS.AAD.1.1v1 | Legacy Auth Blocked | ✅ Full | ✅ Full |
| MS.AAD.2.1v1 | MFA All Users | ✅ Full | ✅ Enhanced (phishing-resistant) |
| MS.AAD.2.2v1 | MFA Privileged Users | ✅ Full | ✅ Enhanced (PIM + MFA) |
| MS.AAD.2.3v1 | MFA Role Activation | ❌ Manual | ✅ Full (PIM) |
| MS.AAD.3.1v1 | Security Defaults | ✅ Full | ✅ Full |
| MS.AAD.3.2v1 | CA Policies | ⚠️ Partial | ✅ Full (locations configured) |
| MS.AAD.3.3v1 | Guest Access Restricted | ✅ Full | ✅ Enhanced (access reviews) |
| MS.AAD.3.4v1 | Auth Methods | ⚠️ Basic | ✅ Full (policy configured) |
| MS.AAD.3.6v1 | Password Protection | ❌ Prepared | ✅ Full (enforced) |
| MS.AAD.3.7v1 | Sign-in Risk Policy | ✅ Full | ✅ Enhanced (CAE) |
| MS.AAD.3.8v1 | User Risk Policy | ✅ Full | ✅ Enhanced (CAE) |
| MS.AAD.4.1v1 | Privileged Cloud-only | ✅ Full | ✅ Full |
| MS.AAD.4.2v1 | Minimize Permanent | ❌ Manual | ✅ Full (PIM) |
| MS.AAD.4.3v1 | Global Admin Count | ⚠️ Manual | ✅ Automated (access reviews) |
| MS.AAD.5.1v1 | Banned Passwords | ❌ Prepared | ✅ Full (enforced) |
| MS.AAD.5.2v1 | Password Expiration | ✅ Full | ✅ Full |
| MS.AAD.6.1v1 | SSPR Enabled | ❌ None | ✅ Full |
| MS.AAD.7.1v1 | Logs Collected | ❌ None | ✅ Full (Log Analytics) |
| MS.AAD.7.2v1 | Risky Sign-ins | ❌ Manual | ✅ Automated (alerts) |

---

## Next Steps

### Immediate Actions (This Week)

1. **Review this roadmap** with security and compliance teams
2. **Prioritize gaps** based on organizational risk tolerance
3. **Create named locations** to unblock CA005 and CA008
4. **Set up Log Analytics workspace** for audit logging
5. **Schedule Phase 1 implementation** (2-week sprint)

### Script Development Backlog

**High Priority** (needed for Phase 1-2):

- [ ] `ConditionalAccess/Configure-NamedLocations.ps1`
- [ ] `Monitoring/Configure-DiagnosticSettings.ps1`
- [ ] `Monitoring/Configure-SecurityAlerts.ps1`
- [ ] `PIM/Configure-PIM.ps1`
- [ ] `IdentityGovernance/Configure-AccessReviews.ps1`
- [ ] `TenantConfiguration/Configure-SSPR.ps1`
- [ ] `TenantConfiguration/Configure-PasswordProtection.ps1`
- [ ] `TenantConfiguration/Configure-AuthMethods.ps1`

**Medium Priority** (Phase 3):

- [ ] `ApplicationGovernance/Configure-AppConsent.ps1`
- [ ] `ApplicationGovernance/Monitor-AppPermissions.ps1`
- [ ] `DeviceManagement/Configure-DeviceCompliance.ps1`
- [ ] `ConditionalAccess/Add-SessionControls.ps1` (enhance existing policies)

**Low Priority** (Phase 4):

- [ ] `TenantConfiguration/Configure-CrossTenantAccess.ps1`
- [ ] `ConditionalAccess/Configure-CAE.ps1`
- [ ] `TenantConfiguration/Configure-TermsOfUse.ps1`

### Documentation Backlog

- [ ] `DeviceManagement/INTUNE-INTEGRATION.md`
- [ ] `IdentityGovernance/LIFECYCLE-WORKFLOWS.md`
- [ ] `ThreatProtection/DEFENDER-INTEGRATION.md`
- [ ] `Monitoring/ALERT-PLAYBOOKS.md` (incident response procedures)
- [ ] `Monitoring/LOG-RETENTION-POLICY.md`

---

## Appendix: Risk Assessment

### Current Risk Posture (Before Roadmap)

**High Risks** (gaps with significant impact):

- ❌ **No audit logging**: Cannot detect or investigate incidents (FedRAMP AU-family)
- ❌ **No monitoring/alerts**: Delayed threat detection (SCUBA MS.AAD.7.2v1)
- ❌ **No PIM**: Excessive permanent privileged access (SCUBA MS.AAD.4.2v1)
- ❌ **CA policies incomplete**: CA005/CA008 non-functional without named locations

**Medium Risks** (manual processes or partial implementation):

- ⚠️ **Manual access reviews**: Privilege creep, stale access
- ⚠️ **No SSPR**: Help desk burden, user friction
- ⚠️ **Password protection not enforced**: Weak password risk
- ⚠️ **No device compliance**: CA003 ineffective

**Low Risks** (nice-to-have features):

- ⚠️ **No lifecycle workflows**: Manual provisioning delays
- ⚠️ **No CAE**: Delayed session revocation
- ⚠️ **No cross-tenant policies**: Limited partner collaboration

### Risk Posture After Phase 1-2 (Month 1)

**Eliminated Risks**:

- ✅ Audit logging operational
- ✅ Basic monitoring and alerting
- ✅ CA policies fully functional
- ✅ PIM implemented for privileged access

**Remaining Risks** (acceptable with compensating controls):

- ⚠️ Manual device compliance (if no Intune)
- ⚠️ Basic app governance (manual reviews)
- ⚠️ No advanced threat protection (Identity Protection provides baseline)

---

## Conclusion

The current implementation provides a **strong security foundation** with comprehensive Conditional Access policies and break-glass procedures. However, to achieve **full compliance** and **operational maturity**, the gaps identified in this roadmap must be addressed.

**Recommended approach**:

1. Execute Phase 1 immediately (critical logging and monitoring)
2. Execute Phase 2 within first month (PIM and access governance)
3. Evaluate Phase 3-4 based on operational needs and resource availability

**Compliance timeline**:

- After Phase 1: **~75% compliant** (critical gaps closed)
- After Phase 2: **~90% compliant** (full SCUBA coverage)
- After Phase 3: **~95% compliant** (enhanced security operations)
- After Phase 4: **100% compliant** (all optional enhancements)

**Resource requirements**:

- Phase 1-2: 1 security engineer, 2-4 weeks
- Phase 3: 1-2 engineers, 4-6 weeks
- Phase 4: Ongoing (evaluate quarterly)

This roadmap ensures a **secure, compliant, and operationally mature** Entra ID tenant for GCC Moderate.

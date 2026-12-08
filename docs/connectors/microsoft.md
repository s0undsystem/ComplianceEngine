# Microsoft estate: one permissions ask

Everything that authenticates against Entra, in one request to Security and
Infrastructure, on the app registration that already exists:
`evidence-collector-app` (`<APP_CLIENT_ID>`).

It was three separate conversations in the plan - Azure, Log Analytics, Intune
- and the Cortex evidence was headed for a fourth. Every one of them lands on
the same app registration and is approved by the same two teams, so asking
once is cheaper for everyone and gets the least-privilege review done in one
sitting instead of four.

## Three resources, not one

The SharePoint episode was a permission granted on the wrong resource: a
consent on the SharePoint API that the Graph calls could not see. The same
trap exists here twice over, so every permission below names the resource it
lives on.

| Resource | What it is | How it is granted |
|---|---|---|
| **Microsoft Graph** | Entra, Intune, Defender hunting, reports | Application permissions on the app registration, admin consent |
| **Azure Resource Manager** | subscriptions, NSGs, Front Door, workspaces | RBAC role assignments to the app's service principal |
| Defender for Endpoint API | `api.security.microsoft.com` | **Not requested** - see below |

The Defender for Endpoint API is deliberately absent. Its advanced hunting
endpoint began retirement in January 2026 in favour of the Graph security API,
and the device state we need is already exposed through Intune on Graph. Asking
for a resource Microsoft is winding down would be building on sand.

## Cortex is gone; Defender takes Requirement 5

The 2025 evidence for Requirement 5 was Cortex XDR - 11 firm pointers and 24
screenshots. Cortex is no longer in use; Defender for Endpoint is. Every one of
those artifacts has a Graph equivalent, and the equivalent is a population
where the screenshot was a page.

| 2025 artifact (Cortex) | Procedure | Graph equivalent |
|---|---|---|
| `XDR-CDEVDIs.jpg`, `CDEHQ-Cortex.jpg` - agents deployed | 5.2.1.a | hunting `DeviceInfo` (OnboardingStatus) joined to Intune `managedDevices` - every CDE device, onboarded or not |
| `Detects all known types_*.png` | 5.2.2 | `windowsProtectionState.malwareProtectionEnabled`, `productStatus`; Intune AV policy |
| `current via automatic updates_*.png` | 5.3.1.a/b | `windowsProtectionState.signatureUpdateOverdue`, `signatureVersion`, `engineVersion` per device |
| `ScanningProfile_NoExceptions_*.png` | 5.3.2.a/c, 5.3.2.1 | `realTimeProtectionEnabled`, `lastQuickScanDateTime`, `quickScanOverdue`; AV policy exclusions |
| `MalwareProtectionForAll_*.png`, `Cortex-Scan_USB.png` | 5.3.3.a/b/c | Intune AV policy (removable media scanning) via `deviceManagement/configurationPolicies` |
| `Permission Mgmt_NonAdminRole_*.png` | 5.3.5.a | `tamperProtectionEnabled` per device; AV policy |
| Sample of audit logs | 5.3.4 | hunting `AlertInfo` / `DeviceEvents` (AntivirusDetection) |

5.4.1 anti-phishing stays with Mimecast. Defender for Office 365 policy is only
readable through Exchange Online PowerShell, which is the certificate-and-
`-Organization` world this project was built to leave behind.

## Is Defender really the whole of what Cortex gave us?

Almost - with two conditions and one item that was never Defender's.

**Servers.** Most of the CDE is servers and VDI hosts, not Intune-enrolled
laptops, and `windowsProtectionState` exists only for Intune-managed devices.
So the per-device anti-malware state for the rest has to come from Defender's
own assessment tables through Graph hunting:

- `DeviceTvmSecureConfigurationAssessment` - one row per device per check,
  `IsCompliant` / `IsApplicable`, with `ConfigurationSubcategory == 'Antivirus'`
  covering real-time protection, signature currency, tamper protection and the
  rest. Microsoft's own example query on the table is "devices with
  non-compliant antivirus configurations". It covers every onboarded device,
  Intune or not.
- `DeviceInfo` - `OnboardingStatus` for the deployed-on-all question, 5.2.1.
- `AlertInfo`, `DeviceEvents` - detections and scan events, 5.3.4.

**Condition 1 - these tables are not in Sentinel.** Microsoft states the TVM
tables are exposed in Sentinel for schema only and return no data there. They
must be queried through Defender XDR advanced hunting, which is exactly what
`ThreatHunting.Read.All` on Graph is for. The ask is right; a Sentinel-only
plan would have been wrong.

**Condition 2 - licence.** Secure configuration assessment is Defender
Vulnerability Management, which comes with Defender for Endpoint Plan 2. On
Plan 1 those tables are empty and the server-side AV state has no API source.
Confirm the plan before relying on it.

**State is not policy.** The two device permissions prove what each device is
doing. The Cortex screenshots also showed what was *configured* - scanning
profile exclusions, removable-media scanning, scan schedule - and that is
policy, read with `DeviceManagementConfiguration.Read.All` for Intune-managed
policy or from the AD GPO export for GPO-managed servers. The third Graph
permission is on the ticket for that reason.

**One Cortex item was never Defender's.** `Unit 42 First Responder
Training-20251106.pdf` on 12.10.4.1.b is an incident-response training record -
a human artifact under any vendor. And 5.4.1 anti-phishing stays with Mimecast.

## Every 2025 item, verified against a call and a permission

102 attachments from the 2025 assessment resolve to a Microsoft system - by
filename, by the thread they hang on, or by the task's team prefix. Each row
below is a group of those items; the right-hand columns are the API that
replaces them and the permission that call needs, checked against the API
reference page rather than remembered.

| 2025 evidence | Procedures | Replaced by | Resource: permission |
|---|---|---|---|
| Azure Firewall rulebases, NAT ("NAT built in functionality of cloud azure firewall") | 1.2.1, 1.3.x, 1.4.1.a, 1.4.5 | `Microsoft.Network/azureFirewalls`, `firewallPolicies` via Resource Graph | ARM: `Reader` |
| NSG rules, segmentation | 1.2.1, 1.4.4.b, 11.4.5.a | `networkSecurityGroups` via Resource Graph | ARM: `Reader` |
| "All traffic is TLS 1.3" (Cloud), AFD config screenshots x10 | 1.2.6.a, 4.1.1.d | Front Door custom-domain TLS settings (`Microsoft.Cdn/profiles/.../customDomains` minimumTlsVersion), App Service `minTlsVersion` | ARM: `Reader` |
| WAF for public-facing apps | 6.4.2, 1.3.x | `frontDoorWebApplicationFirewallPolicies` (mode, rules) | ARM: `Reader` |
| Pre-production separated from production (Cloud team) | 6.5.3.c | subscriptions / resource groups / NSGs by environment tag | ARM: `Reader` |
| Certificate inventory (Azure thread) | 4.2.1.1.b | Front Door managed certificates (ARM) + Key Vault certificate metadata | ARM: `Reader` + **`Key Vault Reader`** |
| **KEK "documentation from Azure"**, key inventory, key storage | 3.5.1.a, 3.6.1.1, 3.6.1.2, 3.7.x | Key Vault key metadata: type, size, enabled, created, expiry, rotation policy - never material | **`Key Vault Reader`** on the vault(s) holding the CDE KEK (data-plane; `Reader` does not cover it) |
| Azure RBAC role assignments, PIM for Azure resources | 7.2.2, 7.3.x | `roleAssignments`, `roleEligibilitySchedules` (ARM) | ARM: `Reader` |
| Bastion / jump host configuration | 2.2.7 | `Microsoft.Network/bastionHosts` | ARM: `Reader` |
| Workspace retention, per-table retention, data export | 10.5.1, 10.3.3, 10.3.2 | workspace, `tables`, `dataExports` | ARM: `Log Analytics Reader` |
| Which event types are captured (10.2.1.x, 10.2.2) | 10.2.x | table presence and counts, Sentinel `dataConnectors`, resource `diagnosticSettings` | ARM: `Log Analytics Reader` + `Microsoft Sentinel Reader` + `Reader` |
| FIM / change detection screenshots | 10.3.4, 11.5.2 | `ConfigurationChange` table query | ARM: `Log Analytics Reader` (includes `workspaces/query/read`) |
| Analytics rules, incidents raised and closed, periodic review | 10.4.1.1, 10.4.2.b, 10.4.2.1, 10.4.3 | `alertRules`, `incidents` | ARM: `Microsoft Sentinel Reader` |
| "Firewall forwards logs to Sentinel; alerts come from the SIEM" | 11.5.1.c | Sentinel analytics rules on the Palo Alto connector | ARM: `Microsoft Sentinel Reader` |
| **"IDS/IPS: no firewall IDS/IPS configured, using M Defender only"** | 11.5.1.a/b | Defender network protection state per device (`windowsProtectionState.networkInspectionSystemEnabled`), Intune AV/ASR policy, hunting `AlertInfo` | Graph: `DeviceManagementManagedDevices.Read.All`, `DeviceManagementConfiguration.Read.All`, `ThreatHunting.Read.All` |
| Intune security baseline PDF, macOS configuration, build standards | 2.2.1.a, 2.2.6.a, 2.2.x, 1.5.1 | `configurationPolicies` (settings catalog, baselines), `deviceConfigurations`, `deviceCompliancePolicies`, `intents` | Graph: `DeviceManagementConfiguration.Read.All` |
| Agents deployed on all CDE components (Cortex VDI/HQ screenshots) | 5.2.1.a | hunting `DeviceInfo` OnboardingStatus joined to Intune `managedDevices` | Graph: `ThreatHunting.Read.All`, `DeviceManagementManagedDevices.Read.All` |
| Detects all known types; malware protection for all | 5.2.2, 5.3.3.a/b | `windowsProtectionState.malwareProtectionEnabled`, `productStatus`; AV policy | Graph: `DeviceManagementManagedDevices.Read.All`, `DeviceManagementConfiguration.Read.All` |
| Current via automatic updates | 5.3.1.a/b | `signatureUpdateOverdue`, `signatureVersion`, `engineVersion` per device | Graph: `DeviceManagementManagedDevices.Read.All` |
| Scanning profile, no exceptions; periodic scans | 5.3.2.a/b/c, 5.3.2.1 | `realTimeProtectionEnabled`, `lastQuickScanDateTime`, `quickScanOverdue`; AV policy exclusions | Graph: as above |
| USB / removable media scanning | 5.3.3.c | AV policy (settings catalog) | Graph: `DeviceManagementConfiguration.Read.All` |
| Users cannot disable protection (Permission Mgmt screenshots) | 5.3.5.a | `tamperProtectionEnabled` per device; AV policy | Graph: `DeviceManagementManagedDevices.Read.All` |
| Anti-malware audit logs sample | 5.3.4 | hunting `AlertInfo`, `DeviceEvents` (AntivirusDetection); Sentinel for >30 days | Graph: `ThreatHunting.Read.All`; ARM: `Microsoft Sentinel Reader` |
| User account lists, disabled/inactive accounts | 8.2.1, 8.2.2, 8.2.6 | `users` with `signInActivity` | Graph: `User.Read.All` + `AuditLog.Read.All` (signInActivity needs both) |
| MFA for CDE and admin access (11 mentions across 8.4.x, 8.5.1) | 8.4.1, 8.4.2, 8.4.3, 8.5.1 | Conditional Access policies; MFA registration report | Graph: `Policy.Read.All`, `AuditLog.Read.All` |
| Who can read audit logs | 10.3.1 | group members | Graph: `GroupMember.Read.All` |
| Directory roles; PIM annual review screenshot | 7.2.1, 7.2.5.1.c | `directoryRoles`, `roleAssignmentSchedules` | Graph: `RoleManagement.Read.Directory` |
| Group membership by title/department (identity governance page) | 7.2.2 | groups + members; access packages if used | Graph: `GroupMember.Read.All`; `EntitlementManagement.Read.All` **only if access packages are in use** |

### Corrections this pass made

- **11.5.1 moves from Palo Alto to Defender + Sentinel.** The 2025 thread says it
  outright: "IDS/IPS: no firewall IDS/IPS configured, using M Defender only",
  and "alerts come from the SIEM, the firewall forwards the logs". The Palo
  Alto profile exports filed for 11.5.1.a were licensing and rule examples, not
  the mechanism. No new permission - Defender's network protection state and
  Sentinel's rules were already on the list - but the collector that claims
  11.5.1 is a different one.
- **Key Vault was a hole.** 3.5.1.a records the KEK as Azure-held. Key metadata
  is data-plane; `Reader` at the management group sees the vault exists and
  nothing inside it. `Key Vault Reader` reads names, types, sizes, dates and
  rotation policy and can never read key material or secret values - which is
  exactly the boundary an evidence tool should sit on. Added.
- **`signInActivity` needs `AuditLog.Read.All` alongside `User.Read.All`.**
  Already on the list for the MFA report, so no addition - but worth knowing
  why it is there twice over.
- **Entitlement management is conditional.** If 7.2.2's provisioning runs
  through access packages, `EntitlementManagement.Read.All` is the read; if it
  is scripts against groups, `GroupMember.Read.All` already covers it. The
  ticket asks which.

### Confirmed not needed

- **Defender for Endpoint API** - retiring; every device-state field used above is on Graph.
- **Azure Policy compliance** - `Reader` lacks `policyStates/queryResults/action`; deferred.
- **Defender for Cloud** (`Security Reader`) - no 2025 evidence came from it.
- **Entra password protection / smart lockout** (`Directory.Read.All` for directory settings) - 8.3.x was evidenced from on-prem AD GPO, not Entra.
- **Purview, Exchange / Defender for Office 365** - no evidence; PowerShell-only.

## The ticket

**Short description:** Read-only Graph permissions and Azure RBAC for
`evidence-collector-app` - automated PCI evidence collection

**Description**

GRC is automating PCI DSS evidence collection. The app registration
`evidence-collector-app` (`<APP_CLIENT_ID>`) is already collecting to
SharePoint with the federated credential you set up. This request adds the
read permissions for the Microsoft-managed sources so we stop asking Cloud,
Desktop and Cybersecurity for exports and screenshots at audit time. Last year
that was 102 files - most of them screenshots - across Requirements 1, 2, 3,
4, 5, 6, 7, 8, 10 and 11.

Everything requested is read-only. Nothing here can change a setting.

**1. Microsoft Graph - application permissions, admin consent**

```
DeviceManagementConfiguration.Read.All    Intune baselines and AV policy        Req 2, 5
DeviceManagementManagedDevices.Read.All   device inventory, Defender AV/IDS state  Req 5, 11
ThreatHunting.Read.All                    Defender advanced hunting             Req 5, 11
User.Read.All                             user accounts                         Req 8
GroupMember.Read.All                      group membership                      Req 7, 10
RoleManagement.Read.Directory             directory roles, PIM assignments      Req 7
Policy.Read.All                           Conditional Access                    Req 8
AuditLog.Read.All                         MFA registration report, sign-in activity  Req 8
```

**2. Azure RBAC - role assignments to the app's service principal**

```
Reader                      scope: the CDE management group (or in-scope subscriptions)
Log Analytics Reader        scope: the Log Analytics workspace holding CDE logs
Microsoft Sentinel Reader   scope: the same workspace
Key Vault Reader            scope: the key vault(s) holding the CDE key-encrypting key
```

`Key Vault Reader` reads key and certificate metadata - names, types, sizes,
expiry, rotation policy - and cannot read key material or secret values.

Please confirm: the subscription, resource group and workspace name; whether
more than one workspace holds in-scope logs; the name of the key vault holding
the KEK; and whether Entra access packages are used for CDE access provisioning
(if so, add `EntitlementManagement.Read.All` to the Graph list).

**Not requested:** the Defender for Endpoint API (retiring; Graph covers it),
Azure Policy compliance queries, Purview, Exchange. No write permission of any
kind.

**Verification:** each permission surfaces in the token's `roles` claim and each
RBAC assignment in the first API call, so I can confirm within minutes of the
change and close the ticket.

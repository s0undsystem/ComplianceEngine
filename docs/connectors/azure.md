# Azure connectors

Azure is not one connector. The controls it can serve sit behind **four
different APIs**, each with its own permission and its own evidence character.
Building them as one thing would mean asking for the union of all the
permissions up front and getting stuck on the largest.

## How we know what belongs here

The reach figures below come from the 2025 assessment, not from guesswork. The
Asana dump (826 tasks, 713 comments, 531 attachments) was swept for any Azure
signal, and the controls whose source was only visible inside a screenshot were
opened and classified individually.

That correction matters. An earlier estimate of "74 Azure controls" came from
matching technology tags and was a **ceiling, not evidence**. The measured
figure is 29 controls with any Azure signal, and of those only a third are
machine-collectable configuration.

| Class | Count | Note |
|---|---|---|
| Collectable configuration | 9 | Azure Firewall, NAT, RBAC, workspace config, time sync |
| Vendor documentation only | 7 | `learn.microsoft.com` pages, `Azure PCI Guidance.pdf` |
| Narrative / attestation | 2 | e.g. 1.4.3 anti-spoofing is a written position, not a setting |
| Different Microsoft product | 6 | Intune baselines, Defender, Sentinel, PIM |
| False positives | 5 | visitor logs, on-prem AD service accounts |

The middle three classes cannot be automated and should not count toward
automation coverage. Vendor documentation is a one-time hashed artifact, not a
quarterly collector.

## The four pieces, in build order

### 1. Log Analytics + Sentinel  — build first

The biggest confirmed cluster, and the evidence is unambiguous: retention
settings and rule inventories are facts, not arguments.

| Control | Evidence | API |
|---|---|---|
| 10.5.1.b | per-table retention (analytics vs total) | `.../workspaces/{ws}/tables` |
| 10.4.1.1 | Sentinel analytics rules, enabled state | `Microsoft.SecurityInsights/alertRules` |
| 10.3.3 | log export to durable storage | `.../workspaces/{ws}/dataExports` |
| 10.3.2 | workspace access + export configuration | workspace `GET` + `dataExports` |
| 10.4.2.b, 10.4.3 | incidents raised and closed | `Microsoft.SecurityInsights/incidents` |
| 10.2.1.x | which event types are being captured | table presence + diagnostic settings |

Permissions: `Log Analytics Reader` and `Microsoft Sentinel Reader` on the
workspace.

### 2. Resource Graph — build second

Configuration inventory at scale via KQL. Genuinely good at ARM resource
*properties*: NSG `securityRules`, Azure Firewall policy, storage encryption,
SQL TDE, tags, inventory.

Serves roughly 9-12 controls, mostly Requirement 1 network configuration plus
Requirement 3 encryption settings.

Permission: `Reader` at the CDE management group or the in-scope subscriptions.
Resource Graph respects RBAC, so that single grant bounds everything the
collector can ever see.

**Unreliable for diagnostic settings** - they are child resources with patchy
Resource Graph coverage. Use Azure Policy compliance state instead, which has
the side benefit of being continuous rather than point-in-time.

### 3. Microsoft Graph — build third

Not optional, and not only Requirement 7. Control 10.3.1 ("read access to audit
logs is limited to those with a job-related need") is evidenced by Entra group
membership, so the Requirement 10 cluster is not complete without it.

Serves Entra users, groups, directory roles, PIM assignments and Conditional
Access policies.

Permissions are tenant-wide (`Directory.Read.All`, `RoleManagement.Read.Directory`,
`Policy.Read.All`) and therefore a much larger conversation than `Reader`. Worth
sequencing after the first two have proven the pattern.

### 4. Endpoint and device — build last

Intune device configuration baselines (2.2.1.a, 2.2.6.a) and Defender
(11.5.1.x). Both are Microsoft Graph `deviceManagement` and Defender APIs
rather than ARM, and the Defender controls currently carry an open question
about whether IDS/IPS is configured at all.

## Design rule: prove structure, not content

Several Requirement 10 controls ask whether logs *record* particular fields.
The temptation is to dump log rows as evidence. Do not.

Query the schema and the counts, never the payload. `getschema` and
`summarize count()` prove the field exists and events are flowing without
putting cardholder data or personal data into the evidence store. A single
redacted sample is acceptable where a schema alone is unconvincing; a bulk
export never is.

This is also what keeps the evidence store out of PCI scope for data it has no
business holding.

## Prerequisite: verify the CDE tag actually landed

Resources are tagged for PCI scope. Tag *coverage* is a separate question, and
it is one query:

```kql
resources
| where isnull(tags['pci-scope']) or tags['pci-scope'] == ''
| project id, type, subscriptionId, resourceGroup
```

Anything returned is either out of scope or a scoping gap. Run this before
building on top of the tag, because three of the most common conditions
attached to these controls are scope conditions:

- `all-in-scope` - all in-scope components
- `provide-inventory` - full inventory or list required
- `qsa-sampled` - the assessor picks the sample

With a trustworthy tag, all three become a `where` clause plus a population
you can hand over. Without one, every collector is guessing.

Enforcing the tag with Azure Policy turns scope validation continuous, which is
itself evidence for 12.5.2.

## Two findings from the 2025 evidence

**Sentinel has disabled analytics rules.** "Egress C2 Traffic detected" and
"Mimecast - Gmail VIP Phishing Email" both showed Disabled on the first page of
eight. A screenshot hides that; a full pull of all 382 rules surfaces it. If
those rules matter for 10.4.1.1 this is a gap to close before an assessor finds
it.

**One WAF artifact came from a Dev subscription.** The 6.4.2 evidence was a
Front Door WAF policy named `exdev...` under "Example Org Dev-Test". If the in-scope
production WAF is a different policy, that artifact does not prove the control.

<p align="center">
  <img src="docs/assets/rocket.gif" alt="" width="360">
</p>

# Compliance Engine

Automated PCI DSS v4.0.1 evidence collection. Collectors read configuration and
records from the systems that hold them, the output is hashed and filed in the
SharePoint evidence library with a provenance envelope, a pointer carrying the
digest is written into the control graph, and the manifest of every digest is
committed to git after each run. A weekly job re-downloads every artifact and
re-hashes it against the manifest. Evidence that passes its cadence reads as
absent until it is collected again.

The package is `ce` under `src/`; the CLI is `cli.py`. Python 3.10 or later,
`pyyaml` is the only hard dependency.

## Contents

- [Making this yours](#making-this-yours)

1. [Architecture](#1-architecture)
2. [Repository layout](#2-repository-layout)
3. [The control graph](#3-the-control-graph)
4. [Status model](#4-status-model)
5. [Collectors](#5-collectors)
6. [Authentication](#6-authentication)
7. [Evidence lifecycle](#7-evidence-lifecycle)
8. [The evidence store](#8-the-evidence-store)
9. [Pipelines](#9-pipelines)
10. [Systems reachable only from inside](#10-systems-reachable-only-from-inside)
11. [Generated diagrams](#11-generated-diagrams)
12. [Shared responsibility and the GRC team](#12-shared-responsibility-and-the-grc-team)
13. [Asana](#13-asana)
14. [Outputs for people](#14-outputs-for-people)
15. [Running it locally](#15-running-it-locally)
16. [Adding a collector](#16-adding-a-collector)
17. [Working on this with Claude Code](#17-working-on-this-with-claude-code)
18. [Tests and validation](#18-tests-and-validation)
19. [Integrity model and its limits](#19-integrity-model-and-its-limits)
20. [What is not automated](#20-what-is-not-automated)

## Making this yours

This repository is a working engine with an example organisation filled in.
Nothing in it identifies a real company: the organisation ("Example Org"), its
brands, hostnames (`example.org`, `corp.example.internal`), sites (Site A, B,
C), hosts (`CDE-HOST-nn`, `FW-nn`), resource groups (`rg-prod-*`), people (GRC
Analyst A, B, C) and service providers (Northfield Bank, Meridian Pay,
GiveFlow, MailHouse) are fictional. Angle-bracket values such as
`<SUBSCRIPTION_ID>` are placeholders that must be replaced before anything
runs. Files that need your values carry a `FILL IN` comment:
`grep -rn "FILL IN" .` lists them all.

Work through it in this order.

1. **Credentials.** `cp .env.example .env` and fill in only the systems you
   have. Private keys go in `~/.config/ce/`, never in the repository. Run
   `python cli.py connect` to see what the engine thinks is configured.
2. **Evidence store.** Create a SharePoint site and an app registration with
   per-site write permission, then set `AZURE_TENANT_ID`,
   `SHAREPOINT_CLIENT_ID`, `SHAREPOINT_SITE`, `SHAREPOINT_LIBRARY` and
   `SHAREPOINT_ROOT`. Section 6 covers the four authentication modes.
3. **Your team.** Edit `graph/team.yaml`: the people on your GRC team, the
   team names that own systems (lanes), and who reviews each requirement
   (gates). The lane names must match the `owner` values you use in step 4.
4. **Your systems.** Edit `graph/systems/systems.yaml`. Delete the systems you
   do not run, correct the `owner` of the ones you do, and add your own. A
   control's source must resolve to an id in this file or `validate` fails.
5. **Your collectors.** In `graph/collectors/*.yaml`, replace the placeholders:
   - `microsoft.yaml`: subscription id, Sentinel resource group and workspace,
     the host list inside the KQL queries, and the resource-group labels.
   - `network.yaml`: your firewalls' names, management addresses and sites.
   - `web.yaml` and `client-side.yaml`: your GitHub organisation and
     repositories, public hostnames and payment pages.
   - `scanning.yaml`: your scanner's asset groups.
   - `salesforce.yaml` and `awareness.yaml`: these read whatever tenant the
     credentials point to, so they usually need no change.
   Remove any collector for a product you do not use.
6. **Your account data flows.** The seven files in `dataflows/` are examples
   of the shape. Rewrite one per channel that card data really passes through
   in your organisation, and have the owning team fill in `reviewed_by` and
   `reviewed_on`.
7. **Your assessment.** The control tree in `graph/pci-dss/` carries the
   structure of PCI DSS v4.0.1 with titles in our own words and no
   organisation data. To attach your assessor's request list, export it to
   CSV and run `python cli.py import-qsa <csv> --confirm`. The importer splits
   request text on the marker `Assessor Guidance`; if your assessor's workbook
   uses another heading, change `_GUIDANCE_SPLIT` in `src/ce/qsa_import.py`
   and `src/ce/asks.py`. Record applicability decisions (for example
   service-provider-only requirements for a merchant) on the control nodes.
8. **Asana (optional).** Set `ASANA_TOKEN` and either `ASANA_PORTFOLIO_GID` or
   `ASANA_TEAM_GID`. No board or workspace id is built in. Project discovery
   matches the pattern `<year> PCI Task List`; pass your own pattern if your
   boards are named differently.
9. **Pipelines.** In the GitHub repository settings, create the variables and
   secrets the workflows in `.github/workflows/` reference (`vars.*` and
   `secrets.*`), and add a federated credential on your app registration
   whose subject matches your own organisation and repository (section 6).
10. **Certificates.** No certificate ships here. `certs/README.md` has the
    command to generate the Salesforce Connected App pair.

Then check your work:

```sh
python cli.py validate        # the graph, systems and collectors agree
pytest                        # the suite runs against fakes, no network
python cli.py collect --help  # dry-run a collector before confirming
```

`evidence-manifest.json` and `status.json` are not shipped. The first sealed
collection run and the first status write create them, and from then on they
are committed after every run.

The name, the `ce` package, the cube mark in `src/ce/brand.py` and the page
titles are the only branding. Change them in `pyproject.toml`, `brand.py`,
`heatmap.py` and `webapp.py` if you want your own.

## Terms used throughout

| Term | Meaning |
|---|---|
| Control, evidence item | A node in the PCI tree. An evidence item is the one the assessor reviews: a testing procedure, or a sub-requirement that carries its own evidence types. Section 3 |
| Collector | Code plus a YAML definition that reads one system and produces an artifact for a set of evidence items. Section 5 |
| Claim (`satisfies`) | The list on a definition of which evidence items its artifact answers. Changing a claim changes coverage. Section 5 |
| Payload | The evidence file a collector produced: the JSON, zip or SVG. Section 5 |
| Digest | The SHA-256 hash of a file's bytes. The payload digest is the hash of the evidence file as collected. Section 7 |
| Envelope | The JSON cover sheet stored beside every payload: collector, system, time, identity, claims, and the payload digest. Section 5 |
| Provenance | The part of the envelope the collector adds about how it got the data: queries run, scope, auth method, counts. Section 5 |
| Pointer | The entry on a control that names a stored artifact: digest, store item id, collection time, expiry, status. Section 7 |
| Supersede | What happens to the previous pointer from the same collector when a new one arrives: it stays, marked as history, and stops speaking for the present. Section 7 |
| Manifest | `evidence-manifest.json`: every artifact and envelope ever filed, with its digest, committed to git. Section 7 |
| Seal | Writing the manifest and committing it. Section 7 |
| Verify | Re-downloading every manifest entry from the store and re-hashing it; verdicts are ok, altered, missing, unverifiable. Section 7 |
| Expiry, cadence | How long a pointer counts as current, from the collector's cadence or the control's ask flags; an expired pointer reads as not collected. Section 4 |
| Status | The rollup of a control's pointers: pass, fail, error, partial, not-collected, manual, not-applicable. Section 4 |
| Finding | A `fail` from a collector: evidence was collected and the control is not met. Section 4 |
| Lane, obligation | A team that must supply part of a control's evidence, and the record of that on the control. Section 12 |
| Gate | The GRC owner of a requirement. Section 12 |
| Applicability | A recorded determination that a control does not apply, with the date it took effect. Section 3 |
| Store | The SharePoint library that holds the bytes. Canonical files sit under `_Canonical`; the assessors' copies sit under `QSA Evidence`. Section 8 |
| Outbox | A folder of payloads and envelopes produced outside the pipeline and pushed for `ingest.yml` to verify and store. Section 10 |
| Task list | The CSV of every evidence item with its source, status and artifact, for the assessor's completeness review. Section 14 |

## 1. Architecture

```mermaid
flowchart LR
    subgraph sources [Source systems]
        A1[Azure, Entra, Intune,<br/>Defender, Sentinel, Key Vault]
        A2[Salesforce, Fortra,<br/>Mimecast, GitHub, SSL Labs]
        A6[PAN-OS firewalls<br/>management network]
    end
    subgraph runtime [Runtime]
        R1[GitHub-hosted runner<br/>collect.yml, weekly]
        R2[Self-hosted runner<br/>on the management segment]
    end
    PX[DMZ egress proxy<br/>optional, see note]
    subgraph engine [Engine]
        C[Collector<br/>Result + Artifact]
        E[Envelope<br/>provenance, payload digest]
        P[Pointer on the control<br/>digest, item id, expiry]
        M[evidence-manifest.json]
    end
    subgraph outputs [Outputs]
        S[(SharePoint library<br/>bytes + metadata)]
        G[(git<br/>graph/ + manifest)]
        U[Operator UI, heat map,<br/>task-list CSV]
        AS[Asana 2026 boards<br/>comments, completions]
    end
    R1 -.-> PX -.-> A1 & A2
    R1 --> A1 & A2
    R2 --> A6
    R1 & R2 --> C --> E --> S
    E --> P --> M --> G
    G --> U
    P --> AS
    S -.->|weekly verify re-hash| M
    style PX stroke-dasharray: 5 5
```

Two runners, one pipeline. Cloud and SaaS systems are read from GitHub-hosted
runners. Systems that are only reachable from inside the network are read from
a self-hosted runner on the management segment, which registers with GitHub
and polls outbound; nothing inbound is opened. Both run the same workflow and
the same code.

The dashed proxy is the QSA's recommendation: route the runner's traffic to
in-scope systems through a DMZ egress proxy so there is one controlled path
and one place to log it. It is drawn, not built. The proxy would carry traffic
to CDE systems and so would be a connected-to component itself, with its own
hardening, logging and evidence. Unless that trade is wanted, the runners talk
to the systems directly over TLS with per-system read-only identities, which
is the position today.

Three stores, three jobs:

- **SharePoint** holds the bytes. Every artifact and its envelope, with
  list-item metadata saying which controls it answers.
- **git** holds the index and the notary. `graph/` says what each control
  needs and which stored artifact satisfies it; `evidence-manifest.json` is the
  digest of every artifact ever filed. A commit hashes its tree and parent, so
  a recorded digest cannot be changed without rewriting visible history.
- **GitHub Actions** is the runtime, on hosted runners for cloud and SaaS
  systems and a self-hosted runner for the management segment. It
  authenticates to Microsoft through a federated credential, so no Microsoft
  secret exists anywhere.

## 2. Repository layout

```
cli.py                     every command; see section 15
src/ce/
  model.py                 ControlGraph: nodes, edges, status rollup, applicability
  loader.py                YAML tree -> records, JSON Schema validation
  evidence.py              capture, dated names, supersession, seal, verify, due, outbox
  sharepoint.py            Graph API client for the library: upload, metadata, copy, verify
  organize.py              per-sub-requirement browse folders (copies)
  lanes.py                 shared responsibility: obligations, lane status, rollup
  export.py                the task list CSV
  status.py                status.json: what ran, when, with what result
  asana_sync.py            comments and completions on the 2026 boards
  msauth.py                Microsoft identity over GitHub OIDC (Graph, ARM, Log Analytics, Key Vault)
  github_auth.py           GitHub App installation tokens
  http.py                  one urllib transport: retries, pacing, error explanation
  webapp.py + ui/          the operator UI (single page, hash-routed)
  heatmap.py               dependency-free static coverage page
  collectors/
    base.py                Collector, Result, Artifact, envelope
    microsoft.py           declarative Graph / ARM / Resource Graph / KQL / Key Vault requests
    azure_topology.py      Resource Graph -> topology data
    azure_diagram.py       topology data -> Graphviz DOT -> SVG
    dataflow.py            declared account data flows -> DOT -> SVG
    panos.py               PAN-OS XML API, pushed Panorama config
    salesforce.py          SOQL / Tooling over the JWT bearer flow
    fortra.py, mimecast.py, github.py, ssl_labs.py, client_side_scripts.py,
    web_redirect.py, source_defense*.py, file_drop.py
graph/
  pci-dss/1.yaml .. 12.yaml   control nodes, GENERATED from the QSA workbook; pointers,
                              obligations and applicability are hand-owned and survive re-import
  systems/systems.yaml        source system vocabulary, owners, tickets
  collectors/*.yaml           collector definitions: what to read, which controls it answers
  team.yaml                   GRC lanes and requirement gates
  mappings/, iso-42001/       crosswalk edges and other frameworks (one edge today)
dataflows/*.yaml           declared account data flows, one per channel
schemas/*.schema.json      six strict schemas: control, evidence, system, collector, mapping, team
docs/connectors/*.md       per-system notes: what the 2025 evidence was, what the API returns instead
certs/                     public certificate for the Salesforce Connected App
.github/workflows/         collect, evidence, ingest, ci, store-ls, store-fetch, store-organize, azure-diagnostics
evidence-manifest.json     committed digest manifest
status.json                committed run record
```

Classification of a YAML file is by directory, never by content. A malformed
file is reported against the contract it was filed under.

## 3. The control graph

`ControlGraph.load()` reads every YAML under `graph/`, validates each record
against its schema (unknown keys are errors), and returns `(graph, errors)`.
Duplicate ids, dangling parents, unresolvable systems and collector claims on
controls that do not exist are load errors; CI fails on any of them.

### Node kinds

```mermaid
flowchart TB
    R[requirement<br/>PCI-8] --> S[sub-requirement<br/>PCI-8.3.6]
    S --> T1[testing-procedure<br/>PCI-8.3.6.a]
    S --> T2[testing-procedure<br/>PCI-8.3.6.b]
    S2[sub-requirement with its own evidence types<br/>PCI-8.2.8] 
```

An **evidence item** is a testing procedure, or a sub-requirement that carries
`evidence_types` of its own because PCI numbers its sole procedure with the
requirement's own ref. Collectors claim items, never requirements; a claim
on a parent node is invisible to the rollups.

### Fields on a node

| Field | Meaning |
|---|---|
| `id`, `framework`, `ref`, `kind`, `parent`, `title` | identity and tree position; the title is our own paraphrase, never the standard's text |
| `evidence_types` | the artifacts the QSA's workbook asks for, as slugs |
| `method` | whether a machine could ever satisfy it: `technical-config`, `log-or-result`, `third-party-report`, `policy-document`, `observation` |
| `technology` | category of system that holds the evidence (`nsc`, `audit-log`, `mfa`), the bridge to `sources` |
| `ask_flags` | structured facts from the assessor's prose: sample selection, history window, cadence |
| `sources` | candidate systems with `basis` and `confidence`, mined from the 2025 boards |
| `evidence` | pointers to stored artifacts, see section 7 |
| `obligations` | lanes: which teams must each supply evidence, see section 12 |
| `applicability` | a `not-applicable` determination with `effective_from`, inherited by children |
| `external_ref` | QSA workbook row ids and Asana task ids |

Only `owner`, `source_url`, `evidence`, `sources`, `obligations`,
`applicability` and `attestation` are hand-owned; a re-import of the workbook
rebuilds everything else and preserves these.

## 4. Status model

`graph.status_of(id)` folds a node's pointers into one status.

```mermaid
flowchart TD
    A{applicability says<br/>not-applicable and in effect?} -->|yes| NA[not-applicable]
    A -->|no| B{any pointers?}
    B -->|no| NC[not-collected]
    B -->|yes| C[drop superseded pointers<br/>treat expired as not-collected]
    C --> D{node has obligations?}
    D -->|no| E[first match in precedence:<br/>fail, error, partial, not-collected, manual, pass]
    D -->|yes| F[status per lane, then rollup]
    F --> G{all lanes met?}
    G -->|yes| E
    G -->|some| P[partial, or fail if a met lane failed]
    G -->|none, but unlaned evidence exists| P
    G -->|none| NC
```

Rules that matter:

- A pointer past `expires_at` counts as not collected. Stale evidence is absent
  evidence. Expiry comes from the collector's cadence (quarterly 92 days,
  6-months 183, annual 365) or from the control's `ask_flags`.
- A superseded pointer never speaks for the present. It stays on the node and
  in the manifest because it is still evidence of its period.
- `fail` from a collector is a finding against the control (for example a
  firewall rule with any/any, or a data-flow drawing nobody has reviewed), not
  a collection failure. Collection failures are `error`.

## 5. Collectors

### Contract

```python
class Collector:
    kind = "api"            # api | export | log-query | attestation, must match the definition
    def __init__(self, definition: dict): ...
    def run(self) -> Result   # Result(status, artifact: Artifact | None, detail, provenance)
```

`Artifact` is `filename`, `data` bytes, `content_type`. The base class builds
the **envelope** for every result:

| Envelope field | Content |
|---|---|
| `ce_envelope` | envelope schema version |
| `collector`, `kind`, `system` | the definition that ran |
| `collected_at`, `collected_by`, `tool_version` | when, as whom (`ce-cli` in CI), which build |
| `status`, `detail` | the collector's verdict and one-line summary |
| `satisfies` | the control ids the definition claims |
| `payload_filename`, `payload_sha256`, `payload_bytes`, `payload_content_type` | the artifact it covers |
| provenance | whatever the implementation adds: queries run, scope, counts, auth method. It cannot overwrite the fields above |

The envelope is stored beside the payload and hashed into the manifest with
it, so a swapped payload stops agreeing with its cover sheet.

### Definitions

Definitions live in `graph/collectors/*.yaml`, not in code, because a
collector's claims are compliance logic and belong in a reviewed diff:

```yaml
- id: salesforce-sessions
  name: Salesforce login history with TLS protocol and cipher per session
  system: salesforce            # must resolve under graph/systems
  kind: api
  cadence: quarterly            # drives expires_at
  module: ce.collectors.salesforce.SalesforceCollector
  owner: SalesForce             # the team lane this evidence belongs to
  config:                       # implementation-specific, never credentials
    window_days: 92
    requests:
      - name: tls_by_protocol_and_cipher
        kind: soql
        query: SELECT TlsProtocol, CipherSuite, COUNT(Id) sessions FROM LoginHistory
               WHERE LoginTime >= {since} GROUP BY TlsProtocol, CipherSuite
  satisfies:
    - control: PCI-4.2.1.c
      evidence_type: cardholder-data-transmissions
      note: every session in the window with its protocol and cipher
```

The Microsoft, Salesforce and Mimecast collectors are fully declarative: the
YAML lists the requests, the artifact is the responses keyed by request name
with the exact query recorded beside each. A single failed request is recorded
in the artifact; the run is `error` only if every request failed.

### What runs today

| Collector | System | Auth | What it reads |
|---|---|---|---|
| panos-security-policy, panos-network-protection, panos-administration | Palo Alto CDE firewalls | RADIUS read-only admin, per-run API key | runs on the self-hosted runner; reads Panorama-pushed config through op commands; any/any rule is a finding |
| palo-alto-ruleset-export | Palo Alto | file drop | fallback, unused while the API collectors run |
| fortra-internal-scans | Fortra VM | API key | CDE asset groups, hosts, vulnerabilities, scans in 92 days |
| entra-accounts, entra-access-controls, entra-privileged-access | Entra ID | federated | users and sign-in activity, conditional access, PIM and role assignments |
| intune-configuration | Intune | federated | compliance and configuration policies |
| defender-endpoint-state | Defender for Endpoint | federated | protection state, AV versions, advanced hunting |
| keyvault-keys | Key Vault | federated | key and certificate metadata, rotation policy; data plane blocked by vault firewalls today |
| sentinel-monitoring | Sentinel, Log Analytics | federated | analytics rules, data connectors, retention, Req 10 KQL per CDE component, FIM query, incident summaries |
| azure-resource-configuration | Azure | federated | PaaS network controls: access restrictions, private endpoints, public access |
| azure-sql-data-protection | Azure SQL | federated | TDE, auditing, Data Discovery and Classification |
| azure-topology | Azure Resource Graph | federated | the generated network diagram, section 11 |
| salesforce-security-settings, -access-model, -sessions, -setup-audit | Salesforce | JWT bearer, API-only user | security settings metadata, SSO config, users, permission sets, object permissions, TLS per session, setup audit trail |
| mimecast-phishing-simulations | Mimecast Awareness Training | client credentials | campaigns, per-user outcomes, safe score |
| github-branch-protection, -merged-changes, -repository-security, -software-inventory, -secret-scanning | GitHub | GitHub App | change control and repository security on the application repos |
| ssl-labs-public-endpoints | SSL Labs | email identifier | TLS grade, protocols, ciphers on public endpoints |
| payment-page-scripts, web-redirect-to-giveflow | in-house web | none | script inventory on payment pages; full-redirect proof (enabled at GiveFlow go-live) |
| source-defense-audit-log, source-defense-pci-reports | Source Defense | file drop | until an API exists |
| account-data-flows | declared YAML | none | the data-flow diagrams, section 11 |

## 6. Authentication

No Microsoft secret exists. Everything else is a repository secret used only
inside the workflow.

```mermaid
sequenceDiagram
    participant W as GitHub Actions job
    participant GH as GitHub OIDC
    participant E as Entra ID
    participant G as Graph / ARM / SharePoint
    W->>GH: request id token (audience api://AzureADTokenExchange)
    GH-->>W: JWT, subject repo:example-org/compliance-engine:environment:*
    W->>E: client_credentials with client_assertion = that JWT
    E-->>W: access token for the requested resource
    W->>G: Bearer token
```

| Identity | Used for | Grants |
|---|---|---|
| Entra app `evidence-collector-app` | SharePoint store | `Sites.Selected`, write on the one site |
| Entra app, client id in `CE_GRAPH_CLIENT_ID` | Microsoft reads | Graph application roles (AuditLog, DeviceManagement*, Policy, RoleManagement, ThreatHunting, User, GroupMember, EntitlementManagement, all `.Read.All`); Azure RBAC Reader and Key Vault Reader on the CDE resource groups, Sentinel Reader, Log Analytics Reader |
| GitHub App | application repository reads | installation token minted per run from `CE_GITHUB_APP_PRIVATE_KEY` |
| Salesforce Connected App | Salesforce | JWT bearer: assertion signed with `SALESFORCE_PRIVATE_KEY`, verified against `certs/salesforce-connected-app.crt`; integration user is API-only with View Setup and Configuration, Monitor Login History, View All Users |
| `svc-ce-readonly` (AD via ClearPass RADIUS) | PAN-OS firewalls | superuser read-only; key minted per run, 120 minute life, never stored |
| API keys | Fortra, Mimecast | repository secrets |

Both federated credentials trust the subject
`repo:example-org/compliance-engine:environment:*` literally, which is why every workflow
declares `environment: "*"`.

Repository variables (configuration, not secret): `AZURE_TENANT_ID`,
`SHAREPOINT_CLIENT_ID`, `SHAREPOINT_SITE`, `SHAREPOINT_LIBRARY`,
`SHAREPOINT_ROOT`, `CE_GRAPH_CLIENT_ID`, `CE_GITHUB_APP_ID`,
`CE_GITHUB_APP_INSTALLATION_ID`, `FORTRA_API_BASE`, `MIMECAST_API_BASE`,
`SALESFORCE_LOGIN_URL`, `SALESFORCE_TOKEN_URL`, `SALESFORCE_CONSUMER_KEY`,
`SALESFORCE_USERNAME`, `SSLLABS_EMAIL`.

Repository secrets: `CE_GITHUB_APP_PRIVATE_KEY`, `FORTRA_API_KEY`,
`MIMECAST_CLIENT_ID`, `MIMECAST_CLIENT_SECRET`, `SALESFORCE_PRIVATE_KEY`.

On a workstation the same names live in `.env` (git-ignored) and private
keys in `~/.config/ce/`. `.env.example` lists every variable with a comment.

## 7. Evidence lifecycle

```mermaid
sequenceDiagram
    participant C as collect
    participant S as SharePoint
    participant N as graph/pci-dss
    participant M as manifest
    participant V as verify (weekly)
    C->>C: run collector, build envelope
    C->>C: dated filename: collector.YYYY-MM-DD.ext
    C->>S: find_by_digest(sha256)
    alt digest already stored
        S-->>C: existing item (reused, no upload)
    else new
        C->>S: upload payload + envelope (time-stamped name if the dated name exists)
        C->>S: set list-item metadata: Controls, Requirement, EvidenceType, Sha256, SizeBytes, CollectedAt, Collector, Status
    end
    C->>N: pointer on every claimed control
    C->>N: supersede earlier pointers from the same collector
    C->>S: move superseded files to _Superseded, Status=Superseded
    C->>S: organize: copy into each sub-requirement folder, prune
    C->>M: seal: every digest, current and superseded
    C->>N: commit pointers, manifest, status.json
    V->>S: download every manifest entry
    V->>M: re-hash, verdict ok / altered / missing / unverifiable
```

A pointer:

```yaml
- collector: salesforce-sessions
  system: salesforce
  status: pass
  collected_at: '2026-10-19T14:01:20Z'
  expires_at: '2027-01-19T14:01:20Z'
  uri: https://contoso.sharepoint.com/.../salesforce-sessions.2026-10-19.json
  external_id: 01KFSE...          # Graph item id; survives a rename or move
  sha256: ...
  bytes: 264883
  envelope: {external_id: ..., sha256: ..., bytes: ...}
  detail: tls_by_protocol_and_cipher 3, sessions_by_type_and_status 45, ...
```

Deduplication is by digest: one artifact answering twenty controls is uploaded
once and pointed at twenty times. Every run gets its own dated file; a second
run on the same day gets a time-stamped name rather than replacing the first,
because a replaced file would make every earlier pointer read as altered.

`cli.py due --horizon 30` groups items into overdue, due soon, current and
never collected, from `expires_at`.

## 8. The evidence store

```
PCI DSS Audit/
  Evidence Landing Zone/                      <- SHAREPOINT_ROOT; the engine writes here
    QSA Evidence/                             <- the folder the assessors are given
      README.txt                              how to read what is here
      01 Network Security Controls/
        1.2.1/  1.2.3/  1.2.4/ ...            every current artifact covering the sub-requirement, with its envelope
      02 Secure Configuration/ ... 12 Governance and Program Management/
      Task list/task-list.YYYY-MM-DD.csv      every evidence item with source, status and artifact
    _Canonical/
      01 Network Security Controls/ ...       the single filed copy of every artifact and envelope
    _Superseded/                              earlier artifacts, Status=Superseded, still verifiable
  2025 Archive/2025 PCI Evidence/             last year's evidence, read only
```

`_Canonical` is the store. Each artifact is filed there once, with list-item
metadata saying which controls it answers, and that file is what every
pointer, envelope and manifest entry names by item id and what `verify`
re-hashes. Nothing under `QSA Evidence` carries integrity weight.

`QSA Evidence` is the view. `ce.organize` reconciles it after every stored
run: the desired set is every current pointer grouped by the nearest
sub-requirement; missing copies are made server-side (Graph copy, nothing
re-uploaded), copies no current pointer wants are deleted, and the task list
is exported into `Task list/`. Share that one folder; the assessors see the
twelve requirement folders, the task list and the README, and nothing
operational.

Access is `Sites.Selected` on the one site. Admin consent alone grants no site
access; the per-site grant is separate. `cli.py provision` creates the columns
if they are missing, or names the ones a site owner has to add.
`cli.py store-canonical` is the one-time migration from the earlier flat
layout and is idempotent.

`cli.py store-reset --confirm` starts the store over: it deletes the three
folders the engine owns under the landing zone, recreates `QSA Evidence` with
its README, and clears every pointer from the graph; `seal` then writes an
empty manifest. The year archives are outside the landing zone and out of
reach, and deleted items sit in the site recycle bin for 93 days. It runs
from the `store-organize` workflow with `reset=true`, dry by default, because the store
credential exists only there.

## 9. Pipelines

| Workflow | Trigger | What it does |
|---|---|---|
| `collect.yml` | Mondays 14:00 UTC, and on demand with `collectors` (comma-separated ids), `confirm`, `inspect` | validate the graph; run collectors; with `confirm`: store, write pointers, seal, organize browse folders, export the task list, commit. Without `confirm`: dry run, artifacts uploaded to the run for inspection |
| `evidence.yml` | Mondays 13:00 UTC, on demand | connect to the store, verify every manifest entry, report what expires within 30 days, write `status.json` |
| `ingest.yml` | push touching `outbox/**` | verify each envelope's digest against its payload, store, point, seal, clear the outbox, commit. One mismatch refuses the whole batch |
| `ci.yml` | push to main | tests, graph validation, `verify --offline` (manifest self-consistency) |
| `store-ls.yml`, `store-fetch.yml` | on demand | read-only listing and download of any library folder, for looking at prior years from the only place that holds the store credential |
| `store-organize.yml` | on demand | reconcile the browse folders (dry run unless `confirm`) |
| `azure-diagnostics.yml` | on demand | what the Microsoft evidence app can read, endpoint by endpoint |

The workflows that write to the store share the `evidence-store` concurrency
group so two runs cannot interleave uploads and pointers. Every writing
workflow commits as `Compliance Engine` and the next human push rebases
over it.

## 10. Systems reachable only from inside

The firewall management interfaces, and anything else that lives on the
management segment, are not reachable from GitHub's hosted runners, and the
Network team does not allowlist shared runner ranges. Those collectors run on
a self-hosted GitHub runner inside the network: a hardened host on the
management segment, registered to the repository, polling GitHub outbound
only, with the firewall management interfaces allowlisting its one address.
The job it runs is the same `collect.yml`; the only difference is the
`runs-on` label and that the per-run firewall credential comes from the
runner's own environment rather than from repository secrets.

The runner is a connected-to system component and is treated as one: it is in
the asset inventory, patched, logged to Sentinel, scanned by Fortra, and its
configuration is evidence like any other in-scope host.

```mermaid
flowchart LR
    GH[GitHub Actions<br/>job queue] <-->|outbound poll, TLS| SR[Self-hosted runner<br/>management segment]
    SR -->|XML API, read-only admin,<br/>per-run key| FW[CDE firewalls]
    SR -->|Graph API, federated identity| S[(SharePoint store)]
    SR -->|pointers, manifest| G[(git)]
```

### The outbox, for anything that cannot run in a pipeline at all

`cli.py collect --out outbox` writes each collector's payload and envelope to
a folder instead of storing. Pushing that folder triggers `ingest.yml`, which
verifies that every payload hashes to what its envelope says, stores, points,
seals and clears the folder. One mismatch refuses the whole batch. The envelope
travels with the payload, so whoever runs the collector never needs the store
credential and the pipeline never needs the collector's.

## 11. Generated diagrams

**Network diagram, 1.2.3.** `azure_topology` reads Resource Graph: resource
groups tagged `CDE` (plus two named in configuration until Cloud tags them),
every resource with its subnet, private-endpoint target and public-access
flag, every VNet with subnets and peerings, gateways where visible.
`azure_diagram` writes that as Graphviz DOT, nested clusters for resource
group, VNet and subnet, nodes for apps, databases, storage, vaults, queues and
private endpoints, edges for peering, private links and internet reachability.
Graphviz lays it out (native `dot` in CI, the WebAssembly build via node elsewhere). The artifact holds the whole-estate SVG, one SVG per landing zone,
the DOT text and the data, so the drawing can be regenerated.

**Data-flow diagrams, 1.2.4.** No system can say which connection carries a
PAN, so the facts are declared, one YAML per channel under `dataflows/`:
nodes with a zone, numbered steps with the data on each hop and the transport
protection, at-rest notes per node. `ce.collectors.dataflow` draws each as a
swim-lane diagram with the step narrative beneath. A flow is a draft until the
owning team fills `reviewed_by` and `reviewed_on`; the drawing says DRAFT on
its face and the run reads `fail` until every current flow is reviewed and
less than a year old. Retired flows keep their file with `retired_on` so a
scope change is on record.

## 12. Shared responsibility and the GRC team

One procedure, several teams. 1.3.2.a was answered in 2025 by Cloud, Network
and Web & Mobile separately, and was not done until all three delivered. A
rollup that lights green on the first pointer is wrong by construction.

`obligations` on a control lists its lanes: the team, the systems that lane's
evidence comes from (filled from the owner map when the lane names none), and
the basis (seeded from per-team subtasks on the 2025 board with
`cli.py lanes <dump> --confirm`). A lane is met when a current pointer from
one of its systems exists. Rollup: all lanes met is the plain status; some met
is `partial`; none met but evidence from an unlaned system is `partial`
(progress the lanes cannot see); none is `not-collected`.

`graph/team.yaml` assigns each team lane to a GRC SME and each requirement to
a gate owner. The UI shows the SME on every lane and the gate owner on every
requirement. The file ships with three placeholder analysts; replace them with your own
people and split.

## 13. Asana

The 2026 assessment runs on twelve Asana boards, one per requirement, with a
task per evidence ask and per-team subtasks where responsibility is shared.
`cli.py asana-sync [dump] --confirm --complete` reads the newest board dump
under `.asana-dump/` and, for every task whose control holds a current stored
artifact, posts one comment per artifact:

```
Evidence collected automatically by the Compliance Engine.

Collector: defender-endpoint-state
Collected: 2026-10-02
SharePoint: https://contoso.sharepoint.com/.../defender-endpoint-state.2026-10-02.json
SHA-256: abaafef6...
Valid until: 2027-01-02 (re-collected on the collector's cadence)

This artifact covers: 5.2.1.a, 5.2.2, ...
```

Each comment carries a marker with the artifact digest, so re-runs skip what
is already posted. With `--complete`, a task closes when its control is
collected outright and a per-team subtask closes when that team's lane is met.
Tasks a person closed by hand are never touched. Writes use a personal access
token in `ASANA_WRITE_TOKEN`; an OAuth app was abandoned because Asana
requires public review for it.

`cli.py asana-reopen --confirm` is the other direction, for a fresh start:
every evidence task on a control an enabled collector claims is reopened,
with its completed subtasks, and gets one comment saying the engine will
deliver it. Documentation, policy and interview tasks are left alone, as are
assignees. Idempotent by the `[CE reopened]` marker.

## 14. Outputs for people

- **Operator UI** (`cli.py app --serve`, port 8787): dashboard of items,
  lane work units and evidence-type deliverables, requirement drill-down to each
  procedure's evidence types, lanes and pointers, evidence browser with
  expiry, findings, tickets per system, seal trend from git history.
- **Heat map** (`cli.py heatmap`): one static page, no JavaScript, for a wiki.
- **Task list** (`cli.py task-list --out file.csv [--store]`): one row per
  evidence item with requirement, procedure, evidence types, method, owning
  lanes, planned collector and system, status, applicability, and the latest
  artifact's name, URL, digest, collection and validity dates. Written to
  `_Exports/` after every stored run. This is the QSA's completeness review.
- **status.json**: every collector's last run, status and detail; store
  connection, auth mode and the last verify verdicts.

## 15. Running it locally

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install pyyaml jsonschema certifi "pyjwt[crypto]" pytest
cp .env.example .env          # fill in what you have; keys go in ~/.config/ce/
set -a; . ./.env; set +a      # export for the shell

python cli.py validate                               # every record against its schema
python cli.py collectors                             # definitions and what each claims
python cli.py collect --collector salesforce-sessions   # dry run: runs, prints, stores nothing
python cli.py collect --collector panos-security-policy --out outbox   # for ingest.yml
python cli.py task-list --out ~/Desktop/pci-task-list.csv
python cli.py due --horizon 30
python cli.py app --serve
python cli.py status                                 # what ran, when, with what result
```

Every command that writes is a dry run without `--confirm`. Only the pipeline stores. A workstation runs dry runs, or writes an outbox
for `ingest.yml` when a collector has to be run by hand.

Read-only looks at the library go through CI because only the workflow holds
the store identity: `gh workflow run store-ls.yml -f path="..." -f depth=2`
and `store-fetch.yml -f paths="a|b"`, then `gh run download`.

## 16. Adding a collector

1. Write the implementation under `src/ce/collectors/`: subclass
   `Collector`, set `kind`, read settings from `self.config`, credentials from
   the environment, return `Result(status, artifact, detail, provenance)`.
   Record the query or endpoint in provenance. Redact nothing silently;
   either do not request a field or document why it is kept.
2. Add the system to `graph/systems/systems.yaml` if it is new: owner team,
   access path, ticket.
3. Add the definition to the right file under `graph/collectors/`: `id`,
   `system`, `kind`, `cadence`, `module`, `owner`, `config`, `satisfies` with
   one entry per evidence item it answers, each naming the `evidence_type`
   from the control.
4. Add a test with a fake transport or client under `tests/`.
5. Wire credentials: `.env.example`, `collect.yml` env block, repository
   variable or secret.
6. `cli.py validate`, dry-run locally, then
   `gh workflow run collect.yml -f collectors=<id> -f confirm=true`.
7. Note what the 2025 evidence was and what the API returns instead in
   `docs/connectors/`.

## 17. Working on this with Claude Code

The repository is built to be worked on with Claude Code, and most connectors
were. What follows is what to put in the prompt so the result lands in the
conventions above rather than beside them.

### Ground rules to state up front

- Never paste a secret, token, key or password into the chat. Values go in
  `.env` or `~/.config/ce/`; the prompt names the variable, not the value.
- Dry runs only from a workstation. Storing, sealing and Asana writes happen
  in CI with `confirm`.
- Definitions are YAML under `graph/collectors/`; claims are per evidence
  item (`PCI-8.3.6`, `PCI-4.2.1.c`), never per requirement.
- No AI attribution trailers in commit messages.
- Export `.env` with `set -a; . ./.env; set +a` only in the shell that runs
  a collector; run the tests from a clean environment.

### Adding a connector

Give it the system, the access that exists, the procedures it should answer
and where the 2025 evidence is described. A prompt that works:

> Add a collector for Ivanti Security Controls. Read-only API access exists;
> the base URL is in `IVANTI_API_BASE` and the token in `IVANTI_API_TOKEN`
> in `.env`. It should answer 6.3.3.a and 6.3.3.b (patch status of the CDE
> sample) and 8.2.2 (the `svcISC` service account). Last year's evidence is
> described in `docs/connectors/inventory.md`. Model it on
> `ce.collectors.microsoft.MicrosoftCollector`: declarative requests in the
> YAML, one artifact keyed by request name, failed requests recorded not
> fatal. Add the definition to `graph/collectors/endpoint.yaml`, a test with
> a fake client, the env wiring in `.env.example` and `collect.yml`, and a
> connector note under `docs/connectors/`. Dry-run it against the real API
> and show me the counts before anything is committed.

Things to include so the first attempt is the right shape:

- Which existing collector to model on. `microsoft.py` for request-list
  APIs, `salesforce.py` for query APIs with pagination, `panos.py` for XML
  and operational commands, `mimecast.py` for POST-with-body APIs.
- The exact procedures, by id. Ask it to check `evidence_types` on each so
  the `evidence_type` in `satisfies` matches a type the control lists.
- The auth mechanism and where it lives. If it is new, ask for the secret or
  variable name to be added to `.env.example` and the workflow env block.
- "Only what the procedure needs." Say explicitly that account, donor and
  payment records are never queried, and ask it to say in the provenance
  what the artifact contains.
- "Dry run and show me" before "commit". Then review the YAML diff: the
  claims are the compliance logic.

### Debugging a collector

Point it at the evidence rather than the symptom. Useful prompts:

> The `keyvault-keys` run in collect.yml shows three vaults with
> `HTTP 403`. Pull the run log with `gh run view --log`, find the requests
> that failed, and tell me whether it is RBAC, a vault firewall or an access
> policy, and who has to change what.

> `salesforce-security-settings` reports `health_check` failing with
> `INVALID_TYPE`. Query the sandbox directly through
> `SalesforceIdentity.query` and tell me whether it is a permission on the
> integration user or an object that does not exist in this API version.

> Verify reported 12 artifacts altered. List the pointers behind them from
> the graph, check whether they are superseded, and find what replaced the
> files before changing anything.

What helps: the run id or the exact error text, whether it happened in CI or
on a workstation (the auth paths differ), and what changed last. What does
not help: pasting a token "so it can try".

### Conventions it should keep

- One idea per commit; the YAML claim change and the code change can be the
  same commit when they belong together.
- `cli.py validate` and the test suite before every push; the ci workflow
  runs them again.
- Pushes go to the working branch and are fast-forwarded to `main`, because
  `workflow_dispatch` only sees workflow files on the default branch.
- Collector ids in `collect.yml` are comma-separated:
  `-f collectors="a,b"`.
- After storing new evidence, run `cli.py asana-sync --confirm --complete`
  so the boards reflect it; it is idempotent.

## 18. Tests and validation

`python -m pytest tests` covers the graph
model and rollups, lanes, every collector against fake transports, the
SharePoint client against a fake Graph, seal and verify, the outbox round trip,
the organize reconciler, the export, the Asana planner. Run them from a clean
environment (`env -i PATH="$PATH" HOME="$HOME" ...`) if `.env` is exported,
because real GitHub App settings change which code path the GitHub tests take.

`ci.yml` runs the tests, validates the graph and checks the manifest's
self-consistency on every push to main. `collect.yml` and `ingest.yml`
validate before they run anything.

## 19. Integrity model and its limits

Tamper-evident, not tamper-proof. Someone with edit rights can replace a file
in SharePoint. What they cannot do is change the digest already committed,
because that means rewriting git history that every clone can see, and the
weekly verify will report the file as altered. Git proves order and content; it
does not prove time, since commit dates are self-asserted. An RFC 3161
timestamp over the manifest hash would add that and has not been set up.

Limits worth knowing:

- Verify covers what the manifest names. An artifact deleted from the store
  reads `missing`; one uploaded outside the engine is invisible to it.
- The envelope's `collected_by` is the runner identity, not a person.
- The first weeks of operation taught one lesson now built in: two runs on the
  same day used to replace each other's file in place, which made the earlier
  pointers read as altered. Same-day uploads are now time-stamped, and stale
  pointers left on controls that no collector claims were removed.

## 20. What is not automated

- Items that are manual by nature: policies, interviews, observations,
  third-party reports. They are listed in the task list with `collection:
  manual` and belong to the teams named in their lanes.
- Items that are automatable but have no collector yet: Cisco (declined,
  manual export this cycle), ServiceNow and Ivanti (pending access), Aruba
  (held), and Windows AD policy (needs a domain-joined runner).
- The on-prem network diagram stays hand-drawn until Cisco data is available.
- Data-flow diagrams are drawn but are evidence only once their owners sign
  them.
- Periodic reviews (user access, firewall rules, change records) are human
  activities; the engine supplies the population and records the result, it
  does not perform the review.

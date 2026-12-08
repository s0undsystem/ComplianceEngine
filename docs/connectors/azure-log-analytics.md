# Collector 1: Log Analytics + Sentinel

First Azure collector. Covers the Requirement 10 cluster, which is the largest
confirmed group and the one where evidence is least arguable - a retention
setting is a fact.

Everything below is the **control plane** (`management.azure.com`): configuration
about logging, not log contents. That is deliberate. See "prove structure, not
content" in `azure.md`.

## What to ask the Cloud team for

Two built-in roles, both read-only, both scoped to the workspace:

```
Principal:  evidence-collector          (the existing app registration)
Scope:      the Log Analytics workspace holding CDE logs
Roles:      Log Analytics Reader
            Microsoft Sentinel Reader
```

`Log Analytics Reader` covers the workspace and its tables. It does **not**
cover Sentinel rules or incidents - those live under
`Microsoft.SecurityInsights` and need the Sentinel role. Asking for one and not
the other is the likely first failure.

Also needed, and worth confirming rather than assuming:

- the **subscription id**, **resource group** and **workspace name**
- whether more than one workspace holds in-scope logs

Not requested at this stage: `Reader` at subscription scope (that is collector
2), and any Microsoft Graph permission (collector 3).

## The five calls

All against `https://management.azure.com`, all `GET`, all authenticated with
the same client-credentials token flow the SharePoint client already uses -
resource `https://management.azure.com/.default` rather than Graph.

Let `W` = `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.OperationalInsights/workspaces/{ws}`

| # | Call | Proves |
|---|---|---|
| 1 | `GET {W}?api-version=2022-10-01` | workspace SKU, default retention, features |
| 2 | `GET {W}/tables?api-version=2022-10-01` | per-table `retentionInDays` and `totalRetentionInDays` |
| 3 | `GET {W}/dataExports?api-version=2020-08-01` | logs exported to durable storage |
| 4 | `GET {W}/providers/Microsoft.SecurityInsights/alertRules?api-version=2023-11-01` | every analytics rule and whether it is enabled |
| 5 | `GET {W}/providers/Microsoft.SecurityInsights/incidents?api-version=2023-11-01` | incidents raised, and whether they were closed |

Confirm the api-versions against the tenant before shipping; they move, and a
stale one fails with an unhelpful error.

## Controls each call answers

| Control | Call | What the artifact shows |
|---|---|---|
| 10.5.1.b | 2 | 12 months total retention, 3 months immediately queryable |
| 10.5.1 | 1, 2 | retention policy as configured, not as described |
| 10.3.3 | 3 | audit logs exported to storage that is difficult to modify |
| 10.3.2 | 1, 3 | who can reach the workspace, where copies go |
| 10.4.1.1 | 4 | automated review mechanisms exist and are enabled |
| 10.4.2.b | 5 | reviews produced findings that were acted on |
| 10.4.3 | 5 | exceptions and anomalies were addressed |
| 10.2.1.x | 2 | the tables for each required event type are present and retained |

10.3.1 is **not** here. Read access to logs is evidenced by Entra group
membership, which is collector 3.

## Collector definitions

Four definitions rather than one, so a single API change cannot fail the whole
Requirement 10 cluster, and so cadence can differ per artifact.

```yaml
collectors:
  - id: azure-log-retention
    system: azure
    kind: api
    cadence: quarterly
    module: ce.collectors.azure_monitor.LogAnalyticsRetentionCollector
    config: { calls: [workspace, tables] }
    satisfies:
      - control: PCI-10.5.1.b
      - control: PCI-10.2.1.1
      # ... the 10.2.1.x family

  - id: azure-log-export
    kind: api
    cadence: quarterly
    module: ce.collectors.azure_monitor.LogExportCollector
    satisfies:
      - control: PCI-10.3.3
      - control: PCI-10.3.2

  - id: sentinel-analytics-rules
    kind: api
    cadence: quarterly
    module: ce.collectors.azure_monitor.SentinelRulesCollector
    satisfies:
      - control: PCI-10.4.1.1

  - id: sentinel-incidents
    kind: api
    cadence: quarterly
    module: ce.collectors.azure_monitor.SentinelIncidentsCollector
    satisfies:
      - control: PCI-10.4.2.b
      - control: PCI-10.4.3
```

## Provenance the envelope must record

Beyond the standard fields, each artifact records what makes it verifiable and
what makes it a *population* rather than a sample:

```
workspace_id          the resource id queried, so scope is unambiguous
api_version           what was called, since responses change shape
total / returned      row counts, so truncation is visible
enabled / disabled    for rules, counted separately - the whole point
query_time_utc        from the response, not the local clock
```

That `enabled` / `disabled` split is the reason to prefer this over a
screenshot. The 2025 evidence was page 1 of 8 and hid disabled rules. A full
pull cannot.

## Deliberately out of scope for this collector

- **Log contents.** No `api.loganalytics.io` queries, no rows. Retention and
  schema are control-plane facts; log bodies may carry cardholder data.
- **Diagnostic settings per resource.** Needs subscription `Reader` and a
  resource inventory first, so it belongs with collector 2.
- **Anything Entra.** Collector 3.

## First run

```bash
python cli.py collectors                 # confirm claims resolve
python cli.py collect --collector azure-log-retention
python cli.py collect --collector azure-log-retention --confirm
python cli.py seal
```

Dry run first: it prints the artifact and its digest without storing anything,
so a permission problem surfaces before evidence is written.

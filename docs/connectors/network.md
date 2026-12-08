# Cisco and Aruba: what was evidenced in 2025, and the least-privilege ask

Read against the actual 2025 files (pulled from the Asana board on 28 Sep 2026)
rather than the task titles.

## What the QSA received

| Procedure | 2025 artifact | What it actually is |
|---|---|---|
| 2.2.1.c, 2.2.4.b, 2.2.5.b, 2.2.6.a, 2.2.6.c | `SWITCH-01.txt` | A sanitized `show running-config` from one sampled Catalyst switch, IOS-XE 17.12. AAA via TACACS+ to ClearPass ("CPPM") with command authorization and accounting, SSH algorithms pinned, HTTP server off, `service password-encryption`, login logging. |
| 2.2.1.a | `CIS_Cisco_IOS_XE_17.x_Benchmark_v2.2.1.pdf` | The standard. Document. |
| 2.2.2.b, 2.2.7.d | Cisco doc links | Vendor documentation. |
| 7.3.1.a | ClearPass AAA Flow / Enforcement Policies / Enforcement Profiles PDFs, ArubaOS-CX and Cisco security guides | ClearPass is the access control system for network devices. Print-outs and vendor guides. |
| 11.2.1.c | `RogueandaWIPSReport_Sept8.csv`, `WeeklyRogueReport_*.csv` | **Cisco Catalyst Center** "Rogue and aWIPS" report: filter Threat Level = High, Threat Type = Rogue on Wire, Location Global/ and Global/Site A. Empty result rows (no rogues that week). |
| 11.2.1.c | `Weekly-Rogue-Activity-*.pdf`, `SITEC-Rogue-Report-Mar-9.pdf` | **Aruba RAPIDS** "Weekly Rogue Activity" for Site C. "No data to display." |
| 1.2.1 | comment | "there are no rulesets on the switches and routers" - switches are not NSCs; the firewall is. |
| 1.3.3, 2.3.1.c, 4.2.1.2, 11.2.1.d | none attached | Wireless controller / WLAN security configuration was requested and not evidenced from a system. |

Two wireless estates, then: Cisco (Site A) managed by Catalyst Center,
and Aruba (Site C) with RAPIDS, which is Aruba Central or AirWave. The
weekly rogue reports are the only recurring network evidence, and both were
produced by hand every week.

## What the APIs return instead

### Cisco Catalyst Center (formerly DNA Center)

Authentication: `POST /dna/system/api/v1/auth/token` with basic auth, returns a
token. A dedicated local user in the **OBSERVER** role is view-only across
Catalyst Center and cannot configure or control managed devices
([admin guide, Manage Users](https://www.cisco.com/c/en/us/td/docs/cloud-systems-management/network-automation-and-management/catalyst-center/2-3-7/admin_guide/b_cisco_catalyst_center_admin_guide_237/b_cisco_dna_center_admin_guide_2_3_7_chapter_0100.html);
[security best practices](https://www.cisco.com/c/en/us/td/docs/cloud-systems-management/network-automation-and-management/catalyst-center/articles/hardening_guide/m_cisco_catalyst_center_security_best_practices_guide.html)
recommends a read-only role specific to API access).

| Evidence | Endpoint |
|---|---|
| Device inventory (the population of switches and WLCs) | `GET /dna/intent/api/v1/network-device` |
| Stored running configuration per device, the `SWITCH-01.txt` for every device | `GET /dna/intent/api/v1/network-device/{id}/config` ([DevNet](https://developer.cisco.com/docs/catalyst-center/get-device-config-by-id/)) |
| Real-time `show` output where the archive is stale | `POST /dna/intent/api/v1/network-device-poller/cli/read-request` - read-only CLIs only ([DevNet](https://developer.cisco.com/docs/catalyst-center/run-read-only-commands-on-devices-to-get-their-real-time-configuration/)) |
| Rogue and aWIPS threats (the weekly CSV) | Rogue Management application data: threat type, level, state, detecting AP, location, RSSI, SSID, vendor, containment ([event fields](https://www.cisco.com/c/en/us/td/docs/cloud-systems-management/network-automation-and-management/catalyst-center-rogue-management-application/3-1-3/quick-start-guide/b_rogue_management_qsg_3_1_3/m_rogue_awips_event_notifications.html)); containment status at `/dna/intent/api/v1/security/rogue/wireless-containment/status` |
| WLAN / SSID security settings (1.3.3, 2.3.1.c, 4.2.1.2) | wireless settings and WLC config through the same config endpoint |

Note on the rogue export: the threat *list* is exposed through the Rogue
Management app's data APIs, whose paths differ by Catalyst Center release. The
collector will be built against whichever the installed version offers; the
observer role sees all of them.

Fallback if Catalyst Center API access is refused: SSH `show running-config`
from the runner using `svc-ce-readonly` through ClearPass TACACS+, which is
the same path the switches already authenticate admins on (`aaa authentication
login default group CPPM`). Needs a ClearPass enforcement profile granting
privilege 1 plus `show` command authorization. Covers the configs, not the
rogue reports.

### Aruba Central (or AirWave)

Aruba Central API Gateway: create an application, get client id and secret,
OAuth token with **scope `read`** for read-only, 2-hour access tokens with a
refresh token, one new token per 30 minutes per client
([OAuth guide](https://developer.arubanetworks.com/central/docs/api-oauth-access-token);
[API FAQ](https://arubanetworking.hpe.com/techdocs/Archived/central/2.5.5/content/faqs/api.htm)).

| Evidence | Endpoint |
|---|---|
| Rogue / suspected rogue / interfering APs (the weekly RAPIDS PDF) | RAPIDS APIs under `/rapids/v1/` (rogue, suspect, interfering, neighbor) - classification hierarchy per [Central RAPIDS docs](https://arubanetworking.hpe.com/techdocs/central/2.5.7/content/nms/monitoring-network/rapids/rogues.htm) |
| AP inventory (11.2.2) | `/monitoring/v2/aps` |
| WLAN security settings (1.3.3, 2.3.1, 4.2.1.2) | `/configuration/v2/wlan/...` and group configuration |

If Site C is on AirWave rather than Central, AirWave has its own XML API
with RAPIDS reports and a read-only user role; the ask changes to an AirWave
read-only login.

## Ticket to Network

> Requesting read-only API access for the PCI evidence automation, same
> approach as the firewalls.
>
> 1. Catalyst Center: a local user in the OBSERVER role (view-only) for
>    svc-ce-readonly, or a dedicated API user if you prefer. Used for device
>    inventory, stored running configs, and the Rogue and aWIPS data. I'll
>    need the Catalyst Center hostname and the runner IP added to any
>    allowlist, same as the firewalls.
> 2. Aruba Central: an API Gateway application with the read scope only.
>    Client ID and secret to Secret Server please. Used for RAPIDS rogue
>    data, AP inventory, and WLAN security settings for Site C.
>
> This replaces the weekly Rogue and aWIPS CSV and the weekly RAPIDS PDF
> that were produced by hand for 11.2.1 last year, and the sanitized
> switch running-config for 2.2.x.

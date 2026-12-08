"""Fortra VM (Frontline VM) collector - internal vulnerability scanning of the CDE.

What the assessor received in 2025, reconstructed from Fortra's own report
history because the files went straight to the portal:

* ``CDE Inventory``: an Assets CSV of the active view filtered to eight
  asset groups and tags. That filter IS the CDE definition in Fortra.
* ``Weekly CDE Report - Critical - Low Vulns`` and ``... - Vulnerabilities
  CSV Export``: the open findings for those hosts, every Monday.
* ``Credential Debug Scan`` reports: proof that authenticated scanning
  works host by host, plus a spreadsheet of the devices that cannot take
  credentials.
* the scan definitions themselves, when the QSA asked for tool
  configuration.

This collector returns the same four things as data. Everything comes from
the REST API with a read-only token; nothing is rendered, and the raw
records are kept as returned so an assessor can compare a row here against
the console.

Scope is the configured asset groups, and every list call is filtered
server-side on ``host_belongs_to_asset_group`` so the artifact contains only
CDE hosts and their findings. Scans are matched by name against the same
groups, bounded to the lookback window (the quarter), so a group with no
completed scan in the window is the finding this collector raises: 11.3.1
is about cadence, and a missed quarter is the thing to know.
"""

from __future__ import annotations

import csv
import io
import json
import os
import urllib.parse
import zipfile
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterable, List, Optional

from ..http import HttpError, Transport
from .base import Artifact, Collector, Result, now_iso

KEY_ENV = "FORTRA_API_KEY"
BASE_ENV = "FORTRA_API_BASE"
DEFAULT_BASE = "https://app.frontline.cloud/api"

#: Fields kept per host and per finding. The API returns ~90 columns per
#: vulnerability; these are the ones an assessor reads and the ones the
#: 2025 CSV export carried. Everything else is noise for this purpose.
HOST_FIELDS = ("id", "hostname", "dns_name", "netbios_name", "ip_address", "os", "os_family",
               "internal", "network_profile_name", "discovery_method", "labels",
               "assessed_unauth", "assessed_os_auth", "attempted_os_auth", "assessed_os_auth_status",
               "active_view_date_created", "active_view_date_modified", "date_started", "date_finished",
               "scan_id", "base_scan_id", "partially_scanned", "agent_uuid")
VULN_FIELDS = ("id", "hostname", "ip_address", "title", "port", "transport", "protocol", "severities",
               "cvss_score", "cvss_version", "cvss_base_score_v3", "vuln_class", "detect_type",
               "method", "auth_method", "active_view_status", "active_view_date_first_created",
               "active_view_date_recurred", "date_finished", "acceptable_risk", "false_positive",
               "hidden", "disputed", "dispute_status", "manually_added_fix_status_name",
               "exploits", "exploitability", "active_view_threat_rank", "scan_id", "labels")
SCAN_FIELDS = ("id", "name", "description", "status_name", "scan_policy", "scan_locations",
               "scan_engine_type", "date_started", "date_finished", "host_count", "has_results",
               "is_discovery_scan", "is_os_auth_scan", "is_db_auth_scan", "is_cis_auth_scan",
               "is_threatscan_auth_scan", "assessed_os_auth_status_counts",
               "os_auth_credential_validity", "next_event", "scan_group", "archived",
               "exclude_from_active_view", "account_user")


class FortraClient:
    """Token-authenticated, paginated reads. ``next`` links are absolute."""

    def __init__(self, base: str, key: str, transport: Transport):
        self.base = base.rstrip("/")
        self.headers = {"Authorization": "Token " + key, "Accept": "application/json"}
        self.transport = transport
        self.requests = 0

    def page(self, path: str, params: Optional[Dict[str, str]] = None) -> Iterable[dict]:
        url = self.base + path
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
        while url:
            _status, body, _h = self.transport.request("GET", url, headers=self.headers)
            self.requests += 1
            if not isinstance(body, dict):
                raise RuntimeError("Fortra returned a non-JSON body for {}".format(url))
            for row in body.get("results") or []:
                yield row
            url = body.get("next")


def _pick(row: dict, fields) -> dict:
    out = {k: row.get(k) for k in fields if k in row}
    if isinstance(out.get("labels"), list):
        out["labels"] = sorted(l.get("display_name", "") for l in out["labels"] if isinstance(l, dict))
    return out


def _sev(vuln: dict) -> str:
    sev = vuln.get("severities") or {}
    if isinstance(sev, dict):
        return str(sev.get("ddi") or sev.get("pci") or sev.get("cvss") or "")
    return str(sev)


class InternalScanCollector(Collector):
    """Hosts, findings, scans and scan definitions for the CDE asset groups.

    config:
      ``asset_groups``   Fortra asset groups / tags that define the CDE (required)
      ``lookback_days``  window for completed scans, default 92
      ``scan_names``     scan definition names to report on; default = asset_groups
    """

    kind = "api"

    def __init__(self, definition: dict, transport: Optional[Transport] = None, now=None):
        super().__init__(definition)
        self.groups = [str(g) for g in (self.config.get("asset_groups") or []) if g]
        self.lookback = int(self.config.get("lookback_days") or 92)
        self.scan_names = [str(s) for s in (self.config.get("scan_names") or self.groups)]
        self.transport = transport or Transport(min_interval=0.2)
        self.now = now or datetime.now(timezone.utc)

    def run(self) -> Result:
        if not self.groups:
            raise ValueError("collector {}: config.asset_groups must name the CDE groups".format(self.id))
        key = (os.environ.get(KEY_ENV) or "").strip()
        base = (os.environ.get(BASE_ENV) or DEFAULT_BASE).strip()
        if not key:
            return Result(status="not-collected",
                          detail="{} not set; the read-only API key from Cybersecurity".format(KEY_ENV),
                          provenance={"asset_groups": self.groups})
        client = FortraClient(base, key, self.transport)
        since = (self.now - timedelta(days=self.lookback)).strftime("%Y-%m-%dT%H:%M:%SZ")

        # One filter expression per group, OR-ed by the API (_0_, _1_ ...).
        scope = {"_{}_iin_host_belongs_to_asset_group".format(i): g for i, g in enumerate(self.groups)}
        hosts = [_pick(h, HOST_FIELDS) for h in client.page("/scanresults/active/hosts/", dict(scope, limit="200"))]
        vulns = [_pick(v, VULN_FIELDS) for v in client.page("/scanresults/active/vulnerabilities/", dict(scope, limit="200"))]

        # Completed scans in the window whose definition is one of the CDE
        # scans, newest first; and the definition itself = the latest run.
        scans: List[dict] = []
        for name in self.scan_names:
            for s in client.page("/scans/", {"_0_iin_name": name, "_1_gte_date_finished": since,
                                              "ordering": "-date_finished", "limit": "200"}):
                if (s.get("status_name") or "").lower() == "completed":
                    scans.append(_pick(s, SCAN_FIELDS))
        scans.sort(key=lambda s: s.get("date_finished") or "", reverse=True)
        definitions: Dict[str, dict] = {}
        for s in scans:
            definitions.setdefault(s["name"], s)

        # Cadence: every CDE scan definition completed at least once in the window.
        missing = [n for n in self.scan_names if n not in definitions]
        authed = sum(1 for h in hosts if h.get("assessed_os_auth"))
        by_sev: Dict[str, int] = {}
        for v in vulns:
            by_sev[_sev(v)] = by_sev.get(_sev(v), 0) + 1

        body = {
            "collected_at": now_iso(self.now),
            "api": base,
            "scope": {"asset_groups": self.groups, "lookback_days": self.lookback, "since": since},
            "summary": {"hosts": len(hosts), "hosts_authenticated": authed,
                        "open_findings": len(vulns), "findings_by_severity": dict(sorted(by_sev.items())),
                        "completed_scans_in_window": len(scans),
                        "scan_definitions_seen": sorted(definitions), "scan_definitions_missing": missing},
            "hosts": hosts,
            "findings": vulns,
            "scans": scans,
            "scan_definitions": definitions,
        }
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, data in (("hosts.csv", _csv(hosts, HOST_FIELDS)),
                               ("findings.csv", _csv(vulns, VULN_FIELDS)),
                               ("scans.csv", _csv(scans, SCAN_FIELDS)),
                               ("snapshot.json", json.dumps(body, indent=2, sort_keys=True).encode("utf-8") + b"\n")):
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(info, data)
        detail = "{} CDE host(s), {} authenticated, {} open finding(s), {} completed scan(s) in {} days".format(
            len(hosts), authed, len(vulns), len(scans), self.lookback)
        if missing:
            detail += "; no completed scan for: " + ", ".join(missing)
        return Result(
            status="fail" if missing else "pass",
            artifact=Artifact(filename="{}.zip".format(self.id), data=buf.getvalue(),
                              content_type="application/zip"),
            detail=detail,
            provenance={
                "api": base, "asset_groups": self.groups, "lookback_days": self.lookback,
                "queries": ["GET /scanresults/active/hosts/?_N_iin_host_belongs_to_asset_group=<group>",
                            "GET /scanresults/active/vulnerabilities/?_N_iin_host_belongs_to_asset_group=<group>",
                            "GET /scans/?_0_iin_name=<scan>&_1_gte_date_finished=<since>"],
                "requests": client.requests,
                "hosts": len(hosts), "findings": len(vulns), "scans": len(scans),
                "contents": ["hosts.csv", "findings.csv", "scans.csv", "snapshot.json"],
                "auth": "read-only API token; sent as Authorization: Token",
            },
        )


def _csv(rows: List[dict], fields) -> bytes:
    out = io.StringIO()
    w = csv.DictWriter(out, fieldnames=list(fields), extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow({k: (json.dumps(v, sort_keys=True) if isinstance(v, (dict, list)) else v) for k, v in r.items()})
    return out.getvalue().encode("utf-8")

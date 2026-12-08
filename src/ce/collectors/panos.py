"""PAN-OS collectors - the CDE firewalls, read straight from the devices.

The 2025 assessment filed CSV exports of the security and NAT rulebases, PDF
exports of the security profiles, a spreadsheet of service ports, a screenshot
of the dynamic-update versions and a Word document about anti-spoofing, from
two firewalls, produced by hand. The network team has now granted a read-only
admin (Superuser (read-only), authenticated through RADIUS) direct to each CDE
firewall rather than to Panorama, with a 120-minute API key lifetime. This
module turns that access into the same evidence, for every firewall, every
quarter, without anybody exporting anything.

How the API works, in the three lines that matter:

* ``POST /api/?type=keygen`` with the user and password in the body mints a
  key. The key lives as long as the firewall says (120 minutes here) and is
  never stored; each run mints its own and forgets it.
* ``GET /api/?type=config&action=show&xpath=...`` with ``X-PAN-KEY`` returns a
  section of the RUNNING configuration as XML. ``show`` is the active config;
  ``get`` would be the candidate, which is not evidence of anything.
* ``GET /api/?type=op&cmd=<show><system><info/></system></show>`` runs an
  operational command. System info carries the software version and every
  dynamic-update version with its release date - the "Dynamic Updates"
  screenshot, as data.

These firewalls are Panorama-managed, and that changes where the evidence is.
The local rulebase under ``/config/devices`` is empty; the effective policy
and every object it references arrive from Panorama and are only exposed on
the device through two operational commands, ``show config
pushed-shared-policy`` (rulebases, addresses, services, security profiles)
and ``show config pushed-template`` (zones, zone protection, administrators,
authentication, management settings). ``/config/panorama`` itself answers "No
such node" to ``action=show``. So each collector reads its configuration
sections AND the pushed trees, pruned to the parts it claims, and the local
sections stay in for the day someone commits a rule directly on a device.

Sensitive values are stripped before the response is stored. A firewall
configuration carries password hashes for local admins, RADIUS shared secrets,
IKE pre-shared keys and SNMP community strings; none of them is evidence of a
PCI control and every one of them would be a secret sitting in SharePoint.
:func:`redact` removes any element whose tag names such a thing and records
how many it removed, so an assessor can see that the artifact is complete
minus exactly those values.

TLS is verified. Firewall management interfaces usually present a certificate
from an internal CA or a self-signed one; point ``PANOS_CA_BUNDLE`` at that
CA (or at the exported management certificate) and verification succeeds
against it. Verification is never switched off, for the same reason as
everywhere else in this tool.
"""

from __future__ import annotations

import csv
import io
import json
import os
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile
from typing import Dict, List, Optional, Tuple

from ..http import HttpError, Transport
from .base import Artifact, Collector, Result, now_iso

USER_ENV = "PANOS_USER"
PASSWORD_ENV = "PANOS_PASSWORD"
CA_ENV = "PANOS_CA_BUNDLE"

#: An element whose tag contains any of these is removed from the artifact.
#: Matched on the tag, not the value, so a rule named "password-reset-portal"
#: survives and a ``<phash>`` does not.
SENSITIVE_TAGS = ("phash", "password", "passphrase", "secret", "pre-shared",
                  "private-key", "community", "api-key", "auth-key", "priv-key")

#: xpaths, keyed by the name they are stored under. Written without ``entry``
#: predicates so they match whatever the vsys and device entries are called;
#: PAN-OS returns every match.
LOCAL = "/config/devices/entry"
VSYS = LOCAL + "/vsys/entry"
PUSHED = "/config/panorama"
SECTIONS: Dict[str, List[str]] = {
    # ---- policy ----
    "security_rules": [VSYS + "/rulebase/security",
                       PUSHED + "/vsys/entry/pre-rulebase/security",
                       PUSHED + "/vsys/entry/post-rulebase/security",
                       PUSHED + "/shared/pre-rulebase/security",
                       PUSHED + "/shared/post-rulebase/security"],
    "nat_rules": [VSYS + "/rulebase/nat",
                  PUSHED + "/vsys/entry/pre-rulebase/nat",
                  PUSHED + "/vsys/entry/post-rulebase/nat",
                  PUSHED + "/shared/pre-rulebase/nat",
                  PUSHED + "/shared/post-rulebase/nat"],
    "services": [VSYS + "/service", PUSHED + "/vsys/entry/service", PUSHED + "/shared/service",
                 "/config/shared/service"],
    "service_groups": [VSYS + "/service-group", PUSHED + "/vsys/entry/service-group",
                       PUSHED + "/shared/service-group", "/config/shared/service-group"],
    "addresses": [VSYS + "/address", PUSHED + "/vsys/entry/address", PUSHED + "/shared/address",
                  "/config/shared/address"],
    "address_groups": [VSYS + "/address-group", PUSHED + "/vsys/entry/address-group",
                       PUSHED + "/shared/address-group", "/config/shared/address-group"],
    # ---- network protection ----
    "zones": [VSYS + "/zone"],
    "zone_protection_profiles": [LOCAL + "/network/profiles/zone-protection-profile"],
    "interfaces": [LOCAL + "/network/interface"],
    "security_profiles": [VSYS + "/profiles", PUSHED + "/vsys/entry/profiles",
                          PUSHED + "/shared/profiles", "/config/shared/profiles"],
    "profile_groups": [VSYS + "/profile-group", PUSHED + "/vsys/entry/profile-group",
                       PUSHED + "/shared/profile-group", "/config/shared/profile-group"],
    # ---- administration ----
    "administrators": ["/config/mgt-config/users"],
    "admin_roles": ["/config/shared/admin-role", LOCAL + "/vsys/entry/admin-role"],
    "password_complexity": ["/config/mgt-config/password-complexity"],
    "authentication_profiles": ["/config/shared/authentication-profile"],
    "management_settings": [LOCAL + "/deviceconfig/setting/management"],
    "permitted_ip": [LOCAL + "/deviceconfig/system/permitted-ip"],
    "system": [LOCAL + "/deviceconfig/system"],
}
OPERATIONAL: Dict[str, str] = {
    "system_info": "<show><system><info></info></system></show>",
    "ha_state": "<show><high-availability><state></state></high-availability></show>",
    "panorama_status": "<show><panorama-status></panorama-status></show>",
    "pushed_policy": "<show><config><pushed-shared-policy></pushed-shared-policy></config></show>",
    "pushed_template": "<show><config><pushed-template></pushed-template></config></show>",
    # A "request", but read-only in effect and permitted to the read-only
    # role: the 2025 11.5.1.a thread attached licensing to show the threat
    # prevention subscriptions were live, so this is that, as data.
    "licenses": "<request><license><info></info></license></request>",
}

#: What each collector keeps from the pushed trees, as ElementTree paths
#: relative to ``<result>``. The full pushed policy is ~400 KB per firewall
#: and most of it belongs to a different collector; pruning keeps one
#: artifact to one claim. Overridable per definition under ``config.keep``.
POLICY = "./policy/*/"
TEMPLATE = "./template/config/"
KEEP: Dict[str, Dict[str, List[str]]] = {
    "SecurityPolicyCollector": {
        "pushed_policy": [POLICY + "pre-rulebase/security", POLICY + "pre-rulebase/nat",
                          POLICY + "post-rulebase/security", POLICY + "post-rulebase/nat",
                          POLICY + "post-rulebase/default-security-rules",
                          POLICY + "address", POLICY + "address-group", POLICY + "external-list",
                          POLICY + "service", POLICY + "service-group", POLICY + "tag"],
    },
    "NetworkProtectionCollector": {
        # log-settings and server-profile are the log forwarding to the SIEM:
        # the 2025 11.5.1 thread proved "Palo forwards to Sentinel" with four
        # screenshots, and this is the configuration behind them.
        "pushed_policy": [POLICY + "profiles", POLICY + "profile-group", POLICY + "log-settings"],
        "pushed_template": [TEMPLATE + "devices/entry/network/profiles/zone-protection-profile",
                            # Which services (https, ssh, snmp) each interface
                            # accepts and from which addresses: the management
                            # exposure of an internet-facing interface is here.
                            TEMPLATE + "devices/entry/network/profiles/interface-management-profile",
                            TEMPLATE + "devices/entry/network/interface",
                            TEMPLATE + "devices/entry/vsys/entry/zone",
                            TEMPLATE + "shared/log-settings", TEMPLATE + "shared/server-profile"],
    },
    "AdministrationCollector": {
        "pushed_template": [TEMPLATE + "mgt-config", TEMPLATE + "shared/admin-role",
                            TEMPLATE + "shared/authentication-profile",
                            TEMPLATE + "shared/authentication-sequence",
                            TEMPLATE + "shared/server-profile",
                            TEMPLATE + "devices/entry/deviceconfig/setting/management",
                            TEMPLATE + "devices/entry/deviceconfig/system/permitted-ip"],
    },
}


class PanosError(RuntimeError):
    pass


class PanosClient:
    """One firewall: mint a key, then read from it."""

    def __init__(self, address: str, transport: Transport):
        self.address = address
        self.base = "https://{}/api/".format(address)
        self.transport = transport
        self.key: Optional[str] = None

    def login(self, user: str, password: str) -> None:
        # Credentials go in the request body, not the query string, so they
        # never land in a proxy log or a URL history.
        body = urllib.parse.urlencode(
            {"type": "keygen", "user": user, "password": password}).encode("ascii")
        root = self._xml("POST", self.base, body=body,
                         headers={"Content-Type": "application/x-www-form-urlencoded"})
        key = root.findtext("./result/key")
        if not key:
            raise PanosError("{}: keygen returned no key".format(self.address))
        self.key = key

    def config(self, xpath: str) -> Optional[ET.Element]:
        """The ``<result>`` of ``action=show`` for one xpath, or None if empty.

        A section that does not exist on this firewall comes back as
        ``status="error"`` with "No such node", not as an empty success. A
        locally managed firewall has no ``/config/panorama``; a firewall with
        no zone protection profiles has no such element. Both are facts about
        the device, so they read as "nothing here" rather than as a failure.
        """
        url = self.base + "?" + urllib.parse.urlencode(
            {"type": "config", "action": "show", "xpath": xpath})
        try:
            root = self._xml("GET", url, headers=self._auth())
        except PanosError as exc:
            if "no such node" in str(exc).lower():
                return None
            raise
        result = root.find("./result")
        return result if result is not None and len(result) else None

    def op(self, cmd: str) -> Optional[ET.Element]:
        url = self.base + "?" + urllib.parse.urlencode({"type": "op", "cmd": cmd})
        root = self._xml("GET", url, headers=self._auth())
        return root.find("./result")

    def _auth(self) -> Dict[str, str]:
        if not self.key:
            raise PanosError("{}: not logged in".format(self.address))
        return {"X-PAN-KEY": self.key}

    def _xml(self, method: str, url: str, headers=None, body=None) -> ET.Element:
        _status, raw, _h = self.transport.request(
            method, url, headers=headers, body=body, expect_json=False)
        try:
            root = ET.fromstring(raw if isinstance(raw, bytes) else str(raw).encode("utf-8"))
        except ET.ParseError as exc:
            raise PanosError("{}: response was not XML: {}".format(self.address, exc)) from exc
        if root.get("status") != "success":
            msg = " ".join(t.strip() for t in root.itertext() if t.strip())[:200]
            raise PanosError("{}: API said {}: {}".format(
                self.address, root.get("status", "?"), msg or "no message"))
        return root


# --------------------------------------------------------------------------
# XML -> JSON, with redaction
# --------------------------------------------------------------------------


def prune(root: ET.Element, keep_paths: List[str]) -> None:
    """Keep only the subtrees at ``keep_paths`` (and the spine above them).

    Anything not on the way to, or underneath, a kept element is removed in
    place. An empty ``keep_paths`` keeps everything.
    """
    if not keep_paths:
        return
    keep = set()
    for path in keep_paths:
        keep.update(id(e) for e in root.findall(path))
    if not keep:
        for child in list(root):
            root.remove(child)
        return
    parent = {id(c): p for p in root.iter() for c in p}
    spine = set()
    for el in root.iter():
        if id(el) in keep:
            node = el
            while id(node) in parent:
                node = parent[id(node)]
                spine.add(id(node))
    under = set()
    for el in root.iter():
        if id(el) in keep:
            under.update(id(d) for d in el.iter())

    def walk(el):
        for child in list(el):
            if id(child) in keep or id(child) in under:
                continue
            if id(child) in spine:
                walk(child)
            else:
                el.remove(child)
    walk(root)


def redact(element: ET.Element) -> int:
    """Remove sensitive elements in place. Returns how many were removed."""
    removed = 0
    for child in list(element):
        tag = (child.tag or "").lower()
        if any(marker in tag for marker in SENSITIVE_TAGS):
            element.remove(child)
            removed += 1
        else:
            removed += redact(child)
    return removed


def to_json(element: ET.Element):
    """A faithful, readable rendering of PAN-OS XML.

    ``<entry name="x">`` becomes a dict keyed by name; repeated ``<member>``
    becomes a list; a leaf becomes its text. This is the shape the 2025 CSV
    exports flattened by hand, minus the flattening.
    """
    children = list(element)
    if not children:
        text = (element.text or "").strip()
        if element.attrib:
            out = dict(element.attrib)
            if text:
                out["#text"] = text
            return out
        return text
    entries = [c for c in children if c.tag == "entry" and c.get("name") is not None]
    if entries and len(entries) == len(children):
        return {c.get("name"): _with_attrs(c) for c in entries}
    members = [c for c in children if c.tag == "member"]
    if members and len(members) == len(children):
        return [(c.text or "").strip() for c in members]
    out: Dict[str, object] = {}
    for child in children:
        if child.tag == "entry" and child.get("name") is not None:
            # Named entries mixed with other elements: keep them keyed by name
            # rather than losing the name to a positional list.
            slot = out.setdefault("entry", {})
            if isinstance(slot, dict):
                slot[child.get("name")] = _with_attrs(child)
            continue
        value = to_json(child)
        if child.tag in out:
            existing = out[child.tag]
            out[child.tag] = (existing if isinstance(existing, list) else [existing]) + [value]
        else:
            out[child.tag] = value
    return out


def _with_attrs(entry: ET.Element):
    value = to_json(entry)
    extra = {k: v for k, v in entry.attrib.items() if k != "name"}
    if extra and isinstance(value, dict):
        value = dict(value, **{"@" + k: v for k, v in extra.items()})
    return value


# --------------------------------------------------------------------------
# collectors
# --------------------------------------------------------------------------


class PanosSnapshotCollector(Collector):
    """Read named configuration sections and operational state from every
    CDE firewall and store one artifact for the population.

    config:
      ``hosts``     list of ``{name, address, site}`` (required)
      ``sections``  keys of :data:`SECTIONS` to read (default: all)
      ``op``        keys of :data:`OPERATIONAL` to run (default: all)

    Every firewall must answer. A snapshot missing one device is not evidence
    of the population, so an unreachable host is an ``error`` for the run,
    not a note in the artifact.
    """

    kind = "api"

    def __init__(self, definition: dict, transport: Optional[Transport] = None):
        super().__init__(definition)
        self.hosts = [h for h in (self.config.get("hosts") or []) if h.get("address")]
        self.sections = list(self.config.get("sections") or SECTIONS)
        self.ops = list(self.config.get("op") or OPERATIONAL)
        self.keep = self.config.get("keep") or KEEP.get(type(self).__name__, {})
        self.transport = transport or Transport(
            min_interval=0.2, ca_file=os.environ.get(CA_ENV) or None)

    def run(self) -> Result:
        if not self.hosts:
            raise ValueError("collector {}: config.hosts must list the firewalls".format(self.id))
        unknown = [s for s in self.sections if s not in SECTIONS] + \
                  [o for o in self.ops if o not in OPERATIONAL]
        if unknown:
            raise ValueError("collector {}: unknown section(s) {}".format(self.id, unknown))
        user = (os.environ.get(USER_ENV) or "").strip()
        password = os.environ.get(PASSWORD_ENV) or ""
        if not user or not password:
            return Result(
                status="not-collected",
                detail="{} / {} not set; the read-only RADIUS admin the network "
                       "team created".format(USER_ENV, PASSWORD_ENV),
                provenance={"hosts_requested": len(self.hosts)})

        devices: List[dict] = []
        unreachable: List[str] = []
        redacted_total = 0
        for host in self.hosts:
            try:
                device, redacted = self._snapshot(host, user, password)
            except (PanosError, HttpError, RuntimeError) as exc:
                unreachable.append("{} ({}): {}".format(
                    host.get("name", host["address"]), host["address"], str(exc)[:160]))
                continue
            devices.append(device)
            redacted_total += redacted

        if unreachable:
            return Result(
                status="error",
                detail="{} of {} firewall(s) did not answer: {}".format(
                    len(unreachable), len(self.hosts), "; ".join(unreachable)),
                provenance={"hosts_requested": len(self.hosts),
                            "hosts_returned": len(devices)})

        findings = self.assess(devices)
        body = {
            "collected_at": now_iso(),
            "api": "PAN-OS XML API, type=config action=show (running configuration) "
                   "and type=op",
            "sections": self.sections,
            "operational": self.ops,
            "pushed_kept": self.keep,
            "sensitive_elements_removed": redacted_total,
            "findings": findings,
            "devices": devices,
        }
        return Result(
            status="fail" if findings else "pass",
            artifact=Artifact(
                filename="{}.json".format(self.id),
                data=json.dumps(body, indent=2, sort_keys=True).encode("utf-8") + b"\n"),
            detail=self.describe(devices, findings),
            provenance={
                "hosts_requested": len(self.hosts),
                "hosts_returned": len(devices),
                "sites": sorted({d["site"] for d in devices if d.get("site")}),
                "sections": self.sections,
                "authenticated_as": user,
                "key_lifetime": "per run; minted with type=keygen and discarded",
                "sensitive_elements_removed": redacted_total,
                "tls": "verified against {}".format(CA_ENV) if os.environ.get(CA_ENV)
                       else "verified against the system CA bundle",
            },
        )

    # -- one device -------------------------------------------------------

    def _snapshot(self, host: dict, user: str, password: str) -> Tuple[dict, int]:
        client = PanosClient(host["address"], self.transport)
        client.login(user, password)
        redacted = 0
        device: Dict[str, object] = {
            "name": host.get("name", host["address"]),
            "address": host["address"],
            "site": host.get("site", ""),
            "config": {},
            "state": {},
        }
        for key in self.sections:
            merged: Dict[str, object] = {}
            for xpath in SECTIONS[key]:
                result = client.config(xpath)
                if result is None:
                    continue
                redacted += redact(result)
                for child in result:
                    value = to_json(child)
                    scope = "pushed" if xpath.startswith(PUSHED) else "local"
                    slot = merged.setdefault(scope, {})
                    if isinstance(slot, dict) and isinstance(value, dict) and child.tag in slot \
                            and isinstance(slot[child.tag], dict):
                        slot[child.tag].update(value)
                    else:
                        slot[child.tag] = value
            device["config"][key] = merged
        for key in self.ops:
            result = client.op(OPERATIONAL[key])
            if result is not None:
                prune(result, self.keep.get(key) or [])
                redacted += redact(result)
                device["state"][key] = to_json(result)
        return device, redacted

    # -- assessment -------------------------------------------------------

    def assess(self, devices: List[dict]) -> List[dict]:
        """Subclasses decide what counts as a finding. Default: nothing."""
        return []

    def describe(self, devices: List[dict], findings: List[dict]) -> str:
        return "{} firewall(s) across {} site(s)".format(
            len(devices), len({d.get("site") for d in devices}))


def _rules(device: dict) -> List[Tuple[str, str, dict]]:
    """(scope, name, rule) for every security rule on a device, wherever it
    sits: the local rulebase or a Panorama pre/post rulebase. The scope is
    the path that led there, e.g. ``state/pushed_policy/policy/panorama/pre-rulebase``."""
    out: List[Tuple[str, str, dict]] = []

    def walk(node, path):
        if not isinstance(node, dict):
            return
        rules = node.get("security", {}).get("rules") if isinstance(node.get("security"), dict) else None
        if isinstance(rules, dict):
            for name, rule in rules.items():
                if isinstance(rule, dict):
                    out.append(("/".join(path), name, rule))
        for key, value in node.items():
            if key != "security":
                walk(value, path + [key])
    walk(device.get("config") or {}, ["config"])
    walk(device.get("state") or {}, ["state"])
    return out


def _is_any(value) -> bool:
    return value == ["any"] or value == "any"


RULE_COLUMNS = ["device", "site", "rulebase", "rule", "disabled", "action", "from", "to",
                "source", "destination", "source-user", "application", "service", "category",
                "profile-setting", "log-setting", "log-end", "description", "tag"]
NAT_COLUMNS = ["device", "site", "rulebase", "rule", "disabled", "from", "to", "source",
               "destination", "service", "source-translation", "destination-translation",
               "description", "tag"]


def _flat(value) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        return "; ".join(_flat(v) for v in value)
    if isinstance(value, dict):
        if "#text" in value and all(k.startswith("@") or k in ("#text", "ptpl") for k in value):
            return str(value["#text"])
        return json.dumps(value, sort_keys=True, separators=(",", ":"))
    return str(value)


def _rulebases(device: dict, kind: str):
    """(scope, rules_dict) for every ``kind`` (security|nat) rulebase on a device."""
    def walk(node, path):
        if not isinstance(node, dict):
            return
        block = node.get(kind)
        if isinstance(block, dict) and isinstance(block.get("rules"), dict):
            yield "/".join(path[-2:]), block["rules"]
        for key, value in node.items():
            if key != kind:
                yield from walk(value, path + [key])
    yield from walk(device.get("config") or {}, ["config"])
    yield from walk(device.get("state") or {}, ["state"])


def rules_csv(devices: List[dict], kind: str, columns: List[str]) -> bytes:
    """One row per rule per firewall, in the spreadsheet shape the assessor
    asked for in 2025 ("ideally .xlsx, .xls, .csv"). The JSON snapshot is the
    complete record; this is the same policy laid out for a reviewer."""
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=columns, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    for device in devices:
        for scope, rules in _rulebases(device, kind):
            for name, rule in rules.items():
                if not isinstance(rule, dict):
                    continue
                row = {"device": device.get("name"), "site": device.get("site"),
                       "rulebase": scope, "rule": name}
                for col in columns[4:]:
                    row[col] = _flat(rule.get(col))
                writer.writerow(row)
    return out.getvalue().encode("utf-8")


def objects_csv(devices: List[dict], kind: str) -> bytes:
    """Address / service objects, one row per object per firewall."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["device", "site", "scope", "name", "definition", "description", "tag"])
    for device in devices:
        for scope_key, tree in (("config", device.get("config") or {}), ("state", device.get("state") or {})):
            def walk(node, path):
                if not isinstance(node, dict):
                    return
                block = node.get(kind)
                if isinstance(block, dict) and path and path[-1] != kind:
                    for name, obj in block.items():
                        if isinstance(obj, dict):
                            body = {k: v for k, v in obj.items() if k not in ("description", "tag") and not k.startswith("@")}
                            writer.writerow([device.get("name"), device.get("site"), "/".join(path[-2:]), name,
                                             _flat(body), _flat(obj.get("description")), _flat(obj.get("tag"))])
                for key, value in node.items():
                    if key != kind:
                        walk(value, path + [key])
            walk(tree, [scope_key])
    return out.getvalue().encode("utf-8")


class SecurityPolicyCollector(PanosSnapshotCollector):
    """Security and NAT rulebases with the objects they reference.

    The artifact is a zip: the complete JSON snapshot plus CSV renderings of
    the security rules, NAT rules, services and addresses. The QSA's 2025
    request said "full ruleset export ... ideally in a spreadsheet format",
    and what was attached then was Panorama's CSV export; the CSVs here are
    that export for every firewall at once, and the JSON is the record they
    were rendered from.

    The one finding it raises on its own: an enabled security rule that allows
    any source to any destination on any service and any application. 1.3.1
    says inbound traffic to the CDE is restricted to what is necessary; an
    open rule is the absence of that restriction, and the 2025 review would
    have flagged it in the CSV by eye.
    """

    def run(self) -> Result:
        result = super().run()
        if result.artifact is None:
            return result
        body = json.loads(result.artifact.data)
        devices = body["devices"]
        buf = io.BytesIO()
        # Fixed timestamps so identical policy hashes identically run to run;
        # the collection date is on the filename and in the envelope.
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, data in (
                ("security-rules.csv", rules_csv(devices, "security", RULE_COLUMNS)),
                ("nat-rules.csv", rules_csv(devices, "nat", NAT_COLUMNS)),
                ("services.csv", objects_csv(devices, "service")),
                ("service-groups.csv", objects_csv(devices, "service-group")),
                ("addresses.csv", objects_csv(devices, "address")),
                ("address-groups.csv", objects_csv(devices, "address-group")),
                ("snapshot.json", result.artifact.data),
            ):
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(info, data)
        result.artifact = Artifact(filename="{}.zip".format(self.id), data=buf.getvalue(),
                                   content_type="application/zip")
        result.provenance["contents"] = ["security-rules.csv", "nat-rules.csv", "services.csv",
                                         "service-groups.csv", "addresses.csv", "address-groups.csv",
                                         "snapshot.json"]
        return result

    def assess(self, devices: List[dict]) -> List[dict]:
        findings = []
        for device in devices:
            for scope, name, rule in _rules(device):
                if rule.get("disabled") == "yes" or rule.get("action") != "allow":
                    continue
                if all(_is_any(rule.get(k)) for k in ("from", "to", "source", "destination",
                                                         "service", "application")):
                    findings.append({"device": device["name"], "scope": scope, "rule": name,
                                     "finding": "allow any/any on any service and application"})
        return findings

    def describe(self, devices, findings):
        rules = sum(len(_rules(d)) for d in devices)
        base = "{} security rule(s) across {} firewall(s)".format(rules, len(devices))
        return base + ("; {} open allow rule(s)".format(len(findings)) if findings
                       else "; no open allow rules")


class NetworkProtectionCollector(PanosSnapshotCollector):
    """Zones, zone protection, interfaces, security profiles, log forwarding,
    licences and the dynamic-update versions from system info."""

    def describe(self, devices, findings):
        versions, protected, zones = [], 0, 0
        for d in devices:
            info = ((d.get("state") or {}).get("system_info") or {}).get("system") or {}
            if isinstance(info, dict) and info.get("threat-version"):
                versions.append(str(info["threat-version"]))
            tpl = (((d.get("state") or {}).get("pushed_template") or {}).get("template") or {}).get("config") or {}
            devs = tpl.get("devices") or {}
            for dev in (devs.values() if isinstance(devs, dict) else []):
                for vs in ((dev.get("vsys") or {}).values() if isinstance(dev, dict) and isinstance(dev.get("vsys"), dict) else []):
                    for zone in ((vs.get("zone") or {}).values() if isinstance(vs, dict) and isinstance(vs.get("zone"), dict) else []):
                        zones += 1
                        if isinstance(zone, dict) and (zone.get("network") or {}).get("zone-protection-profile"):
                            protected += 1
        return "{} firewall(s); threat content {}; {} of {} zones carry a zone protection profile".format(
            len(devices), ", ".join(sorted(set(versions))) or "version not reported", protected, zones)


class AdministrationCollector(PanosSnapshotCollector):
    """Who can administer the firewalls and under what rules.

    Not a finding, but called out in the detail: administrator accounts that
    hold a local password rather than authenticating through a profile
    (RADIUS). A firewall normally keeps one break-glass local account, and
    whether that is acceptable is a 7.2 access-review question for a human,
    so the collector counts them and lets the reviewer decide.
    """

    @staticmethod
    def local_password_admins(devices: List[dict]) -> List[str]:
        out = []
        for device in devices:
            admins = (((device.get("config") or {}).get("administrators") or {})
                      .get("local") or {}).get("users") or {}
            if not isinstance(admins, dict):
                continue
            for name, rec in admins.items():
                if isinstance(rec, dict) and "authentication-profile" not in rec:
                    out.append("{}:{}".format(device["name"], name))
        return out

    def describe(self, devices, findings):
        local = self.local_password_admins(devices)
        return "{} firewall(s); {} administrator account(s) with a local password".format(
            len(devices), len(local))

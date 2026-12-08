"""Azure topology diagram, generated from Resource Graph - Requirement 1.2.3.

The 2025 Azure network diagrams were drawn by hand from the portal's resource
view: resource groups, subnets, the app and function services in them, the
SQL servers, storage, vaults, private endpoints and Front Door. Every one of
those is a Resource Graph row, so the diagram can be *derived* each quarter
rather than redrawn: the same data the configuration collectors store, laid
out and rendered to SVG (and PNG where a renderer is available).

What this is and is not. It is an accurate picture of the in-scope Azure
estate on the day it ran, with the query that produced it in the envelope,
so "is the diagram current" (the part of 1.2.3 an assessor actually tests)
is answered by construction. It is not the reviewed master diagram: that
still carries a human's name and date, and the generated one is the thing
that proves the master has not drifted. Cardholder data *flows* (1.2.4) need
the narrative a person writes; those are kept as data in graph/flows and
rendered onto this topology by the flow collector, not here.

Layout is deliberately plain: one column per resource group, subnets as
boxes inside the group's VNet, services listed by type, private endpoints as
lines to their targets, and the public edge (Front Door, public SQL or
storage endpoints) along the top. Colour carries only two facts: in-scope
(tagged CDE) and reachable from the internet.
"""

from __future__ import annotations

import html
import io
import json
import zipfile
from typing import Dict, List, Optional, Tuple

from ..http import HttpError
from ..msauth import ARM, MicrosoftIdentity
from . import azure_sheet
from .base import Artifact, Collector, Result, now_iso
from .microsoft import ARG_URL

#: Resource types drawn, with a short label. Anything else is counted but
#: not drawn, so the picture stays readable.
DRAWN = {
    "microsoft.web/sites": "App Service",
    "microsoft.web/sites/slots": "Slot",
    "microsoft.sql/servers": "SQL Server",
    "microsoft.sql/servers/databases": "SQL DB",
    "microsoft.storage/storageaccounts": "Storage",
    "microsoft.keyvault/vaults": "Key Vault",
    "microsoft.documentdb/databaseaccounts": "Cosmos DB",
    "microsoft.cdn/profiles": "Front Door / CDN",
    "microsoft.network/privateendpoints": "Private endpoint",
    "microsoft.network/virtualnetworks": "VNet",
    "microsoft.servicebus/namespaces": "Service Bus",
    "microsoft.eventhub/namespaces": "Event Hub",
    "microsoft.signalrservice/signalr": "SignalR",
    "microsoft.operationalinsights/workspaces": "Log Analytics",
    "microsoft.managedidentity/userassignedidentities": "Managed identity",
}
PUBLIC_TYPES = ("microsoft.cdn/profiles",)


class AzureTopologyCollector(Collector):
    """Render the in-scope Azure estate as a diagram.

    config:
      ``scope_tag``        resource-group tag that marks CDE scope (default ``CDE``)
      ``include_groups``   resource groups treated as in scope although untagged;
                           each is labelled as such on the diagram and named in
                           the run detail until the tag is applied
      ``resource_groups``  explicit list instead of the tag (optional)
    """

    kind = "api"

    def __init__(self, definition: dict, identity: Optional[MicrosoftIdentity] = None):
        super().__init__(definition)
        self._identity = identity
        self.scope_tag = str(self.config.get("scope_tag") or "CDE")
        self.include_groups = [str(g) for g in (self.config.get("include_groups") or [])]
        self.explicit = [str(g).lower() for g in (self.config.get("resource_groups") or [])]
        self.labels = {str(k): str(v) for k, v in (self.config.get("labels") or {}).items()}
        self.reviews = {str(k).lower(): dict(v) for k, v in (self.config.get("reviews") or {}).items() if isinstance(v, dict)}

    @property
    def identity(self) -> MicrosoftIdentity:
        if self._identity is None:
            self._identity = MicrosoftIdentity()
        return self._identity

    # -- data ---------------------------------------------------------------

    def _arg(self, query: str) -> List[dict]:
        subs = [s["subscriptionId"] for s in self.identity.pages(ARM + "/subscriptions?api-version=2022-12-01", ARM)]
        rows: List[dict] = []
        body = {"subscriptions": subs, "query": query, "options": {"$top": 1000, "resultFormat": "objectArray"}}
        while True:
            payload = self.identity.post(ARG_URL, body, ARM)
            rows.extend(payload.get("data") or [])
            skip = payload.get("$skipToken")
            if not skip:
                return rows
            body["options"]["$skipToken"] = skip

    def gather(self) -> dict:
        groups = self._arg("ResourceContainers | where type =~ 'microsoft.resources/subscriptions/resourcegroups' "
                           "| project name, subscriptionId, tags, location")
        in_scope = []
        for g in groups:
            tags = {str(k).lower(): str(v) for k, v in (g.get("tags") or {}).items()}
            if self.explicit:
                if g["name"].lower() in self.explicit:
                    in_scope.append(g["name"])
            elif self.scope_tag.lower() in tags and tags[self.scope_tag.lower()].lower() not in ("false", "no", "0", ""):
                in_scope.append(g["name"])
        resources = self._arg(
            "Resources | project id, name, type=tolower(type), resourceGroup, location, "
            "subnet=tostring(coalesce(properties.virtualNetworkSubnetId, properties.subnet.id)), "
            "target=tostring(properties.privateLinkServiceConnections[0].properties.privateLinkServiceId), "
            "groupIds=properties.privateLinkServiceConnections[0].properties.groupIds, "
            "publicNetworkAccess=tostring(properties.publicNetworkAccess), "
            "httpsOnly=properties.httpsOnly, sku=sku.name, tier=tostring(sku.tier), appKind=tolower(tostring(kind)), hostName=tostring(properties.hostName), "
            "originHostHeader=tostring(properties.originHostHeader), origins=properties.origins, "
            "plan=tolower(tostring(properties.serverFarmId)), defaultHostName=tolower(tostring(properties.defaultHostName)), "
            "fqdn=tostring(properties.customDnsConfigs[0].fqdn), "
            "wafMode=tostring(properties.policySettings.mode), wafState=tostring(properties.policySettings.enabledState)")
        vnets = self._arg("Resources | where type =~ 'microsoft.network/virtualnetworks' "
                          "| project id, name, resourceGroup, addressSpace=properties.addressSpace.addressPrefixes, subnets=properties.subnets, "
                          "peerings=properties.virtualNetworkPeerings")
        # App Service Plans: the compute an app runs on. Named on the app's
        # caption rather than drawn, as the 2025 drawings did.
        plans = {r["id"].lower(): r for r in resources if r.get("type") == "microsoft.web/serverfarms"}
        for r in resources:
            p = plans.get(r.get("plan") or "")
            if p:
                r["planName"], r["planSku"] = p["name"], p.get("sku") or ""
        # Private endpoint addresses come from the NIC Azure creates for each.
        nics = self._arg("Resources | where type =~ 'microsoft.network/networkinterfaces' and isnotempty(properties.privateEndpoint.id) "
                         "| project pe=tolower(tostring(properties.privateEndpoint.id)), "
                         "ip=tostring(properties.ipConfigurations[0].properties.privateIPAddress)")
        pe_ip = {n["pe"]: n["ip"] for n in nics if n.get("ip")}
        for r in resources:
            if r.get("type") == "microsoft.network/privateendpoints":
                r["ip"] = pe_ip.get(r["id"].lower())
        # Private DNS zones linked to each VNet: what makes the private
        # endpoints resolvable from inside it.
        links = self._arg("Resources | where type =~ 'microsoft.network/privatednszones/virtualnetworklinks' "
                          "| project id, vnet=tolower(tostring(properties.virtualNetwork.id))")
        dns_zones: Dict[str, List[str]] = {}
        for link in links:
            zone = link["id"].lower().split("/privatednszones/", 1)[-1].split("/", 1)[0]
            if link.get("vnet") and zone:
                dns_zones.setdefault(link["vnet"], []).append(zone)
        # The hub firewall: the choke point every spoke peers through.
        firewalls = self._arg("Resources | where type in~ ('microsoft.network/azurefirewalls','microsoft.network/firewallpolicies') "
                              "| project id, name, type=tolower(type), resourceGroup, tier=tostring(coalesce(properties.sku.tier, sku.tier)), "
                              "privateIp=tostring(properties.ipConfigurations[0].properties.privateIPAddress), "
                              "subnet=tostring(properties.ipConfigurations[0].properties.subnet.id), "
                              "policy=tolower(tostring(properties.firewallPolicy.id)), threatIntel=tostring(properties.threatIntelMode), "
                              "dnsProxy=tostring(properties.dnsSettings.enableProxy)")
        frontdoor, fd_notes = self._frontdoor(resources)
        # Connections to other networks: peerings between VNets, and gateways
        # (VPN / ExpressRoute) that lead off the cloud.
        gateways = self._arg("Resources | where type in~ ('microsoft.network/virtualnetworkgateways','microsoft.network/expressroutegateways',"
                             "'microsoft.network/connections','microsoft.network/localnetworkgateways') "
                             "| project id, name, type=tolower(type), resourceGroup, gatewayType=tostring(properties.gatewayType), "
                             "connectionType=tostring(properties.connectionType), remote=tostring(coalesce(properties.localNetworkGateway2.id, properties.virtualNetworkGateway2.id)), "
                             "addressPrefixes=properties.localNetworkAddressSpace.addressPrefixes")
        # The public edge: Front Door / CDN endpoints and the origins they front.
        # Front Door / CDN endpoints come back in the main resource query; the
        # origin host is what they front.
        edges = [r for r in resources if r.get("type", "").startswith("microsoft.cdn/profiles/")]
        configured = [g for g in self.include_groups if g.lower() not in {x.lower() for x in in_scope}]
        in_scope = set(in_scope) | set(configured)
        return {"scope_tag": self.scope_tag, "in_scope_groups": sorted(in_scope), "configured_groups": configured, "groups": groups,
                "resources": resources, "vnets": vnets, "gateways": gateways, "edges": edges,
                "firewalls": firewalls, "frontdoor": frontdoor, "frontdoor_notes": fd_notes, "dns_zones": dns_zones}

    def _frontdoor(self, resources: List[dict]) -> Tuple[List[dict], List[str]]:
        """Front Door routes: which public host names reach which origins through
        which WAF policy. Resource Graph lists the profile and its endpoints but
        not routes, origins or security policies, so those are read from ARM
        under the profile (Reader on the profile is enough)."""
        api = "?api-version=2024-02-01"
        routes: List[dict] = []
        notes: List[str] = []
        waf = {r["id"].lower(): r for r in resources if r.get("type") == "microsoft.network/frontdoorwebapplicationfirewallpolicies"}
        for profile in resources:
            if profile.get("type") != "microsoft.cdn/profiles" or "azurefrontdoor" not in (profile.get("sku") or "").lower():
                continue
            base = ARM + profile["id"]
            try:
                endpoints = self.identity.pages(base + "/afdEndpoints" + api, ARM)
                domains = {d["id"].lower(): (d.get("properties") or {}).get("hostName") or d["name"]
                           for d in self.identity.pages(base + "/customDomains" + api, ARM)}
                origin_hosts: Dict[str, List[str]] = {}
                for og in self.identity.pages(base + "/originGroups" + api, ARM):
                    origin_hosts[og["id"].lower()] = [
                        (o.get("properties") or {}).get("hostName") or o["name"]
                        for o in self.identity.pages(base + "/originGroups/{}/origins".format(og["name"]) + api, ARM)]
                # security policy: WAF policy applied to a set of endpoint / custom domain ids
                waf_of: Dict[str, str] = {}
                for sp in self.identity.pages(base + "/securityPolicies" + api, ARM):
                    params = (sp.get("properties") or {}).get("parameters") or {}
                    pid = ((params.get("wafPolicy") or {}).get("id") or "").lower()
                    for assoc in params.get("associations") or []:
                        for d in assoc.get("domains") or []:
                            waf_of[(d.get("id") or "").lower()] = pid
                for ep in endpoints:
                    ep_props = ep.get("properties") or {}
                    for rt in self.identity.pages(base + "/afdEndpoints/{}/routes".format(ep["name"]) + api, ARM):
                        rp = rt.get("properties") or {}
                        hosts = [domains.get((d.get("id") or "").lower(), "?") for d in rp.get("customDomains") or []]
                        if (rp.get("linkToDefaultDomain") or "").lower() == "enabled" or not hosts:
                            hosts.append(ep_props.get("hostName") or ep["name"])
                        pids = {waf_of.get(ep["id"].lower(), "")} | {waf_of.get((d.get("id") or "").lower(), "") for d in rp.get("customDomains") or []}
                        pids.discard("")
                        policies = [waf.get(p) or {"name": p.rsplit("/", 1)[-1]} for p in sorted(pids)]
                        routes.append({
                            "profile": profile["name"], "resourceGroup": profile["resourceGroup"], "endpoint": ep["name"],
                            "route": rt["name"], "hosts": hosts, "patterns": rp.get("patternsToMatch") or [],
                            "https_only": (rp.get("supportedProtocols") or []) == ["Https"] or (rp.get("httpsRedirect") or "").lower() == "enabled",
                            "origins": origin_hosts.get(((rp.get("originGroup") or {}).get("id") or "").lower(), []),
                            "waf": [{"name": p["name"], "mode": p.get("wafMode") or "", "state": p.get("wafState") or ""} for p in policies]})
            except HttpError as exc:
                notes.append("{}: routes not readable ({})".format(profile["name"], exc.status))
        return routes, notes

    # -- render -------------------------------------------------------------

    @staticmethod
    def render_svg(data: dict, collected_at: str) -> str:
        scope = set(g.lower() for g in data["in_scope_groups"])
        by_group: Dict[str, List[dict]] = {}
        for r in data["resources"]:
            if r.get("type") in DRAWN:
                by_group.setdefault(r["resourceGroup"], []).append(r)
        # in-scope groups first, then any group that an in-scope private endpoint targets
        targeted = set()
        for r in data["resources"]:
            if r.get("type") == "microsoft.network/privateendpoints" and r.get("resourceGroup", "").lower() in scope and r.get("target"):
                parts = r["target"].split("/")
                if "resourceGroups" in parts:
                    targeted.add(parts[parts.index("resourceGroups") + 1].lower())
        columns = sorted(g for g in by_group if g.lower() in scope) + sorted(g for g in by_group if g.lower() in targeted and g.lower() not in scope)
        if not columns:
            columns = sorted(by_group)[:8]

        subnet_names: Dict[str, str] = {}
        for v in data["vnets"]:
            for s in v.get("subnets") or []:
                sid = (s.get("id") or "").lower()
                prefix = (s.get("properties") or {}).get("addressPrefix") or ""
                subnet_names[sid] = "{} / {}  {}".format(v["name"], s.get("name"), prefix)

        col_w, pad, row_h, head_h = 300, 16, 20, 56
        x0, y0 = 20, 110
        pos: Dict[str, Tuple[float, float]] = {}
        boxes: List[str] = []
        texts: List[str] = []
        max_h = 0
        for ci, g in enumerate(columns):
            x = x0 + ci * (col_w + 24)
            rows = sorted(by_group[g], key=lambda r: (DRAWN.get(r["type"], ""), r["name"]))
            # group by subnet so the picture shows where things sit
            by_subnet: Dict[str, List[dict]] = {}
            for r in rows:
                by_subnet.setdefault((r.get("subnet") or "").lower(), []).append(r)
            y = y0 + head_h
            inner: List[str] = []
            for sid, items in sorted(by_subnet.items(), key=lambda kv: (kv[0] == "", kv[0])):
                label = subnet_names.get(sid, "no VNet integration" if not sid else sid.rsplit("/", 1)[-1])
                sh = row_h * (len(items) + 1) + 10
                inner.append('<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="4" fill="#f3f3f3" stroke="#cecece"/>'
                             '<text x="{tx}" y="{ty}" font-size="10" fill="#6e6e6e">{l}</text>'.format(
                                 x=x + pad, y=y, w=col_w - 2 * pad, h=sh, tx=x + pad + 6, ty=y + 14, l=html.escape(label[:52])))
                yy = y + row_h + 6
                for r in items:
                    public = r.get("type") in PUBLIC_TYPES or (r.get("publicNetworkAccess") or "").lower() == "enabled"
                    dot = "#e51400" if public else "#388a34"
                    inner.append('<circle cx="{cx}" cy="{cy}" r="4" fill="{c}"/>'
                                 '<text x="{tx}" y="{ty}" font-size="11" fill="#3b3b3b">{n}</text>'
                                 '<text x="{tx2}" y="{ty}" font-size="9" fill="#8b8b8b" text-anchor="end">{t}</text>'.format(
                                     cx=x + pad + 12, cy=yy + 4, c=dot, tx=x + pad + 22, ty=yy + 8,
                                     n=html.escape(r["name"][:30]), tx2=x + col_w - pad - 6, t=html.escape(DRAWN.get(r["type"], ""))))
                    pos[r["id"].lower()] = (x + pad + 12, yy + 4)
                    yy += row_h
                y = yy + 10
            h = y - y0
            max_h = max(max_h, h)
            fill = "#ffffff" if g.lower() in scope else "#fafafa"
            stroke = "#3b3b3b" if g.lower() in scope else "#cecece"
            boxes.append('<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{f}" stroke="{s}" stroke-width="{sw}"/>'
                         '<text x="{tx}" y="{ty}" font-size="13" font-weight="600" fill="#3b3b3b">{n}</text>'
                         '<text x="{tx}" y="{ty2}" font-size="10" fill="#6e6e6e">{sub}</text>'.format(
                             x=x, y=y0, w=col_w, h=h, f=fill, s=stroke, sw=1.5 if g.lower() in scope else 1,
                             tx=x + pad, ty=y0 + 22, ty2=y0 + 40, n=html.escape(g[:40]),
                             sub="in scope ({} tag)".format(html.escape(data["scope_tag"])) if g.lower() in scope else "connected to, out of scope"))
            texts.extend(inner)
        # private endpoint lines
        lines: List[str] = []
        for r in data["resources"]:
            if r.get("type") != "microsoft.network/privateendpoints":
                continue
            a = pos.get(r["id"].lower()); b = pos.get((r.get("target") or "").lower())
            if a and b:
                lines.append('<line x1="{}" y1="{}" x2="{}" y2="{}" stroke="#8b8b8b" stroke-width="1" stroke-dasharray="3 3"/>'.format(a[0], a[1], b[0], b[1]))
        # Connections to other networks, drawn as a strip above the columns.
        strip: List[str] = []
        sy = 86
        conns: List[str] = []
        for v in data["vnets"]:
            for pr in v.get("peerings") or []:
                remote = ((pr.get("properties") or {}).get("remoteVirtualNetwork") or {}).get("id", "")
                conns.append("peering: {} to {}".format(v["name"], remote.rsplit("/", 1)[-1] or "?"))
        for g in data.get("gateways") or []:
            if g["type"].endswith("/connections"):
                conns.append("{} connection: {} ({})".format(g.get("connectionType") or "gateway", g["name"], (g.get("remote") or "").rsplit("/", 1)[-1]))
            elif g["type"].endswith("virtualnetworkgateways"):
                conns.append("{} gateway: {}".format(g.get("gatewayType") or "VPN", g["name"]))
            elif g["type"].endswith("localnetworkgateways"):
                conns.append("on-prem network: {} {}".format(g["name"], ", ".join(g.get("addressPrefixes") or [])))
        for e in data.get("edges") or []:
            origins = ", ".join(str(((o.get("properties") or {}).get("hostName") or o.get("name") or "")) for o in (e.get("origins") or []))[:80]
            conns.append("public edge: {} ({}) to {}".format(e["name"], e.get("hostName") or "", origins or e.get("originHostHeader") or "?"))
        if conns:
            strip.append('<text x="20" y="{y}" font-size="11" font-weight="600" fill="#3b3b3b">Connections to other networks and the internet</text>'.format(y=sy))
            for i, c in enumerate(conns[:12]):
                strip.append('<text x="20" y="{y}" font-size="10" fill="#6e6e6e">{c}</text>'.format(y=sy + 14 * (i + 1), c=html.escape(c[:160])))
            shift = 14 * (min(len(conns), 12) + 1) + 10
            # push the columns down under the strip
            offset = shift
        else:
            offset = 0
        width = x0 + len(columns) * (col_w + 24)
        height = y0 + max_h + 40 + offset
        head = ('<text x="20" y="34" font-size="18" font-weight="600" fill="#3b3b3b">Azure estate in PCI scope, generated from Resource Graph</text>'
                '<text x="20" y="56" font-size="11" fill="#6e6e6e">Collected {at}. Resource groups tagged {tag} and the groups their private endpoints reach. '
                'Red dot: reachable from the internet. Green dot: private. Dashed line: private endpoint to its target.</text>'
                '<text x="20" y="76" font-size="11" fill="#6e6e6e">This is the current state; the reviewed master diagram carries the reviewer and date. '
                'A difference between the two is drift.</text>').format(at=html.escape(collected_at[:10]), tag=html.escape(data["scope_tag"]))
        return ('<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" font-family="Inter, Segoe UI, sans-serif">'
                '<rect width="100%" height="100%" fill="#ffffff"/>{head}{strip}<g transform="translate(0 {off})">{boxes}{texts}{lines}</g></svg>').format(
                    w=max(width, 800), h=height, head=head, strip="".join(strip), off=offset,
                    boxes="".join(boxes), lines="".join(lines), texts="".join(texts))

    # -- run ----------------------------------------------------------------

    def run(self) -> Result:
        try:
            identity = self.identity
        except RuntimeError as exc:
            return Result(status="not-collected", detail=str(exc))
        data = self.gather()
        at = now_iso()
        svg = azure_sheet.overview_page(data, at, self.labels)
        group_svgs = {g: azure_sheet.group_page(data, g, at, self.labels, self.reviews.get(g.lower())) for g in data["in_scope_groups"]}
        drawn = [r for r in data["resources"] if r.get("type") in DRAWN and r["resourceGroup"].lower() in {g.lower() for g in data["in_scope_groups"]}]
        body = {"collected_at": at, "app": identity.client_id, "scope_tag": self.scope_tag,
                "in_scope_groups": data["in_scope_groups"], "configured_groups": data.get("configured_groups") or [],
                "labels": self.labels, "resources_drawn": len(drawn),
                "resources": data["resources"], "vnets": data["vnets"], "gateways": data.get("gateways") or [],
                "firewalls": data.get("firewalls") or [], "frontdoor": data.get("frontdoor") or [],
                "frontdoor_notes": data.get("frontdoor_notes") or [], "dns_zones": data.get("dns_zones") or {}}
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            members = [("azure-topology.svg", svg.encode("utf-8")),
                       ("topology.json", json.dumps(body, indent=2, sort_keys=True, default=str).encode("utf-8") + b"\n")]
            for g in data["in_scope_groups"]:
                page = (self.labels.get(g) or g).replace(" ", "_")
                members.append(("groups/{}.svg".format(page), group_svgs[g].encode("utf-8")))
            for name, blob in members:
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0)); info.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(info, blob)
        return Result(
            status="pass" if data["in_scope_groups"] else "fail",
            artifact=Artifact(filename="{}.zip".format(self.id), data=buf.getvalue(), content_type="application/zip"),
            detail=("{} in-scope resource group(s), {} resource(s) drawn, one page per group".format(len(data["in_scope_groups"]), len(drawn))
                    + ("; untagged but included by configuration: {}".format(", ".join(data["configured_groups"])) if data.get("configured_groups") else "")
                    + ("; Front Door: {}".format("; ".join(data["frontdoor_notes"])) if data.get("frontdoor_notes") else ""))
                   if data["in_scope_groups"] else "no resource group carries the {} tag".format(self.scope_tag),
            provenance={"app": identity.client_id, "scope_tag": self.scope_tag,
                        "queries": ["ResourceContainers (resource groups and tags)",
                                    "Resources (type, subnet, private link target, public access, App Service Plan, WAF mode)",
                                    "Resources virtualnetworks (subnets, prefixes, peerings)", "Resources gateways and connections",
                                    "Resources networkinterfaces (private endpoint addresses)", "Resources privatednszones/virtualnetworklinks",
                                    "Resources azurefirewalls and firewallpolicies",
                                    "ARM Front Door profile: afdEndpoints, routes, originGroups/origins, customDomains, securityPolicies"],
                        "contents": [m for m, _ in members],
                        "diagram": "azure-topology.svg (overview) and groups/<zone>.svg, laid out by ce.collectors.azure_sheet from topology.json",
                        "note": "generated diagram of the current state; the reviewed master diagram remains the authoritative one"},
        )

"""Diagram layout for the Azure topology: a drawn network diagram, not a list.

Reads the data :mod:`azure_topology` gathers and describes it as a Graphviz
graph the way a person would draw it in Visio: the internet across the top,
the hub VNet beneath it with a peering line to every spoke, one container per
in-scope resource group holding its VNet, the VNet holding its subnets, the
subnets holding the private endpoints and integrated apps, and the platform
services the group owns in a tray under the VNet with a dotted line from each
private endpoint to the service it reaches. Graphviz does the placement and
routes the lines around the boxes; this module only says what is connected to
what, which is all the evidence is.

Rendering needs a Graphviz engine: the ``dot`` binary when installed (the
collect workflow installs it) or, for a laptop without it, the WebAssembly
build run through node (``dot_render.cjs`` next to this file, with the
``@hpcc-js/wasm-graphviz`` package on ``CE_NODE_MODULES``). The DOT text is
kept in the artifact beside the SVG, so the drawing can be regenerated from it.
"""

from __future__ import annotations

import html
import os
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Optional

#: Resource types placed on the diagram: caption and accent colour.
KINDS = {
    "microsoft.web/sites": ("App Service / Function", "#2b7cd3"),
    "microsoft.sql/servers": ("SQL Server", "#8661c5"),
    "microsoft.documentdb/databaseaccounts": ("Cosmos DB", "#8661c5"),
    "microsoft.storage/storageaccounts": ("Storage account", "#3c9b64"),
    "microsoft.keyvault/vaults": ("Key Vault", "#d9a21b"),
    "microsoft.servicebus/namespaces": ("Service Bus", "#c5590a"),
    "microsoft.eventhub/namespaces": ("Event Hubs", "#c5590a"),
    "microsoft.signalrservice/signalr": ("SignalR", "#2b7cd3"),
    "microsoft.cdn/profiles": ("Front Door / CDN", "#0f7b8a"),
}
FW_COLOUR, EDGE_COLOUR = "#b7472a", "#0f7b8a"
PE_TYPE = "microsoft.network/privateendpoints"
PE_COLOUR = "#388a34"
PUBLIC = "#e51400"
INK, INK2, INK3, LINE = "#3b3b3b", "#6e6e6e", "#9a9a9a", "#b8b8b8"
VNET_FILL, VNET_LINE = "#eef3f9", "#5a86b8"
FONT = "Helvetica"


def _esc(s: str) -> str:
    return html.escape(s or "", quote=True)


def _short(name: str, n: int = 34) -> str:
    return name if len(name) <= n else name[: n - 1] + "…"


def _id(*parts: str) -> str:
    return "n_" + "_".join("".join(ch if ch.isalnum() else "_" for ch in p) for p in parts)


def _rg_of(resource_id: str) -> str:
    parts = resource_id.split("/")
    try:
        return parts[parts.index("resourcegroups") + 1]
    except (ValueError, IndexError):
        return "?"


def _node(nid: str, name: str, caption: str, accent: str, public: bool, raw: bool = False) -> str:
    label = ('<<TABLE BORDER="0" CELLBORDER="0" CELLSPACING="0" CELLPADDING="3">'
             '<TR><TD BGCOLOR="{a}" WIDTH="5" FIXEDSIZE="TRUE" HEIGHT="24"></TD>'
             '<TD ALIGN="LEFT"><FONT POINT-SIZE="9" COLOR="{ink}">{n}</FONT><BR ALIGN="LEFT"/>'
             '<FONT POINT-SIZE="7" COLOR="{ink2}">{c}{p}</FONT><BR ALIGN="LEFT"/></TD></TR></TABLE>>').format(
        a=accent, ink=INK, ink2=PUBLIC if public else INK2, n=_esc(_short(name)), c=caption if raw else _esc(caption),
        p="  ·  public endpoint" if public else "")
    border = '"{}", penwidth=1.4'.format(PUBLIC) if public else '"{}"'.format(LINE)
    return '{} [label={}, color={}];'.format(nid, label, border)


def _plan(r: dict) -> str:
    if not r.get("planName"):
        return ""
    return "  ·  plan {}{}".format(r["planName"], " ({})".format(r["planSku"]) if r.get("planSku") else "")


def _peers_hub(v: dict, hub_id: Optional[str]) -> bool:
    return bool(hub_id) and any(
        (((pr.get("properties") or {}).get("remoteVirtualNetwork") or {}).get("id") or "").lower() == hub_id
        for pr in v.get("peerings") or [])


def to_dot(data: dict, collected_at: str, only_group: Optional[str] = None) -> str:
    """The diagram as Graphviz DOT text.

    ``only_group`` draws one resource group's view: that group, the hub it
    peers to, and the services it reaches outside itself. One such page per
    group replaces the per-landing-zone documents the Cloud team drew by hand.
    """
    scope = {g.lower() for g in data["in_scope_groups"]}
    if only_group:
        scope = {only_group.lower()}
    configured = {g.lower() for g in data.get("configured_groups") or []}
    resources = [r for r in data["resources"] if r.get("type")]
    vnets = data["vnets"]
    by_id = {r["id"].lower(): r for r in resources}

    subnet_vnet: Dict[str, str] = {}
    for v in vnets:
        for s in v.get("subnets") or []:
            subnet_vnet[(s.get("id") or "").lower()] = v["id"].lower()

    # hub: the VNet the in-scope spokes peer to. A spoke counts when the group
    # owns it or integrates into it (a shared VNet owned by another group).
    used_vnets = {subnet_vnet.get((r.get("subnet") or "").lower()) for r in resources
                  if r["resourceGroup"].lower() in scope and r.get("subnet")}
    peer_counts: Dict[str, int] = {}
    peer_space: Dict[str, List[str]] = {}
    for v in vnets:
        if v["resourceGroup"].lower() not in scope and v["id"].lower() not in used_vnets:
            continue
        for pr in v.get("peerings") or []:
            props = pr.get("properties") or {}
            rid = ((props.get("remoteVirtualNetwork") or {}).get("id") or "").lower()
            if rid:
                peer_counts[rid] = peer_counts.get(rid, 0) + 1
                peer_space.setdefault(rid, (props.get("remoteAddressSpace") or {}).get("addressPrefixes") or [])
    hub_id = max(peer_counts, key=peer_counts.get) if peer_counts else None
    hub_name = hub_id.rsplit("/", 1)[-1] if hub_id else None
    db_count: Dict[str, int] = {}
    for r in resources:
        if r["type"] == "microsoft.sql/servers/databases":
            server = r["id"].lower().rsplit("/databases/", 1)[0]
            db_count[server] = db_count.get(server, 0) + 1

    out: List[str] = []
    w = out.append
    heading = ("Azure cardholder environment, generated from Resource Graph" if not only_group
               else "Azure landing zone {}, generated from Resource Graph".format(only_group))
    title = ('<<FONT POINT-SIZE="16"><B>{}</B></FONT><BR ALIGN="LEFT"/>'
             '<FONT POINT-SIZE="9" COLOR="{}">Collected {}. Resource groups tagged {}{}. Current state as read from Azure; '
             'the reviewed master diagram carries reviewer and date, and any difference between the two is drift.</FONT><BR ALIGN="LEFT"/>>').format(
        _esc(heading), INK2, _esc(collected_at[:10]), _esc(data["scope_tag"]),
        " plus groups named in the collector configuration" if configured else "")
    w("digraph azure {")
    w('  graph [rankdir=TB, splines=ortho, nodesep=0.18, ranksep=0.32, compound=true, newrank=true, '
      'fontname="{f}", fontsize=10, fontcolor="{i}", bgcolor="white", pad=0.4, labelloc=t, labeljust=l, label={t}];'.format(f=FONT, i=INK, t=title))
    w('  node [shape=box, style="rounded,filled", fillcolor="white", color="{}", fontname="{}", fontsize=9, margin="0.04,0.02"];'.format(LINE, FONT))
    w('  edge [color="{}", arrowsize=0.6, penwidth=0.9];'.format(INK2))

    # ---- internet ----
    edges = [r for r in resources if r["type"].startswith("microsoft.cdn/profiles/")]
    edge_note = ('<BR/><FONT POINT-SIZE="7" COLOR="{}">{} public edge endpoint(s): {}</FONT>'.format(
        INK2, len(edges), _esc(", ".join(_short(e.get("hostName") or e["name"], 24) for e in edges[:6]))) if edges else "")
    w('  internet [shape=ellipse, style="filled", fillcolor="#ededed", color="{}", label=<<B>Internet</B>{}>];'.format(INK3, edge_note))

    # ---- hub ----
    if hub_name:
        hub_rg = _rg_of(hub_id or "")
        fws = [f for f in data.get("firewalls") or [] if f.get("type", "").endswith("azurefirewalls")
               and (f.get("resourceGroup") or "").lower() == hub_rg.lower()]
        policies = {f["id"].lower(): f for f in data.get("firewalls") or [] if f.get("type", "").endswith("firewallpolicies")}
        gws = [g for g in data.get("gateways") or [] if (g.get("type") or "").endswith(("virtualnetworkgateways", "/connections"))]
        hub_space = ", ".join(peer_space.get(hub_id or "", []))
        w('  subgraph cluster_hub {{ label=<<B>Hub VNet  {}</B>  <FONT POINT-SIZE="8" COLOR="{}">{}  ·  {}</FONT>>; '
          'style="rounded,filled"; fillcolor="{}"; color="{}"; fontsize=10; margin=10;'.format(
              _esc(hub_name), INK2, _esc(hub_space), _esc(hub_rg), VNET_FILL, VNET_LINE))
        if fws:
            prev = None
            for i, f in enumerate(fws):
                nid = "hub" if i == 0 else _id("hub", f["name"])
                pol = policies.get(f.get("policy") or "")
                subnet = (f.get("subnet") or "").rsplit("/", 1)[-1]
                caption = "Azure Firewall {}  ·  {}  ·  {}".format(f.get("tier") or "", f.get("privateIp") or "", subnet).strip(" ·")
                if pol:
                    caption += "<BR ALIGN=\"LEFT\"/>policy {}  ·  threat intel {}".format(_esc(pol["name"]), _esc(pol.get("threatIntel") or "?"))
                w("    " + _node(nid, f["name"], caption, FW_COLOUR, False, raw=True))
                if prev:
                    w("    {} -> {} [style=invis];".format(prev, nid))
                prev = nid
            gw_text = "<BR/>".join(_esc(_short(g["name"], 30)) for g in gws) if gws else \
                "on-premises connectivity terminates here; gateways are not read by the collector"
            w('    hub_gw [shape=plaintext, style="", label=<<FONT POINT-SIZE="7" COLOR="{}">{}</FONT>>];'.format(INK3, gw_text))
            w("    {} -> hub_gw [style=invis];".format(prev))
        else:
            gw_label = "<BR/>".join(_esc(_short(g["name"], 30)) for g in gws) if gws else \
                '<FONT COLOR="{}">hub firewall and gateways<BR/>not visible to the collector yet</FONT>'.format(INK3)
            w('    hub [label=<{}>, style="rounded,dashed", color="{}", fontsize=8];'.format(gw_label, INK3))
        w("  }")
        w("  internet -> hub [style=invis];")

    # ---- spokes: one container per in-scope resource group ----
    groups = sorted(g for g in {r["resourceGroup"] for r in resources} if g.lower() in scope)
    pos: Dict[str, str] = {}            # resource id -> node id of its drawing
    links: List[str] = []
    outside: Dict[str, dict] = {}       # private-endpoint targets not drawn inside any in-scope group
    for gi, g in enumerate(groups):
        g_res = [r for r in resources if r["resourceGroup"] == g and (r["type"] in KINDS or r["type"] == PE_TYPE)]
        used = {subnet_vnet.get((r.get("subnet") or "").lower()) for r in g_res if r.get("subnet")}
        g_vnets = sorted({v["id"]: v for v in vnets if v["resourceGroup"] == g or v["id"].lower() in used}.values(),
                         key=lambda v: v["name"])
        public_any = any((r.get("publicNetworkAccess") or "").lower() == "enabled" for r in g_res)
        how = ('  <FONT POINT-SIZE="8" COLOR="{}">in scope by configuration, {} tag not yet applied</FONT>'.format(PUBLIC, _esc(data["scope_tag"]))
               if g.lower() in configured else "")
        w('  subgraph cluster_rg{} {{ label=<<B>{}</B>{}>; style="rounded"; color="{}"; fontsize=11; margin=14;'.format(gi, _esc(g), how, INK3))
        anchor: Optional[str] = None
        vnet_anchor: Dict[int, str] = {}
        tails: List[str] = []           # last node of each VNet chain; the tray hangs below them
        for vi, v in enumerate(g_vnets):
            shared = "" if v["resourceGroup"] == g else '  <FONT POINT-SIZE="8" COLOR="{}">(shared VNet in {})</FONT>'.format(INK2, _esc(v["resourceGroup"]))
            w('    subgraph cluster_rg{}_vnet{} {{ label=<<B>VNet {}</B>  {}{}>; style="rounded,filled"; fillcolor="{}"; color="{}"; fontsize=9; margin=10;'.format(
                gi, vi, _esc(v["name"]), _esc(", ".join(v.get("addressSpace") or [])), shared, VNET_FILL, VNET_LINE))
            subs = [s for s in (v.get("subnets") or []) if v["resourceGroup"] == g or
                    any((r.get("subnet") or "").lower() == (s.get("id") or "").lower() for r in g_res)]
            prev = None
            for si, s in enumerate(subs):
                sid = (s.get("id") or "").lower()
                items = sorted((r for r in g_res if (r.get("subnet") or "").lower() == sid),
                               key=lambda r: (r["type"] != "microsoft.web/sites", r["name"]))
                w('      subgraph cluster_rg{}_vnet{}_sn{} {{ label=<{}  <FONT COLOR="{}">{}</FONT>>; style="rounded,filled"; fillcolor="white"; color="{}"; fontsize=8; margin=8;'.format(
                    gi, vi, si, _esc(s.get("name", "")), INK2, _esc((s.get("properties") or {}).get("addressPrefix") or ""), LINE))
                if not items:
                    nid = _id(g, v["name"], s.get("name", ""), "empty")
                    w('        {} [shape=plaintext, style="", label=<<FONT POINT-SIZE="7" COLOR="{}">no resources</FONT>>];'.format(nid, INK3))
                    vnet_anchor.setdefault(vi, nid)
                    if prev:
                        w("        {} -> {} [style=invis];".format(prev, nid))
                    prev = nid
                for r in items:
                    nid = _id(g, r["name"])
                    if r["type"] == PE_TYPE:
                        group_ids = ", ".join(r.get("groupIds") or [])
                        caption = "Private endpoint" + (" ({})".format(group_ids) if group_ids else "")
                        if r.get("ip"):
                            caption += "  ·  " + r["ip"]
                        w("        " + _node(nid, r["name"], caption, PE_COLOUR, False))
                    else:
                        caption, accent = KINDS[r["type"]]
                        w("        " + _node(nid, r["name"], caption + "  ·  VNet integrated" + _plan(r), accent,
                                             (r.get("publicNetworkAccess") or "").lower() == "enabled"))
                    pos[r["id"].lower()] = nid
                    anchor = anchor or nid
                    vnet_anchor.setdefault(vi, nid)
                    if prev:
                        w("        {} -> {} [style=invis];".format(prev, nid))
                    prev = nid
                w("      }")
            zones = (data.get("dns_zones") or {}).get(v["id"].lower()) or []
            if zones:
                nid = _id(g, v["name"], "dns")
                w('      {} [shape=plaintext, style="", label=<<FONT POINT-SIZE="7" COLOR="{}">Private DNS zones linked: {}</FONT>>];'.format(
                    nid, INK2, _esc(", ".join(sorted(zones)))))
                if prev:
                    w("      {} -> {} [style=invis];".format(prev, nid))
                prev = nid
            w("    }")
            if prev:
                tails.append(prev)
            if vi in vnet_anchor:
                top = "hub" if hub_name else "internet"
                if _peers_hub(v, hub_id):
                    links.append('  hub -> {} [lhead=cluster_rg{}_vnet{}, arrowhead=none, color="{}", penwidth=1.2, '
                                 'label=<<FONT POINT-SIZE="7" COLOR="{}">peering</FONT>>];'.format(vnet_anchor[vi], gi, vi, VNET_LINE, INK2))
                else:
                    links.append("  {} -> {} [style=invis];".format(top, vnet_anchor[vi]))
        loose = sorted((r for r in g_res if not r.get("subnet") and r["type"] in KINDS), key=lambda r: (KINDS[r["type"]][0], r["name"]))
        if loose:
            w('    subgraph cluster_rg{}_paas {{ label=<Platform services owned by the group>; style="rounded,dashed"; color="{}"; fontsize=8; margin=10;'.format(gi, LINE))
            per_col = max(4, (len(loose) + 1) // 2)
            for start in range(0, len(loose), per_col):
                prev = None
                for r in loose[start:start + per_col]:
                    nid = _id(g, r["name"])
                    caption, accent = KINDS[r["type"]]
                    if r["type"] == "microsoft.sql/servers":
                        caption += "  ·  {} database(s)".format(db_count.get(r["id"].lower(), 0))
                    w("      " + _node(nid, r["name"], caption + _plan(r), accent, (r.get("publicNetworkAccess") or "").lower() == "enabled"))
                    pos[r["id"].lower()] = nid
                    anchor = anchor or nid
                    if prev:
                        w("      {} -> {} [style=invis];".format(prev, nid))
                    elif tails:
                        for t in tails:
                            links.append("  {} -> {} [style=invis];".format(t, nid))
                    elif hub_name:
                        links.append("  hub -> {} [style=invis];".format(nid))
                    prev = nid
            w("    }")
        w("  }")
        if anchor and public_any:
            links.append('  internet -> {} [lhead=cluster_rg{}, arrowhead=none, color="{}", style=dashed, penwidth=1];'.format(anchor, gi, PUBLIC))

    # ---- Front Door: public host names, the WAF in front of them, the apps behind ----
    site_by_host = {r["defaultHostName"]: r for r in resources if r.get("defaultHostName") and r["type"] == "microsoft.web/sites"}
    fronted: List[dict] = []
    for rt in data.get("frontdoor") or []:
        targets = [site_by_host[h.lower()] for h in rt.get("origins") or [] if h.lower() in site_by_host]
        if any(t["resourceGroup"].lower() in scope for t in targets):
            fronted.append((rt, targets))
    if fronted:
        profile = fronted[0][0]["profile"]
        w('  subgraph cluster_edge {{ label=<<B>Front Door {}</B>  <FONT POINT-SIZE="8" COLOR="{}">{}</FONT>>; '
          'style="rounded,dashed"; color="{}"; fontsize=9; margin=10;'.format(_esc(profile), INK2, _esc(fronted[0][0]["resourceGroup"]), EDGE_COLOUR))
        for rt, targets in fronted:
            nid = _id("fd", rt["endpoint"], rt["route"])
            waf = ", ".join("{} ({})".format(p["name"], p.get("mode") or "?") for p in rt.get("waf") or []) or "no WAF policy"
            caption = "WAF {}  ·  {}".format(waf, "HTTPS only" if rt.get("https_only") else "HTTP allowed")
            w("    " + _node(nid, ", ".join(rt["hosts"]), caption, EDGE_COLOUR, True))
            links.append('  internet -> {} [color="{}", penwidth=1.1];'.format(nid, PUBLIC))
            for t in targets:
                b = pos.get(t["id"].lower())
                if b:
                    links.append('  {} -> {} [color="{}", penwidth=1.1, label=<<FONT POINT-SIZE="7" COLOR="{}">origin</FONT>>];'.format(nid, b, EDGE_COLOUR, INK2))
        w("  }")

    # ---- private endpoint links ----
    for r in resources:
        if r["type"] != PE_TYPE or r["resourceGroup"].lower() not in scope:
            continue
        a = pos.get(r["id"].lower())
        target = (r.get("target") or "").lower()
        if not a or not target:
            continue
        b = pos.get(target)
        if not b:
            t = by_id.get(target) or {"id": target, "name": target.rsplit("/", 1)[-1],
                                      "type": "/".join(target.split("/providers/")[-1].split("/")[:2])}
            outside[target] = t
            b = _id("outside", t["name"])
        links.append('  {} -> {} [arrowhead=none, color="{}", style=dashed, penwidth=1];'.format(a, b, PE_COLOUR))
    if outside:
        w('  subgraph cluster_outside {{ label=<Services in other resource groups, reached by private endpoint from the CDE>; '
          'style="rounded,dashed"; color="{}"; fontsize=9; margin=10;'.format(LINE))
        for target, t in sorted(outside.items(), key=lambda kv: kv[1]["name"]):
            caption, accent = KINDS.get(t.get("type", ""), (t.get("type", "resource"), INK3))
            w("    " + _node(_id("outside", t["name"]), t["name"], "{}  ·  {}".format(caption, _rg_of(target)), accent,
                             (t.get("publicNetworkAccess") or "").lower() == "enabled"))
        w("  }")
    out.extend(links)

    # ---- legend ----
    w('  subgraph cluster_legend {{ label=<Legend>; style="rounded"; color="{}"; fontsize=8; margin=8;'.format(LINE))
    legend_items = [("App Service / Function", "#2b7cd3"), ("Database", "#8661c5"), ("Storage", "#3c9b64"), ("Key Vault", "#d9a21b"),
                    ("Messaging", "#c5590a"), ("Private endpoint", PE_COLOUR), ("Azure Firewall", FW_COLOUR), ("Front Door route", EDGE_COLOUR)]
    prev = None
    for i, (name, accent) in enumerate(legend_items):
        nid = "legend{}".format(i)
        w("    " + _node(nid, name, "accent colour", accent, False))
        if prev:
            w("    {} -> {} [style=invis];".format(prev, nid))
        prev = nid
    w('    legend_pub [label=<<FONT POINT-SIZE="8" COLOR="{p}">red border: public network access enabled</FONT><BR ALIGN="LEFT"/>'
      '<FONT POINT-SIZE="8" COLOR="{p}">red dashed line: group has internet-reachable services</FONT><BR ALIGN="LEFT"/>'
      '<FONT POINT-SIZE="8" COLOR="{g}">green dashed line: private endpoint to the service it reaches</FONT><BR ALIGN="LEFT"/>'
      '<FONT POINT-SIZE="8" COLOR="{v}">blue line: VNet peering to the hub</FONT><BR ALIGN="LEFT"/>'
      '<FONT POINT-SIZE="8" COLOR="{e}">teal line: Front Door route to the app it fronts</FONT><BR ALIGN="LEFT"/>>, shape=plaintext, style=""];'.format(
          p=PUBLIC, g=PE_COLOUR, v=VNET_LINE, e=EDGE_COLOUR))
    w("    {} -> legend_pub [style=invis];".format(prev))
    w("  }")
    w("}")
    return "\n".join(out) + "\n"


class NoRenderer(RuntimeError):
    """No Graphviz engine is available on this machine."""


def render_dot(dot: str) -> str:
    """DOT text to SVG through the dot binary, else the WebAssembly build via node."""
    binary = shutil.which("dot")
    if binary:
        proc = subprocess.run([binary, "-Tsvg"], input=dot.encode("utf-8"), capture_output=True, timeout=120)
        if proc.returncode != 0:
            raise RuntimeError("dot failed: " + proc.stderr.decode("utf-8", "replace")[:300])
        return proc.stdout.decode("utf-8")
    node = shutil.which("node")
    helper = Path(__file__).with_name("dot_render.cjs")
    if node and helper.exists():
        env = dict(os.environ)
        if os.environ.get("CE_NODE_MODULES"):
            env["NODE_PATH"] = os.environ["CE_NODE_MODULES"]
        proc = subprocess.run([node, str(helper)], input=dot.encode("utf-8"), capture_output=True, timeout=120, env=env)
        if proc.returncode == 0:
            return proc.stdout.decode("utf-8")
        raise NoRenderer("dot (wasm) failed: " + proc.stderr.decode("utf-8", "replace")[:300])
    raise NoRenderer("no Graphviz: install the dot binary, or node with @hpcc-js/wasm-graphviz on CE_NODE_MODULES")


def render(data: dict, collected_at: str, only_group: Optional[str] = None) -> str:
    """The diagram as SVG."""
    return render_dot(to_dot(data, collected_at, only_group))

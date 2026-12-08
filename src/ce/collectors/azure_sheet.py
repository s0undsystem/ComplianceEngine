"""Drawn pages for the Azure topology, in the style of the 2025 diagrams.

The 2025 network diagrams were drawn in a diagramming tool with the Azure
icon set: one rounded container per resource group, the VNet inside it, the
subnets as dashed boxes holding icons, private endpoints with their address,
the hub and its firewall beside it, and Front Door above. This module lays
the same picture out by hand from the data :mod:`azure_topology` gathers,
so each page reads like the drawing an engineer would have made, with every
element traceable to a Resource Graph row.

Placement is a fixed grid rather than a graph layout: every page has the
same shape, so a reviewer who has seen one can read the next. Links are
drawn as orthogonal lines that leave and enter boxes on their right edge,
so they run beside the drawing instead of across it.
"""

from __future__ import annotations

import html
from typing import Dict, List, Optional, Tuple

INK, INK2, INK3 = "#2f2f2f", "#5f6b7a", "#9aa3ad"
RG_FILL, RG_LINE = "#eef3fa", "#8fb0d8"
VNET_FILL, VNET_LINE = "#dbe7f6", "#5a86b8"
SUBNET_LINE = "#7d8a99"
RED, TEAL, BLUE, GREEN = "#d13438", "#0f7b8a", "#3a76c4", "#3c9b64"
FONT = "Helvetica, Arial, sans-serif"

#: Azure-style glyphs, each in a 32x32 box.
GLYPHS = {
    "internet": '<path d="M9 25h15.5a5.5 5.5 0 0 0 .8-10.9A7.5 7.5 0 0 0 11 12.3 6.4 6.4 0 0 0 9 25z" fill="#4aa3df"/>',
    "rg": '<path d="M16 3 28 9v14l-12 6-12-6V9z" fill="none" stroke="#5a86b8" stroke-width="1.8"/>'
          '<path d="M16 15 28 9M16 15 4 9M16 15v14" stroke="#5a86b8" stroke-width="1.4"/>',
    "vnet": '<path d="M10 10 4 16l6 6M22 10l6 6-6 6" fill="none" stroke="#2b7cd3" stroke-width="2.4" stroke-linecap="round"/>'
            '<circle cx="16" cy="16" r="2.4" fill="#2b7cd3"/>',
    "subnet": '<rect x="5" y="9" width="22" height="14" rx="2" fill="none" stroke="#7d8a99" stroke-width="1.6" stroke-dasharray="3 2"/>',
    "fw": '<rect x="4" y="8" width="24" height="18" rx="2" fill="#c4452c"/>'
          '<path d="M4 14h24M4 20h24M12 8v6M20 8v6M8 14v6M16 14v6M24 14v6M12 20v6M20 20v6" stroke="#f6d9d3" stroke-width="1.2"/>',
    "fd": '<path d="M16 3 27 7v8c0 7-5 11-11 14C10 26 5 22 5 15V7z" fill="#0f7b8a"/>'
          '<circle cx="16" cy="15" r="6" fill="none" stroke="#fff" stroke-width="1.5"/><path d="M10 15h12M16 9v12" stroke="#fff" stroke-width="1.2"/>',
    "web": '<circle cx="16" cy="16" r="12" fill="#2b7cd3"/><path d="M4 16h24M16 4c5 6 5 18 0 24M16 4c-5 6-5 18 0 24" fill="none" stroke="#fff" stroke-width="1.4"/>',
    "func": '<rect x="4" y="4" width="24" height="24" rx="5" fill="#f2c811"/><path d="M18 6 9 18h6l-1 8 9-12h-6z" fill="#fff"/>',
    "static": '<rect x="4" y="6" width="24" height="20" rx="3" fill="#2b7cd3"/><path d="M8 12h16M8 16h10M8 20h13" stroke="#fff" stroke-width="1.6"/>',
    "sql": '<ellipse cx="16" cy="8" rx="11" ry="4" fill="#4a90d9"/><path d="M5 8v16c0 2.2 4.9 4 11 4s11-1.8 11-4V8" fill="#1f5fa8"/>'
           '<ellipse cx="16" cy="8" rx="11" ry="4" fill="#6fb0f0"/><text x="16" y="22" font-size="7" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">SQL</text>',
    "cosmos": '<circle cx="16" cy="16" r="11" fill="none" stroke="#8661c5" stroke-width="3"/><circle cx="16" cy="16" r="4" fill="#8661c5"/>'
              '<ellipse cx="16" cy="16" rx="14" ry="5" fill="none" stroke="#b79ee0" stroke-width="1.5" transform="rotate(-25 16 16)"/>',
    "storage": '<rect x="4" y="7" width="24" height="6" rx="1" fill="#3c9b64"/><rect x="4" y="14" width="24" height="5" rx="1" fill="#57b57f"/>'
               '<rect x="4" y="20" width="24" height="5" rx="1" fill="#79c99a"/>',
    "kv": '<circle cx="12" cy="12" r="7" fill="none" stroke="#d9a21b" stroke-width="3.2"/><path d="M17 17l10 10M23 23l3-3M20 20l3-3" stroke="#d9a21b" stroke-width="3" stroke-linecap="round"/>',
    "pe": '<rect x="6" y="10" width="14" height="12" rx="2" fill="#388a34"/><path d="M20 13h7M20 19h7" stroke="#388a34" stroke-width="2.6" stroke-linecap="round"/>'
          '<path d="M9 14h8M9 18h8" stroke="#cfe9cd" stroke-width="1.4"/>',
    "dns": '<circle cx="16" cy="16" r="12" fill="#2b7cd3"/><text x="16" y="19.5" font-size="8.5" font-weight="700" fill="#fff" text-anchor="middle" font-family="Arial">DNS</text>',
    "plan": '<rect x="5" y="5" width="22" height="7" rx="1.5" fill="#5f6b7a"/><rect x="5" y="13" width="22" height="7" rx="1.5" fill="#7b8794"/>'
            '<rect x="5" y="21" width="22" height="7" rx="1.5" fill="#97a2ae"/><circle cx="23" cy="8.5" r="1.4" fill="#9fe09f"/><circle cx="23" cy="16.5" r="1.4" fill="#9fe09f"/>',
    "bus": '<rect x="4" y="7" width="24" height="18" rx="3" fill="#c5590a"/><path d="M8 12h16M8 16h16M8 20h10" stroke="#fde3d1" stroke-width="1.6"/>',
    "eh": '<rect x="4" y="7" width="24" height="18" rx="3" fill="#d2691e"/><path d="M8 11l8 5-8 5M18 11l6 5-6 5" fill="none" stroke="#fde3d1" stroke-width="1.6"/>',
    "signalr": '<circle cx="16" cy="16" r="12" fill="#2b7cd3"/><path d="M8 18c3-6 5 6 8 0s5 6 8 0" fill="none" stroke="#fff" stroke-width="1.8"/>',
    "la": '<rect x="4" y="4" width="24" height="24" rx="4" fill="#0f7b8a"/><path d="M9 22l4-6 4 3 6-9" fill="none" stroke="#fff" stroke-width="2"/>',
    "mi": '<circle cx="16" cy="11" r="6" fill="#2b7cd3"/><path d="M5 28c1-7 5-10 11-10s10 3 11 10z" fill="#2b7cd3"/>',
    "generic": '<rect x="5" y="5" width="22" height="22" rx="4" fill="#b8c0c9"/>',
}

#: Resource type to glyph and caption.
TYPE_GLYPH = {
    "microsoft.web/sites": ("web", "App Service"),
    "microsoft.web/staticsites": ("static", "Static Web App"),
    "microsoft.sql/servers": ("sql", "SQL Server"),
    "microsoft.documentdb/databaseaccounts": ("cosmos", "Cosmos DB"),
    "microsoft.storage/storageaccounts": ("storage", "Storage account"),
    "microsoft.keyvault/vaults": ("kv", "Key Vault"),
    "microsoft.servicebus/namespaces": ("bus", "Service Bus"),
    "microsoft.eventhub/namespaces": ("eh", "Event Hubs"),
    "microsoft.signalrservice/signalr": ("signalr", "SignalR"),
    "microsoft.operationalinsights/workspaces": ("la", "Log Analytics"),
    "microsoft.managedidentity/userassignedidentities": ("mi", "Managed identity"),
    "microsoft.web/serverfarms": ("plan", "App Service Plan"),
}
PE_TYPE = "microsoft.network/privateendpoints"
#: Types that belong in the services column (everything drawn that is not a VNet member).
SERVICE_TYPES = [t for t in TYPE_GLYPH if t not in ("microsoft.web/serverfarms",)]


def _e(s) -> str:
    return html.escape(str(s or ""), quote=True)


def _cut(s: str, n: int) -> str:
    s = s or ""
    if len(s) <= n:
        return s
    keep = n - 1
    return s[: keep // 2] + "…" + s[-(keep - keep // 2):]


def _rg_of(resource_id: str) -> str:
    parts = (resource_id or "").split("/")
    try:
        return parts[parts.index("resourcegroups") + 1]
    except (ValueError, IndexError):
        return "?"


def _glyph(r: dict) -> Tuple[str, str]:
    if r.get("glyph"):
        return r["glyph"], ""
    t = r.get("type", "")
    if t == "microsoft.web/sites":
        return ("func", "Function App") if "functionapp" in (r.get("appKind") or "") else ("web", "App Service")
    if t == PE_TYPE:
        return "pe", "Private endpoint"
    return TYPE_GLYPH.get(t, ("generic", t.rsplit("/", 1)[-1]))


class Sheet:
    """An SVG page assembled from absolutely positioned parts."""

    def __init__(self) -> None:
        self.parts: List[str] = []
        self.links: List[str] = []
        self.width = 0.0
        self.height = 0.0

    def add(self, svg: str, x2: float = 0, y2: float = 0) -> None:
        self.parts.append(svg)
        self.width = max(self.width, x2)
        self.height = max(self.height, y2)

    def icon(self, name: str, x: float, y: float, size: float = 28) -> None:
        self.add('<use href="#g-{}" x="{:.0f}" y="{:.0f}" width="{}" height="{}"/>'.format(name, x, y, size, size))

    def text(self, x: float, y: float, s: str, size: float = 9, colour: str = INK, weight: str = "normal", anchor: str = "start") -> None:
        self.add('<text x="{:.0f}" y="{:.0f}" font-size="{}" fill="{}" font-weight="{}" text-anchor="{}">{}</text>'.format(
            x, y, size, colour, weight, anchor, _e(s)))

    def box(self, x: float, y: float, w: float, h: float, fill: str, stroke: str, rx: float = 10, dash: str = "", width: float = 1.2) -> None:
        self.add('<rect x="{:.0f}" y="{:.0f}" width="{:.0f}" height="{:.0f}" rx="{}" fill="{}" stroke="{}" stroke-width="{}"{}/>'.format(
            x, y, w, h, rx, fill, stroke, width, ' stroke-dasharray="{}"'.format(dash) if dash else ""), x + w, y + h)

    def node(self, x: float, y: float, r: dict, name: str, sub: str = "", w: float = 130, public: bool = False) -> Tuple[float, float]:
        """Icon with the name beneath, centred in a cell ``w`` wide. Returns the icon centre."""
        g, _caption = _glyph(r)
        cx = x + w / 2
        self.icon(g, cx - 14, y)
        if public:
            self.add('<circle cx="{:.0f}" cy="{:.0f}" r="3.2" fill="{}" stroke="#fff" stroke-width="1"/>'.format(cx + 13, y + 3, RED))
        self.text(cx, y + 40, _cut(name, 34), 7.6, INK, anchor="middle")
        if sub:
            self.text(cx, y + 50, _cut(sub, 42), 6.6, INK2, anchor="middle")
        return cx, y + 14

    def row(self, x: float, y: float, r: dict, name: str, sub: str = "", public: bool = False) -> Tuple[float, float]:
        """Icon at the left, name and caption beside it. Returns the icon centre."""
        g, _caption = _glyph(r)
        self.icon(g, x, y)
        if public:
            self.add('<circle cx="{:.0f}" cy="{:.0f}" r="3.2" fill="{}" stroke="#fff" stroke-width="1"/>'.format(x + 27, y + 3, RED))
        self.text(x + 36, y + 13, _cut(name, 34), 8.6, INK)
        if sub:
            self.text(x + 36, y + 24, _cut(sub, 44), 7, INK2)
        return x + 14, y + 14

    def link(self, pts: List[Tuple[float, float]], colour: str, dash: str = "", arrow: bool = True, width: float = 1.3) -> None:
        d = "M" + " L".join("{:.0f} {:.0f}".format(px, py) for px, py in pts)
        self.links.append('<path d="{}" fill="none" stroke="{}" stroke-width="{}"{}{}/>'.format(
            d, colour, width, ' stroke-dasharray="{}"'.format(dash) if dash else "",
            ' marker-end="url(#arrow-{})"'.format(colour.lstrip("#")) if arrow else ""))

    def render(self, pad: float = 24) -> str:
        defs = "".join('<symbol id="g-{}" viewBox="0 0 32 32">{}</symbol>'.format(k, v) for k, v in GLYPHS.items())
        markers = "".join('<marker id="arrow-{c}" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto">'
                          '<path d="M0 0 8 4 0 8z" fill="#{c}"/></marker>'.format(c=c.lstrip("#")) for c in (RED, TEAL, BLUE, GREEN))
        w, h = self.width + pad, self.height + pad
        return ('<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="{w:.0f}" height="{h:.0f}" '
                'viewBox="0 0 {w:.0f} {h:.0f}" font-family="{f}">{d}{m}<rect width="100%" height="100%" fill="#ffffff"/>{p}{l}</svg>').format(
                    w=w, h=h, f=FONT, d=defs, m=markers, p="".join(self.parts), l="".join(self.links))


# ---------------------------------------------------------------------------

def _hub(data: dict, scope: set) -> Tuple[Optional[str], str, str, List[dict]]:
    """Hub VNet id, name and address space, and the firewalls in its group."""
    counts: Dict[str, int] = {}
    space: Dict[str, List[str]] = {}
    for v in data["vnets"]:
        for pr in v.get("peerings") or []:
            props = pr.get("properties") or {}
            rid = ((props.get("remoteVirtualNetwork") or {}).get("id") or "").lower()
            if rid:
                counts[rid] = counts.get(rid, 0) + 1
                space.setdefault(rid, (props.get("remoteAddressSpace") or {}).get("addressPrefixes") or [])
    if not counts:
        return None, "", "", []
    hub = max(counts, key=counts.get)
    rg = _rg_of(hub)
    fws = [f for f in data.get("firewalls") or [] if f.get("type", "").endswith("azurefirewalls") and (f.get("resourceGroup") or "").lower() == rg.lower()]
    return hub, hub.rsplit("/", 1)[-1], ", ".join(space.get(hub, [])), fws


def _peers(v: dict, hub_id: Optional[str]) -> bool:
    return bool(hub_id) and any(
        (((pr.get("properties") or {}).get("remoteVirtualNetwork") or {}).get("id") or "").lower() == hub_id for pr in v.get("peerings") or [])


def _draw_hub(sh: Sheet, x: float, y: float, data: dict, scope: set) -> Tuple[Optional[str], float, float]:
    """Hub box with its firewall. Returns the hub VNet id and the box's bottom-centre."""
    hub_id, hub_name, hub_space, fws = _hub(data, scope)
    if not hub_id:
        return None, x, y
    policies = {f["id"].lower(): f for f in data.get("firewalls") or [] if f.get("type", "").endswith("firewallpolicies")}
    w, h = 300, 96 + 44 * max(1, len(fws))
    sh.box(x, y, w, h, VNET_FILL, VNET_LINE, 12)
    sh.icon("vnet", x + 12, y + 10)
    sh.text(x + 46, y + 22, "Hub VNet  " + hub_name, 9.5, INK, "700")
    sh.text(x + 46, y + 34, "{}  ·  {}".format(hub_space, _rg_of(hub_id)), 7.5, INK2)
    yy = y + 48
    for f in fws:
        pol = policies.get(f.get("policy") or "")
        sub = "{} {}  ·  {}".format("Azure Firewall", f.get("tier") or "", f.get("privateIp") or "").strip()
        sh.row(x + 14, yy, {"glyph": "fw"}, f["name"], sub)
        if pol:
            sh.text(x + 50, yy + 34, "policy {}  ·  threat intel {}".format(pol["name"], pol.get("threatIntel") or "?"), 7, INK2)
        yy += 44
    if not fws:
        sh.text(x + 14, yy + 12, "firewall not readable by the collector", 7.5, INK3)
    sh.text(x + 14, y + h - 10, "on-premises connectivity terminates in the hub", 7, INK3)
    return hub_id, x + w / 2, y + h


def _draw_frontdoor(sh: Sheet, x: float, y: float, routes: List[Tuple[dict, List[dict]]], label_of) -> Dict[int, Tuple[float, float]]:
    """Front Door panel: one row per route. Returns row index -> right-edge anchor."""
    anchors: Dict[int, Tuple[float, float]] = {}
    if not routes:
        return anchors
    w, row_h = 400, 40
    h = 40 + row_h * len(routes)
    sh.box(x, y, w, h, "#ffffff", TEAL, 12, "6 3", 1.4)
    sh.icon("fd", x + 12, y + 8)
    sh.text(x + 48, y + 20, "Front Door  " + routes[0][0]["profile"], 9.5, INK, "700")
    sh.text(x + 48, y + 31, routes[0][0]["resourceGroup"] + "  ·  WAF in front of every host", 7.5, INK2)
    yy = y + 44
    for i, (rt, targets) in enumerate(routes):
        waf = ", ".join("{} ({})".format(p["name"], p.get("mode") or "?") for p in rt.get("waf") or []) or "no WAF policy"
        sh.text(x + 16, yy + 12, _cut(", ".join(rt["hosts"]), 54), 8.6, INK, "600")
        sh.text(x + 16, yy + 24, "WAF {}  ·  {}  ·  to {}".format(waf, "HTTPS only" if rt.get("https_only") else "HTTP allowed",
                                                                  ", ".join(label_of(t) for t in targets)), 7, INK2)
        anchors[i] = (x, yy + 14)
        yy += row_h
    return anchors


LANE_STEP = 10      # between neighbouring link lanes
LANE_PAD = 14       # from the VNet edge and the services column to the nearest lane
LANE_SPLIT = 16     # between the private endpoint lanes and the Front Door lanes
LANE_MIN_GAP = 40


def _lane_span(n_red: int, n_teal: int) -> float:
    """Width the link lanes occupy: one lane per link, private endpoint lanes then Front Door lanes."""
    return max(n_red - 1, 0) * LANE_STEP + (LANE_SPLIT if n_red and n_teal else 0) + max(n_teal - 1, 0) * LANE_STEP


def _review_line(review: Optional[dict]) -> str:
    """The sign-off line: blanks until a reviewer and date are recorded for the page."""
    by, on = str((review or {}).get("reviewed_by") or "").strip(), str((review or {}).get("reviewed_on") or "").strip()
    if by and on:
        return "Generated by the Compliance Engine. Reviewed by: {}   Date: {}".format(by, on)
    return "Generated by the Compliance Engine. Reviewed by: ____________________   Date: ____________"


def group_page(data: dict, group: str, collected_at: str, labels: Optional[Dict[str, str]] = None, review: Optional[dict] = None) -> str:
    """One landing zone: the resource group, its VNet, the hub and Front Door it connects to."""
    # the gap between the VNet and the services column is sized to the links that run in it, so lay out once to count them
    _svg, n_red, n_teal = _group_page(data, group, collected_at, labels, LANE_MIN_GAP, review)
    gap = max(LANE_MIN_GAP, _lane_span(n_red, n_teal) + 2 * LANE_PAD)
    return _group_page(data, group, collected_at, labels, gap, review)[0]


def _group_page(data: dict, group: str, collected_at: str, labels: Optional[Dict[str, str]], gap: float,
                review: Optional[dict] = None) -> Tuple[str, int, int]:
    """The page with ``gap`` between VNet and services column, plus how many link lanes each colour needs."""
    labels = labels or {}
    scope = {group.lower()}
    resources = [r for r in data["resources"] if r.get("type")]
    by_id = {r["id"].lower(): r for r in resources}
    subnet_vnet: Dict[str, str] = {}
    for v in data["vnets"]:
        for s in v.get("subnets") or []:
            subnet_vnet[(s.get("id") or "").lower()] = v["id"].lower()
    g_res = [r for r in resources if r["resourceGroup"].lower() == group.lower()]
    used = {subnet_vnet.get((r.get("subnet") or "").lower()) for r in g_res if r.get("subnet")}
    g_vnets = sorted({v["id"]: v for v in data["vnets"] if v["resourceGroup"].lower() == group.lower() or v["id"].lower() in used}.values(),
                     key=lambda v: v["name"])
    sites = {r["defaultHostName"]: r for r in resources if r.get("defaultHostName") and r["type"] == "microsoft.web/sites"}
    routes = []
    for rt in data.get("frontdoor") or []:
        targets = [sites[h.lower()] for h in rt.get("origins") or [] if h.lower() in sites]
        if any(t["resourceGroup"].lower() == group.lower() for t in targets):
            routes.append((rt, [t for t in targets if t["resourceGroup"].lower() == group.lower()]))

    sh = Sheet()
    title = labels.get(group) or group
    sh.text(24, 34, title.upper(), 22, INK, "300")
    sh.text(24, 52, "{}  ·  generated from Azure Resource Graph, collected {}".format(group, collected_at[:10]), 8.5, INK2)

    # top band: hub at the left, internet and Front Door to the right
    top = 72
    hub_id, hub_cx, hub_bottom = _draw_hub(sh, 24, top, data, scope)
    vnet_w = 600
    fd_x = 24 + 24 + vnet_w + gap
    sh.icon("internet", fd_x - 110, top + 14, 44)
    sh.text(fd_x - 88, top + 70, "Internet", 8.5, INK2, anchor="middle")
    fd_anchor = _draw_frontdoor(sh, fd_x, top, routes, lambda t: t["name"])
    if routes:
        sh.link([(fd_x - 64, top + 36), (fd_x, top + 36)], RED, "4 3")
    band_h = max(hub_bottom - top, 40 + 40 * len(routes) if routes else 0, 90)

    # resource group container
    rg_x, rg_y = 24, top + band_h + 36
    col_x = rg_x + 24 + vnet_w + gap         # services column
    col_w = 330
    pos: Dict[str, Tuple[float, float]] = {}
    pe_exits: Dict[str, Tuple[float, float]] = {}   # pe id -> right-edge exit point
    app_exits: Dict[str, Tuple[float, float]] = {}
    y = rg_y + 44
    sh.icon("rg", rg_x + 12, rg_y + 10)
    sh.text(rg_x + 46, rg_y + 24, title, 11, INK, "700")
    sh.text(rg_x + 46, rg_y + 36, group, 7.5, INK2)
    for v in g_vnets:
        shared = v["resourceGroup"].lower() != group.lower()
        v_x, v_y = rg_x + 24, y
        sh.icon("vnet", v_x + 10, v_y + 8)
        sh.text(v_x + 44, v_y + 20, "VNet  " + v["name"], 9.5, INK, "700")
        sh.text(v_x + 44, v_y + 31, ", ".join(v.get("addressSpace") or []) + ("   shared VNet owned by " + v["resourceGroup"] if shared else ""), 7.5, INK2)
        if hub_id and _peers(v, hub_id):
            sh.link([(hub_cx, hub_bottom), (hub_cx, v_y - 6)], BLUE, "", False, 1.6)
            sh.text(hub_cx + 6, (hub_bottom + v_y) / 2 + 3, "VNet peering", 7, BLUE)
        yy = v_y + 42
        subs = [s for s in (v.get("subnets") or []) if not shared or
                any((r.get("subnet") or "").lower() == (s.get("id") or "").lower() for r in g_res)]
        for s in subs:
            sid = (s.get("id") or "").lower()
            items = sorted((r for r in g_res if (r.get("subnet") or "").lower() == sid and (r["type"] in TYPE_GLYPH or r["type"] == PE_TYPE)),
                           key=lambda r: (r["type"] == PE_TYPE, r["name"]))
            per_row = 4
            rows = max(1, (len(items) + per_row - 1) // per_row)
            s_x, s_w = v_x + 14, vnet_w - 28
            s_h = 30 + rows * 64 + 6 if items else 44
            sh.box(s_x, yy, s_w, s_h, "#ffffff", SUBNET_LINE, 8, "5 3", 1)
            sh.icon("subnet", s_x + 8, yy + 4, 22)
            sh.text(s_x + 34, yy + 18, s.get("name", ""), 8.6, INK, "600")
            sh.text(s_x + 34 + 5.3 * len(s.get("name", "")), yy + 18, "   " + ((s.get("properties") or {}).get("addressPrefix") or ""), 7.5, INK2)
            if not items:
                sh.text(s_x + s_w / 2, yy + 34, "no resources", 7, INK3, anchor="middle")
            for i, r in enumerate(items):
                cx = s_x + 12 + (i % per_row) * 142
                cy = yy + 30 + (i // per_row) * 64
                if r["type"] == PE_TYPE:
                    target = by_id.get((r.get("target") or "").lower())
                    sub = (r.get("ip") or "") + ("  →  " + _cut(target["name"], 26) if target else "")
                    c = sh.node(cx, cy, r, r["name"], sub, 142)
                    pe_exits[r["id"].lower()] = (s_x + s_w, c[1])
                else:
                    sub = ("plan " + r["planName"] + (" " + r["planSku"] if r.get("planSku") else "")) if r.get("planName") else ""
                    c = sh.node(cx, cy, r, r["name"], sub, 142, (r.get("publicNetworkAccess") or "").lower() == "enabled")
                    app_exits[r["id"].lower()] = (s_x + s_w, c[1])
                pos[r["id"].lower()] = c
            yy += s_h + 10
        zones = (data.get("dns_zones") or {}).get(v["id"].lower()) or []
        if zones:
            sh.icon("dns", v_x + 14, yy, 20)
            sh.text(v_x + 40, yy + 14, "Private DNS zones linked: " + ", ".join(sorted(zones)), 7.5, INK2)
            yy += 30
        v_h = yy - v_y + 6
        sh.box(v_x, v_y, vnet_w, v_h, "none", VNET_LINE, 12, "", 1.4)
        # fill goes behind: re-add as first part of this VNet
        sh.parts.insert(0, '<rect x="{:.0f}" y="{:.0f}" width="{:.0f}" height="{:.0f}" rx="12" fill="{}"/>'.format(v_x, v_y, vnet_w, v_h, VNET_FILL))
        y = v_y + v_h + 16
    if not g_vnets:
        sh.text(rg_x + 24, y + 14, "no VNet: services only", 8, INK3)
        y += 30

    # services column: what the group owns outside the VNet, then what it reaches by private endpoint elsewhere
    own = sorted((r for r in g_res if r["type"] in SERVICE_TYPES and not r.get("subnet")), key=lambda r: (TYPE_GLYPH[r["type"]][1], r["name"]))
    plans = sorted((r for r in g_res if r["type"] == "microsoft.web/serverfarms"), key=lambda r: r["name"])
    outside: Dict[str, dict] = {}
    for r in g_res:
        if r["type"] == PE_TYPE and r.get("target"):
            t = by_id.get(r["target"].lower())
            if t and t["resourceGroup"].lower() != group.lower():
                outside[t["id"].lower()] = t
            elif not t:
                outside[r["target"].lower()] = {"id": r["target"], "name": r["target"].rsplit("/", 1)[-1],
                                                "type": "/".join(r["target"].lower().split("/providers/")[-1].split("/")[:2]), "resourceGroup": _rg_of(r["target"].lower())}
    db_count: Dict[str, int] = {}
    for r in resources:
        if r["type"] == "microsoft.sql/servers/databases":
            db_count[r["id"].lower().rsplit("/databases/", 1)[0]] = db_count.get(r["id"].lower().rsplit("/databases/", 1)[0], 0) + 1
    cy = rg_y + 44
    col_bottom = cy

    def column(title: str, items: List[dict], caption) -> None:
        nonlocal cy, col_bottom
        if not items:
            return
        h = 30 + 38 * len(items)
        sh.box(col_x, cy, col_w, h, "#ffffff", RG_LINE, 10, "", 1)
        sh.text(col_x + 12, cy + 16, title, 8.5, INK2, "700")
        yy = cy + 28
        for r in items:
            c = sh.row(col_x + 12, yy, r, r["name"], caption(r), (r.get("publicNetworkAccess") or "").lower() == "enabled")
            pos[r["id"].lower()] = (col_x, c[1])
            yy += 38
        cy += h + 12
        col_bottom = cy

    column("Platform services in this group", own,
           lambda r: TYPE_GLYPH[r["type"]][1] + ("  ·  {} database(s)".format(db_count.get(r["id"].lower(), 0)) if r["type"] == "microsoft.sql/servers" else ""))
    column("App Service Plans", plans, lambda r: "{} {}".format(r.get("sku") or "", r.get("tier") or "").strip())
    column("Reached by private endpoint in other groups", sorted(outside.values(), key=lambda t: t["name"]),
           lambda t: "{}  ·  {}".format(TYPE_GLYPH.get(t["type"], ("", t["type"]))[1], t["resourceGroup"]))

    rg_h = max(y, col_bottom) - rg_y + 12
    rg_w = col_x + col_w + 24 - rg_x
    sh.parts.insert(0, '<rect x="{:.0f}" y="{:.0f}" width="{:.0f}" height="{:.0f}" rx="18" fill="{}" stroke="{}" stroke-width="1.4"/>'.format(
        rg_x, rg_y, rg_w, rg_h, RG_FILL, RG_LINE))
    sh.width = max(sh.width, rg_x + rg_w)
    sh.height = max(sh.height, rg_y + rg_h)

    # links: private endpoint -> target (red dashed), Front Door -> app (teal); each gets its own lane between VNet and column
    reds = []
    for r in g_res:
        if r["type"] != PE_TYPE or r["id"].lower() not in pe_exits:
            continue
        tid = (r.get("target") or "").lower()
        t = pos.get(tid)
        if not t or tid in app_exits or tid in pe_exits:
            continue                                  # same-VNet target: the caption already names it
        reds.append((pe_exits[r["id"].lower()], t))
    teals = []
    for i, (rt, targets) in enumerate(routes):
        ends = [(app_exits[t["id"].lower()], pos[t["id"].lower()]) for t in targets
                if t["id"].lower() in app_exits and t["id"].lower() in pos]
        if ends:
            teals.append((fd_anchor[i], ends))
    span = _lane_span(len(reds), len(teals))
    lane = rg_x + 24 + vnet_w + (gap - span) / 2
    for k, ((ex, ey), t) in enumerate(reds):
        bx = lane + k * LANE_STEP
        sh.link([(ex, ey), (bx, ey), (bx, t[1]), (t[0] - 2, t[1])], RED, "4 3")
    teal_lane = lane + span - (len(teals) - 1) * LANE_STEP
    for i, ((ax, ay), ends) in enumerate(teals):
        bx = teal_lane + i * LANE_STEP
        for e, c in ends:
            sh.link([(ax, ay), (bx, ay), (bx, e[1]), (c[0] + 18, e[1])], TEAL, "", True, 1.4)

    # legend and review line
    ly = sh.height + 18
    sh.text(24, ly + 10, "Legend", 8, INK2, "700")
    items = [("web", "App Service"), ("func", "Function App"), ("pe", "Private endpoint"), ("sql", "SQL"), ("cosmos", "Cosmos DB"),
             ("storage", "Storage"), ("kv", "Key Vault"), ("plan", "App Service Plan"), ("fw", "Azure Firewall"), ("fd", "Front Door + WAF")]
    lx = 80
    for g, name in items:
        sh.icon(g, lx, ly - 2, 18)
        sh.text(lx + 22, ly + 10, name, 7.5, INK2)
        lx += 22 + 5.2 * len(name) + 18
    sh.text(24, ly + 30, "red dot: public network access enabled    red dashed: private endpoint to the service it reaches    "
            "teal: Front Door route to the app it fronts    blue: VNet peering to the hub", 7, INK2)
    sh.text(24, ly + 50, _review_line(review), 8, INK)
    sh.height = ly + 56
    return sh.render(), len(reds), len(teals)


def overview_page(data: dict, collected_at: str, labels: Optional[Dict[str, str]] = None) -> str:
    """Every in-scope landing zone on one page: hub, Front Door, and a card per group."""
    labels = labels or {}
    groups = list(data["in_scope_groups"])
    scope = {g.lower() for g in groups}
    resources = [r for r in data["resources"] if r.get("type")]
    subnet_vnet: Dict[str, str] = {}
    for v in data["vnets"]:
        for s in v.get("subnets") or []:
            subnet_vnet[(s.get("id") or "").lower()] = v["id"].lower()
    sites = {r["defaultHostName"]: r for r in resources if r.get("defaultHostName") and r["type"] == "microsoft.web/sites"}
    routes = []
    for rt in data.get("frontdoor") or []:
        targets = [sites[h.lower()] for h in rt.get("origins") or [] if h.lower() in sites and sites[h.lower()]["resourceGroup"].lower() in scope]
        if targets:
            routes.append((rt, targets))

    sh = Sheet()
    sh.text(24, 34, "AZURE CARDHOLDER DATA ENVIRONMENT", 22, INK, "300")
    sh.text(24, 52, "Resource groups tagged {}  ·  generated from Azure Resource Graph, collected {}".format(data["scope_tag"], collected_at[:10]), 8.5, INK2)
    top = 72
    hub_id, hub_cx, hub_bottom = _draw_hub(sh, 24, top, data, scope)
    fd_x = 24 + 300 + 160
    sh.icon("internet", fd_x - 110, top + 14, 44)
    sh.text(fd_x - 88, top + 70, "Internet", 8.5, INK2, anchor="middle")
    _draw_frontdoor(sh, fd_x, top, routes, lambda t: labels.get(t["resourceGroup"], t["resourceGroup"]))
    if routes:
        sh.link([(fd_x - 64, top + 36), (fd_x, top + 36)], RED, "4 3")
    band_h = max(hub_bottom - top, 40 + 40 * len(routes) if routes else 0, 90)

    # cards, three per row
    card_w, gap = 400, 24
    x0, y = 64, top + band_h + 40
    bus_x = 36                            # peering bus runs down the left margin from the hub
    peered_cards: List[Tuple[float, float]] = []
    row_h = 0
    for i, g in enumerate(groups):
        col = i % 3
        if col == 0 and i:
            y += row_h + gap
            row_h = 0
        cx = x0 + col * (card_w + gap)
        g_res = [r for r in resources if r["resourceGroup"].lower() == g.lower()]
        used = {subnet_vnet.get((r.get("subnet") or "").lower()) for r in g_res if r.get("subnet")}
        g_vnets = sorted({v["id"]: v for v in data["vnets"] if v["resourceGroup"].lower() == g.lower() or v["id"].lower() in used}.values(),
                         key=lambda v: v["name"])
        yy = y + 44
        sh.icon("rg", cx + 12, y + 10)
        sh.text(cx + 46, y + 24, labels.get(g) or g, 11, INK, "700")
        sh.text(cx + 46, y + 36, g, 7.5, INK2)
        for v in g_vnets:
            shared = v["resourceGroup"].lower() != g.lower()
            sh.icon("vnet", cx + 16, yy, 22)
            sh.text(cx + 44, yy + 10, v["name"], 8.6, INK, "600")
            sh.text(cx + 44, yy + 20, ", ".join(v.get("addressSpace") or []) + ("   shared, owned by " + v["resourceGroup"] if shared else ""), 7, INK2)
            if not shared and _peers(v, hub_id):
                peered_cards.append((cx, y))
            yy += 30
            for s in v.get("subnets") or []:
                sid = (s.get("id") or "").lower()
                members = [r for r in g_res if (r.get("subnet") or "").lower() == sid]
                if shared and not members:
                    continue
                pes = sum(1 for r in members if r["type"] == PE_TYPE)
                apps = sum(1 for r in members if r["type"] == "microsoft.web/sites")
                what = ", ".join(filter(None, ["{} app(s)".format(apps) if apps else "", "{} private endpoint(s)".format(pes) if pes else ""])) or "empty"
                sh.box(cx + 28, yy, card_w - 44, 22, "#ffffff", SUBNET_LINE, 6, "4 3", 0.9)
                sh.text(cx + 36, yy + 14, s.get("name", ""), 7.8, INK)
                sh.text(cx + 36 + 4.8 * len(s.get("name", "")) + 8, yy + 14, (s.get("properties") or {}).get("addressPrefix") or "", 7, INK2)
                sh.text(cx + card_w - 24, yy + 14, what, 7, INK2, anchor="end")
                yy += 26
            yy += 6
        counts: Dict[str, int] = {}
        for r in g_res:
            if r["type"] in TYPE_GLYPH and r["type"] != "microsoft.web/serverfarms" and not r.get("subnet"):
                counts[TYPE_GLYPH[r["type"]][1]] = counts.get(TYPE_GLYPH[r["type"]][1], 0) + 1
        if counts:
            gx = cx + 16
            for name, n in sorted(counts.items()):
                glyph = next(k for k, (gl, cap) in TYPE_GLYPH.items() if cap == name)
                sh.icon(TYPE_GLYPH[glyph][0], gx, yy, 20)
                sh.text(gx + 24, yy + 14, "{} {}".format(n, name), 7.5, INK2)
                gx += 24 + 4.6 * len("{} {}".format(n, name)) + 14
                if gx > cx + card_w - 90:
                    gx = cx + 16
                    yy += 26
            yy += 30
        h = yy - y + 4
        sh.parts.insert(0, '<rect x="{:.0f}" y="{:.0f}" width="{:.0f}" height="{:.0f}" rx="14" fill="{}" stroke="{}" stroke-width="1.3"/>'.format(
            cx, y, card_w, h, RG_FILL, RG_LINE))
        sh.width = max(sh.width, cx + card_w)
        sh.height = max(sh.height, y + h)
        row_h = max(row_h, h)
    if hub_id and peered_cards:
        bottom = max(py for _px, py in peered_cards) - 10
        sh.link([(bus_x, hub_bottom), (bus_x, bottom)], BLUE, "", False, 1.6)
        for px, py in peered_cards:
            sh.link([(bus_x, py - 10), (px + 40, py - 10), (px + 40, py)], BLUE, "", False, 1.6)
        sh.text(bus_x + 6, hub_bottom + 14, "VNet peering", 7, BLUE)
    ly = sh.height + 18
    sh.text(24, ly + 10, "Each group has its own page with subnets, private endpoints and services. "
            "Red dashed: internet to Front Door. Blue: VNet peering to the hub.", 7.5, INK2)
    sh.text(24, ly + 30, "Generated by the Compliance Engine. Reviewed by: ____________________   Date: ____________", 8, INK)
    sh.height = ly + 36
    return sh.render()

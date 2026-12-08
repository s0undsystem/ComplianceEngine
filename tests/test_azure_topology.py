"""The topology renderer draws in-scope groups, subnets, services and private-endpoint links."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce.collectors.azure_topology import AzureTopologyCollector  # noqa: E402

DATA = {
    "scope_tag": "CDE",
    "in_scope_groups": ["rg-prod-giftportal-01"],
    "groups": [],
    "resources": [
        {"id": "/s/rg/rg-prod-giftportal-01/web/giftportal-web", "name": "giftportal-web", "type": "microsoft.web/sites",
         "resourceGroup": "rg-prod-giftportal-01", "subnet": "/s/vnet/sub-web", "publicNetworkAccess": "Enabled",
         "defaultHostName": "giftportal-web.azurewebsites.net", "planName": "asp-giftportal", "planSku": "P1v3"},
        {"id": "/s/rg/rg-prod-giftportal-01/pe/pe-sql", "name": "pe-sql", "type": "microsoft.network/privateendpoints",
         "resourceGroup": "rg-prod-giftportal-01", "subnet": "/s/vnet/sub-data", "ip": "10.20.21.9",
         "target": "/subscriptions/x/resourceGroups/exampleservicesprod/providers/Microsoft.Sql/servers/sql1"},
        {"id": "/subscriptions/x/resourcegroups/exampleservicesprod/providers/microsoft.sql/servers/sql1", "name": "sql1",
         "type": "microsoft.sql/servers", "resourceGroup": "exampleservicesprod", "publicNetworkAccess": "Disabled"},
    ],
    "vnets": [{"id": "/s/vnet", "name": "vnet-giftportal", "resourceGroup": "rg-prod-giftportal-01",
               "subnets": [{"id": "/s/vnet/sub-web", "name": "sub-web", "properties": {"addressPrefix": "10.20.20.0/24"}},
                           {"id": "/s/vnet/sub-data", "name": "sub-data", "properties": {"addressPrefix": "10.20.21.0/24"}}],
               "peerings": [{"properties": {"remoteVirtualNetwork": {"id": "/subscriptions/x/resourcegroups/hub/providers/microsoft.network/virtualnetworks/vnet-hub"},
                                            "remoteAddressSpace": {"addressPrefixes": ["10.20.0.0/20"]}}}]}],
    "firewalls": [{"id": "/fw/1", "name": "azfw-hub", "type": "microsoft.network/azurefirewalls", "resourceGroup": "hub", "tier": "Standard",
                   "privateIp": "10.20.0.4", "subnet": "/s/vnet-hub/AzureFirewallSubnet", "policy": "/fw/policy", "threatIntel": "Alert"},
                  {"id": "/fw/policy", "name": "afwp-global", "type": "microsoft.network/firewallpolicies", "resourceGroup": "hub"}],
    "frontdoor": [{"profile": "afd-prod", "resourceGroup": "edge", "endpoint": "fde-1", "route": "giftportal", "hosts": ["pledge.example.org"],
                   "origins": ["giftportal-web.azurewebsites.net"], "https_only": True, "waf": [{"name": "wafpledgecloud", "mode": "Prevention"}]}],
    "dns_zones": {"/s/vnet": ["privatelink.database.windows.net"]},
    "gateways": [{"id": "/g/1", "name": "vpn-to-Site C", "type": "microsoft.network/connections", "resourceGroup": "hub",
                  "connectionType": "IPsec", "remote": "/lng/Site C"}],
    "edges": [{"id": "/e/1", "name": "donate-example", "type": "microsoft.cdn/profiles/afdendpoints", "resourceGroup": "edge",
               "hostName": "donate.example.org", "origins": [{"properties": {"hostName": "giftportal-web.azurewebsites.net"}}]}],
}


def test_render_contains_groups_subnets_resources_and_links():
    svg = AzureTopologyCollector.render_svg(DATA, "2026-10-08T00:00:00Z")
    assert svg.startswith("<svg") and "rg-prod-giftportal-01" in svg and "exampleservicesprod" in svg
    assert "vnet-giftportal / sub-web  10.20.20.0/24" in svg
    assert "giftportal-web" in svg and "sql1" in svg
    assert 'stroke-dasharray="3 3"' in svg          # private endpoint link drawn
    assert svg.count('fill="#e51400"') == 1         # one public resource
    assert "peering: vnet-giftportal to vnet-hub" in svg and "IPsec connection: vpn-to-Site C (Site C)" in svg
    assert "public edge: donate-example (donate.example.org) to giftportal-web.azurewebsites.net" in svg


def test_dot_describes_hub_spokes_subnets_and_links():
    from ce.collectors import azure_diagram
    dot = azure_diagram.to_dot(DATA, "2026-10-08T00:00:00Z")
    assert dot.startswith("digraph azure {")
    assert "cluster_hub" in dot and "Hub VNet  vnet-hub" in dot and "10.20.0.0/20" in dot
    assert "rg-prod-giftportal-01" in dot and "sub-web" in dot and "10.20.20.0/24" in dot
    assert "lhead=cluster_rg0_vnet0" in dot                       # peering line to the spoke VNet
    assert dot.count('color="#e51400", penwidth=1.4') == 2        # one public resource, one Front Door route
    assert 'color="#388a34", style=dashed' in dot                 # private endpoint link
    assert "azfw-hub" in dot and "Azure Firewall Standard  ·  10.20.0.4  ·  AzureFirewallSubnet" in dot and "policy afwp-global" in dot
    assert "pledge.example.org" in dot and "WAF wafpledgecloud (Prevention)  ·  HTTPS only" in dot
    assert "n_fd_fde_1_giftportal -> n_rg_prod_giftportal_01_giftportal_web" in dot   # Front Door route to its origin
    assert "plan asp-giftportal (P1v3)" in dot and "Private endpoint  ·  10.20.21.9" in dot
    assert "Private DNS zones linked: privatelink.database.windows.net" in dot


def test_group_page_shows_only_front_door_routes_that_reach_the_group():
    from ce.collectors import azure_diagram
    dot = azure_diagram.to_dot(DATA, "2026-10-08T00:00:00Z", only_group="rg-prod-giftportal-01")
    assert "pledge.example.org" in dot
    other = dict(DATA, frontdoor=[dict(DATA["frontdoor"][0], origins=["elsewhere.azurewebsites.net"])])
    assert "pledge.example.org" not in azure_diagram.to_dot(other, "2026-10-08T00:00:00Z", only_group="rg-prod-giftportal-01")

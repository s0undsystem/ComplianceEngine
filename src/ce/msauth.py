"""Microsoft identity for the collectors: one app, many resources, no secret.

The Microsoft collectors (Entra, Intune, Defender, Sentinel, Resource Graph,
Key Vault) authenticate as the evidence-collector app registration using the
GitHub OIDC federated credential, exactly as the SharePoint store does, but
against several resources: Microsoft Graph, Azure Resource Manager and the
Log Analytics query API each want a token for their own audience.

Kept separate from :mod:`ce.sharepoint` because it is a different app
registration on purpose: the one that reads the Microsoft estate cannot
write to the evidence store, and vice versa.
"""

from __future__ import annotations

import base64
import json
import os
import urllib.parse
from typing import Dict, List, Optional

from .http import Transport
from .sharepoint import ASSERTION_TYPE, LOGIN, github_oidc_assertion

CLIENT_ID_ENV = "CE_GRAPH_CLIENT_ID"
TENANT_ENV = "AZURE_TENANT_ID"

GRAPH = "https://graph.microsoft.com"
ARM = "https://management.azure.com"
LOG_ANALYTICS = "https://api.loganalytics.io"


def decode_claims(token: str) -> dict:
    """The JWT payload, unverified. Used only to report what Entra issued."""
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:  # noqa: BLE001 - diagnostics only
        return {}


class MicrosoftIdentity:
    """Tokens for the Microsoft collectors, minted per resource and cached."""

    def __init__(self, client_id: Optional[str] = None, tenant: Optional[str] = None,
                 transport: Optional[Transport] = None):
        self.client_id = (client_id or os.environ.get(CLIENT_ID_ENV) or "").strip()
        self.tenant = (tenant or os.environ.get(TENANT_ENV) or "").strip()
        self.transport = transport or Transport(min_interval=0.1)
        self._tokens: Dict[str, str] = {}
        if not self.client_id or not self.tenant:
            raise RuntimeError("Microsoft identity needs {} and {}".format(CLIENT_ID_ENV, TENANT_ENV))

    def token(self, resource: str = GRAPH) -> str:
        if resource not in self._tokens:
            body = urllib.parse.urlencode({
                "client_id": self.client_id,
                "scope": resource.rstrip("/") + "/.default",
                "grant_type": "client_credentials",
                "client_assertion_type": ASSERTION_TYPE,
                "client_assertion": github_oidc_assertion(self.transport),
            }).encode()
            _s, payload, _h = self.transport.request(
                "POST", LOGIN.format(tenant=self.tenant),
                headers={"Content-Type": "application/x-www-form-urlencoded"}, body=body)
            self._tokens[resource] = payload["access_token"]
        return self._tokens[resource]

    def get(self, url: str, resource: str = GRAPH):
        _s, payload, _h = self.transport.request(
            "GET", url, headers={"Authorization": "Bearer " + self.token(resource)})
        return payload

    def post(self, url: str, body: dict, resource: str = GRAPH):
        _s, payload, _h = self.transport.request(
            "POST", url, headers={"Authorization": "Bearer " + self.token(resource),
                                   "Content-Type": "application/json"},
            body=json.dumps(body).encode())
        return payload

    def pages(self, url: str, resource: str = GRAPH) -> List[dict]:
        """Every row of a collection, following OData or ARM next links. A
        single-object resource (a policy, a workspace) comes back as a
        one-element list so callers can treat every response the same way."""
        out: List[dict] = []
        while url:
            payload = self.get(url, resource)
            if isinstance(payload, dict) and "value" not in payload and not payload.get("@odata.nextLink"):
                return [payload]
            out.extend(payload.get("value") or [])
            url = payload.get("@odata.nextLink") or payload.get("nextLink")
            if url:
                # ARM echoes $orderby values with their spaces intact; urllib
                # refuses a URL with a raw space, so encode what came back.
                url = urllib.parse.quote(url, safe="/?=&$,:'()@+%-._~")
        return out


def diagnostics(identity: MicrosoftIdentity) -> dict:
    """What this app can actually do, from the tokens Entra issues.

    Graph: the ``roles`` claim is the consented application permissions.
    ARM: every role assignment that names this service principal, with its
    scope, plus the subscriptions it can see. Printed by the diagnostics
    workflow so the permission ticket can be checked against reality.
    """
    report: dict = {"client_id": identity.client_id}
    graph = decode_claims(identity.token(GRAPH))
    report["graph"] = {"roles": sorted(graph.get("roles") or []), "oid": graph.get("oid"),
                       "appidacr": graph.get("appidacr")}
    try:
        arm = decode_claims(identity.token(ARM))
        oid = arm.get("oid")
        subs = identity.pages(ARM + "/subscriptions?api-version=2022-12-01", ARM)
        report["arm"] = {"oid": oid, "subscriptions": [
            {"id": s.get("subscriptionId"), "name": s.get("displayName"), "state": s.get("state")}
            for s in subs]}
        assignments = []
        for s in subs:
            url = (ARM + "/subscriptions/{}/providers/Microsoft.Authorization/roleAssignments"
                   "?api-version=2022-04-01&$filter={}").format(
                       s["subscriptionId"], urllib.parse.quote("principalId eq '{}'".format(oid)))
            for a in identity.pages(url, ARM):
                props = a.get("properties") or {}
                rd = props.get("roleDefinitionId", "")
                try:
                    name = identity.get(ARM + rd + "?api-version=2022-04-01", ARM).get("properties", {}).get("roleName")
                except Exception:  # noqa: BLE001
                    name = rd.rsplit("/", 1)[-1]
                assignments.append({"role": name, "scope": props.get("scope")})
        # Management-group assignments are inherited by subscriptions and show
        # up above with the management-group scope, so one pass covers both.
        report["arm"]["role_assignments"] = sorted(assignments, key=lambda a: (a["role"] or "", a["scope"] or ""))
        # What Resource Graph returns is exactly what the collectors will see:
        # Reader at any scope makes those resources visible here, and nothing
        # outside those scopes appears at all.
        try:
            arg = identity.post(
                ARM + "/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01",
                {"subscriptions": [s["subscriptionId"] for s in subs],
                 "query": "Resources | summarize n=count() by type, resourceGroup | order by type asc"},
                ARM)
            rows = arg.get("data") or []
            visible: Dict[str, dict] = {}
            for r in rows:
                t = visible.setdefault(r.get("type"), {"count": 0, "resource_groups": set()})
                t["count"] += r.get("n", 0); t["resource_groups"].add(r.get("resourceGroup"))
            report["arm"]["resource_graph"] = {
                t: {"count": v["count"], "resource_groups": sorted(v["resource_groups"])}
                for t, v in sorted(visible.items())}
        except Exception as exc:  # noqa: BLE001
            report["arm"]["resource_graph"] = "error: {}".format(str(exc)[:160])
    except Exception as exc:  # noqa: BLE001 - ARM may simply not be granted yet
        report["arm"] = {"error": str(exc)[:200]}
    return report

"""Microsoft estate collectors: Entra, Intune, Defender, Key Vault, Sentinel, Azure.

One collector class, many definitions. Each definition names the requests it
makes, and the artifact is the responses, keyed by request name, with the
exact URL or query recorded beside each. The point of keeping it declarative:
a QSA reading the envelope sees the Graph or ARM call that produced every
table, and anyone changing what is collected changes a YAML file in a pull
request rather than code.

Request kinds (``kind`` on each entry under ``config.requests``):

``graph``      GET a Graph URL, following ``@odata.nextLink``. ``beta`` is
               allowed where v1.0 lacks the resource (windowsProtectionState,
               configurationPolicies, intents) and is marked as such.
``hunting``    POST a KQL query to Graph advanced hunting
               (``/security/runHuntingQuery``).
``arm``        GET an Azure Resource Manager URL, following ``nextLink``.
``arg``        POST a Resource Graph query across every visible subscription.
``kql``        POST a KQL query to a Log Analytics workspace, named by its ARM
               resource id; the workspace GUID is looked up first.
``arm_each``   Resource Graph for a set of resource ids, then one ARM GET per
               resource on a path template (``{id}/config/web?...``): the
               per-resource settings Resource Graph does not carry, such as
               App Service access restrictions or SQL firewall rules.
``keyvault``   Resource Graph for every visible vault, then the data-plane key
               and certificate *metadata* on each: names, types, sizes, enabled,
               created, expiry, rotation policy. Never key material.

Authentication is the second app registration through GitHub's federated
credential (:mod:`ce.msauth`), so these run only inside the collect workflow.
A request that fails is recorded as an error row with the HTTP status and
message, and the run is ``error`` only if *every* request failed: a single
403 on one endpoint is a permissions gap to report, not a reason to discard
the rest of the snapshot.
"""

from __future__ import annotations

import json
import urllib.parse
from typing import Dict, List, Optional

from ..http import HttpError
from ..msauth import ARM, GRAPH, LOG_ANALYTICS, MicrosoftIdentity
from .base import Artifact, Collector, Result, now_iso

KEYVAULT = "https://vault.azure.net"
ARG_URL = ARM + "/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01"


def _url(path: str) -> str:
    """Percent-encode the characters urllib refuses in a URL (spaces in an
    OData ``$filter``) while leaving the query syntax itself alone."""
    return urllib.parse.quote(path, safe="/?=&$,:'()@+%-._~")


class MicrosoftCollector(Collector):
    """Run the definition's requests against the Microsoft estate."""

    kind = "api"

    def __init__(self, definition: dict, identity: Optional[MicrosoftIdentity] = None):
        super().__init__(definition)
        self.requests = list(self.config.get("requests") or [])
        self._identity = identity

    @property
    def identity(self) -> MicrosoftIdentity:
        if self._identity is None:
            self._identity = MicrosoftIdentity()
        return self._identity

    def run(self) -> Result:
        if not self.requests:
            raise ValueError("collector {}: config.requests is empty".format(self.id))
        try:
            identity = self.identity
        except RuntimeError as exc:
            return Result(status="not-collected", detail=str(exc),
                          provenance={"requests": len(self.requests)})

        sections: Dict[str, object] = {}
        errors: List[dict] = []
        counts: Dict[str, int] = {}
        for req in self.requests:
            name = req["name"]
            try:
                rows = self._run_one(identity, req)
            except HttpError as exc:
                errors.append({"request": name, "status": exc.status, "detail": (exc.detail or "")[:200]})
                sections[name] = {"error": "HTTP {}".format(exc.status), "detail": (exc.detail or "")[:200]}
                continue
            except Exception as exc:  # noqa: BLE001 - one bad request must not sink the snapshot
                errors.append({"request": name, "status": "error", "detail": str(exc)[:200]})
                sections[name] = {"error": str(exc)[:200]}
                continue
            sections[name] = rows
            counts[name] = len(rows) if isinstance(rows, list) else 1

        if errors and not counts:
            return Result(status="error",
                          detail="every request failed: " + "; ".join(
                              "{} ({})".format(e["request"], e["status"]) for e in errors),
                          provenance={"requests": len(self.requests), "errors": errors})

        body = {
            "collected_at": now_iso(),
            "app": identity.client_id,
            "requests": [{k: v for k, v in r.items() if k != "name"} | {"name": r["name"]} for r in self.requests],
            "counts": counts,
            "errors": errors,
            "data": sections,
        }
        detail = ", ".join("{} {}".format(n, c) for n, c in counts.items())
        if errors:
            detail += "; {} request(s) failed: {}".format(len(errors), ", ".join(e["request"] for e in errors))
        return Result(
            status="pass",
            artifact=Artifact(filename="{}.json".format(self.id),
                              data=json.dumps(body, indent=2, sort_keys=True, default=str).encode("utf-8") + b"\n"),
            detail=detail[:300],
            provenance={"app": identity.client_id, "requests": len(self.requests),
                        "succeeded": len(counts), "failed": len(errors),
                        "auth": "GitHub federated credential, client_credentials, no stored secret"},
        )

    # -- one request --------------------------------------------------------

    def _run_one(self, identity: MicrosoftIdentity, req: dict):
        kind = req.get("kind", "graph")
        if kind == "graph":
            return [self._slim(r, req.get("fields")) for r in identity.pages(GRAPH + _url(req["path"]), GRAPH)]
        if kind == "hunting":
            payload = identity.post(GRAPH + "/v1.0/security/runHuntingQuery",
                                    {"Query": req["query"], **({"Timespan": req["timespan"]} if req.get("timespan") else {})},
                                    GRAPH)
            return payload.get("results") or []
        if kind == "arm":
            return [self._slim(r, req.get("fields")) for r in identity.pages(ARM + _url(req["path"]), ARM)]
        if kind == "arg":
            return self._arg(identity, req["query"])
        if kind == "kql":
            return self._kql(identity, req["workspace"], req["query"])
        if kind == "arm_each":
            out = []
            for res in self._arg(identity, req["query"]):
                rid = res.get("id")
                if not rid:
                    continue
                url = ARM + _url(req["path"].replace("{id}", rid))
                try:
                    payload = identity.get(url, ARM)
                except HttpError as exc:
                    out.append({"id": rid, "name": res.get("name"), "error": "HTTP {}".format(exc.status)})
                    continue
                rows = payload.get("value") if isinstance(payload, dict) and "value" in payload else payload
                out.append({"id": rid, "name": res.get("name"), "resourceGroup": res.get("resourceGroup"),
                            "result": self._slim(rows, req.get("fields")) if isinstance(rows, dict) else rows})
            return out
        if kind == "keyvault":
            return self._keyvault(identity)
        raise ValueError("unknown request kind {!r}".format(kind))

    @staticmethod
    def _slim(row: dict, fields: Optional[List[str]]):
        if not fields or not isinstance(row, dict):
            return row
        return {f: row.get(f) for f in fields if f in row}

    def _subscriptions(self, identity: MicrosoftIdentity) -> List[str]:
        return [s["subscriptionId"] for s in identity.pages(ARM + "/subscriptions?api-version=2022-12-01", ARM)]

    def _arg(self, identity: MicrosoftIdentity, query: str) -> List[dict]:
        rows: List[dict] = []
        body = {"subscriptions": self._subscriptions(identity), "query": query,
                "options": {"$top": 1000, "resultFormat": "objectArray"}}
        while True:
            payload = identity.post(ARG_URL, body, ARM)
            rows.extend(payload.get("data") or [])
            skip = payload.get("$skipToken")
            if not skip:
                return rows
            body["options"]["$skipToken"] = skip

    def _kql(self, identity: MicrosoftIdentity, workspace_id: str, query: str) -> List[dict]:
        ws = identity.get(ARM + workspace_id + "?api-version=2023-09-01", ARM)
        customer = (ws.get("properties") or {}).get("customerId")
        payload = identity.post(LOG_ANALYTICS + "/v1/workspaces/{}/query".format(customer),
                                {"query": query}, LOG_ANALYTICS)
        tables = payload.get("tables") or []
        if not tables:
            return []
        cols = [c["name"] for c in tables[0]["columns"]]
        return [dict(zip(cols, r)) for r in tables[0]["rows"]]

    def _keyvault(self, identity: MicrosoftIdentity) -> List[dict]:
        vaults = self._arg(identity, "Resources | where type =~ 'microsoft.keyvault/vaults' "
                                     "| project name, resourceGroup, location, "
                                     "softDelete=properties.enableSoftDelete, purgeProtection=properties.enablePurgeProtection, "
                                     "rbac=properties.enableRbacAuthorization, vaultUri=properties.vaultUri")
        out = []
        for v in vaults:
            base = (v.get("vaultUri") or "https://{}.vault.azure.net/".format(v["name"])).rstrip("/")
            record = dict(v, keys=[], certificates=[], error=None)
            try:
                for k in identity.pages(base + "/keys?api-version=7.4&maxresults=25", KEYVAULT):
                    attrs = k.get("attributes") or {}
                    detail = identity.get(k["kid"] + "?api-version=7.4", KEYVAULT)
                    key = detail.get("key") or {}
                    record["keys"].append({
                        "name": k["kid"].rsplit("/", 1)[-1], "kty": key.get("kty"), "crv": key.get("crv"),
                        "key_size": (len(key.get("n", "")) * 6 // 8) if key.get("n") else None,
                        "key_ops": key.get("key_ops"), "enabled": attrs.get("enabled"),
                        "created": attrs.get("created"), "updated": attrs.get("updated"), "expires": attrs.get("exp"),
                        "rotation_policy": self._rotation(identity, k["kid"]),
                    })
                for c in identity.pages(base + "/certificates?api-version=7.4&maxresults=25", KEYVAULT):
                    attrs = c.get("attributes") or {}
                    record["certificates"].append({
                        "name": c["id"].rsplit("/", 1)[-1], "enabled": attrs.get("enabled"),
                        "created": attrs.get("created"), "expires": attrs.get("exp"),
                        "thumbprint": c.get("x5t"), "subject": c.get("subject")})
            except HttpError as exc:
                record["error"] = "HTTP {}: {}".format(exc.status, (exc.detail or "")[:120])
            out.append(record)
        return out

    @staticmethod
    def _rotation(identity: MicrosoftIdentity, kid: str):
        base = kid.rsplit("/", 1)[0] if kid.count("/") > 4 else kid
        try:
            pol = identity.get(base + "/rotationpolicy?api-version=7.4", KEYVAULT)
            return {"expiry_time": (pol.get("attributes") or {}).get("expiryTime"),
                    "actions": [a.get("action", {}).get("type") for a in pol.get("lifetimeActions") or []]}
        except HttpError:
            return None

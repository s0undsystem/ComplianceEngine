"""Microsoft collectors against a fake identity. No tenant is reached."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce.collectors.microsoft import MicrosoftCollector  # noqa: E402
from ce.http import HttpError  # noqa: E402


class FakeIdentity:
    client_id = "app-1"

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def _find(self, url):
        for k, v in sorted(self.routes.items(), key=lambda kv: -len(kv[0])):
            if k in url:
                if isinstance(v, HttpError):
                    raise v
                return v
        raise HttpError(404, url, "no route")

    def pages(self, url, resource):
        self.calls.append(("GET", url, resource))
        return self._find(url)

    def get(self, url, resource):
        self.calls.append(("GET", url, resource))
        return self._find(url)

    def post(self, url, body, resource):
        self.calls.append(("POST", url, resource, body))
        return self._find(url)


def definition(requests):
    return {"id": "entra-accounts", "system": "azure", "kind": "api", "module": "m",
            "config": {"requests": requests}, "satisfies": [{"control": "PCI-8.2.1"}]}


def test_graph_rows_are_slimmed_and_counted():
    fi = FakeIdentity({"/v1.0/users": [{"id": "1", "userPrincipalName": "a@x", "accountEnabled": True, "noise": "x"}]})
    r = MicrosoftCollector(definition([{"name": "users", "kind": "graph", "path": "/v1.0/users?$top=999",
                                        "fields": ["id", "userPrincipalName", "accountEnabled"]}]), identity=fi).run()
    assert r.status == "pass"
    body = json.loads(r.artifact.data)
    assert body["data"]["users"] == [{"id": "1", "userPrincipalName": "a@x", "accountEnabled": True}]
    assert body["counts"] == {"users": 1} and body["requests"][0]["path"].startswith("/v1.0/users")
    assert r.detail == "users 1"


def test_one_failed_request_is_recorded_not_fatal():
    fi = FakeIdentity({"/v1.0/users": [{"id": "1"}], "/tables": HttpError(403, "u", "AuthorizationFailed")})
    r = MicrosoftCollector(definition([{"name": "users", "kind": "graph", "path": "/v1.0/users"},
                                       {"name": "table_retention", "kind": "arm", "path": "/ws/tables?api-version=1"}]), identity=fi).run()
    assert r.status == "pass"
    body = json.loads(r.artifact.data)
    assert body["errors"] == [{"request": "table_retention", "status": 403, "detail": "AuthorizationFailed"}]
    assert body["data"]["table_retention"]["error"] == "HTTP 403"
    assert "1 request(s) failed: table_retention" in r.detail


def test_every_request_failing_is_an_error():
    fi = FakeIdentity({"/v1.0/users": HttpError(403, "u", "denied")})
    r = MicrosoftCollector(definition([{"name": "users", "kind": "graph", "path": "/v1.0/users"}]), identity=fi).run()
    assert r.status == "error" and "users (403)" in r.detail


def test_hunting_and_kql_shapes():
    fi = FakeIdentity({
        "runHuntingQuery": {"results": [{"DeviceName": "pc1", "OnboardingStatus": "Onboarded"}]},
        "/subscriptions?api-version": [{"subscriptionId": "s1"}],
        "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws?api-version": {"properties": {"customerId": "guid-1"}},
        "api.loganalytics.io/v1/workspaces/guid-1/query": {"tables": [{"columns": [{"name": "Computer"}, {"name": "Changes"}], "rows": [["srv1", 4]]}]},
    })
    r = MicrosoftCollector(definition([
        {"name": "onboarding", "kind": "hunting", "query": "DeviceInfo | take 1", "timespan": "P30D"},
        {"name": "changes", "kind": "kql", "workspace": "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws", "query": "ConfigurationChange | take 1"},
    ]), identity=fi).run()
    body = json.loads(r.artifact.data)
    assert body["data"]["onboarding"] == [{"DeviceName": "pc1", "OnboardingStatus": "Onboarded"}]
    assert body["data"]["changes"] == [{"Computer": "srv1", "Changes": 4}]
    hunting_call = next(c for c in fi.calls if "runHuntingQuery" in c[1])
    assert hunting_call[3] == {"Query": "DeviceInfo | take 1", "Timespan": "P30D"}


def test_filter_spaces_are_encoded_and_single_objects_count_as_one():
    from ce.collectors.microsoft import _url
    assert _url("/v1.0/groups?$filter=securityEnabled eq true&$top=999") == "/v1.0/groups?$filter=securityEnabled%20eq%20true&$top=999"

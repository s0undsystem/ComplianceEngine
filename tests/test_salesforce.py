"""The Salesforce collector runs declared queries, strips record noise and keeps going past one failure."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce.collectors.salesforce import SalesforceCollector, _strip  # noqa: E402
from ce.http import HttpError  # noqa: E402


class FakeIdentity:
    instance_url = "https://example.my.salesforce.com"
    username = "pci-app@example.com"

    def query(self, soql, tooling=False):
        if "FAIL" in soql:
            raise HttpError(400, "x", "MALFORMED_QUERY")
        if tooling:
            return [{"Score": 87}]
        assert "{since}" not in soql
        return [{"Id": "005", "Username": "a@b"}, {"Id": "006", "Username": "c@d"}]

    def get(self, path):
        return {"limits": 1}


def test_strip_removes_attributes():
    assert _strip({"attributes": {"type": "User"}, "Profile": {"attributes": {}, "Name": "P"}}) == {"Profile": {"Name": "P"}}


def test_run_collects_each_request_and_records_failures():
    c = SalesforceCollector({"id": "sf", "config": {"requests": [
        {"name": "users", "kind": "soql", "query": "SELECT Id FROM User WHERE CreatedDate >= {since}"},
        {"name": "health", "kind": "tooling", "query": "SELECT Score FROM SecurityHealthCheck"},
        {"name": "bad", "kind": "soql", "query": "FAIL"},
        {"name": "limits", "kind": "rest", "path": "/limits"},
    ]}}, identity=FakeIdentity())
    r = c.run()
    assert r.status == "pass" and "1 request(s) failed: bad" in r.detail
    body = json.loads(r.artifact.data)
    assert body["counts"] == {"users": 2, "health": 1, "limits": 1}
    assert body["data"]["bad"]["error"] == "HTTP 400"
    assert body["user"] == "pci-app@example.com"

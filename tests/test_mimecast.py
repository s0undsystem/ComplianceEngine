"""Mimecast: paginated POST reads, per-campaign fan-out, failures recorded not fatal."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce.collectors.mimecast import MimecastCollector  # noqa: E402
from ce.http import HttpError  # noqa: E402


class FakeClient:
    base = "https://api.example"

    def post(self, path, body=None):
        if path.endswith("get-campaign"):
            return [{"id": "c1", "name": "Q3 run", "numSent": 2}, {"id": "c2", "name": "Test", "numSent": 1}]
        if path.endswith("get-user-data"):
            cid = body["data"][0]["id"]
            return [{"items": [{"email": "a@x", "status": "CLICKED"}] * (2 if cid == "c1" else 1)}]
        raise HttpError(403, path, "app_forbidden")


def test_run_groups_results_by_campaign_and_records_failures():
    c = MimecastCollector({"id": "mc", "config": {"requests": [
        {"name": "campaigns", "kind": "post", "path": "/api/awareness-training/phishing/campaign/get-campaign"},
        {"name": "campaign_results", "kind": "per_campaign", "campaigns": "campaigns",
         "path": "/api/awareness-training/phishing/campaign/get-user-data"},
        {"name": "watchlist", "kind": "post", "path": "/api/awareness-training/watchlist/get-watchlist"},
    ]}}, client=FakeClient())
    r = c.run()
    assert r.status == "pass" and "watchlist" in r.detail
    body = json.loads(r.artifact.data)
    assert body["counts"] == {"campaigns": 2, "campaign_results": 3}
    assert sorted(body["data"]["campaign_results"]) == ["Q3 run", "Test"]
    assert body["data"]["watchlist"]["error"] == "HTTP 403"

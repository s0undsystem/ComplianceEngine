"""Declared account data flows are drawn with their steps, zones and review state."""

from __future__ import annotations

import io
import sys
import zipfile
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce.collectors import azure_diagram, dataflow  # noqa: E402

FLOW = {
    "id": "t", "title": "Test flow", "channel": "phone", "owner": "SalesForce", "status": "current",
    "reviewed_by": None, "reviewed_on": None,
    "nodes": [{"id": "a", "label": "Donor", "kind": "person", "zone": "Public"},
              {"id": "b", "label": "Salesforce", "kind": "saas", "zone": "Third party"}],
    "steps": [{"from": "a", "to": "b", "text": "Donor reads the card", "data": ["PAN"], "transit": "TLS 1.2"}],
    "at_rest": [{"node": "b", "data": ["truncated PAN"], "encryption": "platform"}],
}


def test_dot_has_zones_steps_and_draft_banner():
    dot = dataflow.to_dot(FLOW, date(2026, 10, 8))
    assert "cluster_z0" in dot and "Public" in dot and "Third party" in dot
    assert "a -> b" in dot and "PAN" in dot and "TLS 1.2" in dot
    assert "DRAFT, not yet reviewed by SalesForce" in dot
    assert "at rest: truncated PAN; platform" in dot


def test_review_state():
    assert dataflow.review_state(FLOW, date(2026, 10, 8)) == "draft"
    assert dataflow.review_state(dict(FLOW, reviewed_by="X", reviewed_on=date(2026, 1, 1)), date(2026, 10, 8)) == "reviewed"
    assert dataflow.review_state(dict(FLOW, reviewed_by="X", reviewed_on="2025-01-01"), date(2026, 10, 8)) == "stale"


def test_run_fails_until_reviewed(tmp_path, monkeypatch):
    import yaml
    (tmp_path / "t.yaml").write_text(yaml.safe_dump(FLOW))
    monkeypatch.setattr(azure_diagram, "render_dot", lambda d: '<svg width="100pt" height="50pt" viewBox="0 0 100 50"></svg>')
    c = dataflow.DataFlowCollector({"id": "flows", "config": {}}, directory=tmp_path, today=date(2026, 10, 8))
    r = c.run()
    assert r.status == "fail" and "awaiting owner review: t" in r.detail
    names = zipfile.ZipFile(io.BytesIO(r.artifact.data)).namelist()
    assert names == ["dataflows.json", "t.dot", "t.svg", "source/t.yaml"]
    (tmp_path / "t.yaml").write_text(yaml.safe_dump(dict(FLOW, reviewed_by="Ryan", reviewed_on="2026-09-01")))
    assert c.run().status == "pass"


def test_repo_flows_load_and_draw():
    flows = dataflow.load_flows()
    assert {f["id"] for f in flows} >= {"lockbox-northfield", "web-donations-giveflow", "azure-apps-card-entry"}
    for f in flows:
        ids = {n["id"] for n in f["nodes"]}
        for s in f["steps"]:
            assert s["from"] in ids and s["to"] in ids, (f["id"], s)
        assert dataflow.to_dot(f).startswith("digraph flow {")

"""The task list has one row per evidence item with its planned source and latest artifact."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce import export  # noqa: E402
from ce.model import ControlGraph  # noqa: E402

NODES = {
    "PCI-1": {"kind": "requirement", "ref": "1"},
    "PCI-1.2": {"kind": "sub-requirement", "ref": "1.2", "parent": "PCI-1"},
    "PCI-1.2.3": {"kind": "sub-requirement", "ref": "1.2.3", "parent": "PCI-1.2"},
    "PCI-1.2.3.a": {"kind": "testing-procedure", "ref": "1.2.3.a", "parent": "PCI-1.2.3", "title": "Examine diagrams.",
                    "evidence_types": ["diagrams"], "method": "technical-config", "evidence": [
                        {"collector": "azure-topology", "system": "azure", "status": "pass", "collected_at": "2026-10-08T17:46:06Z",
                         "expires_at": "2027-01-08T00:00:00Z", "uri": "https://x/y/azure-topology.2026-10-08.zip", "sha256": "abc"}]},
    "PCI-1.2.3.b": {"kind": "testing-procedure", "ref": "1.2.3.b", "parent": "PCI-1.2.3", "title": "Interview.",
                    "evidence_types": ["interviews"], "method": "interview"},
}
COLLECTORS = {"azure-topology": {"system": "azure", "satisfies": [{"control": "PCI-1.2.3.a"}]}}


def test_rows_cover_every_item_with_source_and_artifact():
    rows = export.rows(ControlGraph(NODES, []), COLLECTORS)
    assert [r["procedure"] for r in rows] == ["1.2.3.a", "1.2.3.b"]
    a, b = rows
    assert a["requirement"] == "1" and a["sub_requirement"] == "1.2.3" and a["collection"] == "automated"
    assert a["status"] == "pass" and a["artifact_name"] == "azure-topology.2026-10-08.zip" and a["valid_until"] == "2027-01-08"
    assert b["collection"] == "manual" and b["status"] == "not-collected" and b["planned_collectors"] == ""
    text = export.to_csv(rows)
    assert text.splitlines()[0].startswith("requirement,sub_requirement,procedure,")

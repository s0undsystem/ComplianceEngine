"""A scoping determination is inherited and only takes effect on its date."""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce.model import ControlGraph  # noqa: E402


def graph(effective):
    ap = {"status": "not-applicable", "justification": "full redirect"}
    if effective:
        ap["effective_from"] = effective
    nodes = {
        "PCI-6.4.3": {"id": "PCI-6.4.3", "framework": "PCI", "ref": "6.4.3", "kind": "sub-requirement", "title": "t", "applicability": ap},
        "PCI-6.4.3.a": {"id": "PCI-6.4.3.a", "framework": "PCI", "ref": "6.4.3.a", "kind": "testing-procedure", "title": "t",
                        "parent": "PCI-6.4.3", "evidence": [{"collector": "c", "status": "pass", "collected_at": "2026-09-01T00:00:00Z"}]},
    }
    return ControlGraph(nodes, [])


def test_in_force_after_the_date_and_inherited():
    g = graph("2026-10-15")
    assert g.status_of("PCI-6.4.3.a", datetime(2026, 10, 20, tzinfo=timezone.utc)) == "not-applicable"
    assert g.applicability_of("PCI-6.4.3.a")["declared_on"] == "PCI-6.4.3"


def test_before_the_date_is_still_assessed():
    g = graph("2026-10-15")
    assert g.status_of("PCI-6.4.3.a", datetime(2026, 10, 1, tzinfo=timezone.utc)) == "pass"


def test_no_date_means_planned_not_in_force():
    g = graph(None)
    assert g.status_of("PCI-6.4.3.a", datetime(2027, 1, 1, tzinfo=timezone.utc)) == "pass"

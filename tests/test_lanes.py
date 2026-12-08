"""Shared responsibility: a control with lanes is only collected when every lane is."""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce import lanes  # noqa: E402
from ce.model import ControlGraph  # noqa: E402

NOW = datetime(2026, 9, 24, tzinfo=timezone.utc)


def node(obligations, evidence):
    return {"id": "PCI-1.3.2.a", "framework": "PCI", "ref": "1.3.2.a", "kind": "testing-procedure",
            "title": "t", "obligations": obligations, "evidence": evidence}


def graph_with(n):
    return ControlGraph({n["id"]: n}, [])


LANES = [{"lane": "Network", "systems": ["palo-alto-ngfw"]},
         {"lane": "Cloud", "systems": ["azure"]},
         {"lane": "Web & Mobile", "systems": ["internal-apps"]}]
PTR = lambda system, status="pass": {"collector": "c", "status": status, "collected_at": "2026-09-23T00:00:00Z",
                                     "system": system, "expires_at": "2027-01-01T00:00:00Z"}


def test_one_lane_met_is_partial_not_collected():
    g = graph_with(node(LANES, [PTR("palo-alto-ngfw")]))
    assert g.status_of("PCI-1.3.2.a", NOW) == "partial"
    assert [l["status"] for l in g.lanes_of("PCI-1.3.2.a", NOW)] == ["pass", "not-collected", "not-collected"]


def test_all_lanes_met_is_pass():
    g = graph_with(node(LANES, [PTR("palo-alto-ngfw"), PTR("azure"), PTR("internal-apps")]))
    assert g.status_of("PCI-1.3.2.a", NOW) == "pass"


def test_fail_in_one_lane_outranks_partial():
    g = graph_with(node(LANES, [PTR("palo-alto-ngfw", "fail")]))
    assert g.status_of("PCI-1.3.2.a", NOW) == "fail"


def test_no_lane_met_with_no_evidence_is_not_collected():
    g = graph_with(node(LANES, []))
    assert g.status_of("PCI-1.3.2.a", NOW) == "not-collected"


def test_manual_capture_can_name_its_lane():
    p = dict(PTR(None), lane="Cloud"); del p["system"]
    g = graph_with(node(LANES, [p]))
    assert [l["status"] for l in g.lanes_of("PCI-1.3.2.a", NOW)] == ["not-collected", "pass", "not-collected"]


def test_control_without_obligations_keeps_the_plain_rule():
    g = graph_with(node([], [PTR("github")]))
    assert g.status_of("PCI-1.3.2.a", NOW) == "pass"


def test_normalize_team_aliases():
    assert lanes.normalize_team("1.3.2.a - WebMob (Configuration Standards)") == "Web & Mobile"
    assert lanes.normalize_team("Networking - 1.2.1") == "Network"
    assert lanes.normalize_team("8.2.5.a - UCS") == "Unified Communications"
    assert lanes.normalize_team("11.4.5.a - SOC (Segmentation Controls)") == "Cybersecurity"
    assert lanes.normalize_team("1. Provide list of patches") is None


def test_seed_only_splits_with_two_or_more_teams():
    dump = {"projects": [{"name": "R1", "tasks": [
        {"name": "1.3.2 (CONFIGURATION STANDARDS)", "notes": "", "subtasks": [
            {"name": "1.3.2.a - Network (Configuration Standards)", "notes": ""},
            {"name": "1.3.2.a - Cloud (Configuration Standards)", "notes": ""}]},
        {"name": "1.2.1 (CONFIGURATION SETTINGS)", "notes": "", "subtasks": [
            {"name": "Network - 1.2.1.b (Configuration settings)", "notes": ""}]},
    ]}]}
    nodes = {
        "PCI-1.3.2.a": {"id": "PCI-1.3.2.a", "sources": [{"system": "palo-alto-ngfw", "confidence": "medium"},
                                                          {"system": "azure", "confidence": "low"}]},
        "PCI-1.2.1.b": {"id": "PCI-1.2.1.b", "sources": []},
    }
    systems = {"palo-alto-ngfw": {"owner": "Network"}, "azure": {"owner": "Cloud"}}
    out = lanes.seed(dump, nodes, systems)
    assert list(out) == ["PCI-1.3.2.a"]
    by = {l["lane"]: l for l in out["PCI-1.3.2.a"]}
    assert by["Network"]["systems"] == ["palo-alto-ngfw"]
    assert by["Cloud"]["systems"] == []          # low-confidence source is not a mapping
    assert lanes.apply(out, nodes) == 1
    assert lanes.apply(out, nodes) == 0          # never overwrites


def test_evidence_from_a_system_no_lane_claims_reads_partial():
    g = graph_with(node(LANES, [PTR("github")]))
    assert g.status_of("PCI-1.3.2.a", NOW) == "partial"

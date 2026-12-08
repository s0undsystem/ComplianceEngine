"""Coverage traversal and status rollup."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from conftest import edge, node
from ce.model import ControlGraph

NOW = datetime(2026, 8, 18, tzinfo=timezone.utc)


def build(nodes, edges):
    return ControlGraph({n["id"]: n for n in nodes}, edges)


def pointer(status, **extra):
    p = {"collector": "test", "status": status, "collected_at": "2026-01-01T00:00:00Z"}
    p.update(extra)
    return p


# -- covered_by ------------------------------------------------------------


def test_covered_by_crosses_frameworks():
    graph = build(
        [node("PCI-1", "PCI", "1"), node("ISO42001-A.1", "ISO42001", "A.1")],
        [edge("PCI-1", "ISO42001-A.1")],
    )
    result = graph.covered_by("PCI-1")
    assert [c.id for c in result] == ["ISO42001-A.1"]
    assert result[0].relation == "satisfies"
    assert result[0].depth == 1


def test_same_framework_hits_are_not_reported():
    graph = build(
        [node("PCI-1", "PCI", "1"), node("PCI-2", "PCI", "2")],
        [edge("PCI-1", "PCI-2")],
    )
    assert graph.covered_by("PCI-1") == []


def test_edges_are_directed():
    """A one-way crosswalk claim is not silently read as its converse."""
    graph = build(
        [node("PCI-1", "PCI", "1"), node("ISO42001-A.1", "ISO42001", "A.1")],
        [edge("PCI-1", "ISO42001-A.1")],
    )
    assert [c.id for c in graph.covered_by("PCI-1")] == ["ISO42001-A.1"]
    assert graph.covered_by("ISO42001-A.1") == []


def test_related_is_reported_but_never_chained_through():
    """The drift guard: 'related' is a terminal hop."""
    graph = build(
        [
            node("PCI-1", "PCI", "1"),
            node("ISO42001-A.1", "ISO42001", "A.1"),
            node("SOC2-CC1", "SOC2", "CC1"),
        ],
        [
            edge("PCI-1", "ISO42001-A.1", relation="related"),
            edge("ISO42001-A.1", "SOC2-CC1", relation="satisfies"),
        ],
    )
    reached = {c.id for c in graph.covered_by("PCI-1")}
    assert reached == {"ISO42001-A.1"}, "must not chain past a 'related' edge"


def test_chains_through_satisfying_relations():
    graph = build(
        [
            node("PCI-1", "PCI", "1"),
            node("ISO42001-A.1", "ISO42001", "A.1"),
            node("SOC2-CC1", "SOC2", "CC1"),
        ],
        [
            edge("PCI-1", "ISO42001-A.1", relation="satisfies"),
            edge("ISO42001-A.1", "SOC2-CC1", relation="satisfies"),
        ],
    )
    result = {c.id: c for c in graph.covered_by("PCI-1")}
    assert set(result) == {"ISO42001-A.1", "SOC2-CC1"}
    assert result["SOC2-CC1"].depth == 2
    assert result["SOC2-CC1"].path == ("PCI-1", "ISO42001-A.1", "SOC2-CC1")


def test_weakest_relation_wins_along_a_path():
    graph = build(
        [
            node("PCI-1", "PCI", "1"),
            node("ISO42001-A.1", "ISO42001", "A.1"),
            node("SOC2-CC1", "SOC2", "CC1"),
        ],
        [
            edge("PCI-1", "ISO42001-A.1", relation="partially-satisfies"),
            edge("ISO42001-A.1", "SOC2-CC1", relation="satisfies"),
        ],
    )
    result = {c.id: c for c in graph.covered_by("PCI-1")}
    assert result["SOC2-CC1"].relation == "partially-satisfies"


def test_cycles_terminate():
    graph = build(
        [node("PCI-1", "PCI", "1"), node("ISO42001-A.1", "ISO42001", "A.1")],
        [edge("PCI-1", "ISO42001-A.1"), edge("ISO42001-A.1", "PCI-1")],
    )
    assert [c.id for c in graph.covered_by("PCI-1")] == ["ISO42001-A.1"]


def test_unknown_id_raises():
    graph = build([node("PCI-1", "PCI", "1")], [])
    with pytest.raises(KeyError):
        graph.covered_by("PCI-NOPE")


# -- status_of -------------------------------------------------------------


def test_no_evidence_is_not_collected():
    graph = build([node("PCI-1", "PCI", "1")], [])
    assert graph.status_of("PCI-1", NOW) == "not-collected"


@pytest.mark.parametrize(
    "statuses, expected",
    [
        (["pass"], "pass"),
        (["pass", "manual"], "manual"),
        (["pass", "manual", "not-collected"], "not-collected"),
        (["pass", "error"], "error"),
        (["pass", "error", "fail"], "fail"),
        (["fail", "not-collected"], "fail"),
    ],
)
def test_status_precedence(statuses, expected):
    n = node("PCI-1", "PCI", "1", evidence=[pointer(s) for s in statuses])
    graph = build([n], [])
    assert graph.status_of("PCI-1", NOW) == expected


def test_expired_pointer_is_treated_as_not_collected():
    n = node("PCI-1", "PCI", "1",
             evidence=[pointer("pass", expires_at="2026-01-02T00:00:00Z")])
    graph = build([n], [])
    assert graph.status_of("PCI-1", NOW) == "not-collected"


def test_unexpired_pointer_still_passes():
    n = node("PCI-1", "PCI", "1",
             evidence=[pointer("pass", expires_at="2099-01-01T00:00:00Z")])
    graph = build([n], [])
    assert graph.status_of("PCI-1", NOW) == "pass"


def test_unparseable_expiry_does_not_blow_up():
    n = node("PCI-1", "PCI", "1", evidence=[pointer("pass", expires_at="whenever")])
    graph = build([n], [])
    assert graph.status_of("PCI-1", NOW) == "pass"


# -- coverage_by_framework -------------------------------------------------


def test_coverage_by_framework_counts_every_node():
    graph = build(
        [
            node("PCI-1", "PCI", "1", evidence=[pointer("pass")]),
            node("PCI-2", "PCI", "2", evidence=[pointer("fail")]),
            node("PCI-3", "PCI", "3"),
            node("ISO42001-A.1", "ISO42001", "A.1", evidence=[pointer("manual")]),
        ],
        [],
    )
    table = graph.coverage_by_framework(NOW)
    assert list(table) == ["ISO42001", "PCI"]
    assert table["PCI"]["pass"] == 1
    assert table["PCI"]["fail"] == 1
    assert table["PCI"]["not-collected"] == 1
    assert sum(table["PCI"].values()) == 3
    assert table["ISO42001"]["manual"] == 1


# -- against the committed tree --------------------------------------------


def test_seed_requirement_reaches_the_iso_node():
    graph, errors = ControlGraph.load()
    assert errors == []
    reached = [c.id for c in graph.covered_by("PCI-1.2.4")]
    assert "ISO42001-A.6.2.6" in reached


def test_seed_children_are_wired_to_the_parent():
    graph, _ = ControlGraph.load()
    assert graph.children("PCI-1.2.4") == ["PCI-1.2.4.a", "PCI-1.2.4.b"]
    assert graph.node("PCI-1.2.4")["parent"] == "PCI-1.2"

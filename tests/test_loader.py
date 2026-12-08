"""Loading and validating the YAML tree."""

from __future__ import annotations

import pytest

from conftest import edge, node
from ce import loader


# -- the committed seed tree ----------------------------------------------


def test_real_graph_loads_clean():
    nodes, edges, errors = loader.load_graph()
    assert errors == []
    assert "PCI-1.2.4" in nodes
    assert "ISO42001-A.6.2.6" in nodes
    assert len(edges) == 1


def test_requirement_carries_its_testing_procedures():
    """1.2.4 has exactly the two procedures the QSA workbook defines.

    The hand-written seed used to claim a third, 1.2.4.c. The workbook has no
    such procedure - it was placeholder data, and the import dropped it.
    """
    nodes, _, _ = loader.load_graph()
    children = [
        n for n in nodes.values()
        if n.get("parent") == "PCI-1.2.4" and n["kind"] == "testing-procedure"
    ]
    assert {n["ref"] for n in children} == {"1.2.4.a", "1.2.4.b"}


def test_generated_tree_covers_all_twelve_requirements():
    nodes, _, _ = loader.load_graph()
    tops = {
        n["ref"] for n in nodes.values()
        if n["kind"] == "requirement" and n["framework"] == "PCI"
    }
    assert tops == {str(i) for i in range(1, 13)}


def test_source_systems_are_loaded_from_their_own_directory():
    systems, errors = loader.load_systems()
    assert errors == []
    assert "palo-alto-ngfw" in systems
    assert systems["palo-alto-ngfw"]["kind"] == "network"


def test_unknown_source_system_is_reported(graph_factory):
    graph_dir = graph_factory({
        "pci-dss/1.yaml": [
            node("PCI-1", "PCI", "1", sources=[{"system": "ghost", "basis": "confirmed"}])
        ],
    })
    _, _, errors = loader.load_graph(graph_dir)
    assert any("source system 'ghost' is not defined" in e for e in errors)


def test_known_source_system_resolves(graph_factory):
    graph_dir = graph_factory({
        "pci-dss/1.yaml": [
            node("PCI-1", "PCI", "1", sources=[{"system": "azure", "basis": "confirmed"}])
        ],
        "systems/s.yaml": {"systems": [
            {"id": "azure", "name": "Microsoft Azure", "kind": "cloud"}
        ]},
    })
    _, _, errors = loader.load_graph(graph_dir)
    assert errors == []


# -- file classification ---------------------------------------------------


def test_mappings_dir_holds_edges_everything_else_holds_nodes(graph_factory):
    graph_dir = graph_factory({
        "pci-dss/1.yaml": [node("PCI-1", "PCI", "1")],
        "iso-42001/a.yaml": [node("ISO42001-A.1", "ISO42001", "A.1")],
        "mappings/x.yaml": [edge("PCI-1", "ISO42001-A.1")],
    })
    nodes, edges, errors = loader.load_graph(graph_dir)
    assert errors == []
    assert set(nodes) == {"PCI-1", "ISO42001-A.1"}
    assert len(edges) == 1


@pytest.mark.parametrize(
    "document",
    [
        "controls:\n  - {id: PCI-1, framework: PCI, ref: '1', kind: requirement, title: t}\n",
        "- {id: PCI-1, framework: PCI, ref: '1', kind: requirement, title: t}\n",
        "{id: PCI-1, framework: PCI, ref: '1', kind: requirement, title: t}\n",
    ],
    ids=["wrapped", "bare-list", "single-record"],
)
def test_node_file_shapes(graph_factory, document):
    graph_dir = graph_factory({"pci-dss/1.yaml": document})
    nodes, _, errors = loader.load_graph(graph_dir)
    assert errors == []
    assert set(nodes) == {"PCI-1"}


# -- integrity checks ------------------------------------------------------


def test_duplicate_ids_are_reported(graph_factory):
    graph_dir = graph_factory({
        "pci-dss/a.yaml": [node("PCI-1", "PCI", "1")],
        "pci-dss/b.yaml": [node("PCI-1", "PCI", "1")],
    })
    _, _, errors = loader.load_graph(graph_dir)
    assert any("duplicate id 'PCI-1'" in e for e in errors)


def test_dangling_edge_endpoint_is_reported(graph_factory):
    graph_dir = graph_factory({
        "pci-dss/a.yaml": [node("PCI-1", "PCI", "1")],
        "mappings/x.yaml": [edge("PCI-1", "ISO42001-NOPE")],
    })
    _, _, errors = loader.load_graph(graph_dir)
    assert any("ISO42001-NOPE" in e and "not a known node" in e for e in errors)


def test_dangling_parent_is_reported(graph_factory):
    graph_dir = graph_factory({
        "pci-dss/a.yaml": [
            node("PCI-1.a", "PCI", "1.a", kind="testing-procedure", parent="PCI-9")
        ],
    })
    _, _, errors = loader.load_graph(graph_dir)
    assert any("parent 'PCI-9'" in e for e in errors)


def test_unparseable_yaml_is_reported_not_raised(graph_factory):
    graph_dir = graph_factory({"pci-dss/broken.yaml": "id: [unclosed\n"})
    _, _, errors = loader.load_graph(graph_dir)
    assert any("unparseable YAML" in e for e in errors)


def test_empty_file_is_reported(graph_factory):
    graph_dir = graph_factory({"pci-dss/empty.yaml": "\n"})
    _, _, errors = loader.load_graph(graph_dir)
    assert any("file is empty" in e for e in errors)


# -- schema enforcement, whichever backend is installed --------------------


@pytest.mark.parametrize(
    "record, expected",
    [
        ({"framework": "PCI", "ref": "1", "kind": "requirement", "title": "t"},
         "'id' is a required property"),
        ({"id": "PCI-1", "framework": "MADEUP", "ref": "1", "kind": "requirement",
          "title": "t"}, "MADEUP"),
        ({"id": "pci-1", "framework": "PCI", "ref": "1", "kind": "requirement",
          "title": "t"}, "pci-1"),
        ({"id": "PCI-1", "framework": "PCI", "ref": "1", "kind": "requirement",
          "title": "t", "surprise": 1}, "surprise"),
    ],
    ids=["missing-key", "bad-enum", "bad-id-pattern", "unknown-key"],
)
def test_bad_nodes_are_rejected(graph_factory, record, expected):
    graph_dir = graph_factory({"pci-dss/a.yaml": [record]})
    _, _, errors = loader.load_graph(graph_dir)
    assert errors, "expected a validation error"
    assert any(expected in e for e in errors)


def test_bad_evidence_pointer_is_rejected(graph_factory):
    bad = node("PCI-1", "PCI", "1", evidence=[{"collector": "x", "status": "great"}])
    graph_dir = graph_factory({"pci-dss/a.yaml": [bad]})
    _, _, errors = loader.load_graph(graph_dir)
    assert any("collected_at" in e for e in errors)
    assert any("great" in e for e in errors)


# -- the fallback checker, exercised directly regardless of backend --------


def test_fallback_checker_walks_nested_evidence():
    schemas = loader.load_schemas()
    good = node("PCI-1", "PCI", "1", evidence=[
        {"collector": "manual", "status": "pass", "collected_at": "2026-01-01T00:00:00Z"}
    ])
    assert loader._fallback_validate(good, schemas["control"], schemas["control"], []) == []

    bad = node("PCI-1", "PCI", "1", evidence=[{"collector": "manual", "status": "nope"}])
    problems = loader._fallback_validate(bad, schemas["control"], schemas["control"], [])
    assert any("evidence[0]" in p for p in problems)


def test_fallback_checker_reports_wrong_types():
    schemas = loader.load_schemas()
    problems = loader._fallback_validate(
        node("PCI-1", "PCI", "1", evidence={"not": "a list"}),
        schemas["control"], schemas["control"], [],
    )
    assert any("is not of type 'array'" in p for p in problems)


def test_validation_backend_is_reported():
    assert loader.validation_backend() in ("jsonschema", "fallback")

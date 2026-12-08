"""The three data contracts."""

from __future__ import annotations

import json

from ce import loader


def test_every_schema_loads(repo_root):
    schemas = loader.load_schemas()
    assert set(schemas) == set(loader.SCHEMA_NAMES)
    assert "collector" in schemas


def test_evidence_definition_does_not_drift(repo_root):
    """control.schema.json inlines the evidence pointer to avoid cross-file $ref.

    That inline copy must stay byte-identical to the standalone contract.
    """
    schemas = loader.load_schemas()
    standalone = {
        k: v for k, v in schemas["evidence"].items() if k not in ("$schema", "$id")
    }
    inlined = schemas["control"]["$defs"]["evidencePointer"]
    assert inlined == standalone


def test_contracts_match_the_brief():
    schemas = loader.load_schemas()
    control = schemas["control"]["properties"]
    assert control["framework"]["enum"] == [
        "PCI", "ISO42001", "ISO27001", "SOC2", "NIST-AI-RMF",
    ]
    assert control["kind"]["enum"] == [
        "requirement", "sub-requirement", "testing-procedure",
    ]
    assert control["id"]["pattern"] == "^[A-Z0-9]+-[A-Za-z0-9._-]+$"
    assert set(schemas["control"]["required"]) == {
        "id", "framework", "ref", "title", "kind",
    }
    assert schemas["mapping"]["properties"]["relation"]["enum"] == [
        "satisfies", "partially-satisfies", "related",
    ]
    assert set(schemas["mapping"]["required"]) == {"from", "to", "relation", "source"}
    assert schemas["evidence"]["properties"]["status"]["enum"] == [
        "pass", "fail", "error", "manual", "not-collected",
    ]
    assert set(schemas["evidence"]["required"]) == {
        "collector", "status", "collected_at",
    }


def test_schema_files_are_valid_json(repo_root):
    for name in loader.SCHEMA_NAMES:
        path = repo_root / "schemas" / "{}.schema.json".format(name)
        json.loads(path.read_text())

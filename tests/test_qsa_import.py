"""Turning the QSA workbook CSV into the control tree.

The workbook itself is git-ignored (licensed text), so these tests build small
CSVs that reproduce the shapes the real 2025 workbook actually contains.
"""

from __future__ import annotations

import csv
from pathlib import Path

import pytest

from ce import classify, loader, paraphrase, qsa_import

COLUMNS = ["Id", "#", "Task", "Description", "Type", "Due Date", "Assessment Status"]


def workbook(tmp_path: Path, rows) -> Path:
    """Write a CSV shaped like the QSA export. ``rows`` are (id, task, description)."""
    path = tmp_path / "workbook.csv"
    with open(path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(COLUMNS)
        for i, (qsa_id, task, description) in enumerate(rows):
            writer.writerow([qsa_id, str(100 + i), task, description, "DOCUMENT", "", "In Progress"])
    return path


def procedures(ref, letter, verb="Examine"):
    return "Defined Approach Testing Procedures\n\n{}.{} {} the thing.\n\n" \
           "Assessor Guidance\n\nProvide it.".format(ref, letter, verb)


# -- recovering the procedure ref -------------------------------------------


def test_lettered_procedure_ref_comes_from_the_description(tmp_path):
    """The Task ref alone is ambiguous; the Description disambiguates it.

    Both rows say "1.2.1" in Task. Only the Description tells them apart.
    """
    path = workbook(tmp_path, [
        ("1", "1.2.1 (CONFIGURATION STANDARDS) Standards are defined.", procedures("1.2.1", "a")),
        ("2", "1.2.1 (CONFIGURATION SETTINGS) Standards are defined.", procedures("1.2.1", "b")),
    ])
    rows, skipped, duplicates = qsa_import.parse_csv(path)
    assert (skipped, duplicates) == ([], [])
    assert [r.procedure_ref for r in rows] == ["1.2.1.a", "1.2.1.b"]
    assert [r.requirement_ref for r in rows] == ["1.2.1", "1.2.1"]


def test_a_letter_already_on_the_task_ref_wins(tmp_path):
    """A few rows are filed under the procedure rather than the requirement."""
    path = workbook(tmp_path, [
        ("1", "2.2.1.c (CONFIGURATION SETTINGS) Examine settings.", "CONFIGURATION SETTINGS\n\nProvide."),
    ])
    rows, _, _ = qsa_import.parse_csv(path)
    assert rows[0].procedure_ref == "2.2.1.c"
    assert rows[0].requirement_ref == "2.2.1"


def test_unlettered_procedure_keeps_the_requirement_ref(tmp_path):
    """PCI DSS numbers a sole procedure identically to its requirement.

    No ``.a`` is invented - the requirement node carries the classification.
    """
    path = workbook(tmp_path, [
        ("1", "10.2.1.2 (AUDIT LOG CONFIGURATIONS) Logs capture actions.",
         "Defined Approach Testing Procedures\n\n10.2.1.2 Examine audit log configurations.\n\n"
         "Assessor Guidance\n\nProvide them."),
    ])
    rows, _, _ = qsa_import.parse_csv(path)
    assert rows[0].procedure_ref == "10.2.1.2"

    nodes = qsa_import.build_nodes(rows)
    node = {n["id"]: n for n in nodes}["PCI-10.2.1.2"]
    assert node["kind"] == "sub-requirement"
    assert node["method"] == "technical-config"


def test_evidence_label_is_found_even_mid_sentence(tmp_path):
    """Two real rows read "3.5.1 PAN (DATA REPOSITORIES) is rendered ...".

    The parenthetical is not always adjacent to the ref.
    """
    path = workbook(tmp_path, [
        ("1", "3.5.1 PAN (DATA REPOSITORIES) is rendered unreadable.", procedures("3.5.1", "b")),
    ])
    rows, _, _ = qsa_import.parse_csv(path)
    assert rows[0].evidence_label == "DATA REPOSITORIES"


def test_rows_without_a_ref_are_skipped_not_dropped_silently(tmp_path):
    path = workbook(tmp_path, [
        ("1", "Final ROC/SAQ and AOC", "Deliverables from the QSA."),
        ("2", "1.1.1 (DOCUMENTATION) Policies exist.", procedures("1.1.1", "a")),
    ])
    rows, skipped, _ = qsa_import.parse_csv(path)
    assert len(rows) == 1
    assert skipped[0][0] == "1"
    assert "no requirement ref" in skipped[0][2]


def test_identical_artifact_rows_collapse(tmp_path):
    """Two workbook rows asking for the same artifact are one node, once."""
    same = procedures("8.2.5", "a")
    path = workbook(tmp_path, [
        ("1", "8.2.5 (INFORMATION SOURCES) Access is revoked.", same),
        ("2", "8.2.5 (INFORMATION SOURCES) Access is revoked.", same),
    ])
    rows, _, duplicates = qsa_import.parse_csv(path)
    assert len(rows) == 1
    assert [d.qsa_id for d in duplicates] == ["2"]


# -- tree shape -------------------------------------------------------------


def test_ancestors_are_synthesised_so_parents_always_resolve(tmp_path):
    """The workbook never mentions 1.2; without it the parent chain dangles."""
    path = workbook(tmp_path, [
        ("1", "1.2.1 (CONFIGURATION SETTINGS) Standards.", procedures("1.2.1", "b")),
    ])
    rows, _, _ = qsa_import.parse_csv(path)
    nodes = {n["id"]: n for n in qsa_import.build_nodes(rows)}

    assert set(nodes) == {"PCI-1", "PCI-1.2", "PCI-1.2.1", "PCI-1.2.1.b"}
    assert nodes["PCI-1.2.1.b"]["parent"] == "PCI-1.2.1"
    assert nodes["PCI-1.2.1"]["parent"] == "PCI-1.2"
    assert nodes["PCI-1.2"]["parent"] == "PCI-1"
    assert "parent" not in nodes["PCI-1"]
    assert nodes["PCI-1"]["kind"] == "requirement"
    assert nodes["PCI-1.2"]["kind"] == "sub-requirement"
    assert nodes["PCI-1.2.1.b"]["kind"] == "testing-procedure"


def test_one_procedure_gathers_every_artifact_it_demands(tmp_path):
    """11.5.1.a wants two artifacts; that is one node, not two."""
    proc = procedures("11.5.1", "a")
    path = workbook(tmp_path, [
        ("1", "11.5.1 (SYSTEM CONFIGURATIONS) IDS/IPS is used.", proc),
        ("2", "11.5.1 (NETWORK DIAGRAMS) IDS/IPS is used.", proc),
    ])
    rows, _, _ = qsa_import.parse_csv(path)
    nodes = {n["id"]: n for n in qsa_import.build_nodes(rows)}
    node = nodes["PCI-11.5.1.a"]
    assert node["evidence_types"] == ["system-configurations", "network-diagrams"]
    assert node["external_ref"]["qsa_ids"] == ["1", "2"]


def test_refs_sort_numerically_not_lexically():
    refs = ["1.10", "1.9", "1.2.1.b", "1.2.1.a", "10.1", "2.1"]
    assert sorted(refs, key=qsa_import.ref_sort_key) == [
        "1.2.1.a", "1.2.1.b", "1.9", "1.10", "2.1", "10.1",
    ]


def test_ref_stays_a_string_so_1_10_is_not_a_float(tmp_path):
    path = workbook(tmp_path, [
        ("1", "1.10.1 (DOCUMENTATION) Something.", procedures("1.10.1", "a")),
    ])
    rows, _, _ = qsa_import.parse_csv(path)
    nodes = qsa_import.build_nodes(rows)
    out = qsa_import.write_nodes(nodes, "w.csv", tmp_path / "out")
    text = out[0].read_text()
    assert 'ref: "1.10"' in text or "ref: '1.10'" in text


# -- human-owned fields survive --------------------------------------------


def test_reimport_preserves_human_owned_fields(tmp_path):
    path = workbook(tmp_path, [
        ("1", "1.2.1 (CONFIGURATION SETTINGS) Standards.", procedures("1.2.1", "b")),
    ])
    rows, _, _ = qsa_import.parse_csv(path)
    existing = {
        "PCI-1.2.1.b": {
            "id": "PCI-1.2.1.b",
            "owner": "Network",
            "evidence": [{"collector": "manual", "status": "manual",
                          "collected_at": "2026-01-01T00:00:00Z"}],
            "sources": [{"system": "palo-alto-ngfw", "basis": "confirmed"}],
            "attestation": {"verdict": "accepted"},
            "title": "a human wrote this",
        }
    }
    node = {n["id"]: n for n in qsa_import.build_nodes(rows, existing)}["PCI-1.2.1.b"]
    assert node["owner"] == "Network"
    assert node["sources"][0]["system"] == "palo-alto-ngfw"
    assert node["attestation"]["verdict"] == "accepted"
    assert node["evidence"][0]["collector"] == "manual"
    # Derived fields are rebuilt, so a stale hand-edited title does not persist.
    assert node["title"] != "a human wrote this"


def test_generated_nodes_validate_against_the_control_schema(tmp_path):
    path = workbook(tmp_path, [
        ("1", "1.2.1 (CONFIGURATION SETTINGS) Standards.", procedures("1.2.1", "b")),
        ("2", "9.2.4 (OBSERVATION OF PROCESSES) Consoles lock.", procedures("9.2.4", "a", "Observe")),
        ("3", "11.3.2 (ASV SCAN REPORTS) Scans run.", procedures("11.3.2", "a")),
    ])
    rows, _, _ = qsa_import.parse_csv(path)
    schema = loader.load_schemas()["control"]
    for node in qsa_import.build_nodes(rows):
        assert loader.validate_record(node, schema) == [], node


def test_sources_are_never_invented(tmp_path):
    """The workbook names no products, so no source pointer may be asserted."""
    path = workbook(tmp_path, [
        ("1", "11.5.1 (SYSTEM CONFIGURATIONS) IDS/IPS at the CDE perimeter.",
         procedures("11.5.1", "a")),
    ])
    rows, _, _ = qsa_import.parse_csv(path)
    nodes = qsa_import.build_nodes(rows)
    assert all("sources" not in n for n in nodes)
    # ... but the technology category IS recorded, as the bridge to a source.
    assert "ids-ips" in {n["id"]: n for n in nodes}["PCI-11.5.1.a"]["technology"]


def test_missing_workbook_raises_rather_than_writing(tmp_path):
    with pytest.raises(FileNotFoundError):
        qsa_import.import_dump(str(tmp_path / "absent.csv"), confirm=True)


def test_a_csv_with_no_usable_rows_raises(tmp_path):
    path = workbook(tmp_path, [("1", "QSA Data Exchange", "Not a requirement.")])
    with pytest.raises(ValueError):
        qsa_import.import_dump(str(path), confirm=True)


# -- the verbatim sidecar ---------------------------------------------------


def test_licensed_text_goes_to_the_sidecar_and_not_the_graph(tmp_path):
    licensed = "VERBATIM STANDARD WORDING THAT MUST NOT BE COMMITTED"
    path = workbook(tmp_path, [
        ("1", "1.2.1 (CONFIGURATION SETTINGS) " + licensed, procedures("1.2.1", "b")),
    ])
    rows, _, _ = qsa_import.parse_csv(path)

    nodes = qsa_import.build_nodes(rows)
    written = qsa_import.write_nodes(nodes, "w.csv", tmp_path / "graph")
    assert licensed not in written[0].read_text()

    sidecar = qsa_import.write_verbatim(rows, tmp_path)
    assert licensed in sidecar.read_text()
    assert sidecar.parent.name == qsa_import.VERBATIM_DIR


def test_report_names_every_dropped_column(tmp_path):
    path = workbook(tmp_path, [
        ("1", "1.2.1 (CONFIGURATION SETTINGS) Standards.", procedures("1.2.1", "b")),
    ])
    rows, skipped, duplicates = qsa_import.parse_csv(path)
    nodes = qsa_import.build_nodes(rows)
    report = qsa_import.build_report(rows, nodes, skipped, duplicates, [], [], path)
    for column in ("`Type`", "`Assessment Status`", "`Due Date`", "`#`"):
        assert column in report
    assert "sources` is EMPTY" in report


@pytest.mark.parametrize(
    "task,expected",
    [
        # Labels nest, so bracket matching has to be balanced. Stopping at the
        # first ")" yields "OBSERVATION(S" and the title "Observe the observation."
        ("9.2.1.1 (OBSERVATION(S) OF LOCATIONS WHERE ACCESS OCCURS) Access is monitored.",
         "OBSERVATION(S) OF LOCATIONS WHERE ACCESS OCCURS"),
        ("11.2.1 (METHODOLOGY(IS) IN USE AND RESULTING DOCUMENTATION) APs are managed.",
         "METHODOLOGY(IS) IN USE AND RESULTING DOCUMENTATION"),
        # This row never closes its outer bracket at all.
        ("10.4.2.1 (RESULTS OF PERIODIC LOG REVIEWS OF ALL OTHER SYSTEM COMPONENTS "
         "(NOT DEFINED IN REQUIREMENT 10.4.1) The frequency is defined.",
         "RESULTS OF PERIODIC LOG REVIEWS OF ALL OTHER SYSTEM COMPONENTS"),
        ("1.2.1 (CONFIGURATION SETTINGS) Standards.", "CONFIGURATION SETTINGS"),
        ("3.5.1 PAN (DATA REPOSITORIES) is rendered.", "DATA REPOSITORIES"),
        ("no brackets here at all", ""),
    ],
)
def test_evidence_label_extraction_handles_nested_brackets(task, expected):
    assert qsa_import.extract_label(task) == expected


def test_a_broken_label_does_not_reach_the_title(tmp_path):
    task = ("10.4.2.1 (RESULTS OF PERIODIC LOG REVIEWS OF ALL OTHER SYSTEM COMPONENTS "
            "(NOT DEFINED IN REQUIREMENT 10.4.1) The frequency is defined.")
    path = workbook(tmp_path, [("1", task, procedures("10.4.2.1", "b"))])
    rows, _, _ = qsa_import.parse_csv(path)
    node = {n["id"]: n for n in qsa_import.build_nodes(rows)}["PCI-10.4.2.1.b"]
    assert "(" not in node["title"]
    assert node["title"].count(")") == 0

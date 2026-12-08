"""Mining an Asana dump for source systems.

Dumps are git-ignored third-party content, so these tests build small ones that
reproduce the shapes the real boards contain.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ce import loader, source_infer as si

SYSTEMS = {
    "palo-alto-ngfw": {
        "id": "palo-alto-ngfw", "name": "Palo Alto", "kind": "network",
        "match": ["palo alto", "security_rulebase", "-pa-"],
    },
    "azure": {
        "id": "azure", "name": "Azure", "kind": "cloud",
        "match": ["azure", "nsg"],
    },
    "asgard": {
        "id": "asgard", "name": "Asgard", "kind": "third-party",
        "role": "destination", "match": ["asgard"],
    },
}


def task(gid, name, **kw):
    base = {
        "gid": gid, "name": name, "notes": "", "num_subtasks": 0,
        "permalink_url": "https://app.asana.com/0/0/{}".format(gid),
        "stories": [], "attachments": [], "subtasks": [], "custom_fields": [],
    }
    base.update(kw)
    return base


def dump_of(*tasks, name="2025 PCI Task List - Requirement 1"):
    return {"pulled_at": "2026-08-19T00:00:00Z",
            "projects": [{"gid": "p1", "name": name, "tasks": list(tasks)}]}


def comment(text, who="Someone"):
    return {"text": text, "created_by": {"name": who},
            "resource_subtype": "comment_added"}


# -- resolving a task to a node --------------------------------------------


def test_a_subtask_naming_its_own_ref_binds_to_that_node():
    """"1.2.2.b - Network (Change Control Records)" is precise about its node."""
    assert si.task_procedure_ref(task("1", "1.2.2.b - Network (Change Control Records)")) == (
        "1.2.2.b"
    )


def test_a_subtask_without_a_letter_uses_its_numeric_ref():
    assert si.task_procedure_ref(task("1", "Cloud - 1.2.1")) == "1.2.1"


def test_a_subtask_naming_no_ref_inherits_its_parent():
    assert si.task_procedure_ref(task("1", "Update the document"), parent_ref="1.2.6.a") == (
        "1.2.6.a"
    )
    assert si.task_procedure_ref(task("1", "Update the document")) is None


def test_teams_are_read_out_of_subtask_names():
    assert si.team_from_name("Network - 1.2.1 (Configuration settings)") == "Network"
    assert si.team_from_name("1.5.1.a - Service Excellence Operations (Standards)") == (
        "Service Excellence Operations"
    )
    assert si.team_from_name("no team here") is None


def test_custom_fields_are_read_by_name_not_gid():
    """Each board carries its own duplicate copies, so gids differ per board."""
    t = task("1", "x", custom_fields=[
        {"gid": "9", "name": "Teams Responsible", "display_value": "Network, Cloud"},
        # Real drift: Requirement 1 says "To", Requirement 3 says "to".
        {"gid": "8", "name": "Uploaded to Asgard", "display_value": "yes"},
    ])
    assert si.custom_field(t, "Teams Responsible") == "Network, Cloud"
    assert si.custom_field(t, "Uploaded To Asgard") == "yes"
    assert si.custom_field(t, "Nope") is None


# -- matching ---------------------------------------------------------------


def test_a_destination_system_is_never_proposed_as_a_source():
    """Evidence goes INTO Asgard. Naming it a source inverts the claim."""
    matchers = si.build_matchers(SYSTEMS)
    assert "asgard" not in [sid for sid, _ in matchers]
    assert si.systems_in("uploaded to Asgard for review", matchers) == []


def test_product_terminology_in_a_filename_identifies_the_product():
    matchers = si.build_matchers(SYSTEMS)
    assert si.systems_in("SITEA-CDE-Full-export_policies_security_rulebase_12112025.csv",
                         matchers) == ["palo-alto-ngfw"]
    assert si.systems_in("CDE-PA-AntiSpoofing.docx", matchers) == ["palo-alto-ngfw"]


def test_screenshots_carry_no_signal():
    for name in ("image.png", "Screenshot 2026-01-09 at 9.20.04 AM.png", "image_2.PNG"):
        assert si.is_noise_attachment(name), name
    for name in ("NSC_Config_Standard.docx", "CDE-PA-AntiSpoofing.docx"):
        assert not si.is_noise_attachment(name), name


# -- the inference pass ----------------------------------------------------


@pytest.fixture
def graph(graph_factory):
    from conftest import node

    return graph_factory({
        "pci-dss/1.yaml": [
            node("PCI-1", "PCI", "1"),
            node("PCI-1.2", "PCI", "1.2", kind="sub-requirement", parent="PCI-1"),
            node("PCI-1.2.1", "PCI", "1.2.1", kind="sub-requirement", parent="PCI-1.2"),
            node("PCI-1.2.1.b", "PCI", "1.2.1.b", kind="testing-procedure",
                 parent="PCI-1.2.1", method="technical-config", technology=["nsc"]),
        ],
        "systems/s.yaml": {"systems": list(SYSTEMS.values())},
    })


def load(graph_dir):
    nodes, _, errors = loader.load_graph(graph_dir)
    systems, _ = loader.load_systems(graph_dir)
    assert errors == []
    return nodes, systems


def test_an_attachment_filename_proposes_a_source(graph):
    nodes, systems = load(graph)
    dump = dump_of(task("t1", "1.2.1 (CONFIGURATION SETTINGS) Standards.", attachments=[
        {"name": "SITEA-CDE-export_policies_security_rulebase.csv",
         "permanent_url": "https://app.asana.com/att/1"},
        {"name": "image.png", "permanent_url": "https://app.asana.com/att/2"},
    ]))
    proposals, _, unresolved, _ = si.infer(dump, nodes, systems)
    assert unresolved == []
    pointers = [p.as_pointer() for p in proposals["PCI-1.2.1"]]
    assert len(pointers) == 1
    assert pointers[0]["system"] == "palo-alto-ngfw"
    assert pointers[0]["basis"] == "comment-mined"
    assert pointers[0]["confidence"] == "medium"
    assert pointers[0]["seen_at"] == "https://app.asana.com/att/1"


def test_a_comment_proposes_a_lower_confidence_source(graph):
    nodes, systems = load(graph)
    dump = dump_of(task("t1", "1.2.1 (CONFIGURATION SETTINGS) Standards.", stories=[
        comment("I think you have to attach an export of the Palo Alto policies", "Mark"),
        # System stories are filtered out at pull time; a non-comment here must
        # still be ignored if one ever slips through.
        {"text": "azure", "resource_subtype": "marked_complete"},
    ]))
    proposals, _, _, _ = si.infer(dump, nodes, systems)
    pointer = proposals["PCI-1.2.1"][0].as_pointer()
    assert pointer["system"] == "palo-alto-ngfw"
    assert pointer["confidence"] == "low"
    assert "Mark" in pointer["detail"]


def test_the_strongest_signal_wins_per_system(graph):
    """A filename and a comment naming the same product is one pointer."""
    nodes, systems = load(graph)
    dump = dump_of(task(
        "t1", "1.2.1 (CONFIGURATION SETTINGS) Standards.",
        stories=[comment("see the Palo Alto export")],
        attachments=[{"name": "security_rulebase.csv", "permanent_url": "u"}],
    ))
    proposals, _, _, _ = si.infer(dump, nodes, systems)
    items = proposals["PCI-1.2.1"]
    assert len(items) == 1
    assert items[0].signal == "attachment"


def test_a_subtask_binds_its_source_to_its_own_node(graph):
    """The subtask names 1.2.1.b, so the pointer must not land on 1.2.1."""
    nodes, systems = load(graph)
    parent = task("t1", "1.2.1 (CONFIGURATION SETTINGS) Standards.", num_subtasks=1)
    parent["subtasks"] = [task(
        "t2", "1.2.1.b - Network (Configuration Settings)",
        notes="Provide the Azure NSG export.", parent={"gid": "t1"},
    )]
    dump = dump_of(parent)
    proposals, teams, _, _ = si.infer(dump, nodes, systems)
    assert "PCI-1.2.1.b" in proposals
    assert proposals["PCI-1.2.1.b"][0].system == "azure"
    assert teams["PCI-1.2.1.b"] == {"Network"}


def test_tasks_that_cannot_be_placed_are_reported_not_dropped(graph):
    nodes, systems = load(graph)
    dump = dump_of(
        task("t1", "9.9.9 (SOMETHING) Not in this graph."),
        task("t2", "a task with no ref at all"),
    )
    proposals, _, unresolved, _ = si.infer(dump, nodes, systems)
    assert proposals == {}
    reasons = {u["reason"] for u in unresolved}
    assert reasons == {"ref not in graph", "no ref parsed"}


# -- merging ---------------------------------------------------------------


def test_merge_adds_pointers_and_validates(graph):
    nodes, systems = load(graph)
    dump = dump_of(task("t1", "1.2.1 (CONFIGURATION SETTINGS) Standards.", attachments=[
        {"name": "security_rulebase.csv", "permanent_url": "u"}]))
    proposals, _, _, _ = si.infer(dump, nodes, systems)
    touched, added, upgraded = si.merge_into_nodes(nodes, proposals)
    assert (touched, added, upgraded) == (1, 1, 0)

    schema = loader.load_schemas()["control"]
    assert loader.validate_record(nodes["PCI-1.2.1"], schema) == []


def test_merge_never_overwrites_a_confirmed_pointer(graph):
    """A human's judgement outranks an inference."""
    nodes, systems = load(graph)
    nodes["PCI-1.2.1"]["sources"] = [
        {"system": "palo-alto-ngfw", "basis": "confirmed", "detail": "checked by hand"}
    ]
    dump = dump_of(task("t1", "1.2.1 (CONFIGURATION SETTINGS) Standards.", attachments=[
        {"name": "security_rulebase.csv", "permanent_url": "u"}]))
    proposals, _, _, _ = si.infer(dump, nodes, systems)
    touched, added, upgraded = si.merge_into_nodes(nodes, proposals)
    assert (touched, added, upgraded) == (0, 0, 0)
    assert nodes["PCI-1.2.1"]["sources"] == [
        {"system": "palo-alto-ngfw", "basis": "confirmed", "detail": "checked by hand"}
    ]


def test_merge_upgrades_a_weaker_mined_pointer(graph):
    """Sharpening the miner has to reach nodes an earlier pass already wrote.

    Otherwise the first run's guess - made with a thinner vocabulary - outlives
    every improvement after it.
    """
    nodes, systems = load(graph)
    nodes["PCI-1.2.1"]["sources"] = [
        {"system": "palo-alto-ngfw", "basis": "comment-mined",
         "confidence": "low", "detail": "named in a comment"}
    ]
    dump = dump_of(task("t1", "1.2.1 (CONFIGURATION SETTINGS) Standards.", attachments=[
        {"name": "security_rulebase.csv", "permanent_url": "u"}]))
    proposals, _, _, _ = si.infer(dump, nodes, systems)
    touched, added, upgraded = si.merge_into_nodes(nodes, proposals)

    assert (touched, added, upgraded) == (1, 0, 1)
    pointers = nodes["PCI-1.2.1"]["sources"]
    assert len(pointers) == 1, "an upgrade replaces, it does not duplicate"
    assert pointers[0]["confidence"] == "medium"


def test_merge_keeps_the_stronger_pointer_it_already_has(graph):
    """The reverse direction: a weaker proposal must not undo a better one."""
    nodes, systems = load(graph)
    nodes["PCI-1.2.1"]["sources"] = [
        {"system": "palo-alto-ngfw", "basis": "comment-mined",
         "confidence": "high", "detail": "already strong"}
    ]
    dump = dump_of(task("t1", "1.2.1 (CONFIGURATION SETTINGS) Standards.", attachments=[
        {"name": "security_rulebase.csv", "permanent_url": "u"}]))
    proposals, _, _, _ = si.infer(dump, nodes, systems)
    touched, added, upgraded = si.merge_into_nodes(nodes, proposals)

    assert (touched, added, upgraded) == (0, 0, 0)
    assert nodes["PCI-1.2.1"]["sources"][0]["detail"] == "already strong"


def test_merge_is_idempotent(graph):
    nodes, systems = load(graph)
    dump = dump_of(task("t1", "1.2.1 (CONFIGURATION SETTINGS) Standards.", attachments=[
        {"name": "security_rulebase.csv", "permanent_url": "u"}]))
    proposals, _, _, _ = si.infer(dump, nodes, systems)
    si.merge_into_nodes(nodes, proposals)
    before = json.dumps(nodes["PCI-1.2.1"], sort_keys=True)
    si.merge_into_nodes(nodes, proposals)
    assert json.dumps(nodes["PCI-1.2.1"], sort_keys=True) == before


def test_a_bad_dump_raises_rather_than_guessing(tmp_path):
    path = tmp_path / "x.json"
    path.write_text('{"nope": 1}')
    with pytest.raises(ValueError):
        si.load_dump(path)
    with pytest.raises(FileNotFoundError):
        si.load_dump(tmp_path / "absent.json")


def test_report_states_what_is_not_inferred(graph, tmp_path):
    nodes, systems = load(graph)
    dump = dump_of(task("t1", "1.2.1 (CONFIGURATION SETTINGS) Standards.", attachments=[
        {"name": "security_rulebase.csv", "permanent_url": "u"}]))
    proposals, teams, unresolved, _ = si.infer(dump, nodes, systems)
    report = si.build_report(
        dump, proposals, teams, unresolved, systems, nodes, tmp_path / "d.json"
    )
    assert "evidence status" in report
    assert "QSA acceptance" in report
    assert "never blobs" in report
    assert "role: destination" in report


def test_a_meaningful_name_is_not_discarded_as_noise():
    """"image_palo_alto_rulebase.png" starts with "image" but names a product."""
    assert not si.is_noise_attachment("image_palo_alto_rulebase.png")
    assert not si.is_noise_attachment("Screenshot of PAN-OS policy.png")
    assert si.is_noise_attachment("Screenshot 2025-12-16 at 12.14.13 PM.png")
    assert si.is_noise_attachment("image (2).png")


def test_a_letter_asana_invented_widens_to_the_parent(graph):
    """Asana says 7.3.1.a where the workbook produced only 7.3.1.

    The claim must land on the parent rather than be discarded or invent a node.
    """
    nodes, systems = load(graph)
    parent = task("t0", "1.2.1 (CONFIGURATION SETTINGS) Standards.", num_subtasks=1)
    parent["subtasks"] = [task(
        "t1", "1.2.1.z - Network (Configuration Settings)",
        notes="Provide the Azure NSG export.", parent={"gid": "t0"},
    )]
    dump = dump_of(parent)
    proposals, teams, unresolved, widened = si.infer(dump, nodes, systems)
    assert unresolved == []
    assert "PCI-1.2.1" in proposals
    assert widened[0]["asked_for"] == "1.2.1.z"
    assert widened[0]["attributed_to"] == "PCI-1.2.1"


def test_widening_never_invents_a_node(graph):
    nodes, systems = load(graph)
    dump = dump_of(task("t1", "9.9.9.a - Network (Something)",
                        notes="Provide the Azure export."))
    proposals, _, unresolved, widened = si.infer(dump, nodes, systems)
    assert proposals == {}
    assert widened == []
    assert unresolved[0]["reason"] == "ref not in graph"

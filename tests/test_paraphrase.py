"""Titles are composed, never copied.

The point of this module is that no licensed sentence reaches the graph, so the
tests are as much about what a title does NOT contain as what it does.
"""

from __future__ import annotations

import pytest

from ce import classify, paraphrase


def test_slugify_matches_the_schema_pattern():
    import re

    pattern = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
    for label in [
        "CONFIGURATION SETTINGS",
        "OBSERVATION OF A SYSTEM ADMINISTRATOR'S ATTEMPT",
        "METHODOLOGY(IS) IN USE AND RESULTING DOCUMENTATION",
        "SCRIPTS, CONFIGURATION/PROPERTY FILES",
        "RESULTS OF PERIODIC LOG REVIEWS (NOT DEFINED IN REQUIREMENT 10.4.1)",
    ]:
        assert pattern.match(paraphrase.slugify(label)), label


def test_slugify_never_returns_empty():
    assert paraphrase.slugify("") == "unclassified"
    assert paraphrase.slugify("!!!") == "unclassified"


def test_procedure_title_is_a_sentence_we_composed():
    title = paraphrase.procedure_title(["CONFIGURATION SETTINGS"], "Examine")
    assert title == "Examine the configuration settings."


def test_several_artifacts_are_listed_with_one_article():
    title = paraphrase.procedure_title(
        ["AUDIT LOG CONFIGURATIONS", "LOG DATA"], "Examine"
    )
    assert title == "Examine the audit log configurations and log data."


def test_three_artifacts_use_a_serial_comma():
    """11.6.1.a really does demand three separate artifacts."""
    title = paraphrase.procedure_title(
        ["SYSTEM SETTINGS", "MONITORING ACTIVITIES", "CONFIGURATION SETTINGS"], "Examine"
    )
    assert title == (
        "Examine the system settings, monitoring activities, and configuration settings."
    )


def test_a_leading_determiner_in_the_label_is_left_alone():
    assert paraphrase.procedure_title(["A SYSTEM ADMINISTRATOR'S LOG-ON"], "Examine") == (
        "Examine a system administrator's log-on."
    )


def test_observing_an_observation_drops_the_wrapper_noun():
    """"Observe the observation of processes" is nonsense."""
    title = paraphrase.procedure_title(["OBSERVATION OF PROCESSES"], "Observe")
    assert title == "Observe the processes."


def test_observation_wrapper_with_an_article_does_not_double_up():
    title = paraphrase.procedure_title(
        ["OBSERVATION OF A SYSTEM ADMINISTRATOR'S ATTEMPT TO LOG IN"], "Observe"
    )
    assert " the a " not in title
    assert title.startswith("Observe the system administrator")


def test_an_interview_questions_people_not_documents():
    """"Interview the scope of work" is nonsense; a real row produces it."""
    title = paraphrase.procedure_title(["SCOPE OF WORK"], "Interview")
    assert title == "Interview responsible personnel about the scope of work."


def test_acronyms_survive_the_lowercasing():
    title = paraphrase.procedure_title(
        ["OBSERVATION OF PERSONNEL LOGGING INTO SYSTEM COMPONENTS IN THE CDE"], "Observe"
    )
    assert "CDE" in title
    assert "cde" not in title


def test_qsa_typos_are_not_inherited():
    assert "implemented" in paraphrase.artifact_phrase("IMPLENTED CONTROLS")
    assert "methodology" in paraphrase.artifact_phrase("PENETRATION TESTING METHOLOGY")
    assert "transmissions" in paraphrase.artifact_phrase("DATA TRANMISSIONS")


def test_determiners_are_not_doubled():
    assert paraphrase.procedure_title(["ANY OTHER EVIDENCE"], "Examine") == (
        "Examine any other evidence."
    )


def test_a_procedure_with_no_label_still_gets_a_title():
    assert paraphrase.procedure_title([], "Examine") == (
        "Examine the evidence for this testing procedure."
    )


def test_verb_falls_back_to_the_method_when_the_text_gave_none():
    assert paraphrase.procedure_title(["PROCESSES"], None, "observation").startswith("Observe")
    assert paraphrase.procedure_title(["SCAN REPORTS"], None, "third-party-report").startswith(
        "Review"
    )
    assert paraphrase.procedure_title(["SETTINGS"], None, "technical-config").startswith("Examine")


@pytest.mark.parametrize("ref", ["1", "12"])
def test_top_level_requirement_title_is_our_topic_label(ref):
    title = paraphrase.requirement_title(ref, "requirement")
    assert title == paraphrase.REQUIREMENT_TOPICS[ref]
    assert ref not in title.split()


def test_sub_requirement_title_is_structural_and_carries_its_ref():
    title = paraphrase.requirement_title("1.2.4", "sub-requirement")
    assert title == "Network security controls - sub requirement 1.2.4"


def test_every_requirement_has_a_topic_label():
    assert set(paraphrase.REQUIREMENT_TOPICS) == {str(i) for i in range(1, 13)}


# -- classification ---------------------------------------------------------


@pytest.mark.parametrize(
    "label,expected",
    [
        # A standard is a document somebody authors; settings are what the box
        # reports. Collapsing these would overstate what a collector can do.
        ("SYSTEM CONFIGURATION STANDARDS", "policy-document"),
        ("CONFIGURATION SETTINGS", "technical-config"),
        # "audit log configurations" is config, a bare "log data" is output.
        ("AUDIT LOG CONFIGURATIONS", "technical-config"),
        ("LOG DATA", "log-or-result"),
        ("OBSERVATION OF PROCESSES", "observation"),
        ("INTERVIEW", "observation"),
        ("ASV SCAN REPORTS", "third-party-report"),
        ("RESULTS FROM THE MOST RECENT INTERNAL PENETRATION TEST", "third-party-report"),
        ("DOCUMENTATION", "policy-document"),
        ("NETWORK DIAGRAMS", "policy-document"),
        ("TARGETED RISK ANALYSIS", "policy-document"),
        ("USER ACCESS LISTS", "technical-config"),
        ("SCAN RESULTS", "log-or-result"),
    ],
)
def test_method_buckets(label, expected):
    assert classify.method_for(label) == expected


def test_dominant_method_reports_the_most_automatable():
    assert classify.dominant_method(["policy-document", "technical-config"]) == "technical-config"
    assert classify.dominant_method(["observation", "policy-document"]) == "policy-document"
    assert classify.dominant_method([]) == "unclassified"


def test_technology_categories_come_from_the_text():
    assert "ids-ips" in classify.technologies_for("intrusion-detection at the CDE perimeter")
    assert "nsc" in classify.technologies_for("configurations of NSCs")
    assert "fim" in classify.technologies_for("file integrity monitoring tools")
    assert "asv-scan" in classify.technologies_for("by a PCI SSC Approved Scanning Vendor (ASV)")


def test_no_vendor_is_ever_inferred():
    """The workbook names no products, so the classifier must not invent one."""
    slugs = classify.technologies_for("configurations of NSCs and IDS/IPS engines")
    for vendor in ("palo-alto", "cisco", "azure", "cortex", "crowdstrike"):
        assert not any(vendor in slug for slug in slugs)

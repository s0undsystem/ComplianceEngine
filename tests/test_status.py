"""The internal list."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce import status  # noqa: E402

DEFS = {
    "github-branch-protection": {"system": "github", "kind": "api", "cadence": "quarterly",
                                 "satisfies": [{"control": "PCI-6.2.3.1.b"}]},
    "source-defense-pci-reports": {"system": "source-defense", "kind": "export",
                                   "cadence": "quarterly",
                                   "satisfies": [{"control": "PCI-6.4.3.a"},
                                                 {"control": "PCI-11.6.1.a"}]},
    "palo-alto-ruleset-export": {"system": "palo-alto-ngfw", "kind": "export",
                                 "cadence": "quarterly", "satisfies": []},
}
SYSTEMS = {"github": {"name": "GitHub"}, "source-defense": {"name": "Source Defense"},
           "palo-alto-ngfw": {"name": "Palo Alto NGFW"}}
STATE = {
    "sharepoint": {"status": "connected", "site": "host:/sites/x",
                   "checked_at": "2026-09-16T14:00:00Z", "auth_mode": "github-oidc"},
    "verify": {"checked_at": "2026-09-16T14:33:00Z", "checked": 18, "counts": {"ok": 18}},
    "collectors": {
        "github-branch-protection": {"status": "pass", "ran_at": "2026-09-16T14:30:00Z"},
        "source-defense-pci-reports": {"status": "fail", "ran_at": "2026-09-01T15:00:00Z",
                                       "detail": "2 unauthorized"},
        "palo-alto-ruleset-export": {"status": "error", "ran_at": "2026-09-16T14:30:00Z"},
    },
}


def test_mode_says_how_evidence_actually_arrives():
    c = {x["id"]: x for x in status.compose(DEFS, SYSTEMS, STATE)["collectors"]}
    assert c["github-branch-protection"]["mode"] == "automated"
    assert c["source-defense-pci-reports"]["mode"] == "manual drop"


def test_a_fail_is_active_and_an_error_is_not():
    c = {x["id"]: x for x in status.compose(DEFS, SYSTEMS, STATE)["collectors"]}
    assert c["source-defense-pci-reports"]["active"] is True, "a finding is not a broken connector"
    assert c["palo-alto-ruleset-export"]["active"] is False


def test_the_store_carries_its_last_verification():
    s = status.compose(DEFS, SYSTEMS, STATE)["store"]
    assert s["status"] == "connected"
    assert s["verified_at"] == "2026-09-16T14:33:00Z"
    assert s["verdicts"] == {"ok": 18}


def test_systems_roll_up_with_active_first():
    systems = status.compose(DEFS, SYSTEMS, STATE)["systems"]
    assert [s["name"] for s in systems] == ["GitHub", "Source Defense", "Palo Alto NGFW"]
    sd = systems[1]
    assert sd["modes"] == ["manual drop"] and sd["controls"] == 2


def test_never_run_is_distinct_from_failed():
    state = {"collectors": {}}
    c = status.compose(DEFS, SYSTEMS, state)["collectors"][0]
    assert c["last_status"] is None and c["active"] is False


def test_round_trip_through_the_file(tmp_path):
    composed = status.compose(DEFS, SYSTEMS, STATE, now="2026-09-16T15:00:00Z")
    status.write(composed, tmp_path)
    assert status.load(tmp_path) == composed


def test_render_is_a_readable_list():
    text = status.render(status.compose(DEFS, SYSTEMS, STATE))
    assert "evidence store   connected" in text
    assert "manual drop" in text and "automated" in text
    assert "18 ok" in text


# -- no single run knows everything -------------------------------------------


def test_a_run_that_never_collected_keeps_the_committed_connector_state():
    """The weekly check wiped every connector to 'never run' because its
    runner had no collector state. The committed record is the baseline."""
    previous = status.compose(DEFS, SYSTEMS, STATE, now="2026-09-16T14:40:00Z")
    check_only = {"sharepoint": {"status": "connected", "checked_at": "2026-09-16T15:07:00Z"},
                  "verify": {"checked_at": "2026-09-16T15:07:58Z", "checked": 18,
                             "counts": {"ok": 18}}}
    merged = status.compose(DEFS, SYSTEMS, check_only, previous=previous)
    c = {x["id"]: x for x in merged["collectors"]}
    assert c["github-branch-protection"]["last_status"] == "pass"
    assert c["github-branch-protection"]["last_run"] == "2026-09-16T14:30:00Z"
    assert merged["store"]["verified_at"] == "2026-09-16T15:07:58Z"


def test_a_stale_local_store_record_cannot_unset_a_newer_committed_one():
    """A laptop's .connections.json from August must not overwrite September."""
    previous = status.compose(DEFS, SYSTEMS, STATE)
    stale = {"sharepoint": {"status": "not-configured", "checked_at": "2026-08-24T14:04:58Z"},
             "collectors": {}}
    merged = status.compose(DEFS, SYSTEMS, stale, previous=previous)
    assert merged["store"]["status"] == "connected"
    assert merged["store"]["verified_at"] == "2026-09-16T14:33:00Z"


def test_a_newer_run_does_replace_the_committed_entry():
    previous = status.compose(DEFS, SYSTEMS, STATE)
    later = {"collectors": {"github-branch-protection": {
        "status": "fail", "ran_at": "2026-12-01T14:00:00Z", "detail": "1 of 7"}}}
    merged = status.compose(DEFS, SYSTEMS, later, previous=previous)
    c = {x["id"]: x for x in merged["collectors"]}["github-branch-protection"]
    assert (c["last_status"], c["last_run"]) == ("fail", "2026-12-01T14:00:00Z")


def test_composing_with_no_previous_record_still_works():
    assert status.compose(DEFS, SYSTEMS, STATE, previous=None)["store"]["status"] == "connected"

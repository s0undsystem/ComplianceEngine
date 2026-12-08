"""Evidence lifecycle: dated names, supersession, and what history means.

A quarterly cadence has to be a history, not an overwrite. These pin down the
three rules that make it one: every run gets its own file, a newer artifact
from the same collector supersedes the older one, and a superseded pointer is
kept - still in the manifest, still verifiable - but no longer speaks for the
control's present state.
"""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce import evidence  # noqa: E402
from ce.model import ControlGraph  # noqa: E402

T0 = datetime(2026, 6, 1, tzinfo=timezone.utc)
T1 = datetime(2026, 9, 1, tzinfo=timezone.utc)


def node(**extra):
    base = {"id": "PCI-6.5.1.b", "framework": "PCI", "ref": "6.5.1.b",
            "kind": "testing-procedure", "title": "t", "ask_flags": ["quarterly"]}
    base.update(extra)
    return base


def pointer(sha, collector="github-merged-changes", status="pass", when=T0, ext=None):
    return evidence.build_pointer(
        node(), sha, 10, uri="u", external_id=ext or "item-" + sha[:6],
        collector=collector, status=status, now=when)


# -- dated names -------------------------------------------------------------


@pytest.mark.parametrize("raw, expect", [
    ("github-branch-protection.json", "github-branch-protection.2026-09-01.json"),
    ("github-branch-protection.envelope.json",
     "github-branch-protection.2026-09-01.envelope.json"),
    ("ssl-labs-assessment.json", "ssl-labs-assessment.2026-09-01.json"),
    ("README", "README.2026-09-01"),
])
def test_every_run_gets_its_own_filename(raw, expect):
    assert evidence.dated_name(raw, T1) == expect


def test_the_envelope_name_follows_its_payload():
    """Payload and envelope must stay a pair after stamping."""
    payload = evidence.dated_name("x.json", T1)
    envelope = evidence.dated_name("x.envelope.json", T1)
    assert envelope == payload[:-5] + ".envelope.json"


# -- supersession ------------------------------------------------------------


def test_a_newer_artifact_from_the_same_collector_supersedes_the_older():
    n = node()
    old = pointer("a" * 64)
    evidence.attach_pointer(n, old)
    new = pointer("b" * 64, when=T1)
    assert evidence.attach_pointer(n, new) == "added"

    displaced = evidence.supersede_previous(n, new, T1)

    assert displaced == [old]
    assert old["superseded_at"] == "2026-09-01T00:00:00Z"
    assert old["superseded_by"] == "b" * 64
    assert "superseded_at" not in new
    assert len(n["evidence"]) == 2, "the old pointer is kept, not removed"


def test_a_different_collector_is_not_superseded():
    """Two collectors can legitimately evidence one control side by side."""
    n = node()
    evidence.attach_pointer(n, pointer("a" * 64, collector="github-branch-protection"))
    new = pointer("b" * 64, collector="github-merged-changes", when=T1)
    evidence.attach_pointer(n, new)

    assert evidence.supersede_previous(n, new, T1) == []


def test_supersession_is_not_applied_twice():
    n = node()
    old = pointer("a" * 64)
    evidence.attach_pointer(n, old)
    mid = pointer("b" * 64, when=T1)
    evidence.attach_pointer(n, mid)
    evidence.supersede_previous(n, mid, T1)
    newest = pointer("c" * 64, when=T1 + timedelta(days=1))
    evidence.attach_pointer(n, newest)

    displaced = evidence.supersede_previous(n, newest, T1 + timedelta(days=1))

    assert displaced == [mid], "already-superseded pointers are left alone"
    assert old["superseded_by"] == "b" * 64, "the original chain is preserved"


# -- what a superseded pointer no longer does --------------------------------


def graph_with(*pointers):
    n = node(evidence=list(pointers))
    return ControlGraph({n["id"]: n}, [])


def test_a_superseded_pass_does_not_mask_a_current_fail():
    old = pointer("a" * 64, status="pass")
    new = pointer("b" * 64, status="fail", when=T1)
    old["superseded_at"] = "2026-09-01T00:00:00Z"
    g = graph_with(old, new)
    assert g.status_of("PCI-6.5.1.b", now=T1) == "fail"


def test_a_superseded_expired_fail_does_not_drag_down_a_current_pass():
    """Before supersession, precedence put the stale pointer's status first."""
    old = pointer("a" * 64, status="fail", when=T0 - timedelta(days=200))
    new = pointer("b" * 64, status="pass", when=T1)
    old["superseded_at"] = "2026-09-01T00:00:00Z"
    g = graph_with(old, new)
    assert g.status_of("PCI-6.5.1.b", now=T1) == "pass"


def test_if_every_pointer_is_superseded_they_still_count():
    """Defensive: supersession only happens on arrival, but never return nothing."""
    old = pointer("a" * 64, status="pass")
    old["superseded_at"] = "2026-09-01T00:00:00Z"
    g = graph_with(old)
    assert g.status_of("PCI-6.5.1.b", now=T0 + timedelta(days=1)) == "pass"


def test_the_due_queue_ignores_superseded_pointers():
    old = pointer("a" * 64, when=T0 - timedelta(days=300))   # long expired
    new = pointer("b" * 64, when=T1)
    old["superseded_at"] = "2026-09-01T00:00:00Z"
    n = node(evidence=[old, new])

    buckets = evidence.due_report({n["id"]: n}, now=T1, horizon_days=30)

    assert [r["control"] for r in buckets["current"]] == ["PCI-6.5.1.b"]
    assert buckets["overdue"] == []


def test_superseded_artifacts_stay_in_the_manifest_and_say_so():
    """Still evidence of its period; still has to verify."""
    old = pointer("a" * 64)
    new = pointer("b" * 64, when=T1)
    old["superseded_at"] = "2026-09-01T00:00:00Z"
    rows = evidence.collect_artifacts({"PCI-6.5.1.b": node(evidence=[old, new])})

    assert {r["sha256"] for r in rows} == {"a" * 64, "b" * 64}
    by = {r["sha256"]: r for r in rows}
    assert by["a" * 64]["superseded_at"] == "2026-09-01T00:00:00Z"
    assert by["b" * 64]["superseded_at"] is None


def test_superseded_pointers_validate_against_the_schema():
    from ce import loader
    old = pointer("a" * 64)
    old["superseded_at"] = "2026-09-01T00:00:00Z"
    old["superseded_by"] = "b" * 64
    schema = loader.load_schemas()["control"]
    assert loader.validate_record(node(evidence=[old]), schema) == []


# -- the envelope rides on its payload ----------------------------------------
#
# Regression for the first sealed run: payload and envelope were captured as
# two artifacts from the same collector, and the envelope superseded its own
# payload - six payload files moved to _Superseded on a run that should have
# superseded nothing.

import hashlib  # noqa: E402

from ce import sharepoint  # noqa: E402


class PairStore:
    def __init__(self):
        self.items, self.fields, self.uploads = {}, {}, 0

    def find_by_digest(self, digest):
        return next((i for i in self.items.values() if i["sha256"] == digest), None)

    def upload(self, local, control_id, name=None):
        self.uploads += 1
        data = Path(local).read_bytes()
        iid = "item{}".format(self.uploads)
        self.items[iid] = {"id": iid, "name": Path(local).name, "webUrl": "u/" + iid,
                           "sha256": hashlib.sha256(data).hexdigest(), "content": data}
        return self.items[iid]

    def set_fields(self, iid, fields):
        self.fields[iid] = fields


def pair(tmp_path, tag):
    payload = tmp_path / "x.{}.json".format(tag); payload.write_bytes(b"payload-" + tag.encode())
    envelope = tmp_path / "x.{}.envelope.json".format(tag); envelope.write_bytes(b"env-" + tag.encode())
    return payload, envelope


def test_an_envelope_does_not_supersede_its_own_payload(tmp_path):
    n = node(); nodes = {n["id"]: n}
    payload, envelope = pair(tmp_path, "q1")
    out = evidence.capture(PairStore(), payload, [n["id"]], nodes,
                           collector="c", envelope_path=envelope, now=T0)

    assert out["superseded"] == []
    assert len(n["evidence"]) == 1, "one pointer for the pair, not two"
    ptr = n["evidence"][0]
    assert "superseded_at" not in ptr
    assert ptr["envelope_external_id"] == out["envelope_item_id"]
    assert ptr["envelope_sha256"] == hashlib.sha256(b"env-q1").hexdigest()


def test_the_next_quarter_supersedes_both_halves_of_the_previous_pair(tmp_path):
    n = node(); nodes = {n["id"]: n}; store = PairStore()
    p1, e1 = pair(tmp_path, "q1")
    first = evidence.capture(store, p1, [n["id"]], nodes, collector="c",
                             envelope_path=e1, now=T0)
    p2, e2 = pair(tmp_path, "q2")
    second = evidence.capture(store, p2, [n["id"]], nodes, collector="c",
                              envelope_path=e2, now=T1)

    assert set(second["superseded"]) == {first["item_id"], first["envelope_item_id"]}
    old, new = n["evidence"]
    assert old["superseded_at"] and old["superseded_by"] == new["sha256"]
    assert "superseded_at" not in new


def test_the_manifest_seals_the_envelope_beside_its_payload(tmp_path):
    n = node(); nodes = {n["id"]: n}
    payload, envelope = pair(tmp_path, "q1")
    evidence.capture(PairStore(), payload, [n["id"]], nodes, collector="c",
                     envelope_path=envelope, now=T0)
    rows = evidence.collect_artifacts(nodes)

    by_role = {r["role"]: r for r in rows}
    assert set(by_role) == {"envelope", "payload"}
    assert by_role["envelope"]["sha256"] == hashlib.sha256(b"env-q1").hexdigest()
    assert by_role["payload"]["sha256"] == hashlib.sha256(b"payload-q1").hexdigest()
    assert all(r["external_id"] for r in rows), "verify must be able to fetch both"


def test_verify_catches_a_swapped_envelope(tmp_path):
    n = node(); nodes = {n["id"]: n}; store = PairStore()
    payload, envelope = pair(tmp_path, "q1")
    out = evidence.capture(store, payload, [n["id"]], nodes, collector="c",
                           envelope_path=envelope, now=T0)
    store.items[out["envelope_item_id"]]["content"] = b"tampered"
    results = evidence.verify_artifacts(evidence.collect_artifacts(nodes),
                                        lambda i: store.items[i]["content"])
    verdicts = {r["role"]: r["verdict"] for r in results}
    assert verdicts == {"envelope": "altered", "payload": "ok"}


def test_a_pointer_with_an_envelope_validates(tmp_path):
    from ce import loader
    n = node(); nodes = {n["id"]: n}
    payload, envelope = pair(tmp_path, "q1")
    evidence.capture(PairStore(), payload, [n["id"]], nodes, collector="c",
                     envelope_path=envelope, now=T0)
    assert loader.validate_record(n, loader.load_schemas()["control"]) == []


# -- expiry follows the collector's cadence too -------------------------------


def days_until_expiry(ptr):
    from ce.model import parse_iso
    return (parse_iso(ptr["expires_at"]) - T0).days


def test_a_quarterly_collector_expires_in_a_quarter_even_on_an_unflagged_control():
    """The first sealed run stamped quarterly evidence with a year."""
    n = node(ask_flags=[])
    ptr = evidence.build_pointer(n, "a" * 64, 1, "u", "i", now=T0, cadence="quarterly")
    assert days_until_expiry(ptr) == 92


def test_an_annual_collector_cannot_stretch_a_quarterly_control():
    n = node(ask_flags=["cadence-quarterly"])
    ptr = evidence.build_pointer(n, "a" * 64, 1, "u", "i", now=T0, cadence="annual")
    assert days_until_expiry(ptr) == 92


def test_on_change_defers_to_the_control():
    n = node(ask_flags=[])
    ptr = evidence.build_pointer(n, "a" * 64, 1, "u", "i", now=T0, cadence="on-change")
    assert days_until_expiry(ptr) == 365


def test_capture_passes_the_cadence_through(tmp_path):
    n = node(ask_flags=[]); nodes = {n["id"]: n}
    payload, envelope = pair(tmp_path, "q1")
    evidence.capture(PairStore(), payload, [n["id"]], nodes, collector="c",
                     envelope_path=envelope, now=T0, cadence="quarterly")
    assert days_until_expiry(n["evidence"][0]) == 92


def test_source_system_is_the_collector_system_not_the_controls_guesses():
    """A GitHub export was labelled 'internal-apps;servicenow' - every system
    ever proposed for the control, none of them the one that produced it."""
    n = node(sources=[{"system": "internal-apps", "basis": "comment-mined"},
                      {"system": "servicenow", "basis": "comment-mined"}])
    fields = evidence.field_payload([n["id"]], {n["id"]: n}, "a" * 64, 1,
                                    "github-merged-changes", source_system="github")
    assert fields["SourceSystem"] == "github"


def test_a_manual_capture_still_falls_back_to_the_control_sources():
    n = node(sources=[{"system": "servicenow", "basis": "comment-mined"}])
    fields = evidence.field_payload([n["id"]], {n["id"]: n}, "a" * 64, 1, "manual")
    assert fields["SourceSystem"] == "servicenow"

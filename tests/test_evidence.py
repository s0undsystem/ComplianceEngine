"""Capturing, sealing and verifying evidence.

No live tenant: the store is faked at the same seam the real one exposes, so
capture and verify are exercised end to end without credentials.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from conftest import node
from ce import evidence, loader, sharepoint

NOW = datetime(2026, 8, 20, tzinfo=timezone.utc)


class FakeStore:
    """Stands in for SharePointStore at exactly the surface evidence.py uses."""

    def __init__(self):
        self.items = {}       # id -> {"content":bytes, ...}
        self.fields = {}
        self.uploads = 0
        self._next = 1

    def find_by_digest(self, digest):
        for item in self.items.values():
            if item["sha256"] == digest.lower():
                return item
        return None

    def upload(self, local, control_id, name=None):
        self.uploads += 1
        data = Path(local).read_bytes()
        item_id = "item{}".format(self._next)
        self._next += 1
        item = {
            "id": item_id,
            "name": sharepoint.safe_name(name or Path(local).name),
            "webUrl": "https://sp.example/{}".format(item_id),
            "size": len(data),
            "content": data,
            "sha256": hashlib.sha256(data).hexdigest(),
            "folder": sharepoint.folder_for(control_id),
        }
        self.items[item_id] = item
        return item

    def set_fields(self, item_id, fields):
        self.fields[item_id] = fields
        return fields

    def download(self, item_id):
        if item_id not in self.items:
            raise RuntimeError("404 item not found")
        return self.items[item_id]["content"]


@pytest.fixture
def graph_nodes():
    return {
        "PCI-1.2.1.b": node("PCI-1.2.1.b", "PCI", "1.2.1.b", kind="testing-procedure",
                            evidence_types=["configuration-settings"],
                            ask_flags=["qsa-sampled"]),
        "PCI-11.3.2.a": node("PCI-11.3.2.a", "PCI", "11.3.2.a", kind="testing-procedure",
                             evidence_types=["asv-scan-reports"],
                             ask_flags=["cadence-quarterly", "history-12-months"]),
        "PCI-12.3.1": node("PCI-12.3.1", "PCI", "12.3.1", kind="sub-requirement",
                           evidence_types=["policies-and-procedures"]),
    }


@pytest.fixture
def artifact(tmp_path):
    p = tmp_path / "nsc-ruleset-export.csv"
    p.write_bytes(b"rule,action\nany,deny\n" * 50)
    return p


# -- routing and naming -----------------------------------------------------


@pytest.mark.parametrize("control,folder", [
    ("PCI-1.2.1.b", "01 Network Security Controls"),
    ("PCI-9.4.1", "09 Physical Access"),
    ("PCI-10.2.1.2", "10 Logging and Monitoring"),
    ("PCI-12.3.1", "12 Governance and Program Management"),
])
def test_artifacts_file_by_requirement_not_by_control(control, folder):
    """Filing per control would restore the duplication the store removes -
    one log sample was attached to eighteen tasks inside Requirement 10."""
    assert sharepoint.folder_for(control) == folder


def test_an_unknown_requirement_is_refused_rather_than_guessed():
    with pytest.raises(ValueError):
        sharepoint.folder_for("PCI-13.1")
    with pytest.raises(ValueError):
        sharepoint.folder_for("ISO42001-A.6.2.6")


@pytest.mark.parametrize("raw,expect", [
    ("clean-name.pdf", "clean-name.pdf"),
    ('bad:name/with*chars?.pdf', "bad-name-with-chars-.pdf"),
    # collapses runs of whitespace and drops the space before the
    # extension - SharePoint rejects a name segment ending in a space
    ("  padded  .docx", "padded.docx"),
    ("no-extension", "no-extension"),
])
def test_names_are_made_acceptable_to_sharepoint(raw, expect):
    assert sharepoint.safe_name(raw) == expect


def test_long_names_are_trimmed_but_keep_their_extension():
    out = sharepoint.safe_name("x" * 300 + ".png")
    assert len(out) <= 96
    assert out.endswith(".png")


def test_digest_is_streamed_and_matches_hashlib(artifact):
    digest, size = sharepoint.sha256_of(artifact)
    raw = artifact.read_bytes()
    assert digest == hashlib.sha256(raw).hexdigest()
    assert size == len(raw)


# -- freshness --------------------------------------------------------------


def test_expiry_follows_the_cadence_the_assessor_asked_for(graph_nodes):
    """A quarterly scan goes stale long before a policy does."""
    assert evidence.freshness_days(graph_nodes["PCI-11.3.2.a"]) == 92
    assert evidence.freshness_days(graph_nodes["PCI-1.2.1.b"]) == 365
    assert evidence.freshness_days(graph_nodes["PCI-12.3.1"]) == 365


def test_pointer_carries_digest_size_and_expiry(graph_nodes):
    p = evidence.build_pointer(
        graph_nodes["PCI-11.3.2.a"], "a" * 64, 1234,
        uri="https://sp/x", external_id="item1", now=NOW)
    assert p["sha256"] == "a" * 64
    assert p["bytes"] == 1234
    assert p["external_id"] == "item1"
    assert p["collected_at"] == "2026-08-20T00:00:00Z"
    assert p["expires_at"] == "2026-11-20T00:00:00Z"   # 92 days
    assert loader.validate_record(p, loader.load_schemas()["evidence"]) == []


# -- attaching --------------------------------------------------------------


def test_reupload_replaces_rather_than_stacking(graph_nodes):
    n = graph_nodes["PCI-1.2.1.b"]
    first = evidence.build_pointer(n, "a" * 64, 10, "u", "item1", now=NOW)
    assert evidence.attach_pointer(n, first) == "added"
    again = evidence.build_pointer(n, "a" * 64, 10, "u", "item1",
                                   now=NOW + timedelta(days=1))
    assert evidence.attach_pointer(n, again) == "replaced"
    assert len(n["evidence"]) == 1
    assert n["evidence"][0]["collected_at"] == "2026-08-21T00:00:00Z"


def test_a_genuinely_different_artifact_is_appended(graph_nodes):
    n = graph_nodes["PCI-1.2.1.b"]
    evidence.attach_pointer(n, evidence.build_pointer(n, "a"*64, 10, "u", "item1", now=NOW))
    evidence.attach_pointer(n, evidence.build_pointer(n, "b"*64, 20, "u", "item2", now=NOW))
    assert len(n["evidence"]) == 2


# -- capture ----------------------------------------------------------------


def test_capture_stores_once_and_points_many_controls_at_it(graph_nodes, artifact):
    """The 2025 corpus is 61% duplicate bytes because one artifact was uploaded
    per task. Hashing first means one upload, many references."""
    store = FakeStore()
    result = evidence.capture(
        store, artifact, ["PCI-1.2.1.b", "PCI-12.3.1"], graph_nodes, now=NOW)
    assert store.uploads == 1
    assert result["reused"] is False
    assert set(result["controls"]) == {"PCI-1.2.1.b", "PCI-12.3.1"}
    for cid in ("PCI-1.2.1.b", "PCI-12.3.1"):
        pointers = graph_nodes[cid]["evidence"]
        assert len(pointers) == 1
        assert pointers[0]["sha256"] == result["sha256"]
        assert pointers[0]["external_id"] == result["item_id"]


def test_capturing_the_same_bytes_again_reuses_the_stored_artifact(graph_nodes, artifact):
    store = FakeStore()
    evidence.capture(store, artifact, ["PCI-1.2.1.b"], graph_nodes, now=NOW)
    second = evidence.capture(store, artifact, ["PCI-12.3.1"], graph_nodes, now=NOW)
    assert store.uploads == 1
    assert second["reused"] is True


def test_capture_refuses_an_unknown_control(graph_nodes, artifact):
    with pytest.raises(ValueError, match="unknown control"):
        evidence.capture(FakeStore(), artifact, ["PCI-9.9.9"], graph_nodes)


def test_capture_refuses_with_no_control(graph_nodes, artifact):
    with pytest.raises(ValueError):
        evidence.capture(FakeStore(), artifact, [], graph_nodes)


def test_metadata_carries_the_control_association(graph_nodes, artifact):
    """Folders hold the requirement; metadata holds the controls, which is what
    lets one file answer several without being copied."""
    fields = evidence.field_payload(
        ["PCI-1.2.1.b", "PCI-12.3.1"], graph_nodes, "a" * 64, 99, "manual", now=NOW)
    assert fields["Controls"] == "PCI-1.2.1.b;PCI-12.3.1"
    assert fields["Requirement"] == "1"
    assert fields["Sha256"] == "a" * 64
    assert "configuration-settings" in fields["EvidenceType"]
    assert fields["Status"] == "Current"


# -- manifest ---------------------------------------------------------------


def test_manifest_digest_is_stable_across_key_order(graph_nodes, artifact, tmp_path):
    store = FakeStore()
    evidence.capture(store, artifact, ["PCI-1.2.1.b"], graph_nodes, now=NOW)
    a = evidence.collect_artifacts(graph_nodes)
    shuffled = [dict(reversed(list(row.items()))) for row in a]
    assert evidence.manifest_digest(a) == evidence.manifest_digest(shuffled)


def test_manifest_digest_changes_when_a_digest_changes(graph_nodes, artifact):
    store = FakeStore()
    evidence.capture(store, artifact, ["PCI-1.2.1.b"], graph_nodes, now=NOW)
    before = evidence.manifest_digest(evidence.collect_artifacts(graph_nodes))
    graph_nodes["PCI-1.2.1.b"]["evidence"][0]["sha256"] = "f" * 64
    after = evidence.manifest_digest(evidence.collect_artifacts(graph_nodes))
    assert before != after


def test_pointers_without_a_digest_are_not_sealed(graph_nodes):
    graph_nodes["PCI-12.3.1"]["evidence"] = [
        {"collector": "manual", "status": "manual", "collected_at": "2026-01-01T00:00:00Z"}
    ]
    assert evidence.collect_artifacts(graph_nodes) == []


def test_manifest_round_trips(tmp_path, graph_nodes, artifact):
    evidence.capture(FakeStore(), artifact, ["PCI-1.2.1.b"], graph_nodes, now=NOW)
    m = evidence.build_manifest(graph_nodes, tmp_path, now=NOW)
    evidence.write_manifest(m, tmp_path)
    back = evidence.load_manifest(tmp_path)
    assert back["manifest_sha256"] == m["manifest_sha256"]
    assert back["artifact_count"] == 1
    assert evidence.load_manifest(tmp_path / "nowhere") is None


# -- verification -----------------------------------------------------------


def test_verify_passes_when_nothing_changed(graph_nodes, artifact):
    store = FakeStore()
    evidence.capture(store, artifact, ["PCI-1.2.1.b"], graph_nodes, now=NOW)
    results = evidence.verify_artifacts(
        evidence.collect_artifacts(graph_nodes), store.download)
    assert [r["verdict"] for r in results] == ["ok"]


def test_verify_detects_a_swapped_artifact(graph_nodes, artifact):
    """The whole point: SharePoint cannot stop the edit, but Compliance Engine proves it."""
    store = FakeStore()
    evidence.capture(store, artifact, ["PCI-1.2.1.b"], graph_nodes, now=NOW)
    item = next(iter(store.items.values()))
    item["content"] = b"tampered"
    results = evidence.verify_artifacts(
        evidence.collect_artifacts(graph_nodes), store.download)
    assert results[0]["verdict"] == "altered"
    assert results[0]["actual_sha256"] == hashlib.sha256(b"tampered").hexdigest()


def test_verify_reports_a_deleted_artifact(graph_nodes, artifact):
    store = FakeStore()
    evidence.capture(store, artifact, ["PCI-1.2.1.b"], graph_nodes, now=NOW)
    store.items.clear()
    results = evidence.verify_artifacts(
        evidence.collect_artifacts(graph_nodes), store.download)
    assert results[0]["verdict"] == "missing"


def test_verify_flags_a_pointer_it_cannot_locate():
    results = evidence.verify_artifacts(
        [{"control": "PCI-1", "sha256": "a" * 64, "external_id": None}], lambda i: b"")
    assert results[0]["verdict"] == "unverifiable"


def test_verdict_counts_totals_every_artifact(graph_nodes, artifact):
    store = FakeStore()
    evidence.capture(store, artifact, ["PCI-1.2.1.b", "PCI-12.3.1"], graph_nodes, now=NOW)
    results = evidence.verify_artifacts(
        evidence.collect_artifacts(graph_nodes), store.download)
    assert sum(evidence.verdict_counts(results).values()) == len(results)


# -- freshness queue --------------------------------------------------------


def test_due_report_buckets_by_expiry(graph_nodes):
    n = graph_nodes["PCI-11.3.2.a"]
    evidence.attach_pointer(n, evidence.build_pointer(
        n, "a" * 64, 1, "u", "i1", now=NOW - timedelta(days=200)))     # expired
    m = graph_nodes["PCI-1.2.1.b"]
    evidence.attach_pointer(m, evidence.build_pointer(
        m, "b" * 64, 1, "u", "i2", now=NOW - timedelta(days=350)))     # 15 days left
    buckets = evidence.due_report(graph_nodes, now=NOW, horizon_days=30)
    assert [r["control"] for r in buckets["overdue"]] == ["PCI-11.3.2.a"]
    assert [r["control"] for r in buckets["due-soon"]] == ["PCI-1.2.1.b"]


def test_controls_with_no_evidence_are_counted_separately(graph_nodes):
    graph_nodes["PCI-12.3.1"]["method"] = "policy-document"
    buckets = evidence.due_report(graph_nodes, now=NOW)
    assert any(r["control"] == "PCI-12.3.1" for r in buckets["never"])


def test_the_committed_tree_produces_a_valid_manifest():
    nodes, _edges, errors = loader.load_graph()
    assert errors == []
    manifest = evidence.build_manifest(nodes, loader.REPO_ROOT, now=NOW)
    assert manifest["manifest_sha256"] == evidence.manifest_digest(manifest["artifacts"])
    for row in manifest["artifacts"]:
        assert len(row["sha256"]) == 64

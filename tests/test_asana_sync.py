"""Board comments: one per task per artifact, skipped when the marker exists."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce import asana_sync  # noqa: E402
from ce.model import ControlGraph  # noqa: E402

PTR = {"collector": "panos-security-policy", "status": "pass", "collected_at": "2026-09-28T10:00:00Z",
       "uri": "https://contoso.sharepoint.com/x", "sha256": "ab" * 32, "expires_at": "2027-01-01T00:00:00Z", "system": "palo-alto-ngfw"}


def graph():
    nodes = {
        "PCI-1.2.1.b": {"id": "PCI-1.2.1.b", "framework": "PCI", "ref": "1.2.1.b", "kind": "testing-procedure", "title": "t", "evidence": [dict(PTR)]},
        "PCI-1.2.6.b": {"id": "PCI-1.2.6.b", "framework": "PCI", "ref": "1.2.6.b", "kind": "testing-procedure", "title": "t", "evidence": [dict(PTR)]},
        "PCI-11.3.1.a": {"id": "PCI-11.3.1.a", "framework": "PCI", "ref": "11.3.1.a", "kind": "testing-procedure", "title": "t",
                         "evidence": [dict(PTR, collector="fortra-internal-scans")], "ask_flags": ["qsa-sampled"]},
    }
    return ControlGraph(nodes, [])


DUMP = {"projects": [{"name": "2026 PCI Task List - Requirement 1", "tasks": [
    {"gid": "t1", "name": "1.2.1 (CONFIGURATION SETTINGS) Configuration standards", "notes": "1.2.1.b Examine configuration settings"},
    {"gid": "t2", "name": "1.2.6 (CONFIGURATION SETTINGS) Security features", "notes": "1.2.6.b Examine the configuration settings."},
    {"gid": "t3", "name": "11.3.1 (INTERNAL SCAN REPORT) Internal scans", "notes": "11.3.1.a Examine the internal scan report."},
]}]}


def test_plan_covers_tasks_and_skips_sampled_controls():
    g = graph()
    entries = asana_sync.plan(g, g.nodes, DUMP)
    gids = sorted(e["task_gid"] for e in entries)
    assert gids == ["t1", "t2"]
    text = entries[0]["text"]
    assert "panos-security-policy" in text and "This artifact covers: 1.2.1.b, 1.2.6.b" in text
    assert "Left open for the GRC owner" in text and text.endswith("[CE evidence sha256:abababababab]")


class FakeWriter:
    def __init__(self, existing):
        self.existing = existing; self.posted = []
    def existing_markers(self, gid): return set(self.existing.get(gid, []))
    def comment(self, gid, text): self.posted.append(gid); return {}


def test_apply_skips_tasks_that_already_carry_the_marker():
    g = graph()
    entries = asana_sync.plan(g, g.nodes, DUMP)
    w = FakeWriter({"t1": ["[CE evidence sha256:abababababab]"]})
    assert asana_sync.apply(entries, w) == {"posted": 1, "skipped": 1}
    assert w.posted == ["t2"]


def test_refreshed_text_repoints_only_the_sharepoint_line():
    from ce.asana_sync import refreshed_text
    text = "Evidence collected automatically by the Compliance Engine.\n\nCollector: x\nSharePoint: https://old/a.json\nSHA-256: abcdef123456ffff\n\n[CE evidence sha256:abcdef123456]"
    assert refreshed_text(text, {"abcdef123456": "https://new/a.json"}) == text.replace("https://old/a.json", "https://new/a.json")
    assert refreshed_text(text, {"abcdef123456": "https://old/a.json"}) is None
    assert refreshed_text(text, {}) is None


def test_not_applicable_closes_every_task_including_documentation_ones():
    nodes = {
        "PCI-12.4.1": {"id": "PCI-12.4.1", "framework": "PCI", "ref": "12.4.1", "kind": "sub-requirement", "title": "t",
                       "applicability": {"status": "not-applicable", "effective_from": "2026-01-01", "justification": "merchant",
                                         "basis": "v4.0.1 text", "decided_by": "GRC", "decided_on": "2026-01-01"}},
        "PCI-12.4.2.a": {"id": "PCI-12.4.2.a", "framework": "PCI", "ref": "12.4.2.a", "kind": "testing-procedure", "title": "t", "parent": "PCI-12.4.2"},
        "PCI-12.4.2": {"id": "PCI-12.4.2", "framework": "PCI", "ref": "12.4.2", "kind": "sub-requirement", "title": "t",
                       "applicability": {"status": "not-applicable", "effective_from": "2026-01-01", "justification": "merchant"}},
    }
    g = ControlGraph(nodes, [])
    dump = {"projects": [{"name": "2026 PCI Task List - Requirement 12", "tasks": [
        {"gid": "d1", "name": "12.4.1 (DOCUMENTATION) Additional requirement for service providers only", "notes": "12.4.1 Examine documentation",
         "subtasks": [{"gid": "s1", "name": "GRC - 12.4.1", "completed": False}]},
        {"gid": "p1", "name": "12.4.2 (POLICIES AND PROCEDURES) Additional requirement for service providers only", "notes": "12.4.2.a Examine policies"},
    ]}]}
    entries = asana_sync.na_entries(g, nodes, dump)
    assert sorted(e["task_gid"] for e in entries) == ["d1", "p1"]
    assert all(e["marker"] == asana_sync.NA_MARKER and "Not applicable" in e["text"] for e in entries)
    assert "inherited by 12.4.2.a" in [e for e in entries if e["task_gid"] == "p1"][0]["text"]
    closes = asana_sync.completions(g, nodes, dump)
    assert sorted((c["task_gid"], c["kind"]) for c in closes) == [("d1", "task"), ("p1", "task"), ("s1", "subtask")]
    # the evidence sync still ignores documentation tasks
    assert asana_sync.plan(g, nodes, dump) == []


class Recorder:
    """Stands in for AsanaWriter: remembers what was reopened and said."""

    def __init__(self, marked=()):
        self.marked = set(marked)
        self.reopened, self.comments = [], []

    def existing_markers(self, gid):
        return {asana_sync.REOPEN_MARKER} if gid in self.marked else set()

    def reopen(self, gid):
        self.reopened.append(gid)

    def comment(self, gid, text):
        self.comments.append((gid, text))


DEFS = {"panos-security-policy": {"satisfies": [{"control": "PCI-1.2.1.b"}, {"control": "PCI-1.2.6.b"}]},
        "fortra-internal-scans": {"satisfies": [{"control": "PCI-11.3.1.a"}]},
        "off": {"enabled": False, "satisfies": [{"control": "PCI-1.2.1.b"}]}}

REOPEN_DUMP = {"projects": [{"name": "2026 PCI Task List - Requirement 1", "tasks": [
    {"gid": "t1", "completed": True, "name": "1.2.1 (CONFIGURATION SETTINGS) Configuration standards",
     "notes": "1.2.1.b Examine configuration settings",
     "subtasks": [{"gid": "s1", "name": "Network", "completed": True}, {"gid": "s2", "name": "Cloud", "completed": False}]},
    {"gid": "t2", "completed": False, "name": "1.2.6 (CONFIGURATION SETTINGS) Security features", "notes": "1.2.6.b Examine the configuration settings."},
    {"gid": "t3", "completed": True, "name": "11.3.1 (INTERNAL SCAN REPORT) Internal scans", "notes": "11.3.1.a Examine the internal scan report."},
    {"gid": "t4", "completed": True, "name": "1.2.1 (DOCUMENTATION) Configuration standards", "notes": "1.2.1.a Examine the configuration standards."},
]}]}


def test_reopen_plans_every_automated_evidence_task_and_its_completed_subtasks():
    g = graph()
    entries = asana_sync.reopen_entries(g, g.nodes, REOPEN_DUMP, DEFS)
    assert [(e["task_gid"], e["kind"], e["completed"]) for e in entries] == [
        ("t1", "task", True), ("s1", "subtask", True), ("t2", "task", False), ("t3", "task", True)]
    # the documentation task is a person's, not the engine's
    assert "t4" not in {e["task_gid"] for e in entries}


def test_apply_reopen_reopens_completed_items_comments_once_and_skips_marked_tasks():
    g = graph()
    entries = asana_sync.reopen_entries(g, g.nodes, REOPEN_DUMP, DEFS)
    w = Recorder(marked={"t3"})
    result = asana_sync.apply_reopen(entries, w)
    assert w.reopened == ["t1", "s1"]
    assert [gid for gid, _ in w.comments] == ["t1", "t2"]
    assert asana_sync.REOPEN_MARKER in w.comments[0][1]
    assert result == {"reopened": 2, "commented": 2, "skipped": 1}


def test_apply_reopen_skips_the_subtasks_of_a_marked_task():
    g = graph()
    entries = asana_sync.reopen_entries(g, g.nodes, REOPEN_DUMP, DEFS)
    w = Recorder(marked={"t1"})
    asana_sync.apply_reopen(entries, w)
    assert "s1" not in w.reopened

"""Starting over removes only the engine's folders and every pointer, nothing else."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce import reset  # noqa: E402


class FakeStore:
    def __init__(self):
        self.tree = {
            "": [{"name": "_Canonical", "id": "C", "folder": {}},
                 {"name": "_Superseded", "id": "S", "folder": {}},
                 {"name": "QSA Evidence", "id": "Q", "folder": {}},
                 {"name": "Hand-made folder", "id": "H", "folder": {}},
                 {"name": "loose.txt", "id": "L", "file": {}, "size": 5}],
            "_Canonical": [{"name": "01 Network Security Controls", "id": "C1", "folder": {}}],
            "_Canonical/01 Network Security Controls": [
                {"name": "panos.2026-10-01.zip", "id": "A", "file": {}, "size": 100},
                {"name": "panos.2026-10-01.envelope.json", "id": "AE", "file": {}, "size": 10}],
            "_Superseded": [{"name": "old.json", "id": "O", "file": {}, "size": 20}],
            "QSA Evidence": [{"name": "README.txt", "id": "R", "file": {}, "size": 1},
                             {"name": "01 Network Security Controls", "id": "Q1", "folder": {}}],
            "QSA Evidence/01 Network Security Controls": [{"name": "1.2.2", "id": "Q12", "folder": {}}],
            "QSA Evidence/01 Network Security Controls/1.2.2": [
                {"name": "panos.2026-10-01.zip", "id": "A2", "file": {}, "size": 100}],
            "Hand-made folder": [{"name": "notes.docx", "id": "N", "file": {}, "size": 7}],
        }
        self.deleted, self.uploaded = [], []

    def list_folder(self, relative=""):
        return self.tree[relative]

    def delete_item(self, item_id):
        self.deleted.append(item_id)

    def upload_path(self, local, relative, data=None):
        self.uploaded.append((relative, data))
        return {"id": "NEW"}


NODES = {
    "PCI-1.2.2.a": {"ref": "1.2.2.a", "evidence": [{"external_id": "A"}, {"external_id": "OLD", "superseded_at": "x"}]},
    "PCI-1.2.3.a": {"ref": "1.2.3.a", "evidence": [{"external_id": "A"}]},
    "PCI-1.2.4.a": {"ref": "1.2.4.a"},
    "PCI-2.2.1.a": {"ref": "2.2.1.a", "evidence": []},
}


def test_plan_counts_only_the_engine_folders_and_names_the_rest():
    report = reset.plan(FakeStore())
    assert report["folders"]["_Canonical"] == {"id": "C", "files": 2, "bytes": 110}
    assert report["folders"]["_Superseded"]["files"] == 1
    assert report["folders"]["QSA Evidence"]["files"] == 2
    assert report["files"] == 5 and report["bytes"] == 231
    assert report["strays"] == ["Hand-made folder", "loose.txt"]


def test_dry_run_changes_nothing_but_says_what_would_go():
    store = FakeStore()
    nodes = {k: dict(v) for k, v in NODES.items()}
    report = reset.apply(store, nodes, confirm=False)
    assert report["confirmed"] is False
    assert report["cleared"] == {"pointers": 3, "controls": 2}
    assert store.deleted == [] and store.uploaded == []
    assert nodes["PCI-1.2.2.a"]["evidence"]


def test_confirm_deletes_the_three_folders_recreates_the_readme_and_clears_pointers():
    store = FakeStore()
    nodes = {k: dict(v) for k, v in NODES.items()}
    report = reset.apply(store, nodes, confirm=True)
    assert sorted(store.deleted) == ["C", "Q", "S"]          # never H, L or N
    assert store.uploaded[0][0] == "QSA Evidence/README.txt"
    assert report["cleared"] == {"pointers": 3, "controls": 2}
    assert all("evidence" not in n for n in nodes.values())

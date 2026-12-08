"""Browse folders per sub-requirement mirror the current pointers and nothing else."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce import organize  # noqa: E402

NODES = {
    "PCI-1": {"kind": "requirement", "ref": "1"},
    "PCI-1.2": {"kind": "sub-requirement", "ref": "1.2", "parent": "PCI-1"},
    "PCI-1.2.2": {"kind": "sub-requirement", "ref": "1.2.2", "parent": "PCI-1.2"},
    "PCI-1.2.2.a": {"kind": "testing-procedure", "ref": "1.2.2.a", "parent": "PCI-1.2.2", "evidence": [
        {"external_id": "A", "envelope": {"external_id": "AE"}},
        {"external_id": "OLD", "superseded_at": "2026-01-01T00:00:00Z"},
    ]},
    "PCI-1.2.3.a": {"kind": "testing-procedure", "ref": "1.2.3.a", "parent": "PCI-1.2.3", "evidence": [{"external_id": "A"}]},
    "PCI-1.2.3": {"kind": "sub-requirement", "ref": "1.2.3", "parent": "PCI-1.2"},
}


class FakeStore:
    def __init__(self):
        self.names = {"A": "panos.2026-10-01.zip", "AE": "panos.2026-10-01.envelope.json"}
        self.folders = {"QSA Evidence/01 Network Security Controls/1.2.2": [{"name": "stale.json", "id": "S", "file": {}}]}
        self.copied, self.deleted = [], []

    def item(self, item_id):
        return {"name": self.names[item_id]}

    def ensure_folder(self, relative):
        self.folders.setdefault(relative, [])
        return "F:" + relative

    def list_folder(self, relative):
        if relative not in self.folders:
            raise organize_error(404)
        return self.folders[relative]

    def copy_item(self, item_id, folder_id, name):
        self.copied.append((folder_id, name))

    def delete_item(self, item_id):
        self.deleted.append(item_id)


def organize_error(status):
    from ce.http import HttpError
    return HttpError(status, "x", "missing")


def test_desired_groups_by_sub_requirement_and_skips_superseded():
    want = organize.desired(NODES)
    assert want == {
        "QSA Evidence/01 Network Security Controls/1.2.2": {"A": "artifact", "AE": "envelope"},
        "QSA Evidence/01 Network Security Controls/1.2.3": {"A": "artifact"},
    }


def test_reconcile_copies_missing_and_removes_strays():
    store = FakeStore()
    dry = organize.reconcile(store, NODES, confirm=False)
    assert store.copied == [] and store.deleted == []
    assert len(dry["copied"]) == 3 and dry["removed"] == [("QSA Evidence/01 Network Security Controls/1.2.2", "stale.json")]
    live = organize.reconcile(store, NODES, confirm=True)
    assert sorted(store.copied) == [("F:QSA Evidence/01 Network Security Controls/1.2.2", "panos.2026-10-01.envelope.json"),
                                    ("F:QSA Evidence/01 Network Security Controls/1.2.2", "panos.2026-10-01.zip"),
                                    ("F:QSA Evidence/01 Network Security Controls/1.2.3", "panos.2026-10-01.zip")]
    assert store.deleted == ["S"] and live["confirmed"]


def test_move_canonicals_moves_flat_files_and_repoints_uris():
    class Store(FakeStore):
        def __init__(self):
            super().__init__()
            self.flat = {"01 Network Security Controls": [{"name": "panos.2026-10-01.zip", "id": "A", "file": {}, "webUrl": "old/A"}]}
            self.moved, self.uploaded = [], []
        def list_folder(self, relative):
            if relative == "":
                return [{"name": "09 Physical Accecss", "id": "STRAY", "folder": {}}, {"name": "_Canonical", "id": "C", "folder": {}}]
            if relative == "09 Physical Accecss":
                return []
            if relative in self.flat:
                return self.flat[relative]
            return super().list_folder(relative)
        def move_item(self, item_id, folder_id):
            self.moved.append((item_id, folder_id))
            for f in self.flat.values():
                f[:] = [c for c in f if c["id"] != item_id]
            return {"id": item_id, "webUrl": "new/" + item_id}
        def upload_path(self, local, relative, data=None):
            self.uploaded.append(relative); return {}
    nodes = {"PCI-1.2.2.a": {"kind": "testing-procedure", "evidence": [{"external_id": "A", "uri": "old/A", "sha256": "x"}]}}
    store = Store()
    dry = organize.move_canonicals(store, nodes, confirm=False)
    assert dry["moved"] == [("01 Network Security Controls", "panos.2026-10-01.zip")] and store.moved == []
    live = organize.move_canonicals(store, nodes, confirm=True)
    assert store.moved == [("A", "F:_Canonical/01 Network Security Controls")]
    assert nodes["PCI-1.2.2.a"]["evidence"][0]["uri"] == "new/A" and live["repointed"] == 1
    assert store.uploaded == ["QSA Evidence/README.txt"]
    assert live["removed_folders"] == ["01 Network Security Controls", "09 Physical Accecss"] and "STRAY" in store.deleted

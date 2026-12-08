"""Browse copies: one folder per sub-requirement with everything that covers it.

The store files each artifact once and relies on list-item metadata to say
which controls it answers. That is right for integrity and wrong for a
person: opening ``01 Network Security Controls`` shows a flat pile, and the
question "what do we have for 1.2.2" takes a column filter to answer.

So, after every stored run, this reconciles a set of *view* folders::

    01 Network Security Controls/
      1.2.2/      <- copy of every current artifact and envelope on 1.2.2.x
      1.2.3/
      ...

The desired set is computed from the graph: every pointer that is current
(not superseded, has a stored item) contributes its artifact and envelope to
the folder of the sub-requirement it sits under. The store is then brought to
match: missing copies are made (server side, no download), copies no current
pointer wants are deleted. Canonical files, pointers and the manifest are
never touched, so ``verify`` is indifferent to this layer.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from .sharepoint import BROWSE, CANONICAL, REQUIREMENT_FOLDERS, SUPERSEDED, folder_for

README_NAME = "README.txt"
README_TEXT = """Example Org PCI DSS 2026 assessment evidence

How this folder is laid out

  01 Network Security Controls/ ... 12 Governance and Program Management/
      One folder per PCI requirement. Inside each, one folder per
      sub-requirement (1.2.1, 1.2.3, ...) holding every current artifact that
      answers it, with the artifact's envelope beside it.

  Task list/
      task-list.YYYY-MM-DD.csv: every evidence item with its evidence types,
      the team responsible, how it is collected, its status, and the artifact
      that answers it. Regenerated after every collection run; the newest
      file is current.

How the artifacts got here

  Each file was produced by the Compliance Engine reading the source
  system directly (configuration, settings, logs, scan results), hashed with
  SHA-256 at the moment of collection, and filed with that hash. The hash of
  every artifact is committed to a version-controlled manifest after each
  run, and every artifact is re-downloaded and re-hashed against that
  manifest weekly. The files in this folder are copies of those originals,
  grouped for reading; the originals are kept by the engine outside this
  folder.

What an envelope is

  Every artifact has a <name>.envelope.json next to it: which collector
  produced it, from which system, when, as what identity, which controls it
  claims, the queries it ran, and the artifact's SHA-256. It is the cover
  sheet; it is hashed and verified along with the artifact.

Columns on every file

  Controls, Requirement, EvidenceType, Sha256, SizeBytes, CollectedAt,
  Collector, Status. The Sha256 column is the digest the engine recorded at
  upload and is what the manifest verifies against.
"""


def move_canonicals(store, nodes: Dict[str, dict], confirm: bool = False) -> dict:
    """Move files sitting directly in a requirement folder into ``_Canonical``,
    and repoint the graph's pointer URIs at their new location.

    The item id survives a move, so the manifest and verify are unaffected;
    only the webUrl changes, and that is what the pointer's ``uri`` carries.
    """
    by_item: Dict[str, List[dict]] = {}
    for node in nodes.values():
        for p in node.get("evidence") or []:
            if p.get("external_id"):
                by_item.setdefault(p["external_id"], []).append(p)
    moved: List[Tuple[str, str]] = []
    repointed = 0
    for folder in REQUIREMENT_FOLDERS.values():
        try:
            children = [c for c in store.list_folder(folder) if "file" in c]
        except Exception as exc:  # noqa: BLE001
            if getattr(exc, "status", None) == 404:
                continue
            raise
        if not children:
            continue
        target_id = store.ensure_folder("{}/{}".format(CANONICAL, folder)) if confirm else None
        for child in children:
            moved.append((folder, child["name"]))
            if not confirm:
                continue
            item = store.move_item(child["id"], target_id)
            url = item.get("webUrl")
            for p in by_item.get(child["id"], []):
                if url and p.get("uri") != url:
                    p["uri"] = url
                    repointed += 1
    removed: List[str] = []

    def files_below(path: str) -> bool:
        for c in store.list_folder(path):
            if "file" in c:
                return True
            if "folder" in c and files_below("{}/{}".format(path, c["name"])):
                return True
        return False

    # The root requirement folders and the old _Exports folder hold, at most,
    # browse copies and exports the reconciler and task-list regenerate under
    # the assessor folder. They go once nothing canonical is left in them.
    for folder in list(REQUIREMENT_FOLDERS.values()) + ["_Exports"]:
        try:
            children = store.list_folder(folder)
        except Exception as exc:  # noqa: BLE001
            if getattr(exc, "status", None) == 404:
                continue
            raise
        canonical_left = any("file" in c for c in children) and folder != "_Exports"
        if canonical_left:
            continue
        if confirm:
            store.delete_item(store.ensure_folder(folder))
        removed.append(folder)
    # Anything else at the top of the landing zone that holds no file is a
    # stray (a hand-made folder, a misspelling); the three the engine owns stay.
    try:
        for c in store.list_folder(""):
            name = c.get("name")
            if "folder" not in c or name in (BROWSE, CANONICAL, SUPERSEDED):
                continue
            if files_below(name):
                continue
            if confirm:
                store.delete_item(c["id"])
            removed.append(name)
    except Exception as exc:  # noqa: BLE001
        if getattr(exc, "status", None) != 404:
            raise
    if confirm:
        store.upload_path(None, "{}/{}".format(BROWSE, README_NAME), README_TEXT.encode("utf-8"))
    return {"moved": moved, "repointed": repointed, "removed_folders": removed, "confirmed": confirm}


def sub_requirement_of(control_id: str, nodes: Dict[str, dict]) -> Optional[str]:
    """``PCI-1.2.2.a`` -> ``1.2.2``: the nearest sub-requirement at or above."""
    node_id = control_id
    while node_id and node_id in nodes:
        node = nodes[node_id]
        if node.get("kind") == "sub-requirement":
            return str(node.get("ref") or node_id.split("-", 1)[-1])
        node_id = node.get("parent")
    return None


def desired(nodes: Dict[str, dict]) -> Dict[str, Dict[str, str]]:
    """``{folder: {item_id: role}}`` for every current pointer; role is
    ``artifact`` or ``envelope``. Names come later, from the store."""
    out: Dict[str, Dict[str, str]] = {}
    for control_id, node in nodes.items():
        for pointer in node.get("evidence") or []:
            if pointer.get("superseded_at") or not pointer.get("external_id"):
                continue
            sub = sub_requirement_of(control_id, nodes)
            if not sub:
                continue
            folder = "{}/{}/{}".format(BROWSE, folder_for(control_id), sub)
            bucket = out.setdefault(folder, {})
            bucket[pointer["external_id"]] = "artifact"
            env = pointer.get("envelope") or {}
            if env.get("external_id"):
                bucket[env["external_id"]] = "envelope"
    return out


def reconcile(store, nodes: Dict[str, dict], confirm: bool = False) -> dict:
    """Bring the view folders to the desired set. Returns what was (or would be) done."""
    wanted = desired(nodes)
    names: Dict[str, str] = {}
    for bucket in wanted.values():
        for item_id in bucket:
            if item_id not in names:
                names[item_id] = store.item(item_id)["name"]
    copied: List[Tuple[str, str]] = []
    removed: List[Tuple[str, str]] = []
    kept = 0
    for folder in sorted(wanted):
        want_names = {names[i]: i for i in wanted[folder]}
        folder_id = store.ensure_folder(folder) if confirm else None
        try:
            present = {c["name"]: c for c in store.list_folder(folder) if "file" in c}
        except Exception as exc:  # noqa: BLE001 - absent folder on a dry run
            if getattr(exc, "status", None) != 404:
                raise
            present = {}
        for name, item_id in sorted(want_names.items()):
            if name in present:
                kept += 1
                continue
            copied.append((folder, name))
            if confirm:
                store.copy_item(item_id, folder_id, name)
        for name, child in sorted(present.items()):
            if name not in want_names:
                removed.append((folder, name))
                if confirm:
                    store.delete_item(child["id"])
    return {"folders": len(wanted), "kept": kept, "copied": copied, "removed": removed, "confirmed": confirm}

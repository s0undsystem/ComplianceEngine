"""Start the evidence store over.

Everything the engine has filed in the landing zone goes, and every pointer in
the graph goes with it, so the next collection run is the first run again.
Three folders are the engine's and only those three are touched::

    _Canonical/       the filed artifacts and envelopes
    _Superseded/      earlier artifacts, still verifiable until now
    QSA Evidence/     the browse copies, the task-list exports, the README

Anything else at the top of the landing zone is reported and left alone, and
the year archives sit outside the landing zone altogether, so a reset cannot
reach last year's evidence however it is pointed.

SharePoint keeps deleted items in the site recycle bin for 93 days, which is
the undo for this. The graph's side is undone with git: the pointers being
cleared are in the commit before the reset's.

The manifest is not rewritten here. ``seal`` after a reset writes one with no
artifacts, and the earlier manifests stay in git history as the record of
what was filed before.
"""

from __future__ import annotations

from typing import Dict, List

from .organize import README_NAME, README_TEXT
from .sharepoint import BROWSE, CANONICAL, SUPERSEDED

#: The folders the engine owns. Deleting the folder deletes its tree in one
#: Graph call, which is both faster and more complete than deleting the files
#: one by one and leaving empty sub-requirement folders behind.
ENGINE_FOLDERS = (CANONICAL, SUPERSEDED, BROWSE)


def _walk(store, path: str) -> List[dict]:
    """Every file below ``path``, with the folder it sits in."""
    out: List[dict] = []
    for child in store.list_folder(path):
        name = child.get("name")
        if "folder" in child:
            out += _walk(store, "{}/{}".format(path, name) if path else name)
        elif "file" in child:
            out.append({"folder": path, "name": name, "id": child.get("id"), "size": child.get("size") or 0})
    return out


def plan(store) -> dict:
    """What a reset would remove: per engine folder, the files and bytes under it."""
    folders: Dict[str, dict] = {}
    strays: List[str] = []
    for child in store.list_folder(""):
        name = child.get("name")
        if "folder" in child and name in ENGINE_FOLDERS:
            files = _walk(store, name)
            folders[name] = {"id": child["id"], "files": len(files), "bytes": sum(f["size"] for f in files)}
        else:
            strays.append(name)
    return {
        "folders": folders,
        "strays": sorted(strays),
        "files": sum(f["files"] for f in folders.values()),
        "bytes": sum(f["bytes"] for f in folders.values()),
    }


def clear_pointers(nodes: Dict[str, dict]) -> dict:
    """Drop every evidence pointer from the graph. Returns what was dropped."""
    pointers = controls = 0
    for node in nodes.values():
        held = node.get("evidence") or []
        if not held:
            node.pop("evidence", None)
            continue
        pointers += len(held)
        controls += 1
        del node["evidence"]
    return {"pointers": pointers, "controls": controls}


def apply(store, nodes: Dict[str, dict], confirm: bool = False) -> dict:
    """Remove the engine's folders and clear the graph's pointers.

    Without ``confirm`` nothing changes and the report says what would. With
    it, each engine folder is deleted, the assessors' folder is recreated with
    its README so the share link they were given keeps working, and the
    pointers are cleared in memory; the caller saves the nodes.
    """
    report = plan(store)
    report["confirmed"] = confirm
    report["cleared"] = {"pointers": sum(len(n.get("evidence") or []) for n in nodes.values()),
                         "controls": sum(1 for n in nodes.values() if n.get("evidence"))}
    if not confirm:
        return report
    for name in ENGINE_FOLDERS:
        entry = report["folders"].get(name)
        if entry:
            store.delete_item(entry["id"])
    store.upload_path(None, "{}/{}".format(BROWSE, README_NAME), README_TEXT.encode("utf-8"))
    report["cleared"] = clear_pointers(nodes)
    return report

"""The task list: every evidence item with where its evidence comes from.

The QSA's ask, in their words: a task list to review for completeness and
accuracy against the requirements. One row per evidence item (a testing
procedure, or a sub-requirement that carries evidence types of its own),
with the evidence types the standard names, which team supplies it, whether
it is collected by the engine or by hand, the collector and system, the
current status, the stored artifact, its hash, when it was collected and
when it lapses. Rows exist for items with nothing collected yet, because the
review is of the plan as much as of the pile.
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Dict, List, Optional

from .heatmap import AUTOMATABLE
from .model import ControlGraph

COLUMNS = [
    "requirement", "sub_requirement", "procedure", "title", "evidence_types", "method", "collection",
    "owner_lanes", "planned_collectors", "planned_systems", "status", "applicability",
    "collector", "system", "collected_at", "valid_until", "artifact_name", "artifact_url", "sha256", "detail",
]


def _requirement_of(node_id: str, nodes: Dict[str, dict], kind: str) -> Optional[str]:
    cur = node_id
    while cur and cur in nodes:
        if nodes[cur].get("kind") == kind:
            return str(nodes[cur].get("ref") or cur.split("-", 1)[-1])
        cur = nodes[cur].get("parent")
    return None


def _is_item(node: dict) -> bool:
    return node.get("kind") == "testing-procedure" or (node.get("kind") == "sub-requirement" and bool(node.get("evidence_types")))


def rows(graph: ControlGraph, collectors: Dict[str, dict], now: Optional[datetime] = None) -> List[dict]:
    now = now or datetime.now(timezone.utc)
    nodes = graph.nodes
    claims: Dict[str, List[dict]] = {}
    for cid, d in collectors.items():
        if d.get("enabled") is False:
            continue
        for s in d.get("satisfies") or []:
            claims.setdefault(s["control"], []).append({"collector": cid, "system": d.get("system")})
    out: List[dict] = []
    for node_id, node in nodes.items():
        if not _is_item(node):
            continue
        status = graph.status_of(node_id, now)
        decision = graph.applicability_of(node_id) or {}
        pointers = [p for p in node.get("evidence") or [] if not p.get("superseded_at")]
        pointers.sort(key=lambda p: p.get("collected_at") or "", reverse=True)
        latest = pointers[0] if pointers else {}
        planned = claims.get(node_id, [])
        method = node.get("method") or ""
        collection = ("automated" if planned else "automatable, no collector yet") if method in AUTOMATABLE else \
            ("automated" if planned else "manual")
        out.append({
            "requirement": _requirement_of(node_id, nodes, "requirement") or "",
            "sub_requirement": _requirement_of(node_id, nodes, "sub-requirement") or "",
            "procedure": str(node.get("ref") or node_id.split("-", 1)[-1]),
            "title": node.get("title") or "",
            "evidence_types": "; ".join(node.get("evidence_types") or []),
            "method": method,
            "collection": collection,
            "owner_lanes": "; ".join(l.get("lane", "") for l in node.get("obligations") or []),
            "planned_collectors": "; ".join(sorted({c["collector"] for c in planned})),
            "planned_systems": "; ".join(sorted({c["system"] for c in planned if c.get("system")})),
            "status": status,
            "applicability": (decision.get("status") or "") + (" from " + str(decision.get("effective_from")) if decision.get("effective_from") else ""),
            "collector": latest.get("collector") or "",
            "system": latest.get("system") or "",
            "collected_at": (latest.get("collected_at") or "")[:10],
            "valid_until": (latest.get("expires_at") or "")[:10],
            "artifact_name": (latest.get("uri") or "").rsplit("/", 1)[-1].replace("%20", " ") if latest.get("uri") else "",
            "artifact_url": latest.get("uri") or "",
            "sha256": latest.get("sha256") or "",
            "detail": (latest.get("detail") or "")[:200],
        })
    def key(r):
        return [(0, int(x)) if x.isdigit() else (1, x) for x in r["procedure"].replace(".", " ").split()]
    out.sort(key=key)
    return out


def to_csv(rows_: List[dict]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=COLUMNS, lineterminator="\n")
    w.writeheader()
    for r in rows_:
        w.writerow(r)
    return buf.getvalue()

"""The graph model: coverage traversal and status rollup.

Pure stdlib. The adjacency structure is a plain dict of lists - there is no
graph library here on purpose.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Tuple

#: Relations a coverage claim may chain THROUGH. 'related' is deliberately
#: absent: it is reported as a terminal hop but never traversed past, which is
#: what stops loose associations from drifting into coverage claims.
CHAINABLE_RELATIONS = frozenset({"satisfies", "partially-satisfies"})

#: Higher is a stronger claim.
RELATION_STRENGTH = {"satisfies": 3, "partially-satisfies": 2, "related": 1}

#: Rollup precedence: the first status present in a node's pointers wins.
STATUS_PRECEDENCE = ("fail", "error", "partial", "not-collected", "manual", "pass", "not-applicable")

#: A node with no evidence pointers at all.
NO_EVIDENCE_STATUS = "not-collected"


@dataclass(frozen=True)
class Coverage:
    """One control in another framework that a node's evidence contributes to."""

    id: str
    framework: str
    relation: str
    depth: int
    path: Tuple[str, ...] = field(default=())


def parse_iso(value: str) -> Optional[datetime]:
    """Parse an ISO 8601 datetime, tolerating a trailing 'Z' on 3.10.

    Returns ``None`` if the value is unparseable; callers treat that as
    'cannot reason about time' rather than raising mid-rollup.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


class ControlGraph:
    """Adjacency over control nodes and crosswalk edges.

    Edges are DIRECTED: ``from`` contributes to ``to``. A one-directional
    crosswalk assertion is not silently read as its own converse.
    """

    def __init__(self, nodes_by_id: Dict[str, dict], edges: Iterable[dict]):
        self.nodes: Dict[str, dict] = dict(nodes_by_id)
        self.edges: List[dict] = list(edges)
        self._out: Dict[str, List[Tuple[str, str]]] = {}
        self._children: Dict[str, List[str]] = {}
        for edge in self.edges:
            src, dst, rel = edge.get("from"), edge.get("to"), edge.get("relation")
            if isinstance(src, str) and isinstance(dst, str) and isinstance(rel, str):
                self._out.setdefault(src, []).append((dst, rel))
        for node_id, node in self.nodes.items():
            parent = node.get("parent")
            if isinstance(parent, str):
                self._children.setdefault(parent, []).append(node_id)

    # -- construction -----------------------------------------------------

    @classmethod
    def load(cls, graph_dir=None, schema_dir=None) -> Tuple["ControlGraph", List[str]]:
        """Build a graph straight from the YAML tree. Returns ``(graph, errors)``."""
        from . import loader

        nodes, edges, errors = loader.load_graph(graph_dir, schema_dir)
        return cls(nodes, edges), errors

    # -- lookups ----------------------------------------------------------

    def node(self, node_id: str) -> Optional[dict]:
        return self.nodes.get(node_id)

    def children(self, node_id: str) -> List[str]:
        return sorted(self._children.get(node_id, []))

    def frameworks(self) -> List[str]:
        return sorted({n["framework"] for n in self.nodes.values() if "framework" in n})

    # -- traversal --------------------------------------------------------

    def covered_by(self, node_id: str) -> List[Coverage]:
        """Controls in OTHER frameworks that this node's evidence contributes to.

        Breadth-first over crosswalk edges. A ``related`` edge is reported as a
        terminal hop but is never chained through.
        """
        origin = self.nodes.get(node_id)
        if origin is None:
            raise KeyError(node_id)
        origin_framework = origin.get("framework")

        best: Dict[str, Coverage] = {}
        queue: List[Tuple[str, str, Tuple[str, ...]]] = [(node_id, "", (node_id,))]
        visited = {node_id}

        while queue:
            current, carried, path = queue.pop(0)
            for neighbour, relation in self._out.get(current, []):
                if neighbour == node_id:
                    continue
                effective = _combine(carried, relation)
                target = self.nodes.get(neighbour)
                if target is not None and target.get("framework") != origin_framework:
                    candidate = Coverage(
                        id=neighbour,
                        framework=target.get("framework", "?"),
                        relation=effective,
                        depth=len(path),
                        path=path + (neighbour,),
                    )
                    if _is_better(candidate, best.get(neighbour)):
                        best[neighbour] = candidate
                if relation in CHAINABLE_RELATIONS and neighbour not in visited:
                    visited.add(neighbour)
                    queue.append((neighbour, effective, path + (neighbour,)))

        return sorted(best.values(), key=lambda c: (c.depth, c.framework, c.id))

    # -- status -----------------------------------------------------------

    def status_of(self, node_id: str, now: Optional[datetime] = None) -> str:
        """Roll a node's evidence pointers up to a single status.

        A pointer whose ``expires_at`` has passed is treated as
        ``not-collected`` - stale evidence is absent evidence, not a pass.
        """
        node = self.nodes.get(node_id)
        if node is None:
            raise KeyError(node_id)
        now = now or datetime.now(timezone.utc)
        decision = self.applicability_of(node_id)
        if decision and decision.get("status") == "not-applicable" and _in_effect(decision, now):
            return "not-applicable"
        pointers = node.get("evidence") or []
        if not pointers:
            return NO_EVIDENCE_STATUS
        # A superseded pointer is history, not the current position. It stays
        # on the node because the artifact is still evidence of its period and
        # still verifiable, but a quarter-old pass must not mask this quarter's
        # fail, and a quarter-old fail must not drag down this quarter's pass.
        current = [p for p in pointers if not p.get("superseded_at")] or pointers
        now = now or datetime.now(timezone.utc)
        if node.get("obligations"):
            # Shared responsibility: every lane must be met. See ce.lanes.
            from . import lanes as _lanes

            return _lanes.rollup(_lanes.lane_statuses(node, _pointer_status, now),
                                 _lanes.unlaned(node, _pointer_status, now))
        statuses = {_pointer_status(p, now) for p in current}
        for status in STATUS_PRECEDENCE:
            if status in statuses:
                return status
        return NO_EVIDENCE_STATUS

    def applicability_of(self, node_id: str) -> Optional[dict]:
        """The nearest applicability determination on this node or an ancestor."""
        seen = set()
        current = node_id
        while current and current not in seen:
            seen.add(current)
            node = self.nodes.get(current)
            if node is None:
                return None
            if node.get("applicability"):
                return dict(node["applicability"], declared_on=current)
            current = node.get("parent")
        return None

    def lanes_of(self, node_id: str, now: Optional[datetime] = None) -> List[dict]:
        """Per-lane status for a shared control; empty when it is not shared."""
        from . import lanes as _lanes

        node = self.nodes[node_id]
        now = now or datetime.now(timezone.utc)
        return [dict(lane, status=status)
                for lane, status in _lanes.lane_statuses(node, _pointer_status, now)]

    def coverage_by_framework(self, now: Optional[datetime] = None) -> Dict[str, Dict[str, int]]:
        """Status counts per framework - the heat map's input."""
        now = now or datetime.now(timezone.utc)
        table: Dict[str, Dict[str, int]] = {}
        for node_id, node in self.nodes.items():
            framework = node.get("framework", "?")
            row = table.setdefault(framework, {s: 0 for s in STATUS_PRECEDENCE})
            row[self.status_of(node_id, now)] += 1
        return {fw: table[fw] for fw in sorted(table)}


def _in_effect(decision: dict, now: datetime) -> bool:
    """A determination with no effective date is planned, not in force."""
    when = parse_iso(str(decision.get("effective_from") or "") + ("T00:00:00Z" if decision.get("effective_from") else ""))
    return when is not None and when <= now


def _pointer_status(pointer: dict, now: datetime) -> str:
    status = pointer.get("status", NO_EVIDENCE_STATUS)
    expires = parse_iso(pointer.get("expires_at", ""))
    if expires is not None and expires <= now:
        return NO_EVIDENCE_STATUS
    return status


def _combine(carried: str, relation: str) -> str:
    """Weakest link along a path wins."""
    if not carried:
        return relation
    if carried == relation:
        return relation
    return min((carried, relation), key=lambda r: RELATION_STRENGTH.get(r, 0))


def _is_better(candidate: Coverage, incumbent: Optional[Coverage]) -> bool:
    if incumbent is None:
        return True
    return (candidate.depth, -RELATION_STRENGTH.get(candidate.relation, 0)) < (
        incumbent.depth,
        -RELATION_STRENGTH.get(incumbent.relation, 0),
    )

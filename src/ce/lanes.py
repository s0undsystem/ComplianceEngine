"""Shared responsibility: which lanes must each supply evidence for a control.

One procedure, several teams. 1.3.2.a (outbound traffic restricted) was
answered in 2025 by Cloud with Azure screenshots, by Network with the Palo
Alto outbound rulebase, and by Web & Mobile with the application egress PDF.
Each was a subtask on the QSA's board, and the procedure was not done until
all three were. A status rollup that lights the procedure green when any one
pointer arrives is therefore wrong by construction: the day the firewall
collector ran, 1.3.2.a read "Collected" with two thirds of it missing.

An *obligation* records one lane on one control: the team, the systems that
lane's evidence comes from, and where the split came from. A control with
obligations is satisfied only when every lane has current evidence; with some
lanes met it is ``partial``; with none it is ``not-collected``. A control
without obligations keeps the simple rule, because nothing says it is shared.

Obligations are seeded from the 2025 board (a task split into per-team
subtasks is the QSA telling us the responsibility was shared) and then live in
the YAML like everything else, so a lane can be added when a system enters
scope or removed when one leaves, in a reviewed diff.
"""

from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional, Tuple

#: Board spellings -> the owner vocabulary in graph/systems/systems.yaml.
TEAM_ALIASES = {
    "webmob": "Web & Mobile", "web & mobile": "Web & Mobile", "web and mobile": "Web & Mobile",
    "networking": "Network", "network": "Network",
    "ucs": "Unified Communications", "unified communications": "Unified Communications",
    "soc": "Cybersecurity", "cybersecurity": "Cybersecurity", "cyber": "Cybersecurity",
    "salesforce": "SalesForce",
    "seo": "Service Excellence Operations", "service excellence operations": "Service Excellence Operations",
    "cloud": "Cloud", "server": "Server", "safety": "Safety", "facilities": "Facilities",
    "data services": "Data Services", "desktop support": "Desktop Support", "grc": "GRC",
    "finance": "Finance", "warehouse": "Warehouse", "engagement service": "Engagement Service",
}
_ALIAS_RE = re.compile(
    r"(?<![A-Za-z&])(" + "|".join(sorted((re.escape(a) for a in TEAM_ALIASES), key=len, reverse=True))
    + r")(?![A-Za-z])", re.I)


def normalize_team(text: Optional[str]) -> Optional[str]:
    """The canonical team named in a subtask title, or None."""
    if not text:
        return None
    found = _ALIAS_RE.search(text)
    return TEAM_ALIASES[found.group(1).lower()] if found else None


# --------------------------------------------------------------------------
# status
# --------------------------------------------------------------------------


def lane_matches(lane: dict, pointer: dict) -> bool:
    """Does this pointer's evidence belong to this lane?

    By system when the lane names systems, or by an explicit ``lane`` on the
    pointer (a manual capture saying "this is the Cloud half").
    """
    if pointer.get("lane") and pointer["lane"] == lane.get("lane"):
        return True
    system = pointer.get("system")
    return bool(system) and system in (lane.get("systems") or [])


def unlaned(node: dict, pointer_status, now) -> bool:
    """Is there current, non-expired evidence that no lane matches?"""
    from .model import NO_EVIDENCE_STATUS

    pointers = node.get("evidence") or []
    current = [p for p in pointers if not p.get("superseded_at")] or pointers
    lanes = node.get("obligations") or []
    return any(pointer_status(p, now) != NO_EVIDENCE_STATUS and not any(lane_matches(l, p) for l in lanes)
               for p in current)


def lane_statuses(node: dict, pointer_status, now) -> List[Tuple[dict, str]]:
    """``(lane, status)`` for each obligation, using the same pointer rules
    as the plain rollup (superseded ignored, expired is not-collected)."""
    from .model import NO_EVIDENCE_STATUS, STATUS_PRECEDENCE

    pointers = node.get("evidence") or []
    current = [p for p in pointers if not p.get("superseded_at")] or pointers
    out = []
    for lane in node.get("obligations") or []:
        mine = {pointer_status(p, now) for p in current if lane_matches(lane, p)}
        status = NO_EVIDENCE_STATUS
        for candidate in STATUS_PRECEDENCE:
            if candidate in mine:
                status = candidate
                break
        out.append((lane, status))
    return out


def rollup(lanes: List[Tuple[dict, str]], unlaned_evidence: bool = False) -> str:
    """Combine lane statuses into the control's status.

    ``unlaned_evidence`` says current evidence exists that no lane claims
    (a system the 2025 board never split a subtask for). That is progress
    the lanes cannot see, so it reads partial rather than nothing; the lanes
    still have to be met for the control to pass.
    """
    from .model import NO_EVIDENCE_STATUS, STATUS_PRECEDENCE

    statuses = [s for _lane, s in lanes]
    if not statuses:
        return NO_EVIDENCE_STATUS
    missing = [s for s in statuses if s == NO_EVIDENCE_STATUS]
    if len(missing) == len(statuses):
        return "partial" if unlaned_evidence else NO_EVIDENCE_STATUS
    if missing:
        # Some lanes have evidence, some do not. A fail in a met lane still
        # outranks partial: a finding is a finding whoever else is late.
        return "fail" if "fail" in statuses else "partial"
    for candidate in STATUS_PRECEDENCE:
        if candidate in statuses:
            return candidate
    return NO_EVIDENCE_STATUS


# --------------------------------------------------------------------------
# seeding from the 2025 board
# --------------------------------------------------------------------------


def seed(dump: dict, nodes: Dict[str, dict], systems: Dict[str, dict]) -> Dict[str, List[dict]]:
    """Propose obligations from per-team subtasks on the QSA board.

    Only controls whose 2025 task was split across two or more teams get
    obligations; a single-lane control is not shared and keeps the plain
    rule. Each lane's systems are the control's firm sources owned by that
    team, so the firewall collector satisfies the Network lane of 1.3.2.a and
    nothing else.
    """
    from . import source_infer

    owner_of = {slug: (rec.get("owner") or "") for slug, rec in systems.items()}
    lanes: Dict[str, Dict[str, dict]] = {}
    for _project, task, depth in source_infer.iter_tasks(dump):
        if depth != 1:
            continue
        team = normalize_team(task.get("name"))
        if not team:
            continue
        parent_ref = None
        node_id, _widened = source_infer._resolve_node(
            source_infer.task_procedure_ref(task, parent_ref), nodes)
        if node_id is None:
            continue
        lane = lanes.setdefault(node_id, {}).setdefault(team, {
            "lane": team, "systems": [], "basis": "2025 board subtask", "subtasks": []})
        lane["subtasks"].append((task.get("name") or "").strip())

    proposals: Dict[str, List[dict]] = {}
    for node_id, by_team in lanes.items():
        if len(by_team) < 2:
            continue
        node = nodes[node_id]
        firm = {s.get("system") for s in node.get("sources") or []
                if s.get("system") and s.get("confidence") != "low"}
        out = []
        for team, lane in sorted(by_team.items()):
            lane["systems"] = sorted(s for s in firm if owner_of.get(s) == team)
            lane["basis"] = "2025 board: {}".format("; ".join(sorted(set(lane["subtasks"])))[:200])
            del lane["subtasks"]
            out.append(lane)
        proposals[node_id] = out
    return proposals


def apply(proposals: Dict[str, List[dict]], nodes: Dict[str, dict]) -> int:
    """Write proposals onto nodes that have no obligations yet. Hand-edited
    obligations are never overwritten; that is what the YAML is for."""
    changed = 0
    for node_id, lanes in proposals.items():
        node = nodes.get(node_id)
        if node is None or node.get("obligations"):
            continue
        node["obligations"] = lanes
        changed += 1
    return changed


def fill_lane_systems(nodes: Dict[str, dict], systems: Dict[str, dict]) -> int:
    """A lane with no systems named is satisfied by evidence from any system
    that team owns. The 2025 seed could only name systems an attachment
    identified; most Cloud lanes named none, so a Microsoft collector's
    pointer (system: azure, owned by Cloud) could not satisfy them. Filling
    from the owner map makes "the Cloud lane" mean what it says. Lanes that
    already name systems are left alone."""
    by_owner: Dict[str, List[str]] = {}
    for slug, rec in systems.items():
        if rec.get("owner") and rec.get("status") != "retired":
            by_owner.setdefault(rec["owner"], []).append(slug)
    changed = 0
    marker = "; systems = all owned by the team"
    for node in nodes.values():
        for lane in node.get("obligations") or []:
            auto_filled = marker in (lane.get("basis") or "")
            if (not lane.get("systems") or auto_filled) and by_owner.get(lane.get("lane")):
                wanted = sorted(by_owner[lane["lane"]])
                if lane.get("systems") != wanted:
                    lane["systems"] = wanted
                    changed += 1
                if not auto_filled:
                    lane["basis"] = (lane.get("basis") or "") + marker
    return changed


def backfill_pointer_systems(nodes: Dict[str, dict], collectors: Dict[str, dict]) -> int:
    """Stamp ``system`` on pointers written before pointers carried one."""
    system_of = {cid: d.get("system") for cid, d in collectors.items()}
    changed = 0
    for node in nodes.values():
        for pointer in node.get("evidence") or []:
            if not pointer.get("system") and system_of.get(pointer.get("collector")):
                pointer["system"] = system_of[pointer["collector"]]
                changed += 1
    return changed

"""Raw Asana dump -> proposed `sources` and candidate owners.

The QSA workbook says *what kind* of system holds each control's evidence; it
never says which product. The Asana boards are where products get named, so this
module reads a dump written by :mod:`ce.asana_pull` and proposes source
pointers against the vocabulary in ``graph/systems/``.

Signal, strongest first
-----------------------
1. **Attachment filenames.** By far the most reliable. Requirement 1 alone
   yields ``CDE-PA-AntiSpoofing.docx`` and
   ``SITEA-CDE-Full-export_policies_security_rulebase_...csv`` - "PA" and
   "security_rulebase" are PAN-OS terminology. Filenames only; blobs are never
   downloaded.
2. **Subtask names.** They carry the responsible team AND the procedure ref -
   ``1.2.2.b - Network (Change Control Records)`` - so a team attributes to an
   exact node rather than to a whole board.
3. **Comment text.** Occasionally explicit ("attach an export of the Palo Alto
   policies") but sparse: across Requirement 1's 107 comments there is exactly
   one product name. Useful, not load-bearing.

Every proposal records ``basis: comment-mined``, a ``confidence``, and a
``seen_at`` permalink, so an inference is always traceable and never mistaken
for a confirmed fact. Nothing here writes a ``confirmed`` pointer - only a human
does that.

Deliberately NOT inferred
-------------------------
* **Evidence status.** Asana completion state and the QSA acceptance field are
  not compliance status. Status comes from collectors.
* **Owner.** A team named on a subtask is a *candidate* owner and lands in the
  review report, not in ``owner``. The assignee is not the accountable owner.
"""

from __future__ import annotations

import json
import re
from collections import OrderedDict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from . import qsa_import

#: Teams that appear as a subtask-name prefix or on `Teams Responsible`.
#: Taken from the Asana custom-field option list rather than invented.
KNOWN_TEAMS = (
    "GRC", "Network", "Cloud", "Server", "Web & Mobile", "SalesForce",
    "Desktop Support", "Service Excellence Operations", "Data Services",
    "Unified Communications", "Safety", "Warehouse", "Engagement Service",
    "Finance", "SOC", "Cybersecurity",
)

#: Leading words that mark a pasted screenshot rather than an exported artifact.
# `(?![A-Za-z])` rather than `\b`: underscore is a word character, so `\b`
# would not fire in "image_2.png".
_NOISE_PREFIX = re.compile(
    r"^(image|screenshot|screen[\s_-]?shot|pasted(\s+image)?)(?![A-Za-z])", re.I
)
_IMAGE_SUFFIX = re.compile(r"\.(png|jpe?g|gif|heic|webp|bmp|tiff?)$", re.I)
#: Words allowed to survive in a screenshot filename's date/time tail.
_NOISE_FILLER = re.compile(r"^(at|am|pm|copy)$", re.I)

#: A procedure ref anywhere in a subtask name, e.g. "1.2.2.b - Network (...)".
_REF_IN_NAME = re.compile(r"\b(\d+(?:\.\d+)+(?:\.[a-z])?)\b")

#: Confidence per signal. Filenames beat prose because a filename is produced by
#: the tool itself, while a comment is somebody typing.
CONFIDENCE = {
    "attachment": "medium",
    "screenshot-context": "medium",
    "comment": "low",
    "task-notes": "low",
    "screenshot-ambiguous": "low",
}


# --------------------------------------------------------------------------
# reading the dump
# --------------------------------------------------------------------------


def load_dump(dump_path: Path) -> dict:
    if not Path(dump_path).is_file():
        raise FileNotFoundError("no such dump: {}".format(dump_path))
    with open(dump_path, encoding="utf-8") as fh:
        dump = json.load(fh)
    if "projects" not in dump:
        raise ValueError("{}: not an asana dump (no 'projects')".format(dump_path))
    return dump


def iter_tasks(dump: dict) -> Iterable[Tuple[dict, dict, int]]:
    """Yield ``(project, task, depth)`` for every task and subtask in the dump."""

    def walk(project, tasks, depth):
        for task in tasks:
            yield project, task, depth
            yield from walk(project, task.get("subtasks") or [], depth + 1)

    for project in dump.get("projects") or []:
        yield from walk(project, project.get("tasks") or [], 0)


def custom_field(task: dict, name: str) -> Optional[str]:
    """Read a custom field by NAME.

    Never by gid: the twelve boards each carry their own duplicate copies of the
    same ten fields, so gids differ per board. Names drift in case too
    ("Uploaded To Asgard" / "Uploaded to Asgard"), hence the casefold compare.
    """
    wanted = name.casefold()
    for field in task.get("custom_fields") or []:
        if (field.get("name") or "").casefold() == wanted:
            return field.get("display_value")
    return None


# --------------------------------------------------------------------------
# resolving a task to a node
# --------------------------------------------------------------------------


def task_procedure_ref(task: dict, parent_ref: Optional[str] = None) -> Optional[str]:
    """Which control node this task is about.

    A top-level task is parsed exactly as the workbook row was, so the two
    agree. A subtask usually names its own ref ("1.2.2.b - Network (...)"); when
    it does not ("Cloud - 1.2.1") the leading numeric ref is used, and failing
    that it inherits its parent's.
    """
    name = task.get("name") or ""
    notes = task.get("notes") or ""

    match = qsa_import._TASK_REF.match(name.strip())
    if match:
        return qsa_import._recover_procedure_ref(
            match.group(1), qsa_import.numeric_ref(match.group(1)), notes
        )

    found = _REF_IN_NAME.search(name)
    if found:
        return found.group(1)
    return parent_ref


def team_from_name(name: str) -> Optional[str]:
    """The responsible team named in a subtask title, if any."""
    text = name or ""
    for team in sorted(KNOWN_TEAMS, key=len, reverse=True):
        if re.search(r"(?<![A-Za-z])" + re.escape(team) + r"(?![A-Za-z])", text, re.I):
            return team
    return None


# --------------------------------------------------------------------------
# matching text to systems
# --------------------------------------------------------------------------


def build_matchers(systems: Dict[str, dict]) -> List[Tuple[str, "re.Pattern"]]:
    """Compile each system's ``match`` substrings into one pattern per system.

    Systems marked ``role: destination`` are skipped. Evidence is filed INTO a
    destination, so proposing one as a control's source would invert the claim -
    without this, "uploaded to Asgard" makes Asgard the source of the evidence
    it merely received.
    """
    matchers = []
    for system_id, record in sorted(systems.items()):
        if record.get("role") == "destination":
            continue
        needles = [n for n in (record.get("match") or []) if n]
        if not needles:
            continue
        alternation = "|".join(re.escape(n) for n in sorted(needles, key=len, reverse=True))
        matchers.append((system_id, re.compile(alternation, re.I)))
    return matchers


def systems_in(text: str, matchers) -> List[str]:
    if not text:
        return []
    return sorted({sid for sid, pattern in matchers if pattern.search(text)})


def is_noise_attachment(name: str) -> bool:
    """True for a pasted screenshot, which names nothing.

    Requirement 1 alone has nine ``image.png`` and six
    ``Screenshot 2026-01-09 at 9.20.04 AM.png`` attachments.

    Anything left after the leading noise word and the extension must be pure
    date/time filler. That guard matters: ``image_palo_alto_rulebase.png`` is a
    real signal and must NOT be discarded just because it starts with "image".
    """
    text = (name or "").strip()
    if not _IMAGE_SUFFIX.search(text) or not _NOISE_PREFIX.match(text):
        return False
    remainder = _IMAGE_SUFFIX.sub("", _NOISE_PREFIX.sub("", text))
    for word in re.findall(r"[A-Za-z]+", remainder):
        if not _NOISE_FILLER.match(word):
            return False
    return True


# --------------------------------------------------------------------------
# the inference pass
# --------------------------------------------------------------------------


class Proposal:
    """One proposed source pointer, plus why."""

    __slots__ = ("node_id", "system", "signal", "detail", "seen_at")

    def __init__(self, node_id, system, signal, detail, seen_at):
        self.node_id = node_id
        self.system = system
        self.signal = signal
        self.detail = detail
        self.seen_at = seen_at

    def as_pointer(self) -> dict:
        pointer = OrderedDict()
        pointer["system"] = self.system
        pointer["basis"] = "comment-mined"
        pointer["confidence"] = CONFIDENCE.get(self.signal, "low")
        pointer["detail"] = self.detail
        if self.seen_at:
            pointer["seen_at"] = self.seen_at
        return pointer


def infer(
    dump: dict,
    nodes: Dict[str, dict],
    systems: Dict[str, dict],
) -> Tuple[Dict[str, List[Proposal]], Dict[str, set], List[dict]]:
    """Mine the dump.

    Returns ``(proposals_by_node, teams_by_node, unresolved)`` where
    ``unresolved`` describes tasks that could not be tied to a known node -
    reported rather than dropped, because a task nobody can place is exactly
    the kind of thing worth looking at.
    """
    matchers = build_matchers(systems)
    proposals: Dict[str, List[Proposal]] = {}
    teams: Dict[str, set] = {}
    unresolved: List[dict] = []
    widened: List[dict] = []
    parent_refs: Dict[str, Optional[str]] = {}

    for project, task, depth in iter_tasks(dump):
        parent_gid = (task.get("parent") or {}).get("gid")
        ref = task_procedure_ref(task, parent_refs.get(parent_gid))
        parent_refs[task["gid"]] = ref

        node_id, fallback = _resolve_node(ref, nodes)
        if node_id is None:
            unresolved.append({
                "gid": task.get("gid"),
                "name": (task.get("name") or "")[:100],
                "project": project.get("name"),
                "ref": ref,
                "reason": "no ref parsed" if not ref else "ref not in graph",
            })
            continue
        if fallback:
            widened.append({
                "gid": task.get("gid"),
                "name": (task.get("name") or "")[:100],
                "project": project.get("name"),
                "asked_for": ref,
                "attributed_to": node_id,
            })

        permalink = task.get("permalink_url")

        # 1. responsible teams - candidate owners, never written to `owner`
        for source in (team_from_name(task.get("name") or ""),
                       custom_field(task, "Teams Responsible")):
            if source:
                for part in re.split(r",\s*", source):
                    part = part.strip()
                    if part:
                        teams.setdefault(node_id, set()).add(part)

        # 2. attachment filenames - the strongest product signal
        for attachment in task.get("attachments") or []:
            name = attachment.get("name") or ""
            if is_noise_attachment(name):
                continue
            for system_id in systems_in(name, matchers):
                _add(proposals, Proposal(
                    node_id, system_id, "attachment",
                    "named by attachment {!r}".format(name),
                    attachment.get("permanent_url") or permalink,
                ))

        # 3. comment threads
        for story in task.get("stories") or []:
            text = story.get("text") or ""
            for system_id in systems_in(text, matchers):
                _add(proposals, Proposal(
                    node_id, system_id, "comment",
                    "named in a comment by {}".format(
                        (story.get("created_by") or {}).get("name", "someone")
                    ),
                    permalink,
                ))

        # 4. unattributed screenshots, placed by the thread they hang on
        #
        # A screenshot filename names nothing - is_noise_attachment() exists
        # to throw it away. But the task it hangs on frequently names the
        # system in prose, and an image sitting next to that naming is very
        # likely a view of it. This is the signal that placed 22 anonymous
        # Requirement 10 images as Log Analytics without opening one.
        #
        # It is only worth a medium when the thread names exactly ONE system.
        # Where several are named the image could be any of them, so the
        # proposal drops to low rather than being asserted or dropped.
        shots = [
            a for a in (task.get("attachments") or [])
            if is_noise_attachment(a.get("name") or "")
        ]
        if shots:
            context = " ".join(
                [task.get("name") or "", task.get("notes") or ""]
                + [story.get("text") or "" for story in (task.get("stories") or [])]
            )
            named = systems_in(context, matchers)
            for system_id in named:
                _add(proposals, Proposal(
                    node_id, system_id,
                    "screenshot-context" if len(named) == 1
                    else "screenshot-ambiguous",
                    "{} unlabelled screenshot(s) on a task whose thread names "
                    "{}".format(
                        len(shots),
                        system_id if len(named) == 1
                        else "{} systems".format(len(named)),
                    ),
                    permalink,
                ))

        # 5. the ask written on a subtask
        if depth > 0:
            for system_id in systems_in(task.get("notes") or "", matchers):
                _add(proposals, Proposal(
                    node_id, system_id, "task-notes",
                    "named in the evidence request on {!r}".format(
                        (task.get("name") or "")[:60]
                    ),
                    permalink,
                ))

    return proposals, teams, unresolved, widened


def _resolve_node(
    ref: Optional[str], nodes: Dict[str, dict]
) -> Tuple[Optional[str], bool]:
    """Map a task's ref to a node id, widening to the parent if need be.

    Asana and the workbook do not always agree on procedure letters: a subtask
    says ``7.3.1.a`` where the workbook produced only the unlettered ``7.3.1``,
    because PCI DSS numbers a sole procedure the same as its requirement. Rather
    than invent a ``7.3.1.a`` node or throw the signal away, the claim is
    attributed to the parent - less specific, but certainly correct. Widening is
    tracked so the report shows where precision was lost.
    """
    if not ref:
        return None, False
    exact = qsa_import.ID_PREFIX + ref
    if exact in nodes:
        return exact, False
    if qsa_import.has_letter(ref):
        parent = qsa_import.ID_PREFIX + qsa_import.numeric_ref(ref)
        if parent in nodes:
            return parent, True
    return None, False


def _add(proposals: Dict[str, List[Proposal]], proposal: Proposal) -> None:
    """Keep the strongest signal per (node, system) and drop weaker repeats."""
    bucket = proposals.setdefault(proposal.node_id, [])
    # Ranked by how much the signal is worth, which is not the same as how
    # loud it is. An attachment filename was written by the tool that produced
    # the evidence. A screenshot placed by its own thread is corroborated by
    # two things agreeing - the image and the prose beside it - so it outranks
    # either alone. An ambiguous screenshot names several systems and settles
    # nothing, so it ranks with a bare comment.
    rank = {
        "attachment": 4,
        "screenshot-context": 3,
        "task-notes": 2,
        "comment": 1,
        "screenshot-ambiguous": 1,
    }
    for i, existing in enumerate(bucket):
        if existing.system == proposal.system:
            if rank.get(proposal.signal, 0) > rank.get(existing.signal, 0):
                bucket[i] = proposal
            return
    bucket.append(proposal)


# --------------------------------------------------------------------------
# merging into the graph
# --------------------------------------------------------------------------


def merge_into_nodes(
    nodes: Dict[str, dict],
    proposals: Dict[str, List[Proposal]],
) -> Tuple[int, int, int]:
    """Add proposed pointers to node dicts in memory.

    A ``confirmed`` pointer is never touched - a human's judgement outranks an
    inference, permanently.

    A previously *mined* pointer for the same system IS replaced when the new
    proposal is more confident. Without that, sharpening the miner had no
    effect on any node it had already written to: the first run's guess, made
    with a thinner vocabulary and fewer signals, would outlive every
    improvement after it. An inference is only worth keeping while it is the
    best one available.

    Returns ``(nodes_touched, pointers_added, pointers_upgraded)``.
    """
    strength = {"low": 1, "medium": 2, "high": 3}
    touched = added = upgraded = 0
    for node_id, items in proposals.items():
        node = nodes.get(node_id)
        if node is None:
            continue
        existing = list(node.get("sources") or [])
        confirmed = {
            s.get("system") for s in existing if s.get("basis") == "confirmed"
        }
        mined_at = {
            s.get("system"): i for i, s in enumerate(existing)
            if s.get("basis") == "comment-mined" and s.get("system")
        }
        changed = False
        for proposal in sorted(items, key=lambda p: p.system):
            if proposal.system in confirmed:
                continue
            pointer = proposal.as_pointer()
            index = mined_at.get(proposal.system)
            if index is None:
                existing.append(pointer)
                mined_at[proposal.system] = len(existing) - 1
                added += 1
                changed = True
            elif (strength.get(pointer.get("confidence"), 0)
                  > strength.get(existing[index].get("confidence"), 0)):
                existing[index] = pointer
                upgraded += 1
                changed = True
        if changed:
            node["sources"] = existing
            touched += 1
    return touched, added, upgraded


# --------------------------------------------------------------------------
# review report
# --------------------------------------------------------------------------

REVIEW_REPORT = "source-review.md"


def build_report(
    dump: dict,
    proposals: Dict[str, List[Proposal]],
    teams: Dict[str, set],
    unresolved: List[dict],
    systems: Dict[str, dict],
    nodes: Dict[str, dict],
    dump_path: Path,
    widened: Optional[List[dict]] = None,
) -> str:
    """Every inference, with the evidence for it, for a human to accept."""
    lines: List[str] = []
    add = lines.append
    flat = [p for items in proposals.values() for p in items]

    add("# Source inference review")
    add("")
    add("Dump: `{}`  (pulled {})".format(dump_path, dump.get("pulled_at", "?")))
    add("")
    add("Git-ignored. Every pointer below is an INFERENCE recorded as")
    add("`basis: comment-mined`. None is a confirmed fact - promote by hand.")
    add("")
    add("## Counts")
    add("")
    add("| | |")
    add("|---|---|")
    add("| boards read | {} |".format(len(dump.get("projects") or [])))
    add("| source pointers proposed | {} |".format(len(flat)))
    add("| nodes given a source | {} of {} |".format(len(proposals), len(nodes)))
    add("| nodes given a candidate team | {} |".format(len(teams)))
    add("| tasks not tied to a node | {} |".format(len(unresolved)))
    add("| tasks widened to a parent node | {} |".format(len(widened or [])))
    add("")

    by_signal: Dict[str, int] = {}
    by_system: Dict[str, int] = {}
    for p in flat:
        by_signal[p.signal] = by_signal.get(p.signal, 0) + 1
        by_system[p.system] = by_system.get(p.system, 0) + 1

    add("## By signal")
    add("")
    add("An attachment filename is produced by the tool itself, so it outranks")
    add("somebody typing a product name into a comment.")
    add("")
    add("| signal | confidence | pointers |")
    add("|---|---|---|")
    for signal, count in sorted(by_signal.items(), key=lambda kv: -kv[1]):
        add("| {} | {} | {} |".format(signal, CONFIDENCE.get(signal, "low"), count))
    add("")
    add("## By system")
    add("")
    add("| system | status | pointers |")
    add("|---|---|---|")
    for system_id, count in sorted(by_system.items(), key=lambda kv: -kv[1]):
        add("| {} | {} | {} |".format(
            system_id, (systems.get(system_id) or {}).get("status", "?"), count))
    add("")

    skipped = sorted(
        sid for sid, rec in systems.items() if rec.get("role") == "destination"
    )
    if skipped:
        add("Skipped as `role: destination` (evidence goes INTO these, not out): {}".format(
            ", ".join("`{}`".format(s) for s in skipped)))
        add("")

    add("## Proposed pointers ({})".format(len(flat)))
    add("")
    for node_id in sorted(proposals, key=lambda n: qsa_import.ref_sort_key(n[4:])):
        node = nodes.get(node_id) or {}
        add("### `{}` - {}".format(node_id, node.get("title", "")))
        add("")
        tech = node.get("technology") or []
        add("- method: `{}`  technology: {}".format(
            node.get("method", "?"),
            ", ".join("`{}`".format(t) for t in tech) or "_none_"))
        for p in sorted(proposals[node_id], key=lambda x: x.system):
            add("- **`{}`** ({}, {}) - {}".format(
                p.system, p.signal, CONFIDENCE.get(p.signal, "low"), p.detail))
            if p.seen_at:
                add("  - {}".format(p.seen_at))
        add("")

    add("## Candidate owners ({} nodes)".format(len(teams)))
    add("")
    add("NOT written to `owner`. A team named on a subtask is who did the work,")
    add("which is not the same as who is accountable for the control.")
    add("")
    add("| node | teams |")
    add("|---|---|")
    for node_id in sorted(teams, key=lambda n: qsa_import.ref_sort_key(n[4:])):
        add("| `{}` | {} |".format(node_id, ", ".join(sorted(teams[node_id]))))
    add("")

    if unresolved:
        add("## Tasks not tied to a node ({})".format(len(unresolved)))
        add("")
        add("Reported rather than dropped - a task nobody can place is worth a look.")
        add("")
        for item in unresolved[:60]:
            add("- _{}_ `{}` - {} ({})".format(
                item["reason"], item.get("ref"), item["name"], item["project"]))
        if len(unresolved) > 60:
            add("- ... and {} more".format(len(unresolved) - 60))
        add("")

    if widened:
        add("## Attributed to a parent node ({})".format(len(widened)))
        add("")
        add("Asana cited a lettered procedure the workbook never produced, so the")
        add("claim landed on the parent instead. Correct but less specific.")
        add("")
        for item in widened[:40]:
            add("- `{}` asked for `{}` - {}".format(
                item["attributed_to"], item["asked_for"], item["name"]))
        if len(widened) > 40:
            add("- ... and {} more".format(len(widened) - 40))
        add("")

    add("## Not inferred, on purpose")
    add("")
    add("| | why |")
    add("|---|---|")
    add("| evidence status | Asana completion is not compliance status |")
    add("| QSA acceptance | an assessor verdict is `attestation`, set by a human |")
    add("| `owner` | the working team is not the accountable owner |")
    add("| attachment contents | Compliance Engine holds pointers, never blobs |")
    add("")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------


def infer_sources(dump_path: str, confirm: bool = False) -> None:
    """Mine a dump for source pointers. Writes only with ``confirm``."""
    from . import loader, qsa_import as qi

    path = Path(dump_path)
    dump = load_dump(path)
    nodes, _edges, errors = loader.load_graph()
    systems, _system_errors = loader.load_systems()
    if errors:
        raise RuntimeError(
            "the graph has {} validation problem(s); fix those first "
            "(python cli.py validate)".format(len(errors))
        )

    proposals, teams, unresolved, widened = infer(dump, nodes, systems)
    flat = [p for items in proposals.values() for p in items]

    print("Asana dump -> proposed sources")
    print("")
    print("  boards read                {}".format(len(dump.get("projects") or [])))
    print("  source pointers proposed   {}".format(len(flat)))
    print("  nodes given a source       {} of {}".format(len(proposals), len(nodes)))
    print("  nodes given a team         {}".format(len(teams)))
    print("  tasks not tied to a node   {}".format(len(unresolved)))
    print("  tasks widened to a parent  {}".format(len(widened)))
    print("")
    counts: Dict[str, int] = {}
    for p in flat:
        counts[p.system] = counts.get(p.system, 0) + 1
    for system_id, count in sorted(counts.items(), key=lambda kv: -kv[1]):
        print("    {:<20} {}".format(system_id, count))
    print("")
    print("  NOT inferred: evidence status, QSA acceptance, owner, blobs")

    if not confirm:
        print("")
        print("Nothing written. Re-run with --confirm to merge into")
        print("  {}/  and write {}".format(qi.OUTPUT_DIR, REVIEW_REPORT))
        return

    touched, added, upgraded = merge_into_nodes(nodes, proposals)
    pci = [n for n in nodes.values() if n.get("framework") == qi.FRAMEWORK]
    pci.sort(key=lambda n: qsa_import.ref_sort_key(n["ref"]))

    # Keep the workbook provenance the import recorded - this pass enriches the
    # files, it does not become their origin.
    out_dir = loader.REPO_ROOT / qi.OUTPUT_DIR
    provenance = qi.read_provenance(out_dir / "1.yaml", "the QSA workbook")
    provenance = "{} (sources enriched from {})".format(provenance, path.name)
    qi.write_nodes(pci, provenance, out_dir)

    report = loader.REPO_ROOT / REVIEW_REPORT
    report.write_text(
        build_report(dump, proposals, teams, unresolved, systems, nodes, path, widened),
        encoding="utf-8",
    )
    print("")
    print("merged {} pointer(s) into {} node(s){}".format(
        added, touched,
        ", upgrading {} that a weaker pass had written".format(upgraded)
        if upgraded else ""))
    print("wrote {}".format(report.name))
    print("")
    print("Now run:  python cli.py validate")

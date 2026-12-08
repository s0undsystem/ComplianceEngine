"""QSA workbook CSV -> control node YAML.

The QSA hands us one flat CSV: one row per *evidence artifact they want*, not one
row per control. This module turns that into the PCI DSS tree.

How the tree is recovered
-------------------------
The ``Task`` column starts with a requirement ref, but many rows share one -
Requirement 11 alone has six rows for 11.6.1. The ref alone is therefore not a
node identity. The ``Description`` column solves it: its "Defined Approach
Testing Procedures" section names the *lettered* testing procedure, so
``1.2.1 (CONFIGURATION SETTINGS)`` and ``1.2.1 (CONFIGURATION STANDARDS)``
resolve to ``1.2.1.b`` and ``1.2.1.a``. Recovery succeeds on every row of the
2025 workbook.

Where a procedure is numbered identically to its requirement (PCI DSS does this
when there is exactly one procedure) no separate child is invented: the
requirement node itself carries the classification.

What is deliberately dropped
----------------------------
* ``Type`` and ``Assessment Status`` - constant across every row, no information.
* ``Due Date`` - empty on every row.
* ``#`` - insertion order only; the tree sorts by parsed ref instead.
* The requirement and testing-procedure prose - verbatim licensed PCI DSS text,
  plus the assessor's own guidance. It goes to the git-ignored sidecar and never
  into the graph. Titles are composed by :mod:`ce.paraphrase`.

Human-owned fields survive a re-import
--------------------------------------
``owner``, ``source_url``, ``evidence``, ``sources`` and ``attestation`` are
carried forward from any node that already exists. Everything else is derived
and gets rebuilt, so re-running the import cannot quietly overwrite real work.
Nodes that exist today but are absent from the workbook are reported, never
silently dropped.
"""

from __future__ import annotations

import csv
import json
import re
from collections import OrderedDict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from . import asks, classify, paraphrase

REVIEW_REPORT = "import-review.md"
OUTPUT_DIR = "graph/pci-dss"
VERBATIM_DIR = ".qsa-verbatim"
VERBATIM_FILE = "qsa-source.json"
FRAMEWORK = "PCI"
ID_PREFIX = "PCI-"
SOURCE_URL = "https://www.pcisecuritystandards.org/document_library/"

#: Fields a human owns. Never regenerated; carried forward on re-import.
PRESERVED_FIELDS = ("owner", "source_url", "evidence", "sources", "attestation")

#: Leading ref in the Task column. Accepts a trailing letter because a handful
#: of rows are filed under the procedure rather than the requirement.
_TASK_REF = re.compile(r"^\s*(\d+(?:\.\d+)+(?:\.[a-z])?)\b")
#: A lettered procedure ref anywhere in the Description.
_PROC_REF = re.compile(r"\b(\d+(?:\.\d+)+\.[a-z])\b")
#: An unlettered procedure ref, recognised by the verb that follows it.
_BARE_PROC_REF = re.compile(
    r"\b(\d+(?:\.\d+)+)\s+(?:Examine|Interview|Observe|Review|Inspect|Additional|If |For )"
)
_GUIDANCE_SPLIT = re.compile(r"Assessor\s*Guidance", re.I)
_PROC_HEADER = re.compile(r"Defined\s+Approach\s+Testing\s+Procedures", re.I)
_VERB = re.compile(
    r"\b(Examine|Interview|Observe|Review|Inspect)\b", re.I
)


# --------------------------------------------------------------------------
# parsing
# --------------------------------------------------------------------------


class Row:
    """One parsed workbook row."""

    __slots__ = (
        "qsa_id", "requirement_ref", "procedure_ref", "evidence_label",
        "verb", "method", "technology", "task", "description",
        "ask_flags", "ask_count",
    )

    def __init__(self, **kw):
        for slot in self.__slots__:
            setattr(self, slot, kw.get(slot))

    @property
    def key(self) -> Tuple[str, str]:
        """Identity of the artifact this row asks for.

        ``(procedure_ref, evidence_label)`` is unique across the 2025 workbook
        apart from two byte-identical duplicate rows, which collapse here.
        """
        return (self.procedure_ref, (self.evidence_label or "").upper())


def numeric_ref(ref: str) -> str:
    """Strip a trailing procedure letter: ``1.2.1.b`` -> ``1.2.1``."""
    return ".".join(part for part in ref.split(".") if part.isdigit())


def has_letter(ref: str) -> bool:
    return not ref.split(".")[-1].isdigit()


def parse_row(raw: dict) -> Tuple[Optional[Row], Optional[str]]:
    """Parse one CSV row. Returns ``(row, skip_reason)`` - exactly one is set."""
    task = (raw.get("Task") or "").strip()
    description = (raw.get("Description") or "").strip()
    qsa_id = (raw.get("Id") or "").strip()

    match = _TASK_REF.match(task)
    if not match:
        return None, "no requirement ref in Task"

    task_ref = match.group(1)
    requirement_ref = numeric_ref(task_ref)
    if not requirement_ref:
        return None, "ref has no numeric part"

    procedure_ref = _recover_procedure_ref(task_ref, requirement_ref, description)

    evidence_label = extract_label(task)

    method = classify.method_for(evidence_label)
    guidance = asks.guidance_of(description)
    return Row(
        ask_flags=asks.flags_for(guidance),
        ask_count=asks.ask_count(guidance),
        qsa_id=qsa_id,
        requirement_ref=requirement_ref,
        procedure_ref=procedure_ref,
        evidence_label=evidence_label,
        verb=_recover_verb(description),
        method=method,
        technology=classify.technologies_for(task, description),
        task=task,
        description=description,
    ), None


def extract_label(task: str) -> str:
    """Pull the evidence-bucket label out of the Task column.

    Bracket matching has to be balanced rather than "up to the first ``)``",
    because real labels nest: ``(OBSERVATION(S) OF LOCATIONS ...)`` and
    ``(METHODOLOGY(IS) IN USE ...)``. Stopping at the first ``)`` would yield
    ``OBSERVATION(S`` and generate the title "Observe the observation."

    One row never closes its outer bracket at all
    (``... COMPONENTS (NOT DEFINED IN REQUIREMENT 10.4.1``); there the label is
    cut at the stray bracket, which keeps the useful part.
    """
    start = task.find("(")
    if start < 0:
        return ""
    depth = 0
    nested_at = None
    for i in range(start, len(task)):
        char = task[i]
        if char == "(":
            depth += 1
            if depth == 2 and nested_at is None:
                nested_at = i
        elif char == ")":
            depth -= 1
            if depth == 0:
                return task[start + 1:i].strip()
    # Never balanced: keep everything before the bracket that broke it.
    end = nested_at if nested_at is not None else len(task)
    return task[start + 1:end].strip().rstrip(",;-").strip()


def _recover_procedure_ref(task_ref: str, requirement_ref: str, description: str) -> str:
    """Best available procedure ref for a row.

    A letter already on the Task ref wins. Otherwise the Description's testing
    procedure section is consulted. Failing both, the requirement ref stands in -
    which is correct when PCI DSS numbers the sole procedure identically.
    """
    if has_letter(task_ref):
        return task_ref

    procedures_part = _GUIDANCE_SPLIT.split(description)[0]
    for pattern in (_PROC_REF, _BARE_PROC_REF):
        for candidate in pattern.findall(procedures_part):
            if candidate == requirement_ref or candidate.startswith(requirement_ref + "."):
                return candidate
    return requirement_ref


def _recover_verb(description: str) -> Optional[str]:
    """The verb the testing procedure opens with, if we can see it."""
    procedures_part = _GUIDANCE_SPLIT.split(description)[0]
    procedures_part = _PROC_HEADER.sub(" ", procedures_part)
    match = _VERB.search(procedures_part)
    if not match:
        return None
    return paraphrase.PROCEDURE_VERBS.get(match.group(1).lower())


def parse_csv(csv_path: Path) -> Tuple[List[Row], List[Tuple[str, str, str]], List[Row]]:
    """Read the workbook.

    Returns ``(rows, skipped, duplicates)`` where ``skipped`` is
    ``(qsa_id, task_excerpt, reason)`` and ``duplicates`` are rows collapsed
    into an earlier row with the same ``(procedure_ref, evidence_label)``.
    """
    rows: List[Row] = []
    skipped: List[Tuple[str, str, str]] = []
    duplicates: List[Row] = []
    seen: Dict[Tuple[str, str], Row] = {}

    with open(csv_path, encoding="utf-8-sig", newline="") as fh:
        for raw in csv.DictReader(fh):
            row, reason = parse_row(raw)
            if row is None:
                skipped.append((
                    (raw.get("Id") or "").strip(),
                    (raw.get("Task") or "").strip()[:70],
                    reason or "unparseable",
                ))
                continue
            if row.key in seen:
                duplicates.append(row)
                seen[row.key].technology = sorted(
                    set(seen[row.key].technology) | set(row.technology)
                )
                continue
            seen[row.key] = row
            rows.append(row)
    return rows, skipped, duplicates


# --------------------------------------------------------------------------
# tree building
# --------------------------------------------------------------------------


def _ancestors(ref: str) -> List[str]:
    """Every ancestor ref of ``ref``, outermost first. ``1.2.1.b`` -> 1, 1.2, 1.2.1."""
    numeric = numeric_ref(ref)
    parts = numeric.split(".")
    chain = [".".join(parts[: i + 1]) for i in range(len(parts))]
    if has_letter(ref):
        return chain
    return chain[:-1]


def kind_for(ref: str) -> str:
    if has_letter(ref):
        return "testing-procedure"
    return "requirement" if "." not in ref else "sub-requirement"


def parent_for(ref: str) -> Optional[str]:
    chain = _ancestors(ref)
    return ID_PREFIX + chain[-1] if chain else None


def ref_sort_key(ref: str):
    """Sort refs numerically so 1.10 follows 1.9, with letters last."""
    key = []
    for part in ref.split("."):
        key.append((0, int(part), "") if part.isdigit() else (1, 0, part))
    return key


def build_nodes(rows: Iterable[Row], existing: Optional[Dict[str, dict]] = None) -> List[dict]:
    """Turn parsed rows into control nodes, ancestors included."""
    existing = existing or {}

    artifacts: "OrderedDict[str, dict]" = OrderedDict()
    for row in rows:
        entry = artifacts.setdefault(
            row.procedure_ref,
            {"labels": [], "qsa_ids": [], "verbs": [], "methods": [],
             "technology": set(), "ask_flags": set(), "ask_count": 0},
        )
        if row.evidence_label and row.evidence_label not in entry["labels"]:
            entry["labels"].append(row.evidence_label)
        if row.qsa_id:
            entry["qsa_ids"].append(row.qsa_id)
        if row.verb:
            entry["verbs"].append(row.verb)
        entry["methods"].append(row.method)
        entry["technology"].update(row.technology)
        entry["ask_flags"].update(row.ask_flags or ())
        entry["ask_count"] += row.ask_count or 0

    all_refs = set(artifacts)
    for ref in list(artifacts):
        all_refs.update(_ancestors(ref))

    nodes: List[dict] = []
    for ref in sorted(all_refs, key=ref_sort_key):
        node: dict = OrderedDict()
        node["id"] = ID_PREFIX + ref
        node["framework"] = FRAMEWORK
        node["ref"] = ref
        node["kind"] = kind_for(ref)
        parent = parent_for(ref)

        entry = artifacts.get(ref)
        if entry:
            method = classify.dominant_method(entry["methods"])
            verb = entry["verbs"][0] if entry["verbs"] else None
            node["title"] = paraphrase.procedure_title(entry["labels"], verb, method)
        else:
            node["title"] = paraphrase.requirement_title(ref, node["kind"])

        if parent:
            node["parent"] = parent
        node["source_url"] = SOURCE_URL

        if entry:
            node["evidence_types"] = [paraphrase.slugify(l) for l in entry["labels"]]
            node["method"] = classify.dominant_method(entry["methods"])
            if entry["technology"]:
                node["technology"] = sorted(entry["technology"])
            if entry["ask_flags"]:
                node["ask_flags"] = sorted(entry["ask_flags"])
            if entry["ask_count"]:
                node["ask_count"] = entry["ask_count"]
            node["external_ref"] = {"qsa_ids": sorted(set(entry["qsa_ids"]))}

        _carry_forward(node, existing.get(node["id"]))
        nodes.append(node)
    return nodes


def _carry_forward(node: dict, previous: Optional[dict]) -> None:
    """Copy human-owned fields off an existing node onto its rebuilt version."""
    if not previous:
        return
    for field in PRESERVED_FIELDS:
        if field in previous:
            node[field] = previous[field]


# --------------------------------------------------------------------------
# output
# --------------------------------------------------------------------------


def _yaml_dump_nodes(nodes: List[dict]) -> str:
    """Serialise nodes by hand.

    Hand-rolled rather than via ``yaml.safe_dump`` so that key order survives,
    refs stay quoted strings (``ref: "1.10"`` must not become a float) and the
    generated files stay readable in review.
    """
    import yaml

    plain = [json.loads(json.dumps(node)) for node in nodes]
    return yaml.safe_dump(
        {"controls": plain},
        sort_keys=False,
        default_flow_style=False,
        allow_unicode=True,
        width=100,
    )


PROVENANCE_MARKER = "# Source: "


def read_provenance(path: Path, default: str = "unknown") -> str:
    """Recover the ``# Source:`` line from a generated file.

    ``infer-sources`` rewrites these files to merge in source pointers, and it
    must not clobber the record of which workbook they came from - the header is
    the only place that provenance lives.
    """
    if not path.is_file():
        return default
    for line in path.read_text(encoding="utf-8").splitlines()[:12]:
        if line.startswith(PROVENANCE_MARKER):
            return line[len(PROVENANCE_MARKER):].strip() or default
    return default


def _header(requirement: str, csv_name: str) -> str:
    return (
        "# PCI DSS Requirement {req} - generated from the QSA workbook.\n"
        "#\n"
        "# GENERATED FILE. Rebuild with:  python cli.py import-qsa <csv> --confirm\n"
        "# Source: {csv}\n"
        "#\n"
        "# Titles are OUR OWN composition, never the standard's wording - see\n"
        "# src/ce/paraphrase.py. Requirement and sub-requirement titles are\n"
        "# structural placeholders and still need a human paraphrase.\n"
        "#\n"
        "# Hand-edits to owner / source_url / evidence / sources / attestation are\n"
        "# preserved across re-import. Every other field is derived and rebuilt.\n"
    ).format(req=requirement, csv=csv_name)


def write_nodes(nodes: List[dict], csv_name: str, out_dir: Path) -> List[Path]:
    """Write one YAML file per top-level requirement. Returns the paths written."""
    out_dir.mkdir(parents=True, exist_ok=True)
    by_requirement: Dict[str, List[dict]] = {}
    for node in nodes:
        by_requirement.setdefault(node["ref"].split(".")[0], []).append(node)

    written = []
    for requirement in sorted(by_requirement, key=lambda r: int(r)):
        path = out_dir / "{}.yaml".format(requirement)
        text = _header(requirement, csv_name) + _yaml_dump_nodes(by_requirement[requirement])
        path.write_text(text, encoding="utf-8")
        written.append(path)
    return written


def write_verbatim(rows: List[Row], repo_root: Path) -> Path:
    """Dump the licensed source text to the git-ignored sidecar.

    Readable locally so a human can write real paraphrase against it; never
    committed, which is the whole point of keeping it out of ``graph/``.
    """
    target_dir = repo_root / VERBATIM_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "_warning": (
            "Verbatim PCI DSS text and QSA guidance. NOT for commit. "
            "Reference only, for writing paraphrase."
        ),
        "rows": {
            row.qsa_id: {
                "requirement_ref": row.requirement_ref,
                "procedure_ref": row.procedure_ref,
                "evidence_label": row.evidence_label,
                "task": row.task,
                "description": row.description,
            }
            for row in rows
        },
    }
    path = target_dir / VERBATIM_FILE
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


# --------------------------------------------------------------------------
# review report
# --------------------------------------------------------------------------


def build_report(
    rows: List[Row],
    nodes: List[dict],
    skipped: List[Tuple[str, str, str]],
    duplicates: List[Row],
    removed: List[str],
    preserved: List[str],
    csv_path: Path,
) -> str:
    """Every judgement call the import made, for a human to accept or reject."""
    lines: List[str] = []
    add = lines.append

    procedures = [n for n in nodes if n["kind"] == "testing-procedure"]
    classified = [n for n in nodes if n.get("method")]
    placeholder_titles = [
        n for n in nodes if not n.get("method") and n["kind"] != "testing-procedure"
    ]
    mixed = _mixed_method_nodes(rows)
    no_tech = [n for n in classified if not n.get("technology")]

    add("# QSA import review")
    add("")
    add("Source: `{}`".format(csv_path))
    add("")
    add("This file is git-ignored. It lists what the import decided so a human can")
    add("check it. Nothing here is in the graph.")
    add("")
    add("## Counts")
    add("")
    add("| | |")
    add("|---|---|")
    add("| workbook rows used | {} |".format(len(rows)))
    add("| rows skipped | {} |".format(len(skipped)))
    add("| duplicate rows collapsed | {} |".format(len(duplicates)))
    add("| nodes written | {} |".format(len(nodes)))
    add("| &nbsp;&nbsp;testing procedures | {} |".format(len(procedures)))
    add("| &nbsp;&nbsp;carrying a classification | {} |".format(len(classified)))
    add("| human fields carried forward | {} |".format(len(preserved)))
    add("")
    add("## Automatability (`method`)")
    add("")
    add("`technical-config` and `log-or-result` are the collector targets.")
    add("`observation` can never be automated - a QSA has to watch somebody do it.")
    add("")
    add("| method | nodes |")
    add("|---|---|")
    for method, count in classify.method_counts(nodes).items():
        add("| {} | {} |".format(method, count))
    add("")

    if mixed:
        add("## Procedures that mix methods ({})".format(len(mixed)))
        add("")
        add("`method` reports the MOST automatable artifact, so these are only")
        add("partly automatable. Do not read the table above as fully covered.")
        add("")
        for ref, methods in mixed[:40]:
            add("- `{}` - {}".format(ref, ", ".join(methods)))
        if len(mixed) > 40:
            add("- ... and {} more".format(len(mixed) - 40))
        add("")

    add("## Deferred: source systems")
    add("")
    add("`sources` is EMPTY on every node. The workbook names no vendor products")
    add("anywhere - only control categories - so filling it from the CSV would be")
    add("invention. `technology` carries the category; the Asana comment threads")
    add("are where the products are named.")
    add("")
    tech = _technology_counts(nodes)
    add("| technology | nodes |")
    add("|---|---|")
    for slug, count in tech.items():
        add("| {} | {} |".format(slug, count))
    add("")
    if no_tech:
        add("{} classified node(s) matched no technology category:".format(len(no_tech)))
        add("")
        for node in no_tech[:30]:
            add("- `{}` - {}".format(node["ref"], node["title"]))
        if len(no_tech) > 30:
            add("- ... and {} more".format(len(no_tech) - 30))
        add("")

    add("## Deferred: titles needing a human paraphrase ({})".format(len(placeholder_titles)))
    add("")
    add("Requirement and sub-requirement nodes have no artifact label to compose")
    add("from, so their titles are structural placeholders. The requirement text")
    add("that would inform a real paraphrase is in `{}/{}`.".format(VERBATIM_DIR, VERBATIM_FILE))
    add("")
    for node in placeholder_titles[:30]:
        add("- `{}` - {}".format(node["ref"], node["title"]))
    if len(placeholder_titles) > 30:
        add("- ... and {} more".format(len(placeholder_titles) - 30))
    add("")

    if skipped:
        add("## Rows skipped ({})".format(len(skipped)))
        add("")
        for qsa_id, excerpt, reason in skipped:
            add("- `{}` {} - _{}_".format(qsa_id, excerpt, reason))
        add("")

    if duplicates:
        add("## Duplicate rows collapsed ({})".format(len(duplicates)))
        add("")
        add("Same procedure and same evidence label as an earlier row.")
        add("")
        for row in duplicates:
            add("- `{}` -> {} ({})".format(row.qsa_id, row.procedure_ref, row.evidence_label))
        add("")

    if removed:
        add("## Nodes in the tree but NOT in the workbook ({})".format(len(removed)))
        add("")
        add("These were dropped by this import. If one was real, the workbook is")
        add("missing it and the graph just lost it.")
        add("")
        for node_id in removed:
            add("- `{}`".format(node_id))
        add("")

    add("## Dropped workbook columns")
    add("")
    add("| column | why |")
    add("|---|---|")
    add("| `Type` | constant `DOCUMENT` on every row - no information |")
    add("| `Assessment Status` | constant `In Progress` on every row |")
    add("| `Due Date` | empty on every row |")
    add("| `#` | insertion order only; the tree sorts by parsed ref |")
    add("| `Task` prose | verbatim licensed PCI DSS text - sidecar only |")
    add("| `Description` prose | licensed text plus the assessor's own guidance |")
    add("")
    return "\n".join(lines) + "\n"


def _mixed_method_nodes(rows: List[Row]) -> List[Tuple[str, List[str]]]:
    by_ref: Dict[str, set] = {}
    for row in rows:
        by_ref.setdefault(row.procedure_ref, set()).add(row.method)
    return [
        (ref, sorted(methods))
        for ref, methods in sorted(by_ref.items(), key=lambda kv: ref_sort_key(kv[0]))
        if len(methods) > 1
    ]


def _technology_counts(nodes: List[dict]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for node in nodes:
        for slug in node.get("technology") or []:
            counts[slug] = counts.get(slug, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------


def import_dump(dump_path: str, confirm: bool = False) -> None:
    """Turn the QSA workbook CSV into node YAML, after a human confirms.

    Without ``confirm`` nothing is written: the proposed mapping and counts are
    printed and the command stops. That gate is deliberate - this rewrites the
    whole PCI tree.
    """
    from . import loader

    csv_path = Path(dump_path)
    if not csv_path.is_file():
        raise FileNotFoundError("no such workbook: {}".format(csv_path))

    repo_root = loader.REPO_ROOT
    rows, skipped, duplicates = parse_csv(csv_path)
    if not rows:
        raise ValueError("{}: no usable rows - is this the QSA workbook?".format(csv_path))

    existing, _edges, _errors = loader.load_graph()
    nodes = build_nodes(rows, existing)

    new_ids = {n["id"] for n in nodes}
    removed = sorted(
        node_id
        for node_id, node in existing.items()
        if node.get("framework") == FRAMEWORK and node_id not in new_ids
    )
    preserved = sorted(
        n["id"] for n in nodes
        if any(f in n for f in PRESERVED_FIELDS if f != "source_url")
    )

    _print_summary(rows, nodes, skipped, duplicates, removed, preserved)

    if not confirm:
        print("")
        print("Nothing written. Re-run with --confirm to write:")
        print("  {}/1.yaml .. 12.yaml".format(OUTPUT_DIR))
        print("  {}  (git-ignored)".format(REVIEW_REPORT))
        print("  {}/{}  (git-ignored)".format(VERBATIM_DIR, VERBATIM_FILE))
        return

    stale = _stale_node_files(repo_root / OUTPUT_DIR, nodes)
    written = write_nodes(nodes, csv_path.name, repo_root / OUTPUT_DIR)
    for path in stale:
        path.unlink()
    verbatim = write_verbatim(rows, repo_root)
    report_path = repo_root / REVIEW_REPORT
    report_path.write_text(
        build_report(rows, nodes, skipped, duplicates, removed, preserved, csv_path),
        encoding="utf-8",
    )

    print("")
    print("wrote {} node file(s) to {}/".format(len(written), OUTPUT_DIR))
    for path in stale:
        print("removed superseded {}".format(path.name))
    print("wrote {}".format(report_path.name))
    print("wrote {}/{} (git-ignored, licensed text)".format(VERBATIM_DIR, VERBATIM_FILE))
    print("")
    print("Now run:  python cli.py validate")


def _stale_node_files(out_dir: Path, nodes: List[dict]) -> List[Path]:
    """Generated-tree files this import supersedes.

    The first import replaces hand-written seed files named after a ref
    (``1.2.4.yaml``) with one file per requirement (``1.yaml``).
    """
    if not out_dir.is_dir():
        return []
    keep = {"{}.yaml".format(n["ref"].split(".")[0]) for n in nodes}
    return sorted(
        path for path in out_dir.glob("*.yaml") if path.name not in keep
    )


def _print_summary(rows, nodes, skipped, duplicates, removed, preserved) -> None:
    procedures = [n for n in nodes if n["kind"] == "testing-procedure"]
    requirements = [n for n in nodes if n["kind"] == "requirement"]
    subs = [n for n in nodes if n["kind"] == "sub-requirement"]

    print("QSA workbook -> control tree")
    print("")
    print("  rows used                  {}".format(len(rows)))
    print("  rows skipped               {}".format(len(skipped)))
    print("  duplicate rows collapsed   {}".format(len(duplicates)))
    print("")
    print("  requirements               {}".format(len(requirements)))
    print("  sub-requirements           {}".format(len(subs)))
    print("  testing procedures         {}".format(len(procedures)))
    print("  nodes total                {}".format(len(nodes)))
    print("")
    print("  method breakdown")
    for method, count in classify.method_counts(nodes).items():
        print("    {:<20} {}".format(method, count))
    print("")
    print("  human fields carried fwd   {}".format(len(preserved)))
    print("  nodes no longer present    {}".format(len(removed)))
    print("")
    print("  DROPPED: Type, Assessment Status, Due Date, # (no information)")
    print("  DROPPED: all requirement/procedure prose (licensed - sidecar only)")
    print("  EMPTY:   sources - the workbook names no products, only categories")

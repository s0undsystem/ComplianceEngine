"""Load and validate the graph/ YAML tree.

Files under ``graph/mappings/`` are EDGES, ``graph/systems/`` are SOURCE
SYSTEMS, ``graph/collectors/`` are COLLECTOR DEFINITIONS, and every other YAML
file is NODES. Classification is by
directory rather than by inspecting content, so a malformed file is reported
against the contract it was filed under instead of being silently reclassified.

Validation prefers ``jsonschema`` when it is installed. When it is not, a small
built-in checker handles the subset of JSON Schema our contracts actually use
(``type``, ``required``, ``enum``, ``pattern``, ``minLength``,
``additionalProperties: false``, ``properties``, ``items`` and local ``$ref``).
The fallback is deliberately narrow: it is a required-keys-and-shape check, not
a JSON Schema implementation.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
GRAPH_DIR = REPO_ROOT / "graph"
SCHEMA_DIR = REPO_ROOT / "schemas"

MAPPINGS_DIRNAME = "mappings"
SYSTEMS_DIRNAME = "systems"
COLLECTORS_DIRNAME = "collectors"
YAML_SUFFIXES = (".yaml", ".yml")

#: Keys a node/edge/system file may use to wrap a list of records.
NODE_LIST_KEYS = ("controls", "nodes")
EDGE_LIST_KEYS = ("mappings", "edges")
SYSTEM_LIST_KEYS = ("systems",)
COLLECTOR_LIST_KEYS = ("collectors",)

#: Directory name -> (record class, schema name, wrapper keys).
_FILE_CLASSES = {
    MAPPINGS_DIRNAME: ("edge", "mapping", EDGE_LIST_KEYS),
    SYSTEMS_DIRNAME: ("system", "system", SYSTEM_LIST_KEYS),
    COLLECTORS_DIRNAME: ("collector", "collector", COLLECTOR_LIST_KEYS),
}
_DEFAULT_FILE_CLASS = ("node", "control", NODE_LIST_KEYS)

try:  # pragma: no cover - depends on the environment, both paths are tested
    import jsonschema as _jsonschema
except ImportError:  # pragma: no cover
    _jsonschema = None


def validation_backend() -> str:
    """Return ``"jsonschema"`` or ``"fallback"`` - which checker is in use."""
    return "jsonschema" if _jsonschema is not None else "fallback"


# --------------------------------------------------------------------------
# schema loading
# --------------------------------------------------------------------------


#: Every contract under schemas/, keyed by the name callers use.
SCHEMA_NAMES = ("control", "mapping", "evidence", "system", "collector", "team")


def load_schemas(schema_dir: Path | None = None) -> Dict[str, dict]:
    """Load every JSON Schema, keyed by name (see :data:`SCHEMA_NAMES`).

    ``evidence`` is loaded even though nothing validates against it directly:
    it is the standalone copy of the pointer contract that ``control`` inlines,
    and the tests compare the two so the inline copy cannot drift.
    """
    schema_dir = Path(schema_dir or SCHEMA_DIR)
    schemas = {}
    for name in SCHEMA_NAMES:
        with open(schema_dir / f"{name}.schema.json", encoding="utf-8") as fh:
            schemas[name] = json.load(fh)
    return schemas


# --------------------------------------------------------------------------
# validation
# --------------------------------------------------------------------------


#: Compiled validators, keyed by schema ``$id``. Building a Draft7Validator
#: recompiles the schema and resolves its ``$defs``, which was free when the
#: tree held five nodes and is not now that it holds several hundred.
_VALIDATOR_CACHE: Dict[Any, Any] = {}


def _validator_for(schema: dict):
    key = schema.get("$id") or id(schema)
    validator = _VALIDATOR_CACHE.get(key)
    if validator is None:
        validator = _jsonschema.Draft7Validator(schema)
        _VALIDATOR_CACHE[key] = validator
    return validator


def validate_record(record: Any, schema: dict) -> List[str]:
    """Validate one record. Returns a list of human-readable problems."""
    if _jsonschema is not None:
        validator = _validator_for(schema)
        return [
            "{}: {}".format(_path_str(err.absolute_path), err.message)
            for err in sorted(validator.iter_errors(record), key=lambda e: list(e.absolute_path))
        ]
    return _fallback_validate(record, schema, schema, [])


def _path_str(path: Iterable[Any]) -> str:
    out = ""
    for part in path:
        out += "[{}]".format(part) if isinstance(part, int) else (
            part if not out else "." + part
        )
    return out or "<root>"


def _fallback_validate(value: Any, schema: dict, root: dict, path: List[Any]) -> List[str]:
    """Minimal JSON Schema subset checker used when jsonschema is not installed.

    Messages deliberately mirror jsonschema's wording so that `validate` output
    does not change shape depending on whether an optional dependency happens
    to be installed.
    """
    if "$ref" in schema:
        target = _resolve_local_ref(schema["$ref"], root)
        if target is None:
            return ["{}: unresolvable $ref {}".format(_path_str(path), schema["$ref"])]
        return _fallback_validate(value, target, root, path)

    where = _path_str(path)
    errors: List[str] = []
    expected = schema.get("type")

    if expected == "object":
        if not isinstance(value, dict):
            return [_problem(where, "{} is not of type 'object'", value)]
        for key in schema.get("required", []):
            if key not in value:
                errors.append("{}: '{}' is a required property".format(where, key))
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for key in value:
                if key not in props:
                    errors.append(
                        "{}: Additional properties are not allowed "
                        "('{}' was unexpected)".format(where, key)
                    )
        for key, subschema in props.items():
            if key in value:
                errors.extend(_fallback_validate(value[key], subschema, root, path + [key]))
        return errors

    if expected == "array":
        if not isinstance(value, list):
            return [_problem(where, "{} is not of type 'array'", value)]
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for i, item in enumerate(value):
                errors.extend(_fallback_validate(item, item_schema, root, path + [i]))
        return errors

    if expected == "string" and not isinstance(value, str):
        return [_problem(where, "{} is not of type 'string'", value)]

    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(_problem(where, "{} is too short", value))
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(
                "{}: {!r} does not match {!r}".format(where, value, schema["pattern"])
            )
    if "enum" in schema and value not in schema["enum"]:
        errors.append(
            "{}: {!r} is not one of {!r}".format(where, value, schema["enum"])
        )
    return errors


def _problem(where: str, template: str, value: Any, limit: int = 80) -> str:
    """Format one problem, keeping the offending value short enough to read."""
    shown = repr(value)
    if len(shown) > limit:
        shown = shown[: limit - 3] + "..."
    return "{}: {}".format(where, template.format(shown))


def _resolve_local_ref(ref: str, root: dict) -> dict | None:
    if not ref.startswith("#/"):
        return None
    node: Any = root
    for part in ref[2:].split("/"):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node if isinstance(node, dict) else None


def _typename(value: Any) -> str:
    return type(value).__name__


# --------------------------------------------------------------------------
# file walking
# --------------------------------------------------------------------------


def _file_class(path: Path, graph_dir: Path) -> Tuple[str, str, Tuple[str, ...]]:
    """Classify one file by the directory it sits in.

    Returns ``(record_class, schema_name, wrapper_keys)``. Only the directory
    part is consulted, so a file's own name can never change its contract.
    """
    for part in path.relative_to(graph_dir).parts[:-1]:
        if part in _FILE_CLASSES:
            return _FILE_CLASSES[part]
    return _DEFAULT_FILE_CLASS


def _records_from_document(doc: Any, list_keys: Iterable[str]) -> Tuple[List[dict], str | None]:
    """Normalise a YAML document into a list of records.

    Accepts a bare record, a top-level list, or a dict wrapping one of
    ``list_keys``. Returns ``(records, error)``.
    """
    if doc is None:
        return [], "file is empty"
    if isinstance(doc, list):
        bad = [i for i, r in enumerate(doc) if not isinstance(r, dict)]
        if bad:
            return [], "list entries {} are not mappings".format(bad)
        return doc, None
    if isinstance(doc, dict):
        for key in list_keys:
            if key in doc:
                inner = doc[key]
                if not isinstance(inner, list):
                    return [], "'{}' must be a list".format(key)
                bad = [i for i, r in enumerate(inner) if not isinstance(r, dict)]
                if bad:
                    return [], "'{}' entries {} are not mappings".format(key, bad)
                return inner, None
        return [doc], None
    return [], "expected a mapping or a list, got {}".format(_typename(doc))


def iter_graph_files(graph_dir: Path | None = None) -> List[Path]:
    """Every YAML file under the graph tree, sorted for deterministic output."""
    graph_dir = Path(graph_dir or GRAPH_DIR)
    if not graph_dir.is_dir():
        return []
    # team.yaml is GRC's own assignments, loaded by load_team against its
    # own schema; it is not a record in the control tree.
    return sorted(
        p for p in graph_dir.rglob("*")
        if p.is_file() and p.suffix in YAML_SUFFIXES and p.name != TEAM_FILE
    )


# --------------------------------------------------------------------------
# public entry point
# --------------------------------------------------------------------------


def _read_all(
    graph_dir: Path,
    schema_dir: Path | None,
) -> Tuple[Dict[str, dict], List[dict], Dict[str, dict], Dict[str, dict], List[str]]:
    """Walk the tree once. Returns ``(nodes, edges, systems, collectors, errors)``."""
    schemas = load_schemas(schema_dir)

    nodes_by_id: Dict[str, dict] = {}
    systems_by_id: Dict[str, dict] = {}
    collectors_by_id: Dict[str, dict] = {}
    edges: List[dict] = []
    errors: List[str] = []
    seen_at: Dict[str, str] = {}

    for path in iter_graph_files(graph_dir):
        rel = path.relative_to(graph_dir).as_posix()
        try:
            with open(path, encoding="utf-8") as fh:
                doc = yaml.safe_load(fh)
        except yaml.YAMLError as exc:
            errors.append("{}: unparseable YAML: {}".format(rel, exc))
            continue

        record_class, schema_name, list_keys = _file_class(path, graph_dir)
        records, shape_error = _records_from_document(doc, list_keys)
        if shape_error:
            errors.append("{}: {}".format(rel, shape_error))
            continue

        schema = schemas[schema_name]
        by_id = {
            "system": systems_by_id,
            "collector": collectors_by_id,
        }.get(record_class, nodes_by_id)
        for record in records:
            label = _record_label(record, record_class)
            for problem in validate_record(record, schema):
                errors.append("{} [{}] {}".format(rel, label, problem))

            if record_class == "edge":
                edges.append(record)
                continue

            record_id = record.get("id")
            if not isinstance(record_id, str):
                continue
            key = "{}:{}".format(record_class, record_id)
            if record_id in by_id:
                # Nodes and systems have separate id spaces, so the message
                # names the space - but a node collision keeps its original
                # wording, which callers already match on.
                what = "id" if record_class == "node" else "{} id".format(record_class)
                errors.append(
                    "{} [{}] duplicate {} '{}' (already defined in {})".format(
                        rel, label, what, record_id, seen_at[key]
                    )
                )
                continue
            by_id[record_id] = record
            seen_at[key] = rel

    errors.extend(_check_referential_integrity(
        nodes_by_id, edges, systems_by_id, collectors_by_id))
    return nodes_by_id, edges, systems_by_id, collectors_by_id, errors


def load_graph(
    graph_dir: Path | None = None,
    schema_dir: Path | None = None,
) -> Tuple[Dict[str, dict], List[dict], List[str]]:
    """Load the whole graph.

    Returns ``(nodes_by_id, edges, errors)``. ``errors`` is always a list; an
    empty list means the tree is clean. Records that fail validation are still
    returned where possible so callers can report on a partially broken tree.
    Source systems are validated too and their problems appear in ``errors``;
    call :func:`load_systems` to get the records themselves.
    """
    nodes, edges, _sys, _col, errors = _read_all(Path(graph_dir or GRAPH_DIR), schema_dir)
    return nodes, edges, errors


def load_systems(
    graph_dir: Path | None = None,
    schema_dir: Path | None = None,
) -> Tuple[Dict[str, dict], List[str]]:
    """Load the source-system vocabulary. Returns ``(systems_by_id, errors)``."""
    _nodes, _edges, systems, _col, errors = _read_all(Path(graph_dir or GRAPH_DIR), schema_dir)
    return systems, errors


def load_collectors(
    graph_dir: Path | None = None,
    schema_dir: Path | None = None,
) -> Tuple[Dict[str, dict], List[str]]:
    """Load the collector definitions. Returns ``(collectors_by_id, errors)``."""
    _n, _e, _s, collectors, errors = _read_all(Path(graph_dir or GRAPH_DIR), schema_dir)
    return collectors, errors


TEAM_FILE = "team.yaml"


def load_team(graph_dir: Path | None = None, schema_dir: Path | None = None) -> Tuple[dict, List[str]]:
    """Load graph/team.yaml (GRC lanes and gates). Absent file is an empty team, not an error."""
    path = Path(graph_dir or GRAPH_DIR) / TEAM_FILE
    if not path.is_file():
        return {"people": {}, "lanes": {}, "gates": {}}, []
    with open(path, encoding="utf-8") as fh:
        record = yaml.safe_load(fh) or {}
    schema = load_schemas(schema_dir)["team"]
    errors = ["{}: {}".format(TEAM_FILE, e) for e in validate_record(record, schema)]
    people = record.get("people") or {}
    for axis in ("lanes", "gates"):
        for key, handle in (record.get(axis) or {}).items():
            if handle not in people:
                errors.append("{}: {} '{}' names unknown person '{}'".format(TEAM_FILE, axis, key, handle))
    return record, errors


def _record_label(record: dict, record_class: str) -> str:
    if record_class == "edge":
        return "{} -> {}".format(record.get("from", "?"), record.get("to", "?"))
    return str(record.get("id", "?"))


def _check_referential_integrity(
    nodes_by_id: Dict[str, dict],
    edges: List[dict],
    systems_by_id: Dict[str, dict],
    collectors_by_id: Dict[str, dict] | None = None,
) -> List[str]:
    """Every edge endpoint, parent, source system and collector claim resolves."""
    errors: List[str] = []
    for edge in edges:
        for side in ("from", "to"):
            target = edge.get(side)
            if isinstance(target, str) and target not in nodes_by_id:
                errors.append(
                    "mapping {} -> {}: '{}' endpoint '{}' is not a known node".format(
                        edge.get("from", "?"), edge.get("to", "?"), side, target
                    )
                )
    for node_id, node in sorted(nodes_by_id.items()):
        parent = node.get("parent")
        if isinstance(parent, str) and parent not in nodes_by_id:
            errors.append("{}: parent '{}' is not a known node".format(node_id, parent))
        for source in node.get("sources") or []:
            if not isinstance(source, dict):
                continue
            system = source.get("system")
            if isinstance(system, str) and system not in systems_by_id:
                errors.append(
                    "{}: source system '{}' is not defined under graph/{}/".format(
                        node_id, system, SYSTEMS_DIRNAME
                    )
                )
    # A collector must not claim coverage that does not exist - an unresolvable
    # claim would silently inflate how much of the tree looks automated.
    for collector_id, collector in sorted((collectors_by_id or {}).items()):
        system = collector.get("system")
        if isinstance(system, str) and system not in systems_by_id:
            errors.append(
                "collector {}: system '{}' is not defined under graph/{}/".format(
                    collector_id, system, SYSTEMS_DIRNAME
                )
            )
        for claim in collector.get("satisfies") or []:
            if not isinstance(claim, dict):
                continue
            control = claim.get("control")
            if isinstance(control, str) and control not in nodes_by_id:
                errors.append(
                    "collector {}: claims control '{}', which is not a known "
                    "node".format(collector_id, control)
                )
    return errors

"""Capture, seal and verify evidence.

Tamper-EVIDENT, not tamper-proof. SharePoint is a working library, so somebody
with edit rights can replace a file. What they cannot do is change the digest
already recorded in the graph and committed to git, because a git commit hashes
its tree and its parent - altering a recorded digest means rewriting history,
which is visible in every clone.

So the chain of custody is:

1. capture   - hash the bytes, upload, write a pointer carrying the digest
2. seal      - write a manifest of every digest, commit it (ideally ``-S``),
               optionally get an RFC 3161 timestamp over the manifest hash
3. verify    - re-download, re-hash, compare against the manifest

Git proves ORDER and content. A timestamp authority proves TIME, which git
cannot: commit dates are self-asserted and trivially forged. Together they are
what an assessor actually wants, and neither costs anything.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

MANIFEST = "evidence-manifest.json"

#: How long a pointer stays fresh, by the cadence the assessor asked for.
#: Falls back to a year - PCI's baseline retention and review period.
CADENCE_DAYS = {
    "cadence-quarterly": 92,
    "cadence-6-months": 183,
    "history-12-months": 365,
}
DEFAULT_FRESHNESS_DAYS = 365

#: A collector definition's `cadence`, in days. `on-change` has no clock of
#: its own, so a pointer from such a collector expires on the control's terms.
COLLECTOR_CADENCE_DAYS = {"quarterly": 92, "6-months": 183, "annual": 365}


def now_iso(now: Optional[datetime] = None) -> str:
    return (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def freshness_days(node: dict) -> int:
    """Shortest cadence any of this control's flags implies."""
    flags = node.get("ask_flags") or []
    spans = [CADENCE_DAYS[f] for f in flags if f in CADENCE_DAYS]
    return min(spans) if spans else DEFAULT_FRESHNESS_DAYS


def build_pointer(
    node: dict,
    digest: str,
    size: int,
    uri: str,
    external_id: str,
    collector: str = "manual",
    status: str = "manual",
    detail: str = "",
    now: Optional[datetime] = None,
    envelope: Optional[dict] = None,
    cadence: Optional[str] = None,
    system: Optional[str] = None,
    lane: Optional[str] = None,
) -> dict:
    """An evidence pointer for a stored artifact.

    ``expires_at`` comes from the control's own cadence flags, so a quarterly
    scan goes stale in 92 days while a policy lasts a year. The model already
    treats an expired pointer as not-collected, which is what makes a freshness
    queue possible without any new machinery.
    """
    at = now or datetime.now(timezone.utc)
    pointer = {
        "collector": collector,
        "status": status,
        "collected_at": now_iso(at),
        "uri": uri,
        "sha256": digest,
        "bytes": size,
        "external_id": external_id,
    }
    if detail:
        pointer["detail"] = detail
    # Which lane of a shared control this evidence belongs to: the system the
    # collector read, or an explicit lane on a manual capture.
    if system:
        pointer["system"] = system
    if lane:
        pointer["lane"] = lane
    if envelope:
        # The cover sheet rides on the payload's pointer. Giving it a pointer
        # of its own made it a second artifact from the same collector, and
        # on the first sealed run every envelope superseded its own payload.
        pointer["envelope_external_id"] = envelope["external_id"]
        pointer["envelope_sha256"] = envelope["sha256"]
        pointer["envelope_bytes"] = envelope["bytes"]
    # The shorter of what the control asks for and how often the collector
    # runs. The first sealed run stamped quarterly collectors with a 365-day
    # expiry because only the control's flags were consulted, and none of
    # those controls carried one - so the quarterly rhythm existed in the
    # definition and nowhere the due queue could see it. Taking the minimum
    # rather than letting the collector override means an annual collector
    # can never stretch a control that asks for quarterly.
    days = freshness_days(node)
    collector_days = COLLECTOR_CADENCE_DAYS.get(cadence or "")
    if collector_days:
        days = min(days, collector_days)
    pointer["expires_at"] = now_iso(at + timedelta(days=days))
    return pointer


def attach_pointer(node: dict, pointer: dict) -> str:
    """Add or replace a pointer on a node. Returns what happened.

    Replacing by ``external_id`` keeps re-uploads of the same artifact from
    stacking up duplicate pointers, while a genuinely new artifact is appended.
    """
    pointers = node.setdefault("evidence", [])
    for i, existing in enumerate(pointers):
        if existing.get("external_id") and existing["external_id"] == pointer.get("external_id"):
            pointers[i] = pointer
            return "replaced"
        if existing.get("sha256") == pointer.get("sha256"):
            pointers[i] = pointer
            return "refreshed"
    pointers.append(pointer)
    return "added"


def supersede_previous(node: dict, pointer: dict, now: Optional[datetime] = None) -> List[dict]:
    """Mark earlier pointers from the same collector as superseded by ``pointer``.

    This is what makes a quarterly cadence a history rather than an overwrite.
    Without it, either the new artifact replaced the old at the same path and
    last quarter's evidence was gone, or both pointers stayed live and a stale
    one could mask the current result. Superseded pointers are kept: the
    artifact is still evidence of its period, still in the manifest, still
    verifiable. It just no longer speaks for the control's present state.

    Returns the pointers that were superseded, so the caller can move the
    stored files out of the working folders.
    """
    stamp = now_iso(now or datetime.now(timezone.utc))
    done = []
    for existing in node.get("evidence") or []:
        if existing is pointer or existing.get("superseded_at"):
            continue
        if existing.get("collector") != pointer.get("collector"):
            continue
        if existing.get("sha256") == pointer.get("sha256"):
            continue
        existing["superseded_at"] = stamp
        if pointer.get("sha256"):
            existing["superseded_by"] = pointer["sha256"]
        done.append(existing)
    return done


# --------------------------------------------------------------------------
# manifest
# --------------------------------------------------------------------------


def collect_artifacts(nodes: Dict[str, dict]) -> List[dict]:
    """Every digest-bearing pointer in the graph, in a stable order."""
    rows = []
    for node_id in sorted(nodes):
        for pointer in nodes[node_id].get("evidence") or []:
            if not pointer.get("sha256"):
                continue
            if pointer.get("envelope_sha256"):
                # The envelope is sealed and verified alongside its payload:
                # a cover sheet that could be swapped without notice would be
                # the weak link in a pair meant to be self-verifying.
                rows.append({
                    "control": node_id,
                    "role": "envelope",
                    "sha256": pointer["envelope_sha256"],
                    "bytes": pointer.get("envelope_bytes"),
                    "collector": pointer.get("collector"),
                    "collected_at": pointer.get("collected_at"),
                    "expires_at": pointer.get("expires_at"),
                    "external_id": pointer.get("envelope_external_id"),
                    "uri": None,
                    "superseded_at": pointer.get("superseded_at"),
                })
            rows.append({
                "control": node_id,
                "role": "payload",
                "sha256": pointer["sha256"],
                "bytes": pointer.get("bytes"),
                "collector": pointer.get("collector"),
                "collected_at": pointer.get("collected_at"),
                "expires_at": pointer.get("expires_at"),
                "external_id": pointer.get("external_id"),
                "uri": pointer.get("uri"),
                # Kept in the manifest on purpose: a superseded artifact is
                # still evidence of its period and must stay verifiable.
                "superseded_at": pointer.get("superseded_at"),
            })
    rows.sort(key=lambda r: (r["control"], r["sha256"]))
    return rows


def manifest_digest(artifacts: List[dict]) -> str:
    """Hash of the artifact list itself.

    Canonical JSON - sorted keys, no incidental whitespace - so the same set of
    evidence always produces the same digest regardless of how it was written.
    That single value is what gets timestamped.
    """
    canonical = json.dumps(artifacts, sort_keys=True, separators=(",", ":"))
    return sha256_bytes(canonical.encode("utf-8"))


def git_head(repo_root: Path) -> Optional[str]:
    try:
        out = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10)
        return out.stdout.strip() or None if out.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def build_manifest(
    nodes: Dict[str, dict],
    repo_root: Path,
    now: Optional[datetime] = None,
) -> dict:
    artifacts = collect_artifacts(nodes)
    return {
        "sealed_at": now_iso(now),
        "graph_commit": git_head(repo_root),
        "artifact_count": len(artifacts),
        "total_bytes": sum(a["bytes"] or 0 for a in artifacts),
        "manifest_sha256": manifest_digest(artifacts),
        "artifacts": artifacts,
    }


def write_manifest(manifest: dict, repo_root: Path) -> Path:
    path = Path(repo_root) / MANIFEST
    path.write_text(
        json.dumps(manifest, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return path


def load_manifest(repo_root: Path) -> Optional[dict]:
    path = Path(repo_root) / MANIFEST
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------
# verification
# --------------------------------------------------------------------------


def verify_artifacts(
    artifacts: List[dict],
    fetch,
) -> List[dict]:
    """Re-hash each artifact. ``fetch(external_id) -> bytes`` or raises.

    Every artifact gets a verdict; nothing is skipped silently, because a
    pointer nobody could check is exactly the one worth reporting.
    """
    results = []
    for item in artifacts:
        row = dict(item)
        if not item.get("external_id"):
            row["verdict"] = "unverifiable"
            row["note"] = "no external_id - cannot locate the artifact"
            results.append(row)
            continue
        try:
            data = fetch(item["external_id"])
        except Exception as exc:  # noqa: BLE001 - any failure is a finding
            row["verdict"] = "missing"
            row["note"] = str(exc)[:120]
            results.append(row)
            continue
        actual = sha256_bytes(data)
        if actual == item["sha256"]:
            row["verdict"] = "ok"
        else:
            row["verdict"] = "altered"
            row["note"] = "expected {}… got {}…".format(
                item["sha256"][:12], actual[:12])
            row["actual_sha256"] = actual
            row["actual_bytes"] = len(data)
        results.append(row)
    return results


def verdict_counts(results: List[dict]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for row in results:
        counts[row["verdict"]] = counts.get(row["verdict"], 0) + 1
    return dict(sorted(counts.items()))


# --------------------------------------------------------------------------
# freshness
# --------------------------------------------------------------------------


def due_report(
    nodes: Dict[str, dict],
    now: Optional[datetime] = None,
    horizon_days: int = 30,
) -> Dict[str, List[dict]]:
    """Controls grouped by how urgently they need evidence.

    This is the queue that makes the tool useful day to day, and it needs no
    new data: ``expires_at`` is already on every pointer and the model already
    counts an expired pointer as not-collected.
    """
    at = now or datetime.now(timezone.utc)
    from .model import parse_iso

    buckets: Dict[str, List[dict]] = {"overdue": [], "due-soon": [], "current": [], "never": []}
    for node_id in sorted(nodes):
        node = nodes[node_id]
        if node.get("kind") == "requirement":
            continue
        pointers = [p for p in (node.get("evidence") or [])
                    if p.get("expires_at") and not p.get("superseded_at")]
        if not (node.get("evidence") or []):
            if node.get("method"):
                buckets["never"].append({"control": node_id, "title": node.get("title", "")})
            continue
        soonest = None
        for pointer in pointers:
            when = parse_iso(pointer.get("expires_at", ""))
            if when and (soonest is None or when < soonest):
                soonest = when
        if soonest is None:
            buckets["current"].append({"control": node_id, "expires": None})
            continue
        days = (soonest - at).days
        row = {"control": node_id, "title": node.get("title", ""),
               "expires": pointer.get("expires_at"), "days": days}
        if days < 0:
            buckets["overdue"].append(row)
        elif days <= horizon_days:
            buckets["due-soon"].append(row)
        else:
            buckets["current"].append(row)
    return buckets


# --------------------------------------------------------------------------
# writing pointers back into the tree
# --------------------------------------------------------------------------


def save_nodes(nodes: Dict[str, dict], repo_root: Path) -> List[Path]:
    """Persist PCI nodes back to graph/pci-dss/, preserving file layout.

    Reuses the importer's writer so a hand-run capture and a re-import produce
    byte-identical files - otherwise every capture would show up as spurious
    formatting churn in the diff.
    """
    from . import qsa_import as qi

    out_dir = Path(repo_root) / qi.OUTPUT_DIR
    provenance = qi.read_provenance(out_dir / "1.yaml", "the QSA workbook")
    pci = [n for n in nodes.values() if n.get("framework") == qi.FRAMEWORK]
    pci.sort(key=lambda n: qi.ref_sort_key(n["ref"]))
    return qi.write_nodes(pci, provenance, out_dir)


def capture(
    store,
    local_path: Path,
    control_ids: Iterable[str],
    nodes: Dict[str, dict],
    collector: str = "manual",
    status: str = "manual",
    detail: str = "",
    now: Optional[datetime] = None,
    envelope_path: Optional[Path] = None,
    cadence: Optional[str] = None,
    system: Optional[str] = None,
    lane: Optional[str] = None,
) -> dict:
    """Hash a file, store it once, and point every named control at it.

    ``envelope_path`` is the payload's cover sheet. It is stored beside the
    payload and recorded on the same pointer - never given one of its own.

    Deduplication is the point of hashing first: the same artifact answering
    eighteen controls is uploaded once and referenced eighteen times, which is
    both cheaper and more honest than eighteen copies.
    """
    from .sharepoint import folder_for, safe_name, sha256_of

    local_path = Path(local_path)
    controls = [c for c in control_ids]
    unknown = [c for c in controls if c not in nodes]
    if unknown:
        raise ValueError("unknown control id(s): {}".format(", ".join(unknown)))
    if not controls:
        raise ValueError("name at least one control to attach the evidence to")

    digest, size = sha256_of(local_path)
    existing = store.find_by_digest(digest)
    if existing:
        item, reused = existing, True
    else:
        item, reused = store.upload(local_path, controls[0]), False

    envelope = None
    if envelope_path is not None:
        env_digest, env_size = sha256_of(Path(envelope_path))
        env_item = store.upload(Path(envelope_path), controls[0])
        envelope = {"external_id": env_item["id"], "sha256": env_digest,
                    "bytes": env_size}

    actions = {}
    superseded: Dict[str, dict] = {}
    for control_id in controls:
        pointer = build_pointer(
            nodes[control_id], digest, size,
            uri=item.get("webUrl", ""), external_id=item["id"],
            collector=collector, status=status, detail=detail, now=now,
            envelope=envelope, cadence=cadence, system=system, lane=lane)
        actions[control_id] = attach_pointer(nodes[control_id], pointer)
        if actions[control_id] == "added":
            for old in supersede_previous(nodes[control_id], pointer, now):
                # Both halves of the displaced pair leave the working folder.
                for key in ("external_id", "envelope_external_id"):
                    if old.get(key):
                        superseded[old[key]] = old

    return {
        "sha256": digest, "bytes": size, "reused": reused,
        "item_id": item["id"], "url": item.get("webUrl", ""),
        "name": item.get("name") or safe_name(local_path.name),
        "folder": folder_for(controls[0]),
        # Stored items the caller should move to _Superseded and re-label.
        "superseded": sorted(superseded),
        "envelope_item_id": envelope["external_id"] if envelope else None,
        "envelope_sha256": envelope["sha256"] if envelope else None,
        "envelope_bytes": envelope["bytes"] if envelope else None,
        "controls": actions,
    }


def dated_name(filename: str, when: Optional[datetime] = None) -> str:
    """``report.json`` -> ``report.2026-09-16.json``; envelopes follow suit.

    A collector emits the same filename every run. Uploaded to the same path,
    Graph replaces the previous file, and last quarter's evidence is gone with
    only the store's version history knowing. Stamping the date gives every
    run its own item, which is what lets supersession keep a history.
    """
    stamp = (when or datetime.now(timezone.utc)).strftime("%Y-%m-%d")
    stem, dot, ext = filename.rpartition(".")
    if not dot:
        return "{}.{}".format(filename, stamp)
    if stem.endswith(".envelope"):
        stem = stem[: -len(".envelope")]
        return "{}.{}.envelope.{}".format(stem, stamp, ext)
    return "{}.{}.{}".format(stem, stamp, ext)


def field_payload(control_ids: Iterable[str], nodes: Dict[str, dict],
                  digest: str, size: int, collector: str,
                  now: Optional[datetime] = None,
                  source_system: Optional[str] = None) -> dict:
    """List-item metadata for a stored artifact.

    The control association lives here rather than in the folder path, which is
    what lets one file answer many controls without being duplicated.
    """
    controls = list(control_ids)
    first = nodes[controls[0]]
    types = sorted({t for c in controls for t in (nodes[c].get("evidence_types") or [])})
    # The system this artifact came FROM is the collector's system. Deriving
    # it from the controls' mined `sources` labelled a GitHub export
    # "internal-apps;servicenow" - every system ever proposed for those
    # controls, none of them the one that produced the file. The control-side
    # list remains the fallback for a manual capture with no collector.
    if source_system:
        systems = [source_system]
    else:
        systems = sorted({
            s.get("system") for c in controls
            for s in (nodes[c].get("sources") or []) if s.get("system")
        })
    return {
        "Controls": ";".join(controls),
        "Requirement": first["ref"].split(".")[0],
        "EvidenceType": ";".join(types),
        "Sha256": digest,
        "SizeBytes": size,
        "CollectedAt": now_iso(now),
        "Collector": collector,
        "SourceSystem": ";".join(systems),
        "Status": "Current",
    }


def sha256_file(path: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------
# outbox: collected here, stored there
# --------------------------------------------------------------------------
#
# Some systems can only be reached from inside the network (the CDE
# firewalls), and the machine that can reach them has no credential for the
# store, on purpose. So collection and storage can be split: ``collect --out``
# writes each payload with its envelope to a folder, the folder is committed
# and pushed, and the ingest workflow, which does hold the store credential,
# verifies each envelope against its payload and stores the pair exactly as
# ``collect --confirm`` would have. The envelope is what makes the handoff
# safe: it carries the payload's digest from the moment of collection, so a
# payload altered in transit is refused rather than filed.


def write_outbox(out_dir: Path, filename: str, payload: bytes,
                 envelope_name: str, envelope: bytes) -> Tuple[Path, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    payload_path = out_dir / filename
    envelope_path = out_dir / envelope_name
    payload_path.write_bytes(payload)
    envelope_path.write_bytes(envelope)
    return payload_path, envelope_path


def outbox_pairs(out_dir: Path) -> List[dict]:
    """Every envelope in the folder with its verified payload.

    Raises ``ValueError`` naming the file when a payload is missing or its
    digest disagrees with the envelope. Nothing is stored on a partial
    verdict: one bad pair stops the whole batch, because the batch was
    committed together and one tampered file is reason to distrust the rest.
    """
    out_dir = Path(out_dir)
    pairs = []
    problems = []
    for envelope_path in sorted(out_dir.glob("*.envelope.json")):
        try:
            envelope = json.loads(envelope_path.read_text(encoding="utf-8"))
        except ValueError as exc:
            problems.append("{}: not JSON ({})".format(envelope_path.name, exc))
            continue
        name = envelope.get("payload_filename")
        payload_path = out_dir / name if name else None
        if not payload_path or not payload_path.is_file():
            problems.append("{}: payload {!r} is missing".format(envelope_path.name, name))
            continue
        digest = sha256_file(payload_path)
        if digest != envelope.get("payload_sha256"):
            problems.append("{}: payload digest {} does not match envelope {}".format(
                envelope_path.name, digest[:12], str(envelope.get("payload_sha256"))[:12]))
            continue
        pairs.append({"envelope": envelope, "envelope_path": envelope_path,
                      "payload_path": payload_path, "sha256": digest,
                      "bytes": payload_path.stat().st_size})
    if problems:
        raise ValueError("outbox refused: " + "; ".join(problems))
    return pairs

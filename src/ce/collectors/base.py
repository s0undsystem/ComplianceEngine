"""Collector contract.

A collector produces an ARTIFACT and an ENVELOPE. It does not produce a pointer
per control: one ruleset export answers a dozen procedures, and emitting a
pointer each would rebuild the duplication the evidence store exists to remove.
The runner attaches pointers to every control the definition claims.

Three shapes cover essentially everything, and they differ only in where the
bytes come from:

``api``
    Compliance Engine calls the system and normalises the response. Strongest evidence -
    authoritative, reproducible, and it can show the whole population rather
    than one sampled device.
``export``
    The system cannot be polled, or the export is a scheduled job somewhere
    else. Compliance Engine ingests a file produced elsewhere.
``log-query``
    A window of a log platform is materialised as a file.
``attestation``
    A human records a fact no system holds. Still hashed and sealed.

The envelope is what makes machine-readable evidence acceptable to an
assessor. A screenshot pasted into a Word document with a name and a date
establishes who, what and when *by assertion*; the envelope establishes the
same three facts mechanically, and adds population and reproducibility, which
a screenshot cannot. Every field on it exists because an assessor would
otherwise have to ask.
"""

from __future__ import annotations

import hashlib
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional

VALID_STATUSES = ("pass", "fail", "error", "manual", "not-collected")
VALID_KINDS = ("api", "export", "log-query", "attestation")

ENVELOPE_VERSION = 1
ENVELOPE_SUFFIX = ".envelope.json"


def now_iso(now: Optional[datetime] = None) -> str:
    """Current UTC time as an ISO 8601 string with a 'Z' suffix."""
    return (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    """Lowercase hex digest, matching the evidence schema's sha256 pattern."""
    return hashlib.sha256(data).hexdigest()


@dataclass
class Artifact:
    """Bytes an assessor can open, plus the name they will see."""

    filename: str
    data: bytes
    content_type: str = "application/json"

    @property
    def sha256(self) -> str:
        return sha256_bytes(self.data)

    @property
    def bytes(self) -> int:
        return len(self.data)


@dataclass
class Result:
    """What one collector run produced."""

    status: str
    artifact: Optional[Artifact] = None
    detail: str = ""
    #: Provenance recorded by the implementation - query, scope, population.
    provenance: Dict[str, object] = field(default_factory=dict)

    def __post_init__(self):
        if self.status not in VALID_STATUSES:
            raise ValueError("unknown status {!r}".format(self.status))


class Collector(ABC):
    """Base class for every collector.

    Implementations read their settings from the ``config`` block of a
    definition under ``graph/collectors/`` and take credentials from the
    environment - never from the definition, which is committed.
    """

    #: One of :data:`VALID_KINDS`. Declared so a definition and its
    #: implementation cannot silently disagree about what they are.
    kind: str = "api"

    def __init__(self, definition: dict):
        self.definition = definition
        self.config = definition.get("config") or {}
        self.id = definition["id"]

    @abstractmethod
    def run(self) -> Result:
        """Collect once. Raise on a hard failure; return a Result otherwise."""

    # -- envelope ---------------------------------------------------------

    def envelope(
        self,
        result: Result,
        identity: str = "unknown",
        tool_version: str = "",
        now: Optional[datetime] = None,
    ) -> Artifact:
        """The cover sheet for an artifact.

        Carries the payload's digest, so the pair is self-verifying: if either
        file is swapped, the envelope stops agreeing with the payload.
        """
        payload = result.artifact
        body: Dict[str, object] = {
            "ce_envelope": ENVELOPE_VERSION,
            "collector": self.id,
            "kind": self.kind,
            "system": self.definition.get("system"),
            "collected_at": now_iso(now),
            "collected_by": identity,
            "tool_version": tool_version,
            "status": result.status,
            "satisfies": [
                c.get("control") for c in (self.definition.get("satisfies") or [])
            ],
        }
        if payload is not None:
            body["payload_filename"] = payload.filename
            body["payload_sha256"] = payload.sha256
            body["payload_bytes"] = payload.bytes
            body["payload_content_type"] = payload.content_type
        if result.detail:
            body["detail"] = result.detail
        # Implementation-supplied provenance last so it cannot overwrite the
        # fields above - a collector must not be able to restate its own digest.
        for key, value in (result.provenance or {}).items():
            body.setdefault("source_" + key if key in body else key, value)
        return Artifact(
            filename=_stem(payload.filename if payload else self.id) + ENVELOPE_SUFFIX,
            data=json.dumps(body, indent=2, sort_keys=True).encode("utf-8") + b"\n",
            content_type="application/json",
        )


def _stem(filename: str) -> str:
    stem, dot, _ext = filename.rpartition(".")
    return stem if dot else filename


def load_implementation(definition: dict) -> Collector:
    """Import and instantiate the collector a definition names.

    Failure is loud and specific: a definition pointing at a module that will
    not import is a broken promise of coverage, not something to skip quietly.
    """
    path = definition.get("module") or ""
    module_name, _, attr = path.rpartition(".")
    if not module_name:
        raise ValueError(
            "collector {}: 'module' must be a dotted import path, got {!r}".format(
                definition.get("id"), path))
    import importlib

    try:
        module = importlib.import_module(module_name)
    except ImportError as exc:
        raise ValueError("collector {}: cannot import {}: {}".format(
            definition.get("id"), module_name, exc)) from exc
    target = getattr(module, attr, None)
    if target is None:
        raise ValueError("collector {}: {} has no {!r}".format(
            definition.get("id"), module_name, attr))
    if not (isinstance(target, type) and issubclass(target, Collector)):
        raise ValueError("collector {}: {} is not a Collector subclass".format(
            definition.get("id"), path))
    declared = definition.get("kind")
    if declared and target.kind != declared:
        raise ValueError(
            "collector {}: definition says kind={!r} but {} is kind={!r}".format(
                definition.get("id"), declared, path, target.kind))
    return target(definition)

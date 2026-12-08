"""Ingest an export a system produced elsewhere.

The ``export`` shape, and the one that carries the most immediate load: 348 of
the 530 attachments in the 2025 corpus are files somebody exported by hand -
firewall rulesets, ASV reports, log samples. Those systems either cannot be
polled by Compliance Engine or the export already runs as a scheduled job somewhere.

It needs no credentials, which makes it the right place to prove the contract.
The provenance story is weaker than an ``api`` collector - Compliance Engine is attesting
that it found a file, not that it queried a system - so the envelope says so
plainly rather than implying more than it knows.
"""

from __future__ import annotations

import getpass
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from .base import Artifact, Collector, Result


class FileDropCollector(Collector):
    """Take the newest matching file from a watched directory.

    config:
      ``watch``    directory to look in (required)
      ``pattern``  glob, default ``*``
      ``max_age_days``  refuse anything staler than this, if set
      ``content_type``  defaults to a guess from the extension
    """

    kind = "export"

    def run(self) -> Result:
        watch = self.config.get("watch")
        if not watch:
            raise ValueError("collector {}: config.watch is required".format(self.id))
        directory = Path(os.path.expanduser(str(watch)))
        pattern = str(self.config.get("pattern") or "*")

        # A watch directory that is not there is the same condition as one that
        # is empty: nobody has dropped anything. Reporting it as an error made
        # the weekly dry run red on every CI runner, where the drop folder
        # lives on a laptop - and a job that is always red is one nobody reads.
        # `error` is reserved for a collector that reached for its system and
        # could not; a manual drop has no system to reach.
        if not directory.is_dir():
            return Result(
                status="not-collected",
                detail="nothing dropped yet - watch directory does not exist: {}".format(directory),
                provenance={"watch": str(directory), "pattern": pattern},
            )

        candidates = sorted(
            (p for p in directory.glob(pattern) if p.is_file()),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if not candidates:
            # not-collected, not error: the directory is fine, the export just
            # has not happened. The due queue is what should chase that.
            return Result(
                status="not-collected",
                detail="no file matching {!r} in {}".format(pattern, directory),
                provenance={"watch": str(directory), "pattern": pattern,
                            "candidates": 0},
            )

        newest = candidates[0]
        modified = datetime.fromtimestamp(newest.stat().st_mtime, timezone.utc)
        age_days = (datetime.now(timezone.utc) - modified).days
        max_age = self.config.get("max_age_days")

        provenance = {
            "watch": str(directory),
            "pattern": pattern,
            "candidates": len(candidates),
            "original_filename": newest.name,
            "file_modified_at": modified.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "file_age_days": age_days,
            "ingested_by": _who(),
            # Said plainly: this collector attests that it found a file, not
            # that it queried the system the file came from.
            "attestation": "file ingested from a watched directory; Compliance Engine did "
                           "not query the source system directly",
        }

        artifact = Artifact(
            filename=newest.name,
            data=newest.read_bytes(),
            content_type=str(self.config.get("content_type") or _guess_type(newest)),
        )

        if max_age is not None and age_days > int(max_age):
            return Result(
                status="fail",
                artifact=artifact,
                detail="export is {} days old, limit is {}".format(age_days, max_age),
                provenance=provenance,
            )
        return Result(status="pass", artifact=artifact,
                      detail="ingested {}".format(newest.name),
                      provenance=provenance)


def _who() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - identity is context, never the failure
        return "unknown"


_TYPES = {
    ".csv": "text/csv",
    ".json": "application/json",
    ".xml": "application/xml",
    ".txt": "text/plain",
    ".log": "text/plain",
    ".pdf": "application/pdf",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".zip": "application/zip",
    ".png": "image/png",
}


def _guess_type(path: Path) -> str:
    return _TYPES.get(path.suffix.lower(), "application/octet-stream")

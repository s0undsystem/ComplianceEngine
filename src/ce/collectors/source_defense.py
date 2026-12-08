"""Source Defense exports - the half a DOM scan cannot reach.

Source Defense has no API. What it has is manual export, and the flow is
hostile to automation: initiate in the console, wait for an email, follow a
link back into the console to download. There is no honest way to script that
without either scraping a mailbox and replaying an authenticated session, or
the vendor adding delivery. Both are out of our hands.

So this does not pretend to automate the export. It automates the thing that
actually goes wrong, which is nobody remembering to do it. The export lands in
a watched directory, gets hashed and sealed like any other artifact, and
``max_age_days`` turns a forgotten quarter into a failing collector rather than
a gap discovered during the assessment.

The audit log is parsed rather than merely stored, because its rows carry the
two facts 11.6.1.a asks for: that the mechanism detected changes, and that a
person acted on them.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from .base import Artifact, Collector, Result, now_iso

#: Actions that show the change-detection mechanism produced a finding somebody
#: then dealt with. 11.6.1.a asks for "results from monitoring activities".
ACKNOWLEDGEMENT = re.compile(r"behavior acknowledged", re.I)
#: Actions that record why a script is permitted - the written justification
#: element of 6.4.3.
JUSTIFICATION = re.compile(r"justification", re.I)


class AuditLogCollector(Collector):
    """Summarise a Source Defense audit-log export.

    config:
      ``watch``          directory the export is dropped into (required)
      ``pattern``        glob, default ``Logs*.csv``
      ``max_age_days``   fail if the newest export is older than this
      ``expect_sites``   site names that must appear, so a partial export shows

    Records who did what and when, per site. Deliberately keeps the actor
    column as a count of distinct actors rather than a list of addresses - the
    evidence question is whether review happens, not who to blame.
    """

    kind = "export"

    def run(self) -> Result:
        watch = self.config.get("watch")
        if not watch:
            raise ValueError("collector {}: config.watch is required".format(self.id))
        directory = Path(os.path.expanduser(str(watch)))
        pattern = str(self.config.get("pattern") or "Logs*.csv")
        # A watch directory that is not there is the same condition as one that
        # is empty: nobody has dropped anything. Reporting it as an error made
        # the weekly dry run red on every CI runner, where the drop folder
        # lives on a laptop - and a job that is always red is one nobody reads.
        # `error` is reserved for a collector that reached for its system and
        # could not; a manual drop has no system to reach.
        if not directory.is_dir():
            return Result(status="not-collected",
                          detail="nothing dropped yet - watch directory does not exist: {}".format(directory),
                          provenance={"watch": str(directory), "pattern": pattern})

        found = sorted((p for p in directory.glob(pattern) if p.is_file()),
                       key=lambda p: p.stat().st_mtime, reverse=True)
        if not found:
            return Result(
                status="not-collected",
                detail="no export matching {!r} in {}. Export the audit log from "
                       "Source Defense and drop it here.".format(pattern, directory),
                provenance={"watch": str(directory), "pattern": pattern})

        newest = found[0]
        raw = newest.read_bytes()
        modified = datetime.fromtimestamp(newest.stat().st_mtime, timezone.utc)
        age_days = (datetime.now(timezone.utc) - modified).days

        rows = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig", "replace"))))
        sites = Counter()
        actions = Counter()
        objects = Counter()
        actors = set()
        acknowledgements = 0
        justifications = 0
        stamps: List[datetime] = []

        for row in rows:
            site = (row.get("Site") or "").strip()
            summary = (row.get("Log summary") or "").strip()
            if site and site != "N/A":
                sites[site] += 1
            actions[summary] += 1
            objects[(row.get("Object type") or "").strip()] += 1
            if row.get("Author"):
                actors.add(row["Author"].strip())
            if ACKNOWLEDGEMENT.search(summary):
                acknowledgements += 1
            if JUSTIFICATION.search(summary):
                justifications += 1
            when = _parse(row.get("Date"))
            if when:
                stamps.append(when)

        expected = [s for s in (self.config.get("expect_sites") or [])]
        missing = [s for s in expected if not any(s in seen for seen in sites)]

        body = {
            "collected_at": now_iso(),
            "export_filename": newest.name,
            "export_modified_at": modified.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "rows": len(rows),
            "period": {
                "earliest": min(stamps).strftime("%Y-%m-%d") if stamps else None,
                "latest": max(stamps).strftime("%Y-%m-%d") if stamps else None,
            },
            "sites": dict(sites),
            "actions": dict(actions),
            "object_types": dict(objects),
            "distinct_actors": len(actors),
            "behaviour_acknowledgements": acknowledgements,
            "justifications_recorded": justifications,
            "sites_expected_but_absent": missing,
        }

        max_age = self.config.get("max_age_days")
        problems = []
        if max_age is not None and age_days > int(max_age):
            problems.append("export is {} days old, limit is {}".format(
                age_days, max_age))
        if missing:
            problems.append("no activity for {}".format(", ".join(missing)))
        if not acknowledgements:
            # 11.6.1.a wants results FROM monitoring. An audit log with no
            # acknowledgements shows the console was opened, not that the
            # mechanism found anything or that anyone reviewed it.
            problems.append("no behaviour acknowledgements in the period")

        return Result(
            status="fail" if problems else "pass",
            artifact=Artifact(
                filename="source-defense-audit-summary.json",
                data=json.dumps(body, indent=2, sort_keys=True).encode() + b"\n",
                content_type="application/json",
            ),
            detail="; ".join(problems) if problems else
                   "{} events across {} site(s); {} behaviour acknowledgement(s), "
                   "{} justification(s)".format(
                       len(rows), len(sites), acknowledgements, justifications),
            provenance={
                "watch": str(directory),
                "original_filename": newest.name,
                "export_age_days": age_days,
                "rows": len(rows),
                "behaviour_acknowledgements": acknowledgements,
                "justifications_recorded": justifications,
                "distinct_actors": len(actors),
                "attestation": "manual export from the Source Defense console, "
                               "ingested from a watched directory; the engine "
                               "did not query the vendor",
                "redaction": "actor addresses are counted, not listed",
            },
        )


def _parse(stamp: Optional[str]) -> Optional[datetime]:
    """Source Defense stamps are US-format, local to the console."""
    if not stamp:
        return None
    for fmt in ("%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(stamp.strip(), fmt)
        except ValueError:
            continue
    return None

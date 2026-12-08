"""Source Defense PCI report bundle - 6.4.3 and 11.6.1, less the human parts.

The console exports a zip of three CSVs per payment page per environment, and
the vendor labels two of them against the requirement itself: "Website
integrity report as required by PCI DSS 4.0.1 Section 11.6.1".

    Authorization      every script, its vendor and category, whether it is
                       authorized, the WRITTEN JUSTIFICATION, who wrote it and
                       when. That is 6.4.3's inventory, in full.
    Integrity          per-script integrity status over a rolling year of
                       snapshots, with acknowledgements - 11.6.1.a's "results
                       from monitoring activities".
    Security-Headers   the header half of 11.6.1: last authorized value against
                       current value, per header, per snapshot.

Between them these cover four of the six testing procedures under 6.4.3 and
11.6.1. The other two are a policies-and-procedures document and a person who
can demonstrate the console; no export replaces either, and this does not
claim to.

The export is manual - the console emails a link back to the console, which
cannot be scripted - so the collector treats the drop as an ingestion and says
so in the envelope. What it automates is the reading: the analysis a person
would otherwise do by eye every quarter, including the two things that are
easy to miss by eye.

Unauthorized scripts and monitoring gaps are reported because they are the
whole point of the reports, not because this collector grades them. A script
running unauthorized on a payment page is 6.4.3's central question, and a
64-day hole in weekly monitoring is 11.6.1's.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .base import Artifact, Collector, Result, now_iso

#: Source Defense stamps its rows like "07 SEP 2025, 12:04 AM".
_STAMP = "%d %b %Y, %I:%M %p"

#: The Integrity and Security-Headers exports open with three prose lines -
#: a title, a description, and the site URL - before the header row.
_PREAMBLE = 3

REPORTS = ("Authorization", "Integrity", "Security-Headers")


class PciReportBundleCollector(Collector):
    """Parse a Source Defense PCI report export.

    config:
      ``watch``            directory holding the export (required)
      ``pattern``          glob for the bundle, default ``*pcireports*``
      ``max_age_days``     fail when the newest export is older than this
      ``payment_pages``    site names that are in scope; others are recorded
                           but not evaluated, so a Stage site cannot fail a
                           production control
      ``max_gap_days``     longest acceptable gap between snapshots, default 7,
                           which is what 11.6.1 means by "at least weekly"
    """

    kind = "export"

    def run(self) -> Result:
        watch = self.config.get("watch")
        if not watch:
            raise ValueError("collector {}: config.watch is required".format(self.id))
        directory = Path(os.path.expanduser(str(watch)))
        pattern = str(self.config.get("pattern") or "*pcireports*")
        # A watch directory that is not there is the same condition as one that
        # is empty: nobody has dropped anything. Reporting it as an error made
        # the weekly dry run red on every CI runner, where the drop folder
        # lives on a laptop - and a job that is always red is one nobody reads.
        # `error` is reserved for a collector that reached for its system and
        # could not; a manual drop has no system to reach.
        if not directory.is_dir():
            return Result(status="not-collected",
                          detail="nothing dropped yet - watch directory does not exist: {}".format(directory),
                          provenance={"watch": str(directory)})

        bundle = _newest(directory, pattern)
        if bundle is None:
            return Result(
                status="not-collected",
                detail="no export matching {!r} in {}. Export the PCI reports "
                       "from Source Defense and drop the zip here.".format(
                           pattern, directory),
                provenance={"watch": str(directory), "pattern": pattern})

        files = _read_bundle(bundle)
        if not files:
            return Result(status="error",
                          detail="{} contained no CSV reports".format(bundle.name),
                          provenance={"bundle": bundle.name})

        in_scope = [str(p) for p in (self.config.get("payment_pages") or [])]
        max_gap = int(self.config.get("max_gap_days") or 7)

        sites: Dict[str, dict] = {}
        for name, text in files.items():
            site, kind = _identify(name)
            if not kind:
                continue
            record = sites.setdefault(site, {"site": site})
            record["in_scope"] = (not in_scope) or any(s in site for s in in_scope)
            if kind == "Authorization":
                record["authorization"] = _authorization(text)
            elif kind == "Integrity":
                record["integrity"] = _snapshots(text, max_gap)
            else:
                record["headers"] = _headers(text)

        evaluated = [s for s in sites.values() if s.get("in_scope")]
        unauthorized = [
            {"site": s["site"], "script": u["script"], "vendor": u["vendor"],
             "first_detected": u["first_detected"]}
            for s in evaluated for u in (s.get("authorization") or {}).get("unauthorized", [])
        ]
        gaps = [
            {"site": s["site"], **g}
            for s in evaluated for g in (s.get("integrity") or {}).get("gaps", [])
        ]
        missing = [
            s["site"] for s in evaluated
            if not all(s.get(k) for k in ("authorization", "integrity", "headers"))
        ]

        modified = datetime.fromtimestamp(bundle.stat().st_mtime, timezone.utc)
        age_days = (datetime.now(timezone.utc) - modified).days
        body = {
            "collected_at": now_iso(),
            "bundle": bundle.name,
            "bundle_modified_at": modified.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "max_gap_days": max_gap,
            "sites": sorted(sites.values(), key=lambda s: s["site"]),
        }

        problems = []
        max_age = self.config.get("max_age_days")
        if max_age is not None and age_days > int(max_age):
            problems.append("export is {} days old, limit is {}".format(
                age_days, max_age))
        if missing:
            problems.append("incomplete reports for {}".format(", ".join(missing)))
        if unauthorized:
            problems.append("{} unauthorized script(s)".format(len(unauthorized)))
        if gaps:
            problems.append("{} monitoring gap(s) over {} days".format(
                len(gaps), max_gap))

        return Result(
            status="fail" if problems else "pass",
            artifact=Artifact(
                filename="source-defense-pci-reports.json",
                data=json.dumps(body, indent=2, sort_keys=True).encode() + b"\n",
                content_type="application/json",
            ),
            detail="; ".join(problems) if problems else
                   "{} payment page(s) in scope, all scripts authorized, no "
                   "monitoring gaps over {} days".format(len(evaluated), max_gap),
            provenance={
                "watch": str(directory),
                "bundle": bundle.name,
                "export_age_days": age_days,
                "reports_parsed": len(files),
                "sites_total": len(sites),
                "sites_in_scope": len(evaluated),
                "unauthorized_scripts": len(unauthorized),
                "monitoring_gaps": len(gaps),
                "covers": "6.4.3.a (script identification), 6.4.3.b, 11.6.1.a, "
                          "11.6.1.d",
                "does_not_cover": "6.4.3.a policies and procedures, 11.6.1.b "
                                  "demonstration by a person, 11.6.1.c targeted "
                                  "risk analysis - all human artifacts",
                "attestation": "manual export from the Source Defense console, "
                               "ingested from a watched location; the engine did "
                               "not query the vendor",
            },
        )


# --------------------------------------------------------------------------
# reading
# --------------------------------------------------------------------------


def _newest(directory: Path, pattern: str) -> Optional[Path]:
    found = [p for p in directory.glob(pattern) if p.is_file() or p.is_dir()]
    return max(found, key=lambda p: p.stat().st_mtime) if found else None


def _read_bundle(bundle: Path) -> Dict[str, str]:
    """CSV name -> text, from either a zip or an extracted directory."""
    out: Dict[str, str] = {}
    if bundle.is_dir():
        for path in bundle.glob("*.csv"):
            out[path.name] = path.read_text(encoding="utf-8-sig", errors="replace")
        return out
    if zipfile.is_zipfile(bundle):
        with zipfile.ZipFile(bundle) as archive:
            for name in archive.namelist():
                if name.lower().endswith(".csv"):
                    out[Path(name).name] = archive.read(name).decode(
                        "utf-8-sig", "replace")
    return out


def _identify(filename: str) -> Tuple[str, Optional[str]]:
    """Site name and report kind, from the export's own naming.

    Filenames arrive percent-encoded - "Example%20Org%20-%20Donate%20(Prod)" - because
    the console builds them from a URL path rather than a label.
    """
    stem = filename[:-4] if filename.lower().endswith(".csv") else filename
    for kind in REPORTS:
        marker = "_" + kind + "_"
        if marker in stem:
            site = stem.split(marker)[0]
            return re.sub(r"%20", " ", site), kind
    return re.sub(r"%20", " ", stem), None


def _rows(text: str, skip: int = 0) -> List[dict]:
    handle = io.StringIO(text)
    for _ in range(skip):
        handle.readline()
    return list(csv.DictReader(handle))


def _stamp(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.strptime(value.strip(), _STAMP)
    except ValueError:
        return None


# --------------------------------------------------------------------------
# the three reports
# --------------------------------------------------------------------------


def _authorization(text: str) -> dict:
    """6.4.3: the inventory, its justifications, and anything unauthorized."""
    rows = _rows(text)
    scripts, unauthorized, unjustified = [], [], []
    for row in rows:
        name = (row.get("Script name") or "").strip()
        justification = (row.get("Script justification") or "").strip()
        authorized = (row.get("Authorized") or "").strip().lower() == "true"
        entry = {
            "script": name,
            "vendor": (row.get("Vendor") or "").strip() or None,
            "category": (row.get("Category") or "").strip() or None,
            "type": (row.get("Type") or "").strip() or None,
            "authorized": authorized,
            "justification": justification or None,
            "justified_by_recorded": bool((row.get("Justified by") or "").strip()),
            "justified_on": (row.get("Justified on") or "").strip() or None,
            "first_detected": (row.get("First detected") or "").strip() or None,
        }
        scripts.append(entry)
        if not authorized:
            unauthorized.append(entry)
        elif justification in ("", "N/A"):
            # 6.4.3 wants justification for every script, not just a tick.
            unjustified.append(entry)
    return {
        "script_count": len(scripts),
        "authorized": sum(1 for s in scripts if s["authorized"]),
        "with_justification": sum(1 for s in scripts if s["justification"]),
        "scripts": scripts,
        "unauthorized": unauthorized,
        "authorized_without_justification": unjustified,
    }


def _snapshots(text: str, max_gap: int) -> dict:
    """11.6.1.a: that monitoring ran, how often, and where it did not."""
    rows = _rows(text, _PREAMBLE)
    dates = sorted({d.date() for d in
                    (_stamp(r.get("Snapshot date")) for r in rows) if d})
    acknowledged = sum(
        1 for r in rows
        if (r.get("Integrity change acknowledged") or "").strip().lower() == "true")
    gaps = [
        {"from": str(dates[i]), "to": str(dates[i + 1]),
         "days": (dates[i + 1] - dates[i]).days}
        for i in range(len(dates) - 1)
        if (dates[i + 1] - dates[i]).days > max_gap
    ]
    intervals = [(dates[i + 1] - dates[i]).days for i in range(len(dates) - 1)]
    return {
        "rows": len(rows),
        "snapshots": len(dates),
        "earliest": str(dates[0]) if dates else None,
        "latest": str(dates[-1]) if dates else None,
        "median_interval_days": sorted(intervals)[len(intervals) // 2]
        if intervals else None,
        "integrity_changes_acknowledged": acknowledged,
        "gaps": gaps,
    }


def _headers(text: str) -> dict:
    """11.6.1's header half: what is watched, and what moved."""
    rows = _rows(text, _PREAMBLE)
    names = sorted({(r.get("Header name") or "").strip()
                    for r in rows if (r.get("Header name") or "").strip()})
    changed = [
        {"header": (r.get("Header name") or "").strip(),
         "snapshot": (r.get("Snapshot date") or "").strip(),
         "result": (r.get("Result") or "").strip(),
         "was": (r.get("Last authorized header value") or "").strip()[:200],
         "now": (r.get("Current header value") or "").strip()[:200]}
        for r in rows
        if (r.get("Result") or "").strip() not in ("", "No changes found")
    ]
    return {
        "rows": len(rows),
        "headers_monitored": names,
        "changes_recorded": len(changed),
        "changes": changed[:50],
    }

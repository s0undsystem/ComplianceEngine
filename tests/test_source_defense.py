"""Source Defense audit-log export.

The export itself cannot be automated - the console emails a link back to the
console - so what is tested here is the part that can be: whether a stale,
partial, or inactive log is caught rather than quietly accepted.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce.collectors.source_defense import AuditLogCollector  # noqa: E402

HEADER = ("Date,Author,Account,Site,Object type,Updated object,"
          "Log summary,Old,New\n")


def row(date, site, summary, author="a@example.org", obj="Script"):
    return '"{}","{}","Example Org","{}","{}","x","{}","old","new"\n'.format(
        date, author, site, obj, summary)


def write(tmp_path, *rows, name="Logs_01Sep2026.csv"):
    path = tmp_path / name
    path.write_text(HEADER + "".join(rows), encoding="utf-8")
    return path


def collector(tmp_path, **config):
    settings = {"watch": str(tmp_path), "pattern": "Logs*.csv"}
    settings.update(config)
    return AuditLogCollector({
        "id": "sd", "system": "source-defense", "kind": "export", "module": "x",
        "config": settings, "satisfies": [{"control": "PCI-11.6.1.a"}]})


def test_acknowledgements_and_justifications_are_counted(tmp_path):
    write(tmp_path,
          row("08/31/2026 12:00:00", "Example Org - Donate (Prod)", "Behavior acknowledged"),
          row("08/31/2026 12:01:00", "Air 1 - Donate (Prod)",
              "Behavior acknowledged (multi-site)"),
          row("08/25/2026 12:52:17", "My Account (Prod)",
              "File justification - new group"))
    result = collector(tmp_path).run()

    assert result.status == "pass"
    body = json.loads(result.artifact.data)
    assert body["behaviour_acknowledgements"] == 2
    assert body["justifications_recorded"] == 1
    assert body["period"] == {"earliest": "2026-08-25", "latest": "2026-08-31"}


def test_a_log_with_no_acknowledgements_fails(tmp_path):
    """11.6.1.a wants results FROM monitoring, not proof somebody logged in."""
    write(tmp_path, row("08/31/2026 12:00:00", "N/A", "EULA accepted", obj="EULA"))
    result = collector(tmp_path).run()

    assert result.status == "fail"
    assert "no behaviour acknowledgements" in result.detail


def test_a_site_with_no_activity_is_named(tmp_path):
    """A partial export looks identical to a quiet quarter without this."""
    write(tmp_path,
          row("08/31/2026 12:00:00", "Example Org - Donate (Prod)", "Behavior acknowledged"))
    result = collector(tmp_path, expect_sites=["Example Org - Donate", "My Account"]).run()

    assert result.status == "fail"
    assert "My Account" in result.detail
    assert json.loads(result.artifact.data)["sites_expected_but_absent"] == ["My Account"]


def test_a_stale_export_fails(tmp_path):
    """The only automation available: forgetting the export cannot go unnoticed."""
    path = write(tmp_path,
                 row("01/02/2026 12:00:00", "Example Org - Donate (Prod)",
                     "Behavior acknowledged"))
    old = time.time() - 200 * 86400
    import os
    os.utime(path, (old, old))
    result = collector(tmp_path, max_age_days=100).run()

    assert result.status == "fail"
    assert "days old" in result.detail


def test_no_export_yet_is_not_collected_with_an_instruction(tmp_path):
    result = collector(tmp_path).run()
    assert result.status == "not-collected"
    assert "Export the audit log" in result.detail


def test_a_missing_directory_is_not_collected_not_an_error(tmp_path):
    """Nothing dropped is the same condition as no folder to drop into."""
    result = collector(tmp_path / "nope").run()
    assert result.status == "not-collected"


def test_actor_addresses_are_counted_not_listed(tmp_path):
    """Whether review happens is the question, not who to blame for it."""
    write(tmp_path,
          row("08/31/2026 12:00:00", "Example Org - Donate (Prod)",
              "Behavior acknowledged", author="alice@example.org"),
          row("08/31/2026 12:05:00", "Example Org - Donate (Prod)",
              "Behavior acknowledged", author="bob@example.org"))
    result = collector(tmp_path).run()

    raw = result.artifact.data.decode()
    assert "alice@example.org" not in raw
    assert json.loads(raw)["distinct_actors"] == 2


def test_the_envelope_says_the_engine_did_not_query_the_vendor(tmp_path):
    """An export ingested from a folder must not read as a live query."""
    write(tmp_path,
          row("08/31/2026 12:00:00", "Example Org - Donate (Prod)", "Behavior acknowledged"))
    result = collector(tmp_path).run()
    assert "did not query the vendor" in result.provenance["attestation"]


def test_the_newest_export_wins(tmp_path):
    import os
    older = write(tmp_path,
                  row("01/01/2026 12:00:00", "Example Org - Donate (Prod)",
                      "Behavior acknowledged"), name="Logs_01Jan2026.csv")
    os.utime(older, (time.time() - 86400, time.time() - 86400))
    write(tmp_path,
          row("08/31/2026 12:00:00", "Example Org - Donate (Prod)", "Behavior acknowledged"),
          row("08/31/2026 12:02:00", "Air 1 - Donate (Prod)", "Behavior acknowledged"))
    result = collector(tmp_path).run()

    assert json.loads(result.artifact.data)["rows"] == 2

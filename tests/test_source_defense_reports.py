"""Source Defense PCI report bundle.

Built from the real export's shape: percent-encoded filenames, three prose
lines before the header row on two of the three report types, and US-style
"07 SEP 2025, 12:04 AM" stamps.
"""

from __future__ import annotations

import json
import os
import sys
import time
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce.collectors.source_defense_reports import (  # noqa: E402
    PciReportBundleCollector)

AUTH_HEADER = ("Snapshot date,Payment page name,Wildcard,Script name,Vendor,"
               "Category,Type,First detected,Last detected,Authorized,"
               "Script justification,Justified by,Justified on\n")
INTEGRITY_PREAMBLE = (
    "Website integrity report as required by PCI DSS 4.0.1 Section 11.6.1\n"
    "This report lists the scripts detected on the payment page\n"
    "Website URL: https://donate.example.org\n")
INTEGRITY_HEADER = ("Snapshot date,Payment page name,Wildcard,Script name,Vendor,"
                    "Category,Type,First detected,Last detected,"
                    "Integrity change acknowledged\n")
HEADERS_PREAMBLE = (
    "Site's security headers report as required by PCI DSS 4.0.1 Section 11.6.1\n"
    "This report lists the website security headers\n"
    "Website URL: https://donate.example.org\n")
HEADERS_HEADER = ("Snapshot date,Payment page ID,Payment Page Label,"
                  "Payment Page Wildcard,Header name,Header state,"
                  "Last authorized header value,Current header value,Result\n")


def auth_row(script, authorized="true", justification="Needed for donations.",
             vendor="Google"):
    return ('"01 SEP 2026, 1:00 PM","*p*","*p*","{}","{}","Analytics","3rd",'
            '"01 JAN 2026, 1:00 PM","01 SEP 2026, 1:00 PM","{}","{}",'
            '"a@example.org","01 FEB 2026, 1:00 PM"\n').format(
                script, vendor, authorized, justification)


def integrity_row(date, acknowledged="false"):
    return ('"{}","*p*","*p*","Google Global Site Tag","Google","Analytics","3rd",'
            '"01 JAN 2026, 1:00 PM","01 SEP 2026, 1:00 PM","{}"\n').format(
                date, acknowledged)


def header_row(name, result="No changes found", was="same-origin", now="same-origin"):
    return ('"01 SEP 2026, 1:00 PM","3427","*p*","*p*","{}","Updated","{}","{}","{}"\n'
            ).format(name, was, now, result)


def bundle(tmp_path, site="Example%20Org%20-%20Donate%20(Prod)", auth=None,
           integrity=None, headers=None, name="acct_pcireports_01Sep2026.zip"):
    path = tmp_path / name
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("{}_Authorization_Sep-2026.csv".format(site),
                   AUTH_HEADER + "".join(auth or [auth_row("Google API")]))
        z.writestr("{}_Integrity_Sep-2025_Sep-2026.csv".format(site),
                   INTEGRITY_PREAMBLE + INTEGRITY_HEADER + "".join(
                       integrity or [integrity_row("01 SEP 2026, 1:00 PM")]))
        z.writestr("{}_Security-Headers_Sep-2025_Sep-2026.csv".format(site),
                   HEADERS_PREAMBLE + HEADERS_HEADER + "".join(
                       headers or [header_row("referrer-policy")]))
    return path


def collector(tmp_path, **config):
    settings = {"watch": str(tmp_path), "pattern": "*pcireports*",
                "payment_pages": ["(Prod)"]}
    settings.update(config)
    return PciReportBundleCollector({
        "id": "sd", "system": "source-defense", "kind": "export", "module": "x",
        "config": settings, "satisfies": [{"control": "PCI-6.4.3.a"}]})


# -- the inventory (6.4.3) --------------------------------------------------


def test_the_justification_and_its_author_are_carried(tmp_path):
    """6.4.3 wants written justification per script, not just an authorized tick."""
    bundle(tmp_path)
    result = collector(tmp_path).run()

    site = json.loads(result.artifact.data)["sites"][0]
    script = site["authorization"]["scripts"][0]
    assert script["justification"] == "Needed for donations."
    assert script["justified_by_recorded"] is True
    assert script["justified_on"]


def test_an_unauthorized_script_is_surfaced(tmp_path):
    bundle(tmp_path, auth=[auth_row("Google API"),
                           auth_row("Google Tag Manager", authorized="false")])
    result = collector(tmp_path).run()

    assert result.status == "fail"
    assert result.provenance["unauthorized_scripts"] == 1
    found = json.loads(result.artifact.data)["sites"][0]["authorization"]["unauthorized"]
    assert found[0]["script"] == "Google Tag Manager"


def test_authorized_without_a_justification_is_recorded_separately(tmp_path):
    """A tick with no reason does not satisfy the requirement's wording."""
    bundle(tmp_path, auth=[auth_row("Mystery Script", justification="N/A")])
    result = collector(tmp_path).run()

    site = json.loads(result.artifact.data)["sites"][0]
    assert len(site["authorization"]["authorized_without_justification"]) == 1


# -- monitoring cadence (11.6.1) -------------------------------------------


def test_a_gap_longer_than_a_week_is_a_finding(tmp_path):
    """11.6.1 says at least weekly. A two-month hole is the thing to catch."""
    bundle(tmp_path, integrity=[integrity_row("05 APR 2026, 1:00 AM"),
                                integrity_row("08 JUN 2026, 1:00 AM")])
    result = collector(tmp_path).run()

    assert result.status == "fail"
    gaps = json.loads(result.artifact.data)["sites"][0]["integrity"]["gaps"]
    assert gaps[0]["days"] == 64


def test_weekly_snapshots_pass(tmp_path):
    bundle(tmp_path, integrity=[integrity_row("01 AUG 2026, 1:00 AM"),
                                integrity_row("08 AUG 2026, 1:00 AM"),
                                integrity_row("15 AUG 2026, 1:00 AM")])
    result = collector(tmp_path).run()

    assert result.status == "pass"
    integrity = json.loads(result.artifact.data)["sites"][0]["integrity"]
    assert integrity["median_interval_days"] == 7
    assert integrity["gaps"] == []


def test_acknowledged_integrity_changes_are_counted(tmp_path):
    bundle(tmp_path, integrity=[integrity_row("01 AUG 2026, 1:00 AM", "true"),
                                integrity_row("08 AUG 2026, 1:00 AM", "false")])
    result = collector(tmp_path).run()

    site = json.loads(result.artifact.data)["sites"][0]
    assert site["integrity"]["integrity_changes_acknowledged"] == 1


# -- headers (11.6.1.d) -----------------------------------------------------


def test_header_changes_are_captured_with_both_values(tmp_path):
    bundle(tmp_path, headers=[
        header_row("referrer-policy"),
        header_row("content-security-policy", result="Changed",
                   was="default-src 'self'", now="default-src *")])
    result = collector(tmp_path).run()

    headers = json.loads(result.artifact.data)["sites"][0]["headers"]
    assert headers["changes_recorded"] == 1
    assert headers["changes"][0]["was"] == "default-src 'self'"
    assert headers["changes"][0]["now"] == "default-src *"


# -- scope and hygiene ------------------------------------------------------


def test_a_stage_site_cannot_fail_a_production_control(tmp_path):
    bundle(tmp_path, site="Example%20Org%20-%20Donate%20(Stage)",
           auth=[auth_row("Google Tag Manager", authorized="false")])
    result = collector(tmp_path).run()

    assert result.status == "pass"
    assert result.provenance["sites_in_scope"] == 0
    # recorded, just not evaluated
    assert json.loads(result.artifact.data)["sites"][0]["in_scope"] is False


def test_percent_encoded_filenames_resolve_to_site_names(tmp_path):
    bundle(tmp_path)
    result = collector(tmp_path).run()
    assert json.loads(result.artifact.data)["sites"][0]["site"] == \
        "Example Org - Donate (Prod)"


def test_an_extracted_directory_works_as_well_as_a_zip(tmp_path):
    folder = tmp_path / "acct_pcireports_01Sep2026"
    folder.mkdir()
    (folder / "Example%20Org%20-%20Donate%20(Prod)_Authorization_Sep-2026.csv").write_text(
        AUTH_HEADER + auth_row("Google API"))
    (folder / "Example%20Org%20-%20Donate%20(Prod)_Integrity_x.csv").write_text(
        INTEGRITY_PREAMBLE + INTEGRITY_HEADER + integrity_row("01 SEP 2026, 1:00 PM"))
    (folder / "Example%20Org%20-%20Donate%20(Prod)_Security-Headers_x.csv").write_text(
        HEADERS_PREAMBLE + HEADERS_HEADER + header_row("referrer-policy"))
    result = collector(tmp_path).run()

    assert result.status == "pass"
    assert result.provenance["reports_parsed"] == 3


def test_a_stale_export_fails(tmp_path):
    path = bundle(tmp_path)
    old = time.time() - 200 * 86400
    os.utime(path, (old, old))
    result = collector(tmp_path, max_age_days=100).run()

    assert result.status == "fail"
    assert "days old" in result.detail


def test_no_export_yet_says_what_to_do(tmp_path):
    result = collector(tmp_path).run()
    assert result.status == "not-collected"
    assert "Export the PCI reports" in result.detail


def test_the_envelope_names_what_it_does_not_cover(tmp_path):
    """Claiming 11.6.1 in full would be claiming a person and a document."""
    bundle(tmp_path)
    result = collector(tmp_path).run()
    assert "11.6.1.b" in result.provenance["does_not_cover"]
    assert "11.6.1.c" in result.provenance["does_not_cover"]
    assert "did not query the vendor" in result.provenance["attestation"]

"""Fortra VM collector against recorded response shapes. No tenant is reached."""

from __future__ import annotations

import io
import json
import sys
import urllib.parse
import zipfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce.collectors.fortra import BASE_ENV, InternalScanCollector, KEY_ENV  # noqa: E402

NOW = datetime(2026, 9, 24, tzinfo=timezone.utc)
HOST = {"id": 1, "hostname": "cde-web-01", "ip_address": "10.0.0.5", "os": "Windows Server 2022",
        "assessed_os_auth": True, "labels": [{"display_name": "TAG: PCI"}, {"display_name": "web"}],
        "noise": "x"}
VULN = {"id": 9, "hostname": "cde-web-01", "ip_address": "10.0.0.5", "title": "TLS 1.0 enabled",
        "severities": {"ddi": "High", "cvss": 7.5}, "active_view_status": "open", "data": "huge blob"}
SCAN = lambda name, finished: {"id": name + finished, "name": name, "status_name": "Completed",
                               "date_finished": finished, "is_os_auth_scan": True, "scan_policy": "Full",
                               "os_auth_credential_validity": {"creds_success": ["x"]}}


class FakeFortra:
    def __init__(self, scans):
        self.scans = scans
        self.calls = []

    def request(self, method, url, headers=None, body=None, expect_json=True):
        self.calls.append((url, headers))
        assert headers.get("Authorization") == "Token k-1"
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        if "/hosts/" in url:
            assert q["_0_iin_host_belongs_to_asset_group"] == ["AG: X - CDE"]
            return 200, {"count": 1, "next": None, "results": [HOST]}, {}
        if "/vulnerabilities/" in url:
            return 200, {"count": 1, "next": None, "results": [VULN]}, {}
        if "/scans/" in url:
            name = q["_0_iin_name"][0]
            return 200, {"count": 0, "next": None, "results": [s for s in self.scans if s["name"] == name]}, {}
        raise AssertionError(url)


def definition(scan_names):
    return {"id": "fortra-internal-scans", "system": "fortra-vm", "kind": "api", "module": "m",
            "config": {"asset_groups": ["AG: X - CDE", "TAG: PCI"], "scan_names": scan_names, "lookback_days": 92},
            "satisfies": [{"control": "PCI-11.3.1.a"}]}


def unzip(a):
    zf = zipfile.ZipFile(io.BytesIO(a.data)); return {n: zf.read(n) for n in zf.namelist()}


def test_missing_key_is_not_collected(monkeypatch):
    monkeypatch.delenv(KEY_ENV, raising=False)
    assert InternalScanCollector(definition(["AG: X - CDE"]), transport=FakeFortra([]), now=NOW).run().status == "not-collected"


def test_scoped_snapshot_with_every_scan_completed(monkeypatch):
    monkeypatch.setenv(KEY_ENV, "k-1"); monkeypatch.setenv(BASE_ENV, "https://t.example/api")
    fw = FakeFortra([SCAN("AG: X - CDE", "2026-09-01T00:00:00Z"), SCAN("TAG: PCI", "2026-08-15T00:00:00Z")])
    r = InternalScanCollector(definition(["AG: X - CDE", "TAG: PCI"]), transport=fw, now=NOW).run()
    assert r.status == "pass"
    files = unzip(r.artifact)
    body = json.loads(files["snapshot.json"])
    assert body["summary"] == {"hosts": 1, "hosts_authenticated": 1, "open_findings": 1,
                               "findings_by_severity": {"High": 1}, "completed_scans_in_window": 2,
                               "scan_definitions_seen": ["AG: X - CDE", "TAG: PCI"], "scan_definitions_missing": []}
    assert body["hosts"][0]["labels"] == ["TAG: PCI", "web"] and "noise" not in body["hosts"][0]
    assert "data" not in body["findings"][0]
    assert "cde-web-01" in files["hosts.csv"].decode() and "TLS 1.0 enabled" in files["findings.csv"].decode()
    assert "1 CDE host(s), 1 authenticated, 1 open finding(s), 2 completed scan(s) in 92 days" == r.detail
    # the scans query is bounded to the window
    assert any("_1_gte_date_finished=2026-06-24" in u for u, _ in fw.calls)


def test_missing_quarterly_scan_is_the_finding(monkeypatch):
    monkeypatch.setenv(KEY_ENV, "k-1")
    fw = FakeFortra([SCAN("AG: X - CDE", "2026-09-01T00:00:00Z")])
    r = InternalScanCollector(definition(["AG: X - CDE", "TAG: PCI"]), transport=fw, now=NOW).run()
    assert r.status == "fail"
    assert "no completed scan for: TAG: PCI" in r.detail

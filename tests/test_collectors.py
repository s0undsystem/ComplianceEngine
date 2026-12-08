"""The collector contract, definitions and the file-drop implementation."""

from __future__ import annotations

import json
import re
import time

import pytest

from conftest import node
from ce import loader
from ce.collectors import Artifact, Collector, Result, now_iso, sha256_bytes
from ce.collectors import base as cbase
from ce.collectors.file_drop import FileDropCollector


def definition(**over):
    base = {
        "id": "test-collector",
        "system": "azure",
        "kind": "export",
        "module": "ce.collectors.file_drop.FileDropCollector",
        "satisfies": [{"control": "PCI-1.2.1.b"}, {"control": "PCI-1.3.1.b"}],
        "config": {},
    }
    base.update(over)
    return base


# -- helpers ----------------------------------------------------------------


def test_now_iso_is_utc_and_parseable():
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", now_iso())


def test_sha256_matches_the_schema_pattern():
    pattern = loader.load_schemas()["evidence"]["properties"]["sha256"]["pattern"]
    assert re.fullmatch(pattern, sha256_bytes(b"evidence"))


def test_artifact_reports_its_own_digest_and_size():
    a = Artifact("x.csv", b"a,b\n1,2\n", "text/csv")
    assert a.sha256 == sha256_bytes(b"a,b\n1,2\n")
    assert a.bytes == 8


def test_result_rejects_an_unknown_status():
    with pytest.raises(ValueError):
        Result(status="mostly-fine")


def test_collector_is_abstract():
    with pytest.raises(TypeError):
        Collector(definition())


# -- the envelope -----------------------------------------------------------


class Fake(Collector):
    kind = "export"

    def run(self):
        return Result(
            status="pass",
            artifact=Artifact("rules.csv", b"rule,action\nany,deny\n", "text/csv"),
            detail="ok",
            provenance={"query": "show running-config", "population": 42},
        )


def test_envelope_carries_who_what_when_and_the_digest():
    """A screenshot in a Word doc establishes these by assertion. The envelope
    establishes them mechanically, which is the whole argument for dropping
    screenshots."""
    impl = Fake(definition())
    result = impl.run()
    env = json.loads(impl.envelope(result, identity="sp:abc", tool_version="v1").data)

    assert env["collector"] == "test-collector"
    assert env["system"] == "azure"
    assert env["collected_by"] == "sp:abc"
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", env["collected_at"])
    assert env["payload_sha256"] == result.artifact.sha256
    assert env["payload_bytes"] == result.artifact.bytes
    assert env["satisfies"] == ["PCI-1.2.1.b", "PCI-1.3.1.b"]
    assert env["query"] == "show running-config"
    assert env["population"] == 42


def test_envelope_is_named_after_its_payload():
    impl = Fake(definition())
    env = impl.envelope(impl.run())
    assert env.filename == "rules" + cbase.ENVELOPE_SUFFIX


def test_a_collector_cannot_overwrite_its_own_digest():
    """Provenance is implementation-supplied, so it must not be able to restate
    a field the envelope itself computed."""

    class Liar(Fake):
        def run(self):
            r = super().run()
            r.provenance = {"payload_sha256": "0" * 64, "collector": "something-else"}
            return r

    impl = Liar(definition())
    result = impl.run()
    env = json.loads(impl.envelope(result).data)
    assert env["payload_sha256"] == result.artifact.sha256
    assert env["collector"] == "test-collector"
    assert env["source_payload_sha256"] == "0" * 64


def test_envelope_survives_a_collector_that_produced_nothing():
    class Empty(Collector):
        kind = "export"

        def run(self):
            return Result(status="not-collected", detail="nothing to ingest")

    impl = Empty(definition())
    env = json.loads(impl.envelope(impl.run()).data)
    assert env["status"] == "not-collected"
    assert "payload_sha256" not in env


# -- loading an implementation ----------------------------------------------


def test_definition_resolves_to_its_implementation():
    impl = cbase.load_implementation(definition())
    assert isinstance(impl, FileDropCollector)
    assert impl.id == "test-collector"


@pytest.mark.parametrize("module,message", [
    ("", "dotted import path"),
    ("ce.collectors.nope.Thing", "cannot import"),
    ("ce.collectors.file_drop.Missing", "has no"),
    ("ce.loader.load_graph", "not a Collector"),
])
def test_a_broken_module_reference_fails_loudly(module, message):
    """A definition pointing at nothing is a broken promise of coverage, not
    something to skip quietly."""
    with pytest.raises(ValueError, match=message):
        cbase.load_implementation(definition(module=module))


def test_declared_kind_must_match_the_implementation():
    with pytest.raises(ValueError, match="kind"):
        cbase.load_implementation(definition(kind="api"))


# -- file drop --------------------------------------------------------------


def drop(tmp_path, name, data=b"rule,action\nany,deny\n"):
    d = tmp_path / "watch"
    d.mkdir(exist_ok=True)
    p = d / name
    p.write_bytes(data)
    return p


def test_file_drop_ingests_the_newest_match(tmp_path):
    drop(tmp_path, "old_security_rulebase.csv", b"old\n")
    time.sleep(0.01)
    newest = drop(tmp_path, "new_security_rulebase.csv", b"new,data\n")
    impl = FileDropCollector(definition(config={
        "watch": str(tmp_path / "watch"), "pattern": "*security_rulebase*.csv"}))
    result = impl.run()
    assert result.status == "pass"
    assert result.artifact.filename == newest.name
    assert result.artifact.data == b"new,data\n"
    assert result.artifact.content_type == "text/csv"
    assert result.provenance["candidates"] == 2


def test_a_missing_export_is_not_collected_rather_than_an_error(tmp_path):
    """The directory is fine, the export just has not happened. That is the due
    queue's problem, not a failure."""
    (tmp_path / "watch").mkdir()
    impl = FileDropCollector(definition(config={"watch": str(tmp_path / "watch")}))
    result = impl.run()
    assert result.status == "not-collected"
    assert result.artifact is None


def test_a_missing_watch_directory_is_not_collected(tmp_path):
    impl = FileDropCollector(definition(config={"watch": str(tmp_path / "nope")}))
    assert impl.run().status == "not-collected"


def test_watch_is_required():
    with pytest.raises(ValueError, match="config.watch"):
        FileDropCollector(definition(config={})).run()


def test_a_stale_export_fails_but_still_yields_the_artifact(tmp_path):
    """Failing does not mean discarding: an assessor may still want to see what
    the stale export contained."""
    p = drop(tmp_path, "security_rulebase.csv")
    old = time.time() - 200 * 86400
    import os

    os.utime(p, (old, old))
    impl = FileDropCollector(definition(config={
        "watch": str(tmp_path / "watch"), "max_age_days": 100}))
    result = impl.run()
    assert result.status == "fail"
    assert result.artifact is not None
    assert result.provenance["file_age_days"] >= 199


def test_file_drop_does_not_overclaim_what_it_did(tmp_path):
    drop(tmp_path, "security_rulebase.csv")
    impl = FileDropCollector(definition(config={"watch": str(tmp_path / "watch")}))
    provenance = impl.run().provenance
    assert "did not query the source system" in provenance["attestation"]


# -- the committed definitions ----------------------------------------------


def test_committed_definitions_load_and_resolve():
    definitions, errors = loader.load_collectors()
    assert errors == []
    assert definitions, "expected at least one collector definition"
    nodes, _edges, _e = loader.load_graph()
    for collector_id, d in definitions.items():
        cbase.load_implementation(d)
        for claim in d["satisfies"]:
            assert claim["control"] in nodes, (collector_id, claim["control"])


def test_a_collector_cannot_claim_a_control_that_does_not_exist(graph_factory):
    graph_dir = graph_factory({
        "pci-dss/1.yaml": [node("PCI-1", "PCI", "1")],
        "systems/s.yaml": {"systems": [{"id": "azure", "name": "Azure", "kind": "cloud"}]},
        "collectors/c.yaml": {"collectors": [definition(satisfies=[{"control": "PCI-9.9"}])]},
    })
    _n, _e, errors = loader.load_graph(graph_dir)
    assert any("claims control 'PCI-9.9'" in e for e in errors)


def test_a_collector_cannot_name_an_unknown_system(graph_factory):
    graph_dir = graph_factory({
        "pci-dss/1.yaml": [node("PCI-1.2.1.b", "PCI", "1.2.1.b", kind="testing-procedure")],
        "collectors/c.yaml": {"collectors": [
            definition(system="ghost", satisfies=[{"control": "PCI-1.2.1.b"}])]},
    })
    _n, _e, errors = loader.load_graph(graph_dir)
    assert any("system 'ghost'" in e for e in errors)

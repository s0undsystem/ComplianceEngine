"""The operator UI.

It is generated from the tree, so the tests check the payload is faithful and
the document is structurally sound. Rendering is a browser's job; these guard
the two failure modes that are silent: a payload that disagrees with the graph,
and CSS or markup that breaks without raising.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from conftest import edge, node
from ce import loader, webapp
from ce.model import ControlGraph

NOW = datetime(2026, 8, 20, tzinfo=timezone.utc)


def sample():
    nodes = [
        node("PCI-1", "PCI", "1"),
        node("PCI-1.2", "PCI", "1.2", kind="sub-requirement", parent="PCI-1"),
        node("PCI-1.2.1", "PCI", "1.2.1", kind="sub-requirement", parent="PCI-1.2"),
        node("PCI-1.2.1.b", "PCI", "1.2.1.b", kind="testing-procedure",
             parent="PCI-1.2.1", method="technical-config",
             evidence_types=["configuration-settings"], technology=["nsc"],
             ask_flags=["qsa-sampled"], ask_count=2,
             sources=[{"system": "palo-alto-ngfw", "basis": "comment-mined"}]),
        node("PCI-9", "PCI", "9"),
        node("PCI-9.1", "PCI", "9.1", kind="sub-requirement", parent="PCI-9",
             method="observation"),
        node("ISO42001-A.1", "ISO42001", "A.1"),
    ]
    return ControlGraph({n["id"]: n for n in nodes}, [edge("PCI-1", "ISO42001-A.1")])


SYSTEMS = {"palo-alto-ngfw": {"id": "palo-alto-ngfw", "name": "Palo Alto",
                              "kind": "network", "technology": ["nsc"],
                              "status": "candidate"}}


# -- payload ---------------------------------------------------------------


def test_payload_carries_only_pci_nodes():
    """The UI is the PCI register; other frameworks go in `other`."""
    d = webapp.payload(sample(), SYSTEMS, NOW)
    assert len(d["nodes"]) == 6
    assert [o["id"] for o in d["other"]] == ["ISO42001-A.1"]


def test_every_node_declares_its_requirement():
    d = webapp.payload(sample(), SYSTEMS, NOW)
    for n in d["nodes"]:
        assert n["req"] == n["ref"].split(".")[0]


def test_systems_count_the_controls_that_name_them():
    d = webapp.payload(sample(), SYSTEMS, NOW)
    pa = next(s for s in d["systems"] if s["slug"] == "palo-alto-ngfw")
    assert pa["controls"] == 1


def test_a_system_no_control_names_counts_zero():
    systems = dict(SYSTEMS)
    systems["adp"] = {"id": "adp", "name": "ADP", "kind": "identity",
                      "technology": ["payroll"], "status": "candidate"}
    d = webapp.payload(sample(), systems, NOW)
    assert next(s for s in d["systems"] if s["slug"] == "adp")["controls"] == 0


def test_payload_carries_what_each_procedure_needs():
    d = webapp.payload(sample(), SYSTEMS, NOW)
    n = next(x for x in d["nodes"] if x["id"] == "PCI-1.2.1.b")
    assert n["types"] == ["configuration-settings"]
    assert n["flags"] == ["qsa-sampled"]
    assert n["asks"] == 2
    assert n["sources"][0]["system"] == "palo-alto-ngfw"
    assert n["status"] == "not-collected"


def test_flag_labels_ship_so_the_ui_can_render_them():
    d = webapp.payload(sample(), SYSTEMS, NOW)
    assert d["flagLabels"]["qsa-sampled"]
    assert set(d["automatable"]) <= set(d["methodOrder"])


def test_payload_is_json_serialisable():
    d = webapp.payload(sample(), SYSTEMS, NOW)
    assert len(json.loads(json.dumps(d))["nodes"]) == 6


# -- document --------------------------------------------------------------


def test_render_is_a_complete_document():
    html = webapp.render(webapp.payload(sample(), SYSTEMS, NOW))
    assert html.startswith("<!doctype html>")
    assert "</html>" in html
    assert "<script>" in html


def test_every_css_variable_used_is_defined():
    """A token defined as --line_soft but used as var(--line-soft) resolves to
    nothing and the styling silently vanishes."""
    html = webapp.render(webapp.payload(sample(), SYSTEMS, NOW))
    root = html[html.index(":root{"):html.index("*{box-sizing")]
    defined = set(re.findall(r"(--[A-Za-z0-9-]+)\s*:", root))
    used = set(re.findall(r"var\((--[A-Za-z0-9-]+)\)", html))
    assert used - defined == set(), sorted(used - defined)


def test_markup_tags_are_balanced():
    html = webapp.render(webapp.payload(sample(), SYSTEMS, NOW))
    body = html[html.index("<body>"):]
    for tag in ("div", "aside", "main", "nav"):
        opened = len(re.findall(r"<{}[\s>]".format(tag), body))
        closed = len(re.findall(r"</{}>".format(tag), body))
        assert opened == closed, "{}: {} open, {} closed".format(tag, opened, closed)


def test_the_page_paints_its_own_background():
    html = webapp.render(webapp.payload(sample(), SYSTEMS, NOW))
    assert "background:var(--bg)" in html.replace(" ", "").replace("\n", "")


def test_it_carries_the_brand_mark_inline():
    from ce import brand

    html = webapp.render(webapp.payload(sample(), SYSTEMS, NOW))
    assert 'viewBox="{}"'.format(brand.FULL_VIEWBOX) in html
    assert "<path" in html, "the full mark includes the gem"


def test_inlined_data_cannot_break_out_of_the_script_element():
    """json.dumps does not escape </script>. Reachable via a source detail,
    which carries Asana comment text and attachment filenames."""
    n = node("PCI-1", "PCI", "1")
    n["title"] = "rules & <script>alert(1)</script>"
    n["sources"] = [{"system": "azure", "basis": "comment-mined",
                     "detail": "named by attachment '</script><img onerror=x>.pdf'"}]
    graph = ControlGraph({"PCI-1": n}, [])
    html = webapp.render(webapp.payload(graph, {}, NOW))
    assert "</script><img" not in html
    assert "<script>alert(1)</script>" not in html
    assert "\\u003c" in html, "angle brackets must be unicode-escaped"
    # and it must still parse back to the original text
    import json as _json, re as _re
    data = _json.loads(_re.search(r"const DATA = (\{.*?\});\n", html, _re.S).group(1))
    assert data["nodes"][0]["title"] == "rules & <script>alert(1)</script>"


def test_write_creates_the_file(tmp_path):
    out = tmp_path / "nested" / "app.html"
    written = webapp.write(sample(), out, SYSTEMS, NOW)
    assert written == out
    assert out.read_text().startswith("<!doctype html>")


def test_it_builds_from_the_committed_tree():
    graph, errors = ControlGraph.load()
    assert errors == []
    systems, _ = loader.load_systems()
    d = webapp.payload(graph, systems, NOW)
    assert len(d["nodes"]) == 649
    assert sum(1 for n in d["nodes"] if n["kind"] == "requirement") == 12
    # no system can be named by more controls than exist
    for s in d["systems"]:
        assert s["controls"] <= len(d["nodes"])

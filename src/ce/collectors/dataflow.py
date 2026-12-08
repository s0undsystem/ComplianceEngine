"""Account data-flow diagrams, drawn from declared flows.

A network diagram (1.2.3) is read from the estate: Resource Graph knows what
is connected to what. A data-flow diagram (1.2.4) is not readable from any
system, because it says which of those connections carry account data, in
which direction, in what form and under what protection. Those facts are
declared by the people who run each channel. This collector keeps the
declarations in ``dataflows/*.yaml``, one file per flow, and draws each
one the same way every time: numbered steps, the data on each hop, how it is
protected in transit and at rest, and the review state.

What that buys over a hand-drawn PNG: every flow is a reviewed diff in git,
the drawings are consistent, the date on the drawing is the date the facts
were last reviewed rather than the date someone exported an image, and a flow
whose review is older than a year, or which has never been reviewed, says so
on its face instead of looking current.

Flow file::

    id: lockbox-northfield
    title: Credit card images from the external lockbox vendor
    channel: mail                 # mail | phone | web | batch
    owner: Web & Mobile           # team that reviews the flow
    status: current               # current | retired
    reviewed_by: null             # a person, once the owner has reviewed it
    reviewed_on: null             # ISO date of that review
    basis: where the facts came from
    nodes:
      - {id: donor, label: Donor, kind: person, zone: Public}
    steps:
      - {from: donor, to: northfield, text: "...", data: [PAN, expiry, name], transit: "SFTP + PGP"}
    at_rest:
      - {node: datavault, data: [PAN, expiry, name], encryption: "AES-256 DEK wrapped by HSM KEK"}

The run is ``fail`` while any current flow is unreviewed or its review is
older than a year: the diagram exists, but 1.2.4 asks for one that is kept
current, and GRC drawing it is not the same as the owner confirming it.
"""

from __future__ import annotations

import html
import io
import json
import re
import zipfile
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional

import yaml

from . import azure_diagram
from .base import Artifact, Collector, Result, now_iso

ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DIR = ROOT / "dataflows"

INK, INK2, INK3, LINE = "#3b3b3b", "#6e6e6e", "#9a9a9a", "#b8b8b8"
FLOW, DRAFT = "#c55a11", "#e51400"
ZONE_FILL = {"On-prem CDE": "#fff6e0", "Azure": "#eef3f9", "Third party": "#edf6ec", "Public": "#f4f4f4", "Corporate": "#f4f4f4"}
KIND_COLOUR = {"person": "#6e6e6e", "server": "#2b7cd3", "app": "#2b7cd3", "db": "#8661c5", "vault": "#d9a21b", "share": "#3c9b64",
               "workstation": "#6e6e6e", "browser": "#6e6e6e", "saas": "#0f7b8a", "provider": "#0f7b8a", "site": "#6e6e6e",
               "sftp": "#3c9b64", "gateway": "#0f7b8a"}
KIND_LABEL = {"person": "Person", "server": "Server", "app": "Application", "db": "Database", "vault": "Key vault (HSM)",
              "share": "File share", "workstation": "Workstation", "browser": "Browser", "saas": "SaaS", "provider": "Service provider",
              "site": "Location", "sftp": "SFTP", "gateway": "Payment gateway"}


def _esc(s) -> str:
    return html.escape("" if s is None else str(s), quote=True)


def load_flows(directory: Path = DEFAULT_DIR) -> List[dict]:
    flows = []
    for path in sorted(directory.glob("*.yaml")):
        flow = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        flow.setdefault("id", path.stem)
        flow["_file"] = path.name
        flows.append(flow)
    return flows


def review_state(flow: dict, today: Optional[date] = None) -> str:
    """``reviewed`` | ``stale`` (older than a year) | ``draft`` (never reviewed)."""
    today = today or date.today()
    on = flow.get("reviewed_on")
    if not on or not flow.get("reviewed_by"):
        return "draft"
    if isinstance(on, datetime):
        on = on.date()
    elif not isinstance(on, date):
        on = date.fromisoformat(str(on)[:10])
    return "stale" if on < today - timedelta(days=365) else "reviewed"


def to_dot(flow: dict, today: Optional[date] = None) -> str:
    state = review_state(flow, today)
    nodes = {n["id"]: n for n in flow.get("nodes") or []}
    steps = list(flow.get("steps") or [])
    at_rest = {a["node"]: a for a in flow.get("at_rest") or []}
    out: List[str] = []
    w = out.append

    review = ({"draft": "DRAFT, not yet reviewed by {}".format(flow.get("owner") or "the owner"),
               "stale": "Review older than a year ({} on {})".format(flow.get("reviewed_by"), flow.get("reviewed_on")),
               "reviewed": "Reviewed by {} on {}".format(flow.get("reviewed_by"), flow.get("reviewed_on"))}[state])
    review_colour = INK2 if state == "reviewed" else DRAFT
    retired = flow.get("status") == "retired"
    title = ('<<FONT POINT-SIZE="16"><B>{}</B></FONT><BR ALIGN="LEFT"/>'
             '<FONT POINT-SIZE="10" COLOR="{}">Account data flow, {} channel{}</FONT><BR ALIGN="LEFT"/>'
             '<FONT POINT-SIZE="9" COLOR="{}"><B>{}</B></FONT><BR ALIGN="LEFT"/>>').format(
        _esc(flow.get("title")), INK2, _esc(flow.get("channel", "")),
        "  ·  RETIRED {}".format(_esc(flow.get("retired_on"))) if retired else "",
        review_colour, _esc(review))
    w("digraph flow {")
    w('  graph [rankdir=LR, splines=spline, nodesep=0.4, ranksep=0.6, compound=true, newrank=true, fontname="Helvetica", '
      'fontsize=10, fontcolor="{}", bgcolor="white", pad=0.4, labelloc=t, labeljust=l, label={}];'.format(INK, title))
    w('  node [shape=box, style="rounded,filled", fillcolor="white", color="{}", fontname="Helvetica", fontsize=10, margin="0.08,0.04"];'.format(LINE))
    w('  edge [color="{}", arrowsize=0.7, penwidth=1.2, fontname="Helvetica", fontsize=8];'.format(FLOW))

    zones: Dict[str, List[dict]] = {}
    for n in nodes.values():
        zones.setdefault(n.get("zone") or "Unzoned", []).append(n)
    for zi, (zone, members) in enumerate(zones.items()):
        w('  subgraph cluster_z{} {{ label=<<B>{}</B>>; style="rounded,filled"; fillcolor="{}"; color="{}"; fontsize=10; margin=14;'.format(
            zi, _esc(zone), ZONE_FILL.get(zone, "#f4f4f4"), LINE))
        for n in members:
            kind = n.get("kind") or "server"
            rest = at_rest.get(n["id"])
            rest_line = ('<BR ALIGN="LEFT"/><FONT POINT-SIZE="7" COLOR="{}">at rest: {}; {}</FONT>'.format(
                INK2, _esc(", ".join(rest.get("data") or [])), _esc(rest.get("encryption"))) if rest else "")
            label = ('<<TABLE BORDER="0" CELLBORDER="0" CELLSPACING="0" CELLPADDING="3"><TR>'
                     '<TD BGCOLOR="{a}" WIDTH="5" FIXEDSIZE="TRUE" HEIGHT="26"></TD>'
                     '<TD ALIGN="LEFT"><FONT POINT-SIZE="9" COLOR="{i}"><B>{l}</B></FONT><BR ALIGN="LEFT"/>'
                     '<FONT POINT-SIZE="7" COLOR="{i2}">{k}{d}</FONT>{r}<BR ALIGN="LEFT"/></TD></TR></TABLE>>').format(
                a=KIND_COLOUR.get(kind, INK3), i=INK, l=_esc(n.get("label") or n["id"]), i2=INK2,
                k=KIND_LABEL.get(kind, kind), d="  ·  " + _esc(n["detail"]) if n.get("detail") else "", r=rest_line)
            w('    {} [label={}];'.format(n["id"], label))
        w("  }")

    for i, s in enumerate(steps, 1):
        num = s.get("n", i)
        parts = ['<TABLE BORDER="0" CELLBORDER="0" CELLSPACING="0"><TR><TD BGCOLOR="{}" STYLE="rounded"><FONT POINT-SIZE="8" COLOR="white"><B> {} </B></FONT></TD></TR>'.format(INK, _esc(num))]
        if s.get("data"):
            parts.append('<TR><TD><FONT POINT-SIZE="7" COLOR="{}">{}</FONT></TD></TR>'.format(FLOW, _esc(", ".join(s["data"]))))
        if s.get("transit"):
            parts.append('<TR><TD><FONT POINT-SIZE="7" COLOR="{}">{}</FONT></TD></TR>'.format(INK2, _esc(s["transit"])))
        parts.append("</TABLE>")
        style = ', style=dashed, color="{}"'.format(INK3) if not s.get("data") else ""
        both = ", dir=both" if s.get("both_ways") else ""
        w('  {} -> {} [label=<{}>{}{}];'.format(s["from"], s["to"], "".join(parts), style, both))

    w("}")
    return "\n".join(out) + "\n"


def narrative_dot(flow: dict, width_pt: int = 900) -> str:
    """The numbered step text and basis as a table, drawn as its own graph so
    it sits under the drawing at the drawing's width."""
    steps = list(flow.get("steps") or [])
    rows = "".join(
        '<TR><TD ALIGN="LEFT" VALIGN="TOP" WIDTH="22"><FONT POINT-SIZE="9"><B>{}</B></FONT></TD>'
        '<TD ALIGN="LEFT" BALIGN="LEFT"><FONT POINT-SIZE="9">{}</FONT></TD></TR>'.format(
            _esc(s.get("n", i)), _esc(s.get("text", "")).replace("\n", '<BR ALIGN="LEFT"/>'))
        for i, s in enumerate(steps, 1))
    basis = ('<TR><TD COLSPAN="2" ALIGN="LEFT" BALIGN="LEFT"><FONT POINT-SIZE="7" COLOR="{}">Basis: {}</FONT></TD></TR>'.format(
        INK3, _esc(wrap_text(str(flow.get("basis")), 160)).replace("\n", '<BR ALIGN="LEFT"/>')) if flow.get("basis") else "")
    return ('digraph n {{ graph [pad=0.2, bgcolor="white", fontname="Helvetica"]; node [fontname="Helvetica", fontcolor="{ink}"];\n'
            '  t [shape=plaintext, label=<<TABLE BORDER="0" CELLBORDER="0" CELLSPACING="0" CELLPADDING="4" WIDTH="{w}">'
            '<TR><TD COLSPAN="2" ALIGN="LEFT"><FONT POINT-SIZE="10"><B>Steps</B></FONT></TD></TR>{rows}{basis}</TABLE>>];\n}}\n').format(
        ink=INK, w=width_pt, rows=rows, basis=basis)


_SIZE = re.compile(r'<svg width="([\d.]+)pt" height="([\d.]+)pt"')


def _inner(svg: str):
    """Strip the XML prologue; return (width, height, svg element)."""
    m = _SIZE.search(svg)
    if not m:
        raise RuntimeError("unexpected Graphviz SVG header")
    w, h = float(m.group(1)), float(m.group(2))
    body = svg[svg.index("<svg"):]
    # Graphviz sizes in points; inside the wrapper everything is user units,
    # so the nested element must say the same number the viewBox says.
    body = body.replace('width="{}pt" height="{}pt"'.format(m.group(1), m.group(2)), 'width="{}" height="{}"'.format(w, h), 1)
    return w, h, body


def render(flow: dict, today: Optional[date] = None) -> str:
    """Drawing on top, step narrative underneath, as one SVG."""
    w1, h1, top = _inner(azure_diagram.render_dot(to_dot(flow, today)))
    w2, h2, bottom = _inner(azure_diagram.render_dot(narrative_dot(flow, int(max(w1, 600)) - 20)))
    width, height = max(w1, w2), h1 + h2
    top = top.replace("<svg ", '<svg x="0" y="0" ', 1)
    bottom = bottom.replace("<svg ", '<svg x="0" y="{}" '.format(h1), 1)
    return ('<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="{w}" height="{h}" '
            'viewBox="0 0 {w} {h}"><rect width="100%" height="100%" fill="white"/>{a}{b}</svg>\n').format(w=width, h=height, a=top, b=bottom)


def wrap_text(text: str, width: int = 70) -> str:
    import textwrap
    return "\n".join(textwrap.wrap(text, width))


class DataFlowCollector(Collector):
    """Draw every declared account data flow and report its review state."""

    kind = "attestation"

    def __init__(self, definition: dict, directory: Optional[Path] = None, today: Optional[date] = None):
        super().__init__(definition)
        chosen = Path(directory or self.config.get("directory") or DEFAULT_DIR)
        self.directory = chosen if chosen.is_absolute() else ROOT / chosen
        self.today = today

    def run(self) -> Result:
        flows = load_flows(self.directory)
        if not flows:
            return Result(status="not-collected", detail="no flows declared under {}".format(self.directory))
        for f in flows:
            for s in f.get("steps") or []:
                s["text"] = wrap_text(str(s.get("text", "")), 150)
        at = now_iso()
        states = {f["id"]: review_state(f, self.today) for f in flows}
        current = [f for f in flows if f.get("status", "current") != "retired"]
        dots = {f["id"]: to_dot(f, self.today) for f in flows}
        try:
            svgs = {f["id"]: render(f, self.today) for f in flows}
            note = None
        except azure_diagram.NoRenderer as exc:
            svgs, note = {}, str(exc)

        index = {"collected_at": at, "flows": [
            {"id": f["id"], "title": f.get("title"), "channel": f.get("channel"), "owner": f.get("owner"),
             "status": f.get("status", "current"), "review": states[f["id"]], "reviewed_by": f.get("reviewed_by"),
             "reviewed_on": str(f.get("reviewed_on")) if f.get("reviewed_on") else None, "file": f["_file"],
             "nodes": len(f.get("nodes") or []), "steps": len(f.get("steps") or [])} for f in flows]}
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            members = [("dataflows.json", json.dumps(index, indent=2, sort_keys=True).encode("utf-8") + b"\n")]
            for f in flows:
                members.append(("{}.dot".format(f["id"]), dots[f["id"]].encode("utf-8")))
                if f["id"] in svgs:
                    members.append(("{}.svg".format(f["id"]), svgs[f["id"]].encode("utf-8")))
                members.append(("source/{}".format(f["_file"]), (self.directory / f["_file"]).read_bytes()))
            for name, blob in members:
                info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0)); info.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(info, blob)

        unreviewed = [f["id"] for f in current if states[f["id"]] != "reviewed"]
        status = "fail" if unreviewed else "pass"
        detail = "{} flow(s) drawn ({} current, {} retired)".format(len(flows), len(current), len(flows) - len(current))
        if unreviewed:
            detail += "; awaiting owner review: " + ", ".join(unreviewed)
        if note:
            detail += "; diagrams not rendered: " + note
        return Result(
            status=status,
            artifact=Artifact(filename="{}.zip".format(self.id), data=buf.getvalue(), content_type="application/zip"),
            detail=detail[:400],
            provenance={"directory": str(self.directory.relative_to(ROOT)) if self.directory.is_relative_to(ROOT) else str(self.directory),
                        "flows": [f["id"] for f in flows], "review": states,
                        "contents": [m for m, _ in members],
                        "note": "facts declared by the channel owners in YAML, drawn by Graphviz; the review date on each drawing is the owner's, not the run's"},
        )

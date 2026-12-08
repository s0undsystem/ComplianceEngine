"""Render a static, self-contained HTML coverage view.

No external assets, no JavaScript - the file is meant to be opened from disk
or dropped into a wiki without dragging a toolchain along. That constraint is
enforced by the tests, so interactivity here is native ``<details>`` and the
type is a system-font stack. The richer shareable build lives elsewhere.

The page leads with what the graph actually knows. Status is uniformly
``not-collected`` until a collector exists, so opening on a coverage donut
would be a page full of grey saying nothing. What IS known is the shape of the
tree, how much of it a collector could ever reach (``method``) and which
systems hold the evidence - so that is what the page is built around.
"""

from __future__ import annotations

import html
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from . import brand
from .model import STATUS_PRECEDENCE, ControlGraph

DEFAULT_OUTPUT = "coverage.html"

#: Deep-space slate. Committed single theme - the page paints its own ground
#: and never borrows the host's, so it holds up wherever it is opened.
_PALETTE = {
    "void": "#070B11",
    "deep": "#0B111A",
    "panel": "#111A25",
    "raised": "#16212E",
    "line": "#1E2B3A",
    "line-soft": "#17222E",
    "ink": "#DEE7F2",
    "ink2": "#93A5BA",
    "ink3": "#5E7189",
    "accent": "#8E9CFF",
    "accent-dim": "#5A65B8",
    "warm": "#E0A96D",
}

#: Status colours. 'not-collected' is deliberately the unlit slate rather than
#: an alarming red: absent evidence is the honest default, not a failure.
STATUS_COLORS = {
    "pass": "#4FD8B0",
    "manual": "#5FA8F5",
    "not-collected": "#3B4A5D",
    "partial": "#C9A86A",
    "not-applicable": "#5E7189",
    "error": "#E0A96D",
    "fail": "#E0705F",
}

#: Method colours, ordered most-automatable first. Semantic, and deliberately
#: distinct from the accent so "a collector could do this" never reads as
#: mere decoration.
METHOD_ORDER = (
    "technical-config",
    "log-or-result",
    "third-party-report",
    "policy-document",
    "observation",
    "unclassified",
)
METHOD_COLORS = {
    "technical-config": "#4FD8B0",
    "log-or-result": "#5FA8F5",
    "third-party-report": "#E0A96D",
    "policy-document": "#7C8EA6",
    "observation": "#E0705F",
    "unclassified": "#3B4A5D",
}
#: Methods a collector could satisfy. 'observation' can never be automated -
#: a QSA has to watch a person do the thing.
AUTOMATABLE = ("technical-config", "log-or-result")


def _css() -> str:
    tokens = "\n".join("  --{}: {};".format(k, v) for k, v in _PALETTE.items())
    status = "\n".join(
        ".s-{} {{ background:{}; }}".format(k.replace("-", "_"), v)
        for k, v in STATUS_COLORS.items()
    )
    methods = "\n".join(
        ".m-{} {{ background:{}; }}".format(k.replace("-", "_"), v)
        for k, v in METHOD_COLORS.items()
    )
    return """
:root {
%s
  --sans: ui-sans-serif, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", sans-serif;
  --mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%%; }
body {
  margin: 0;
  background: var(--deep);
  color: var(--ink);
  font: 15px/1.6 var(--sans);
  /* Two very soft off-screen glows. The only atmosphere on the page - the
     data carries the rest. */
  background-image:
    radial-gradient(900px 520px at 12%% -8%%, rgba(142,156,255,.10), transparent 70%%),
    radial-gradient(760px 460px at 92%% 4%%, rgba(224,169,109,.055), transparent 72%%);
  background-repeat: no-repeat;
}
main { max-width: 1180px; margin: 0 auto; padding: 3.5rem 1.5rem 5rem; }

/* -- type ------------------------------------------------------------- */
h1, h2, h3 { text-wrap: balance; margin: 0; }
.brandrow { display: flex; align-items: center; gap: .85rem; }
.brandrow svg { height: 64px; width: auto; flex: none; color: var(--ink); }
.mark {
  /* Sized for a three-word name. The previous clamp was set when the mark
     was five characters; at 4rem a 24-character wordmark ran off a laptop. */
  font-size: clamp(1.9rem, 5vw, 3rem);
  font-weight: 700; letter-spacing: -.055em; line-height: .95;
  background: linear-gradient(172deg, var(--ink) 30%%, var(--accent) 130%%);
  -webkit-background-clip: text; background-clip: text; color: transparent;
}
.thesis {
  margin: .9rem 0 0; max-width: 60ch; color: var(--ink2); font-size: 1.0625rem;
}
.eyebrow {
  font: 500 .6875rem/1 var(--mono); letter-spacing: .18em;
  text-transform: uppercase; color: var(--ink3);
}
h2 { font-size: 1.0625rem; font-weight: 600; letter-spacing: -.01em; }
.sec { margin-top: 3.25rem; }
.sec > header { display: flex; flex-direction: column; gap: .3rem;
  padding-bottom: .9rem; border-bottom: 1px solid var(--line); margin-bottom: 1.4rem; }
.note { color: var(--ink3); font-size: .8125rem; max-width: 70ch; margin: 0; }
code, .num { font-family: var(--mono); font-variant-numeric: tabular-nums; }

/* -- header ------------------------------------------------------------ */
.top { display: flex; flex-wrap: wrap; justify-content: space-between;
  align-items: flex-end; gap: 1.5rem; }
.stamp { text-align: right; color: var(--ink3); font: .75rem/1.7 var(--mono); }

/* -- stat tiles -------------------------------------------------------- */
.tiles { display: grid; gap: .75rem; margin-top: 2.5rem;
  grid-template-columns: repeat(auto-fit, minmax(148px, 1fr)); }
.tile { background: var(--panel); border: 1px solid var(--line);
  border-radius: 10px; padding: 1rem 1.05rem; display: flex;
  flex-direction: column; gap: .35rem; }
.tile .v { font: 600 1.875rem/1 var(--mono); font-variant-numeric: tabular-nums;
  letter-spacing: -.03em; }
.tile .k { font-size: .75rem; color: var(--ink2); }
.tile .of { color: var(--ink3); font-size: .8125rem; }
.tile.lead { border-color: var(--accent-dim); background:
  linear-gradient(180deg, rgba(142,156,255,.09), rgba(142,156,255,.02)); }
.tile.lead .v { color: var(--accent); }
.tile.cold .v { color: var(--ink3); }

/* -- stacked bars ------------------------------------------------------ */
.bar { display: flex; height: 10px; border-radius: 999px; overflow: hidden;
  background: var(--line-soft); }
.bar > span { display: block; min-width: 2px; }
.bar.tall { height: 15px; border-radius: 8px; }
.key { display: flex; flex-wrap: wrap; gap: .35rem 1.15rem; margin-top: .85rem;
  font-size: .8125rem; color: var(--ink2); }
.key > span { display: inline-flex; align-items: center; gap: .45rem; }
.dot { width: .6rem; height: .6rem; border-radius: 3px; flex: none; }
.key b { color: var(--ink); font-family: var(--mono);
  font-variant-numeric: tabular-nums; font-weight: 500; }

/* -- requirement grid -------------------------------------------------- */
.reqs { display: grid; gap: .75rem;
  grid-template-columns: repeat(auto-fit, minmax(228px, 1fr)); }
.req { background: var(--panel); border: 1px solid var(--line);
  border-radius: 10px; padding: .95rem 1rem 1.05rem; }
.req-head { display: flex; align-items: baseline; justify-content: space-between;
  gap: .6rem; margin-bottom: .1rem; }
.req-n { font: 600 .75rem/1 var(--mono); color: var(--accent);
  letter-spacing: .06em; }
.req-t { font-size: .9375rem; font-weight: 600; margin: .15rem 0 .7rem;
  letter-spacing: -.01em; }
.req-c { color: var(--ink3); font: .75rem/1 var(--mono); }
.req .bar { margin-bottom: .55rem; }
.req-auto { font-size: .75rem; color: var(--ink2); }
.req-auto b { color: var(--ink); font-family: var(--mono); font-weight: 500; }

/* -- systems ----------------------------------------------------------- */
.sys { display: grid; gap: .5rem;
  grid-template-columns: repeat(auto-fit, minmax(268px, 1fr)); }
.sysrow { display: flex; align-items: center; gap: .75rem;
  background: var(--panel); border: 1px solid var(--line);
  border-radius: 9px; padding: .7rem .9rem; }
.sysrow .n { flex: 1; min-width: 0; }
.sysrow .n b { display: block; font-size: .875rem; font-weight: 600; }
.sysrow .n span { color: var(--ink3); font-size: .75rem; }
.sysrow .c { font: 600 1.125rem/1 var(--mono); color: var(--accent);
  font-variant-numeric: tabular-nums; }
.chip { display: inline-block; padding: .1rem .45rem; border-radius: 5px;
  font: 500 .6875rem/1.5 var(--mono); border: 1px solid var(--line);
  color: var(--ink2); background: var(--raised); }
.chip.warn { color: var(--warm); border-color: rgba(224,169,109,.35); }

/* -- explorer ---------------------------------------------------------- */
details.req-group { border: 1px solid var(--line); border-radius: 10px;
  background: var(--panel); margin-bottom: .5rem; overflow: hidden; }
details.req-group > summary { cursor: pointer; padding: .8rem 1rem;
  display: flex; align-items: center; gap: .8rem; list-style: none;
  font-size: .9375rem; font-weight: 600; }
details.req-group > summary::-webkit-details-marker { display: none; }
details.req-group > summary::before { content: "+"; font-family: var(--mono);
  color: var(--accent); font-weight: 700; width: .8rem; flex: none; }
details[open].req-group > summary::before { content: "\\2212"; }
details.req-group > summary:hover { background: var(--raised); }
details.req-group > summary:focus-visible { outline: 2px solid var(--accent);
  outline-offset: -2px; }
summary .count { margin-left: auto; color: var(--ink3);
  font: .75rem/1 var(--mono); font-weight: 400; }
.scroll { overflow-x: auto; border-top: 1px solid var(--line); }
table { border-collapse: collapse; width: 100%%; font-size: .8125rem; }
th, td { text-align: left; padding: .5rem .8rem; vertical-align: top;
  border-bottom: 1px solid var(--line-soft); white-space: nowrap; }
th { font: 500 .6875rem/1 var(--mono); letter-spacing: .1em;
  text-transform: uppercase; color: var(--ink3); padding-top: .8rem;
  padding-bottom: .8rem; }
tr:last-child td { border-bottom: none; }
td.t { white-space: normal; min-width: 24rem; color: var(--ink); }
td code { color: var(--accent); font-size: .78125rem; }
td.dim, .dim { color: var(--ink3); }
.tag { display: inline-block; padding: .05rem .4rem; border-radius: 4px;
  font: 500 .6875rem/1.55 var(--mono); color: var(--void); }
.tag.ghost { background: transparent; color: var(--ink3);
  border: 1px solid var(--line); }
.kindmark { color: var(--ink3); font: .6875rem/1 var(--mono);
  letter-spacing: .06em; text-transform: uppercase; }

footer { margin-top: 3.5rem; padding-top: 1.25rem;
  border-top: 1px solid var(--line); color: var(--ink3); font-size: .78125rem;
  display: flex; flex-direction: column; gap: .35rem; }
%s
%s
@media (prefers-reduced-motion: reduce) { * { transition: none !important; } }
""" % (tokens, status, methods)


# --------------------------------------------------------------------------
# data prep
# --------------------------------------------------------------------------


def summarise(graph: ControlGraph, now: datetime, systems: Optional[dict] = None) -> dict:
    """Everything the page renders, computed once.

    Kept separate from the markup so the numbers can be asserted directly and
    reused by other renderers.
    """
    systems = systems or {}
    nodes = graph.nodes
    pci = [n for n in nodes.values() if n.get("framework") == "PCI"]

    methods: Dict[str, int] = {}
    statuses: Dict[str, int] = {s: 0 for s in STATUS_PRECEDENCE}
    tech: Dict[str, int] = {}
    system_hits: Dict[str, int] = {}
    sourced = 0

    for node_id, node in nodes.items():
        statuses[graph.status_of(node_id, now)] += 1
    for node in pci:
        method = node.get("method")
        if method:
            methods[method] = methods.get(method, 0) + 1
        for slug in node.get("technology") or []:
            tech[slug] = tech.get(slug, 0) + 1
        pointers = node.get("sources") or []
        if pointers:
            sourced += 1
        for pointer in pointers:
            key = pointer.get("system")
            if key:
                system_hits[key] = system_hits.get(key, 0) + 1

    requirements = []
    for node in sorted(
        (n for n in pci if n.get("kind") == "requirement"),
        key=lambda n: int(n["ref"]),
    ):
        prefix = node["ref"] + "."
        family = [n for n in pci if n["ref"] == node["ref"] or n["ref"].startswith(prefix)]
        mix: Dict[str, int] = {}
        for member in family:
            method = member.get("method")
            if method:
                mix[method] = mix.get(method, 0) + 1
        requirements.append({
            "ref": node["ref"],
            "title": node.get("title", ""),
            "total": len(family),
            "procedures": sum(1 for m in family if m.get("kind") == "testing-procedure"),
            "methods": mix,
            "automatable": sum(mix.get(m, 0) for m in AUTOMATABLE),
            "classified": sum(mix.values()),
            "sourced": sum(1 for m in family if m.get("sources")),
            "nodes": sorted(family, key=lambda n: _ref_key(n["ref"])),
        })

    return {
        "generated": now,
        "total": len(nodes),
        "pci": len(pci),
        "kinds": {
            k: sum(1 for n in pci if n.get("kind") == k)
            for k in ("requirement", "sub-requirement", "testing-procedure")
        },
        "methods": methods,
        "statuses": statuses,
        "technology": dict(sorted(tech.items(), key=lambda kv: (-kv[1], kv[0]))),
        "systems": dict(sorted(system_hits.items(), key=lambda kv: (-kv[1], kv[0]))),
        "system_records": systems,
        "sourced": sourced,
        "automatable": sum(methods.get(m, 0) for m in AUTOMATABLE),
        "never": methods.get("observation", 0),
        "classified": sum(methods.values()),
        "requirements": requirements,
        "frameworks": graph.coverage_by_framework(now),
    }


def _ref_key(ref: str):
    out = []
    for part in ref.split("."):
        out.append((0, int(part), "") if part.isdigit() else (1, 0, part))
    return out


# --------------------------------------------------------------------------
# rendering
# --------------------------------------------------------------------------


def render(
    graph: ControlGraph,
    now: Optional[datetime] = None,
    systems: Optional[dict] = None,
) -> str:
    """Return the full HTML document as a string."""
    now = now or datetime.now(timezone.utc)
    data = summarise(graph, now, systems)
    return "\n".join([
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        "<title>Compliance Engine control graph</title>",
        "<style>{}</style></head><body><main>".format(_css()),
        _header(data),
        _tiles(data),
        _automatability(data),
        _requirements(data),
        _systems(data),
        _frameworks(data, graph, now),
        _explorer(data, graph, now),
        _footer(),
        "</main></body></html>",
    ]) + "\n"


def write(
    graph: ControlGraph,
    out_path: str | Path = DEFAULT_OUTPUT,
    now: Optional[datetime] = None,
    systems: Optional[dict] = None,
) -> Path:
    """Render and write the coverage page. Returns the path written."""
    path = Path(out_path)
    if path.parent != Path(""):
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render(graph, now, systems), encoding="utf-8")
    return path


def _e(value) -> str:
    return html.escape(str(value if value is not None else ""))


def _header(data: dict) -> str:
    return (
        '<div class="top"><div>'
        '<p class="eyebrow">Compliance control graph</p>'
        '<div class="brandrow">{mark}<h1 class="mark">Compliance Engine</h1></div>'
        '<p class="thesis">PCI DSS v4.0 &middot; {pci} controls &middot; '
        "{procs} testing procedures</p>"
        '</div><div class="stamp">generated<br>{when}</div></div>'
    ).format(
        mark=brand.full("brandmark"),
        pci=data["pci"],
        procs=data["kinds"]["testing-procedure"],
        when=_e(data["generated"].strftime("%Y-%m-%d %H:%M UTC")),
    )


def _tiles(data: dict) -> str:
    kinds = data["kinds"]
    unlit = data["statuses"].get("not-collected", 0)
    tiles = [
        ("lead", data["pci"], "controls mapped",
         "{} requirements &middot; {} sub &middot; {} procedures".format(
             kinds["requirement"], kinds["sub-requirement"], kinds["testing-procedure"])),
        ("", data["automatable"], "a collector could reach",
         "of {} classified".format(data["classified"])),
        ("", data["never"], "never automatable",
         "observation &mdash; a QSA must watch"),
        ("", data["sourced"], "have a known source",
         "{} systems named".format(len(data["systems"]))),
        ("cold", unlit, "awaiting evidence",
         "no collector is live yet"),
    ]
    cells = "".join(
        '<div class="tile {cls}"><div class="v">{v}</div>'
        '<div class="k">{k}</div><div class="of">{of}</div></div>'.format(
            cls=cls, v=value, k=_e(label), of=sub)
        for cls, value, label, sub in tiles
    )
    return '<div class="tiles">{}</div>'.format(cells)


def _stacked(counts: Dict[str, int], order, colors, cls="bar") -> str:
    total = sum(counts.values()) or 1
    segments = "".join(
        '<span class="{prefix}-{key}" style="width:{pct:.3f}%" title="{n} {name}"></span>'.format(
            prefix="m" if colors is METHOD_COLORS else "s",
            key=key.replace("-", "_"), pct=100.0 * counts[key] / total,
            n=counts[key], name=_e(key))
        for key in order if counts.get(key)
    )
    return '<div class="{}">{}</div>'.format(cls, segments)


def _legend(counts: Dict[str, int], order, colors) -> str:
    items = "".join(
        '<span><i class="dot" style="background:{c}"></i>{k} <b>{n}</b></span>'.format(
            c=colors[key], k=_e(key), n=counts[key])
        for key in order if counts.get(key)
    )
    return '<div class="key">{}</div>'.format(items)


def _automatability(data: dict) -> str:
    return (
        '<section class="sec"><header><h2>What a collector could reach</h2>'
        '<p class="note">Derived from how the assessor asks for each artifact. '
        "A configuration <em>setting</em> is machine-readable; a configuration "
        "<em>standard</em> is a document somebody wrote. "
        "<strong>Observation can never be automated</strong> &mdash; a QSA has "
        "to watch a person do the thing.</p></header>{bar}{key}</section>"
    ).format(
        bar=_stacked(data["methods"], METHOD_ORDER, METHOD_COLORS, "bar tall"),
        key=_legend(data["methods"], METHOD_ORDER, METHOD_COLORS),
    )


def _requirements(data: dict) -> str:
    cards = []
    for req in data["requirements"]:
        share = (
            "<b>{}</b> of {} automatable".format(req["automatable"], req["classified"])
            if req["classified"] else "<span class='dim'>nothing classified</span>"
        )
        cards.append(
            '<div class="req"><div class="req-head"><span class="req-n">REQ {n}</span>'
            '<span class="req-c">{total}</span></div>'
            '<div class="req-t">{title}</div>{bar}'
            '<div class="req-auto">{share}</div></div>'.format(
                n=_e(req["ref"]), total=req["total"], title=_e(req["title"]),
                bar=_stacked(req["methods"], METHOD_ORDER, METHOD_COLORS),
                share=share)
        )
    return (
        '<section class="sec"><header><h2>The twelve requirements</h2>'
        '<p class="note">Each bar is the mix of evidence kinds beneath that '
        "requirement. Wide teal means a collector could carry much of it; wide "
        "red means people will always have to.</p></header>"
        '<div class="reqs">{}</div></section>'
    ).format("".join(cards))


def _systems(data: dict) -> str:
    if not data["systems"]:
        body = ('<p class="note">No source systems named yet. Run '
                "<code>infer-sources</code> against an Asana dump.</p>")
    else:
        rows = []
        for slug, count in data["systems"].items():
            record = data["system_records"].get(slug) or {}
            status = record.get("status", "unknown")
            rows.append(
                '<div class="sysrow"><div class="n"><b>{name}</b>'
                "<span>{kind} &middot; {slug}</span></div>"
                '<span class="chip {warn}">{status}</span>'
                '<span class="c">{count}</span></div>'.format(
                    name=_e(record.get("name") or slug),
                    kind=_e(record.get("kind", "&mdash;")),
                    slug=_e(slug),
                    warn="warn" if status != "confirmed" else "",
                    status=_e(status), count=count)
            )
        body = '<div class="sys">{}</div>'.format("".join(rows))
    return (
        '<section class="sec"><header><h2>Where the evidence lives</h2>'
        '<p class="note">Read out of the assessor\'s own working threads and '
        "attachment names. Every pointer is an <em>inference</em> until a human "
        "confirms it &mdash; the count is how many controls name that system."
        "</p></header>{}</section>"
    ).format(body)


def _frameworks(data: dict, graph: ControlGraph, now: datetime) -> str:
    blocks = []
    for framework, counts in data["frameworks"].items():
        total = sum(counts.values())
        blocks.append(
            '<div class="req"><div class="req-head">'
            '<span class="req-n">{fw}</span><span class="req-c">{n}</span></div>'
            "{bar}{key}</div>".format(
                fw=_e(framework), n=total,
                bar=_stacked(counts, STATUS_PRECEDENCE, STATUS_COLORS),
                key=_legend(counts, STATUS_PRECEDENCE, STATUS_COLORS))
        )
    return (
        '<section class="sec"><header><h2>Evidence status by framework</h2>'
        '<p class="note">Rolled up from evidence pointers; a pointer past its '
        "expiry counts as not-collected, because stale evidence is absent "
        "evidence. Uniformly unlit until a collector runs.</p></header>"
        '<div class="reqs">{}</div></section>'
    ).format("".join(blocks))


def _explorer(data: dict, graph: ControlGraph, now: datetime) -> str:
    groups = []
    for req in data["requirements"]:
        rows = []
        for node in req["nodes"]:
            node_id = node["id"]
            method = node.get("method")
            coverage = graph.covered_by(node_id)
            pointers = node.get("sources") or []
            # The full id, not the bare ref: this column is what you paste
            # into `cli.py query`.
            rows.append(
                "<tr><td><code>{ref}</code></td>"
                '<td><span class="kindmark">{kind}</span></td>'
                '<td class="t">{title}</td>'
                "<td>{method}</td>"
                '<td class="dim">{systems}</td>'
                "<td>{status}</td>"
                '<td class="dim">{links}</td></tr>'.format(
                    ref=_e(node_id),
                    kind=_e((node.get("kind") or "").replace("testing-procedure", "proc")
                            .replace("sub-requirement", "sub").replace("requirement", "req")),
                    title=_e(node.get("title", "")),
                    method=(
                        '<span class="tag" style="background:{c}">{m}</span>'.format(
                            c=METHOD_COLORS.get(method, "#3B4A5D"), m=_e(method))
                        if method else '<span class="tag ghost">&mdash;</span>'),
                    systems=", ".join(_e(p.get("system")) for p in pointers) or "&mdash;",
                    status='<span class="tag" style="background:{c}">{s}</span>'.format(
                        c=STATUS_COLORS.get(graph.status_of(node_id, now), "#3B4A5D"),
                        s=_e(graph.status_of(node_id, now))),
                    links=", ".join(_e(c.id) for c in coverage) or "&mdash;",
                )
            )
        groups.append(
            '<details class="req-group"><summary>Requirement {n} &mdash; {title}'
            '<span class="count">{total} controls &middot; {proc} procedures</span>'
            '</summary><div class="scroll"><table><thead><tr>'
            "<th>id</th><th>kind</th><th>title &mdash; our paraphrase</th>"
            "<th>method</th><th>source</th><th>status</th>"
            "<th>contributes to</th></tr></thead><tbody>{rows}</tbody>"
            "</table></div></details>".format(
                n=_e(req["ref"]), title=_e(req["title"]),
                total=req["total"], proc=req["procedures"], rows="".join(rows))
        )

    other = [
        n for n in graph.nodes.values() if n.get("framework") != "PCI"
    ]
    if other:
        rows = "".join(
            "<tr><td><code>{ref}</code></td>"
            '<td><span class="kindmark">{fw}</span></td>'
            '<td class="t">{title}</td><td>{status}</td></tr>'.format(
                ref=_e(node["id"]), fw=_e(node.get("framework")),
                title=_e(node.get("title", "")),
                status='<span class="tag" style="background:{c}">{s}</span>'.format(
                    c=STATUS_COLORS.get(graph.status_of(node["id"], now), "#3B4A5D"),
                    s=_e(graph.status_of(node["id"], now))))
            for node in sorted(other, key=lambda n: n["id"])
        )
        groups.append(
            '<details class="req-group"><summary>Other frameworks'
            '<span class="count">{n} controls</span></summary>'
            '<div class="scroll"><table><thead><tr><th>id</th><th>framework</th>'
            "<th>title</th><th>status</th></tr></thead><tbody>{rows}</tbody>"
            "</table></div></details>".format(n=len(other), rows=rows)
        )

    return (
        '<section class="sec"><header><h2>Control explorer</h2>'
        '<p class="note">Every node in the graph. Titles are our own '
        "paraphrase &mdash; the licensed standard text is deliberately not "
        "stored here.</p></header>{}</section>"
    ).format("".join(groups))


def _footer() -> str:
    return (
        "<footer>"
        "<span>Evidence pointers only &mdash; Compliance Engine never stores the artifact "
        "itself. Status rolls up from pointers, and an expired pointer counts as "
        "not-collected.</span>"
        "<span>Titles are our own paraphrase, not the licensed standard's "
        "wording. Source pointers are inferences until a human confirms them."
        "</span>"
        "</footer>"
    )

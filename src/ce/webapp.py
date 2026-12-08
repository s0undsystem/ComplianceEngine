"""The operator UI: a hash-routed single-page app, generated from the graph.

Distinct from :mod:`ce.heatmap`, which renders one dependency-free static
page you can drop in a wiki. This is the thing you actually work in - dashboard,
requirement drill-down showing what evidence each procedure needs, control
register, and data-source status.

Presentation lives in ``ui/`` as real CSS, HTML and JavaScript files rather than
as Python string literals, so it can be edited, diffed and reviewed like the
front end it is. This module's only job is to compute the dataset and assemble
those three files into one document.

Generated rather than served dynamically: the graph is a few hundred YAML
records, so the whole dataset inlines. No backend, no database, nothing to
deploy - and it rebuilds from the tree on every run.

``python cli.py app --serve`` builds it and serves it on localhost.
"""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import socketserver
import threading
import webbrowser
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

from . import asks
from .heatmap import AUTOMATABLE, METHOD_ORDER
from .loader import REPO_ROOT
from .model import ControlGraph

DEFAULT_OUTPUT = "app.html"
DEFAULT_PORT = 8787
#: Where the scheduled collection lives. The page links to the workflow's
#: dispatch form instead of carrying a token that could trigger it: a static
#: file must never be able to run anything.
REPOSITORY = os.environ.get("GITHUB_REPOSITORY", "example-org/compliance-engine")

UI_DIR = Path(__file__).resolve().parent / "ui"
FONTS = (
    "https://fonts.googleapis.com/css2?family=Inter+Tight:wght@400;500;600;700"
    "&family=IBM+Plex+Mono:wght@400;500&display=swap"
)


# --------------------------------------------------------------------------
# data
# --------------------------------------------------------------------------


def _ref_key(ref: str):
    return [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in ref.split(".")]


def payload(
    graph: ControlGraph,
    systems: Optional[dict] = None,
    now: Optional[datetime] = None,
    collectors: Optional[dict] = None,
) -> dict:
    """The dataset the UI consumes.

    Deliberately close to the raw tree: the client computes requirement
    rollups, method tallies and per-system reach itself. Keeping those
    derivations in the code that renders them avoids a second implementation
    here that could quietly disagree with the first.
    """
    systems = systems or {}
    collectors = collectors or {}
    now = now or datetime.now(timezone.utc)

    # Which collectors pull from each system. This is what "connected" means -
    # something exists that can actually fetch from it. `status: confirmed` is
    # a different claim entirely: that the system was confirmed as a PCI
    # evidence source. A system can be a confirmed source with nothing built,
    # and showing that as "Connected" was reading the wrong field.
    # What each collector last DID, not merely that it is defined. A
    # definition existing proves nothing: the Palo Alto one has never
    # collected a byte because the directory it watches does not exist.
    # status.json is written and committed by the scheduled workflows, so it
    # describes the programme's runs. .connections.json is whatever last ran
    # on this machine. Prefer the committed record; fall back to the local one.
    from . import status as _status
    from .loader import load_team

    team, _team_errors = load_team()
    people = team.get("people") or {}
    lane_owner = {k: people.get(v, v) for k, v in (team.get("lanes") or {}).items()}
    gate_owner = {k: people.get(v, v) for k, v in (team.get("gates") or {}).items()}

    runs: Dict[str, dict] = {}
    store: dict = {}
    committed = _status.load(REPO_ROOT)
    if committed:
        runs = {c["id"]: {"status": c.get("last_status"), "ran_at": c.get("last_run"),
                          "detail": c.get("last_detail", "")}
                for c in committed.get("collectors") or []}
        store = committed.get("store") or {}
    else:
        state_file = REPO_ROOT / ".connections.json"
        if state_file.is_file():
            try:
                state = json.loads(state_file.read_text(encoding="utf-8"))
                runs = state.get("collectors") or {}
                store = {"status": (state.get("sharepoint") or {}).get("status"),
                         "site": (state.get("sharepoint") or {}).get("site"),
                         "checked_at": (state.get("sharepoint") or {}).get("checked_at")}
            except ValueError:
                runs = {}

    wired: Dict[str, list] = {}
    for collector_id, definition in collectors.items():
        key = definition.get("system")
        if not key:
            continue
        last = runs.get(collector_id) or {}
        wired.setdefault(key, []).append({
            "id": collector_id,
            "kind": definition.get("kind"),
            "mode": _status.MODE.get(definition.get("kind"), definition.get("kind")),
            "cadence": definition.get("cadence"),
            "enabled": definition.get("enabled", True),
            "controls": len(definition.get("satisfies") or []),
            "satisfies": [c.get("control") for c in (definition.get("satisfies") or []) if c.get("control")],
            "lastStatus": last.get("status"),
            "lastRun": last.get("ran_at"),
            "lastDetail": last.get("detail", ""),
            # Active means it reached its system and produced an artifact.
            # A `fail` is a finding, not a broken connector, so it counts.
            "active": last.get("status") in ("pass", "fail"),
        })
    nodes = graph.nodes
    pci = sorted(
        (n for n in nodes.values() if n.get("framework") == "PCI"),
        key=lambda n: _ref_key(n["ref"]),
    )

    # How many controls name each system - what the sources view counts.
    # Split by confidence, because they do not mean the same thing. A medium
    # pointer came from an artifact filename, which the tool itself produced.
    # A low one came from prose, and the QSA's own boilerplate names example
    # products ("a service like BeyondTrust, CyberArk, ScreenConnect") on
    # every 2.2.7 task - so a low count can be entirely other people's
    # examples. Reporting one number would repeat the mistake that turned 29
    # real Azure controls into an estimate of 74.
    named: Dict[str, int] = {}
    firm: Dict[str, int] = {}
    for node in pci:
        for source in node.get("sources") or []:
            key = source.get("system")
            if key:
                named[key] = named.get(key, 0) + 1
                if source.get("confidence") != "low":
                    firm[key] = firm.get(key, 0) + 1

    return {
        "generated": now.strftime("%d %b %Y %H:%M UTC"),
        "now": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "store": store,
        "links": {
            "collect": "https://github.com/{}/actions/workflows/collect.yml".format(REPOSITORY),
            "runs": "https://github.com/{}/actions".format(REPOSITORY),
            "repo": "https://github.com/{}".format(REPOSITORY),
        },
        "history": seal_history(),
        "team": {"people": people, "lanes": lane_owner, "gates": gate_owner},
        "flagLabels": asks.FLAG_LABELS,
        "methodOrder": list(METHOD_ORDER),
        "automatable": list(AUTOMATABLE),
        "nodes": [
            {
                "id": n["id"], "ref": n["ref"], "req": n["ref"].split(".")[0],
                "parent": n.get("parent"), "kind": n.get("kind"),
                "title": n.get("title", ""), "method": n.get("method"),
                "types": n.get("evidence_types") or [],
                "tech": n.get("technology") or [],
                "flags": n.get("ask_flags") or [],
                "asks": n.get("ask_count", 0),
                "sources": [
                    {"system": s.get("system"), "basis": s.get("basis"),
                     "confidence": s.get("confidence"),
                     "detail": s.get("detail", ""), "seen": s.get("seen_at", "")}
                    for s in (n.get("sources") or [])
                ],
                "qsa": (n.get("external_ref") or {}).get("qsa_ids") or [],
                "status": graph.status_of(n["id"], now),
                # Shared responsibility: each lane, its systems, and whether
                # that lane has current evidence. Empty when not shared.
                "lanes": [dict(l, sme=lane_owner.get(l.get("lane"), "")) for l in graph.lanes_of(n["id"], now)],
                "gate": gate_owner.get(n["ref"].split(".")[0], ""),
                "applicability": graph.applicability_of(n["id"]),
                # The whole pointer, minus nothing. The page is where someone
                # goes when asked "where is the evidence for 8.6.2", so it
                # has to carry the link, the digest, the expiry and the
                # supersession chain, not a badge and a date.
                "evidence": [
                    {"collector": p.get("collector"), "status": p.get("status"),
                     "at": p.get("collected_at"), "detail": p.get("detail", ""),
                     "uri": p.get("uri", ""), "sha256": p.get("sha256", ""),
                     "bytes": p.get("bytes"), "expires": p.get("expires_at"),
                     "externalId": p.get("external_id", ""),
                     "supersededAt": p.get("superseded_at"),
                     "supersededBy": p.get("superseded_by"),
                     "envelopeSha256": p.get("envelope_sha256", "")}
                    for p in (n.get("evidence") or [])
                ],
            }
            for n in pci
        ],
        "systems": [
            {
                "slug": slug, "name": rec.get("name", slug),
                "kind": rec.get("kind", ""), "role": rec.get("role", "source"),
                "status": rec.get("status", "unknown"),
                "collector": rec.get("collector"),
                # How it could be collected, and what has to be obtained
                # first. `access: none` is what the UI sorts "ready to build"
                # on, so it is passed through verbatim rather than reduced to
                # a boolean here - the string is the ask.
                "collectable": rec.get("collectable", ""),
                "access": rec.get("access", ""),
                "ticket": rec.get("ticket") or None,
                "owner": rec.get("owner", ""),
                "sme": lane_owner.get(rec.get("owner", ""), ""),
                "tech": rec.get("technology") or [],
                "note": " ".join((rec.get("note") or "").split()),
                "controls": named.get(slug, 0),
                "controlsFirm": firm.get(slug, 0),
                "collectors": sorted(wired.get(slug, []), key=lambda c: c["id"]),
            }
            for slug, rec in sorted(
                systems.items(), key=lambda kv: (-named.get(kv[0], 0), kv[0])
            )
        ],
        "other": [
            {"id": n["id"], "framework": n.get("framework"),
             "title": n.get("title", ""), "status": graph.status_of(n["id"], now)}
            for n in sorted(
                (n for n in nodes.values() if n.get("framework") != "PCI"),
                key=lambda n: n["id"],
            )
        ],
    }


def seal_history(repo_root: Path = REPO_ROOT, limit: int = 60) -> list:
    """One row per committed seal: when, how many artifacts, how many controls
    held current evidence. Read from git so the trend is the programme's own
    record rather than a second ledger that could drift from it. Anything that
    goes wrong (no git, shallow clone, file absent) yields an empty list and
    the UI simply omits the trend."""
    from . import evidence as _evidence

    rows = []
    try:
        shas = subprocess.run(
            ["git", "-C", str(repo_root), "log", "--format=%H", "-n", str(limit),
             "--", _evidence.MANIFEST],
            capture_output=True, text=True, check=True, timeout=20).stdout.split()
        for sha in shas:
            raw = subprocess.run(
                ["git", "-C", str(repo_root), "show", "{}:{}".format(sha, _evidence.MANIFEST)],
                capture_output=True, text=True, check=True, timeout=20).stdout
            manifest = json.loads(raw)
            artifacts = manifest.get("artifacts") or []
            current = {a["control"] for a in artifacts
                       if a.get("role", "payload") == "payload" and not a.get("superseded_at")}
            rows.append({"at": manifest.get("sealed_at"), "artifacts": len(artifacts),
                         "controls": len(current), "bytes": manifest.get("total_bytes", 0),
                         "commit": sha[:10]})
    except (OSError, subprocess.SubprocessError, ValueError, KeyError):
        return []
    rows.reverse()
    return rows


# --------------------------------------------------------------------------
# rendering
# --------------------------------------------------------------------------


def asset(name: str) -> str:
    """Read one of the ui/ assets."""
    return (UI_DIR / name).read_text(encoding="utf-8")


def _safe_json(data: dict) -> str:
    """JSON safe to inline inside a ``<script>`` element.

    ``json.dumps`` escapes quotes and backslashes but NOT ``</script>``, so a
    string containing it terminates the element early and whatever follows is
    parsed as markup. Reachable, not theoretical: a source pointer's ``detail``
    carries Asana comment text and attachment filenames, so an attachment named
    ``</script><img onerror=...>.pdf`` would execute. Escaping these as unicode
    escapes leaves the JSON identical once parsed while making it impossible to
    close the element. U+2028/9 are legal in JSON strings and illegal as raw
    JavaScript line terminators, so they go too.
    """
    return (
        json.dumps(data, separators=(",", ":"))
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace(" ", "\\u2028")
        .replace(" ", "\\u2029")
    )


def render(data: dict) -> str:
    """Assemble the document from the ui/ assets and the dataset."""
    return (
        "<!doctype html>\n"
        '<html lang="en"><head><meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        "<title>Compliance Engine</title>\n"
        '<link rel="preconnect" href="https://fonts.googleapis.com">\n'
        '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>\n'
        '<link rel="stylesheet" href="{fonts}">\n'
        "<style>{css}</style></head><body>{shell}\n"
        "<script>\nconst DATA = {data};\n{app}\n</script>\n"
        "</body></html>\n"
    ).format(
        fonts=FONTS,
        css=asset("style.css"),
        shell=asset("shell.html"),
        data=_safe_json(data),
        app=asset("app.js"),
    )


def write(
    graph: ControlGraph,
    out_path: str | Path = DEFAULT_OUTPUT,
    systems: Optional[dict] = None,
    now: Optional[datetime] = None,
    collectors: Optional[dict] = None,
) -> Path:
    path = Path(out_path)
    if path.parent != Path(""):
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        render(payload(graph, systems, now, collectors)), encoding="utf-8")
    return path


def serve(path: Path, port: int = DEFAULT_PORT, open_browser: bool = True) -> None:
    """Serve the built app on localhost until interrupted."""
    directory = str(Path(path).parent.resolve())
    name = Path(path).name

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=directory, **kw)

        def log_message(self, fmt, *a):  # quieter than the default
            pass

    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("127.0.0.1", port), Handler) as httpd:
        url = "http://127.0.0.1:{}/{}".format(port, name)
        print("serving {}".format(url))
        print("ctrl-c to stop")
        if open_browser:
            threading.Timer(0.4, lambda: webbrowser.open(url)).start()
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nstopped")

"""Tell the Asana board what the engine has already collected.

The 2026 QSA boards are where the team tracks the assessment, task by task.
For every task whose control holds current, stored evidence, this posts one
comment naming the collector, the collection date, the SharePoint link and the
digest, and listing the procedures the artifact covers. That is the board
learning from the engine, not the other way round: nothing here reads the
board as a source of truth, and nothing is marked complete. Completion means
"the assessor has what they need", which is a human's call, and for a shared
control it is only true once every lane has delivered.

Skipped on purpose: any control whose assessor flags say the QSA picks the
sample or observes the process. Those tasks wait for the sample list, and an
automated comment there would be noise.

Idempotent by digest. Each comment carries a marker with the artifact's
sha256 prefix; a task that already has that marker is left alone, so the
quarterly run adds a comment only when the evidence actually changed.
"""

from __future__ import annotations

import json
import os
import re
import urllib.parse
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from . import source_infer
from .http import Transport
from .lanes import normalize_team

WRITE_TOKEN_ENV = "ASANA_WRITE_TOKEN"
CLIENT_ID_ENV = "ASANA_CLIENT_ID"
CLIENT_SECRET_ENV = "ASANA_CLIENT_SECRET"
OAUTH_FILE = Path.home() / ".config" / "ce" / "asana-oauth.json"
AUTHORIZE_URL = "https://app.asana.com/-/oauth_authorize"
TOKEN_URL = "https://app.asana.com/-/oauth_token"
REDIRECT_URI = "http://localhost:8788/callback"
#: Scoped OAuth: the least that lets us read the boards and post a comment.
#: Must also be enabled on the app in the Developer Console.
SCOPES = "projects:read tasks:read tasks:write stories:read users:read"
API = "https://app.asana.com/api/1.0"
MARKER = "[CE evidence"
NA_MARKER = "[CE applicability: not-applicable]"
REOPEN_MARKER = "[CE reopened]"
REOPEN_TEXT = ("Reopened. This evidence will be collected automatically by the Compliance Engine, "
               "which will comment here with the artifact when it is filed.\n" + REOPEN_MARKER)
SKIP_FLAGS = ("qsa-sampled", "qsa-observes")
#: Task evidence types a collector never delivers. A procedure usually has
#: one task per evidence type, and a configuration snapshot belongs on the
#: "(CONFIGURATIONS)" task, not on "(VENDOR DOCUMENTATION)" beside it.
DOCUMENT_TASK = re.compile(r"\((?:[^)]*(?:documentation|polic|procedure|diagram|observ|interview|risk analysis|"
                           r"attestation|methodolog|metholog|acknowledg|training|awareness|inventory|records?|roles and responsibilities))[^)]*\)", re.I)


def latest_dump(dump_dir: Path) -> Path:
    files = sorted(Path(dump_dir).glob("asana-*.json"))
    if not files:
        raise FileNotFoundError("no Asana dump under {}".format(dump_dir))
    return files[-1]


def task_index(dump: dict, nodes: Dict[str, dict]) -> Dict[str, List[dict]]:
    """node id -> the top-level tasks about it (several, one per evidence type)."""
    index: Dict[str, List[dict]] = {}
    for _project, task, depth in source_infer.iter_tasks(dump):
        if depth != 0 or DOCUMENT_TASK.search(task.get("name") or ""):
            continue
        node_id, _widened = source_infer._resolve_node(source_infer.task_procedure_ref(task), nodes)
        if node_id:
            index.setdefault(node_id, []).append(task)
    return index


def task_index_all(dump: dict, nodes: Dict[str, dict]) -> Dict[str, List[dict]]:
    """Like task_index but keeps the documentation, policy and interview tasks.

    A collector never answers those, so the evidence sync leaves them alone;
    a scoping determination answers every task on the control, so the
    applicability sync must reach all of them.
    """
    index: Dict[str, List[dict]] = {}
    for _project, task, depth in source_infer.iter_tasks(dump):
        if depth != 0:
            continue
        node_id, _widened = source_infer._resolve_node(source_infer.task_procedure_ref(task), nodes)
        if node_id:
            index.setdefault(node_id, []).append(task)
    return index


def na_comment_text(node: dict, decision: dict) -> str:
    declared = decision.get("declared_on") or node.get("id")
    lines = [
        "Not applicable: recorded by the Compliance Engine.",
        "",
        decision.get("justification") or "",
    ]
    if decision.get("basis"):
        lines += ["", "Basis: {}".format(decision["basis"])]
    who = decision.get("decided_by")
    when = decision.get("decided_on")
    if who or when:
        lines += ["", "Determined by {} on {}".format(who or "GRC", str(when or "")[:10]).rstrip()]
    if declared and declared != node.get("id"):
        lines.append("Declared on {} and inherited by {}.".format(declared, node.get("ref")))
    lines += ["", "No evidence is due for this task. Closed by the engine; reopen if the scope decision changes.", NA_MARKER]
    return "\n".join(lines)


def na_entries(graph, nodes: Dict[str, dict], dump: dict) -> List[dict]:
    """One N/A comment per task on a control whose determination is in effect."""
    index = task_index_all(dump, nodes)
    out: List[dict] = []
    for node_id, tasks in index.items():
        if graph.status_of(node_id) != "not-applicable":
            continue
        decision = graph.applicability_of(node_id) or {}
        text = na_comment_text(nodes[node_id], decision)
        for task in tasks:
            out.append({"task_gid": task["gid"], "task": task.get("name", "")[:80], "control": node_id,
                        "collector": "applicability", "status": "not-applicable", "text": text, "marker": NA_MARKER})
    return out


def automated_controls(definitions: Dict[str, dict], nodes: Dict[str, dict]) -> set:
    """Every control an enabled collector claims. Diagram and attestation
    collectors claim documentation tasks, which task_index leaves out anyway."""
    out = set()
    for definition in definitions.values():
        if definition.get("enabled") is False:
            continue
        for claim in definition.get("satisfies") or []:
            if claim.get("control") in nodes:
                out.add(claim["control"])
    return out


def reopen_entries(graph, nodes: Dict[str, dict], dump: dict, definitions: Dict[str, dict]) -> List[dict]:
    """Tasks on automated controls to reopen, for a fresh start on the evidence.

    One entry per evidence task whose control a collector claims and that is
    not scoped out: the task is reopened if it was complete and gets one
    comment saying the engine will deliver it, and every completed subtask
    under it is reopened too. Assignees are never touched. Idempotent by the
    marker on the comment; a task already carrying it is left alone.
    """
    wanted = automated_controls(definitions, nodes)
    index = task_index(dump, nodes)
    out: List[dict] = []
    for node_id, tasks in index.items():
        if node_id not in wanted or graph.status_of(node_id) == "not-applicable":
            continue
        for task in tasks:
            out.append({"task_gid": task["gid"], "task": task.get("name", "")[:80], "control": node_id,
                        "kind": "task", "completed": bool(task.get("completed")),
                        "text": REOPEN_TEXT, "marker": REOPEN_MARKER})
            for sub in task.get("subtasks") or []:
                if sub.get("completed"):
                    out.append({"task_gid": sub["gid"], "task": sub.get("name", "")[:80], "control": node_id,
                                "kind": "subtask", "completed": True, "text": None, "marker": None})
    return out


def apply_reopen(entries: List[dict], writer: "AsanaWriter") -> Dict[str, int]:
    """Reopen and comment. A task that already carries the marker was done on
    an earlier run and is skipped, subtasks included."""
    reopened = commented = skipped = 0
    seen: Dict[str, bool] = {}
    for e in entries:
        if e["kind"] == "task":
            seen[e["task_gid"]] = REOPEN_MARKER in writer.existing_markers(e["task_gid"])
        parent_done = seen.get(e["task_gid"], False) if e["kind"] == "task" else _parent_done(e, entries, seen)
        if parent_done:
            skipped += 1
            continue
        if e["completed"]:
            writer.reopen(e["task_gid"])
            reopened += 1
        if e["text"]:
            writer.comment(e["task_gid"], e["text"])
            commented += 1
    return {"reopened": reopened, "commented": commented, "skipped": skipped}


def _parent_done(entry: dict, entries: List[dict], seen: Dict[str, bool]) -> bool:
    """A subtask follows its parent task's decision; the parent is the nearest
    task entry before it on the same control."""
    for e in reversed(entries[: entries.index(entry)]):
        if e["kind"] == "task" and e["control"] == entry["control"]:
            return seen.get(e["task_gid"], False)
    return False


def _current(pointers: Iterable[dict]) -> List[dict]:
    return [p for p in pointers if p.get("status") == "pass" and not p.get("superseded_at") and p.get("uri")]


def plan(graph, nodes: Dict[str, dict], dump: dict, systems: Optional[dict] = None) -> List[dict]:
    """What would be posted: one entry per (task, artifact digest)."""
    index = task_index(dump, nodes)
    # Which controls each artifact covers, so one comment can say so.
    covers: Dict[str, List[str]] = {}
    for node in nodes.values():
        for p in _current(node.get("evidence") or []):
            covers.setdefault(p["sha256"], []).append(node["ref"])
    out: List[dict] = []
    for node_id, tasks in index.items():
        node = nodes[node_id]
        if any(f in SKIP_FLAGS for f in node.get("ask_flags") or []):
            continue
        status = graph.status_of(node_id)
        if status not in ("pass", "partial"):
            continue
        for p in _current(node.get("evidence") or []):
            lanes = graph.lanes_of(node_id) if status == "partial" else []
            text = comment_text(node, p, sorted(set(covers.get(p["sha256"], [])), key=_refkey), status, lanes)
            for task in tasks:
                out.append({"task_gid": task["gid"], "task": task.get("name", "")[:80],
                            "control": node_id, "sha256": p["sha256"], "collector": p.get("collector"),
                            "status": status, "text": text, "marker": marker_for(p["sha256"])})
    return out


def completions(graph, nodes: Dict[str, dict], dump: dict) -> List[dict]:
    """Tasks and subtasks whose evidence is in.

    A parent task closes when its control is collected outright: every lane
    delivered, nothing the QSA samples. A per-team subtask closes when that
    team's lane is met, even while the parent waits on another team. Tasks
    already completed on the board are left alone.
    """
    index = task_index(dump, nodes)
    # A scoping determination closes every task on the control, the
    # documentation and interview ones included, and every subtask under them.
    for node_id, tasks in task_index_all(dump, nodes).items():
        if graph.status_of(node_id) == "not-applicable":
            index[node_id] = tasks
    out: List[dict] = []
    for node_id, tasks in index.items():
        node = nodes[node_id]
        status = graph.status_of(node_id)
        if status != "not-applicable" and any(f in SKIP_FLAGS for f in node.get("ask_flags") or []):
            continue
        if status not in ("pass", "partial", "not-applicable"):
            continue
        lanes = {l["lane"]: l.get("status") for l in graph.lanes_of(node_id)}
        for task in tasks:
            if status in ("pass", "not-applicable") and not task.get("completed"):
                out.append({"task_gid": task["gid"], "task": task.get("name", "")[:80], "control": node_id,
                            "kind": "task", "reason": status})
            for sub in task.get("subtasks") or []:
                if sub.get("completed"):
                    continue
                if status == "not-applicable":
                    out.append({"task_gid": sub["gid"], "task": sub.get("name", "")[:80], "control": node_id,
                                "kind": "subtask", "reason": status})
                    continue
                team = normalize_team(sub.get("name"))
                lane_ok = (team in lanes and lanes[team] != "not-collected") if lanes else status == "pass"
                if team and lane_ok:
                    out.append({"task_gid": sub["gid"], "task": sub.get("name", "")[:80], "control": node_id,
                                "kind": "subtask", "reason": "{} lane delivered".format(team)})
    return out


def _refkey(ref: str):
    return [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in ref.split(".")]


def marker_for(digest: str) -> str:
    return "{} sha256:{}]".format(MARKER, digest[:12])


def comment_text(node: dict, pointer: dict, covers: List[str], status: str, lanes: List[dict]) -> str:
    lines = [
        "Evidence collected automatically by the Compliance Engine.",
        "",
        "Collector: {}".format(pointer.get("collector")),
        "Collected: {}".format((pointer.get("collected_at") or "")[:10]),
        "SharePoint: {}".format(pointer.get("uri")),
        "SHA-256: {}".format(pointer.get("sha256")),
    ]
    if pointer.get("expires_at"):
        lines.append("Valid until: {} (re-collected on the collector's cadence)".format(pointer["expires_at"][:10]))
    if covers:
        lines += ["", "This artifact covers: {}".format(", ".join(covers))]
    if status == "partial" and lanes:
        met = [l["lane"] for l in lanes if l.get("status") != "not-collected"]
        owed = [l["lane"] for l in lanes if l.get("status") == "not-collected"]
        lines += ["", "Shared control: {} delivered; still owed by {}.".format(
            ", ".join(met) or "none", ", ".join(owed) or "none")]
    lines += ["", "Left open for the GRC owner to close once the assessor has what they need.",
              marker_for(pointer["sha256"])]
    return "\n".join(lines)


def oauth_login(transport: Optional[Transport] = None, open_browser=None) -> dict:
    """One-time sign-in through the app: opens the browser, catches the code on
    localhost, trades it for tokens and stores the refresh token under
    ~/.config/ce. Comments then post as the signed-in person via the app."""
    import http.server
    import secrets
    import socketserver
    import webbrowser

    client_id = (os.environ.get(CLIENT_ID_ENV) or "").strip()
    client_secret = (os.environ.get(CLIENT_SECRET_ENV) or "").strip()
    if not client_id or not client_secret:
        raise RuntimeError("{} and {} must be set in .env".format(CLIENT_ID_ENV, CLIENT_SECRET_ENV))
    state = secrets.token_urlsafe(16)
    holder: Dict[str, str] = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            if qs.get("state", [""])[0] == state and qs.get("code"):
                holder["code"] = qs["code"][0]
                body = b"Signed in. You can close this tab and return to the terminal."
            else:
                body = b"Missing or mismatched state; try again from the terminal."
            self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers(); self.wfile.write(body)

        def log_message(self, *a):
            pass

    url = AUTHORIZE_URL + "?" + urllib.parse.urlencode({
        "client_id": client_id, "redirect_uri": REDIRECT_URI, "response_type": "code", "state": state,
        "scope": SCOPES})
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("127.0.0.1", 8788), Handler) as httpd:
        print("Opening the browser to authorize the app. If it does not open, visit:\n  " + url)
        (open_browser or webbrowser.open)(url)
        while "code" not in holder:
            httpd.handle_request()
    transport = transport or Transport()
    body = urllib.parse.urlencode({"grant_type": "authorization_code", "client_id": client_id,
                                   "client_secret": client_secret, "redirect_uri": REDIRECT_URI,
                                   "code": holder["code"]}).encode()
    _s, payload, _h = transport.request("POST", TOKEN_URL, headers={"Content-Type": "application/x-www-form-urlencoded"}, body=body)
    OAUTH_FILE.parent.mkdir(parents=True, exist_ok=True)
    record = {"refresh_token": payload["refresh_token"], "access_token": payload.get("access_token"),
              "user": (payload.get("data") or {}).get("name"), "obtained_at": __import__("time").time()}
    OAUTH_FILE.write_text(json.dumps(record))
    OAUTH_FILE.chmod(0o600)
    return record


def oauth_access_token(transport: Transport) -> Optional[str]:
    """A fresh access token from the stored refresh token, or None if not signed in."""
    if not OAUTH_FILE.is_file():
        return None
    record = json.loads(OAUTH_FILE.read_text())
    body = urllib.parse.urlencode({"grant_type": "refresh_token",
                                   "client_id": (os.environ.get(CLIENT_ID_ENV) or "").strip(),
                                   "client_secret": (os.environ.get(CLIENT_SECRET_ENV) or "").strip(),
                                   "refresh_token": record["refresh_token"]}).encode()
    _s, payload, _h = transport.request("POST", TOKEN_URL, headers={"Content-Type": "application/x-www-form-urlencoded"}, body=body)
    return payload.get("access_token")


class AsanaWriter:
    """Posts comments, as the signed-in person via the app (OAuth) or with a
    write token if one is set."""

    def __init__(self, token: Optional[str] = None, transport: Optional[Transport] = None):
        self.transport = transport or Transport(min_interval=0.8)
        self.token = (token or os.environ.get(WRITE_TOKEN_ENV) or "").strip() or oauth_access_token(self.transport)
        if not self.token:
            raise RuntimeError("not signed in: run `cli.py asana-login` (or set {})".format(WRITE_TOKEN_ENV))
        self._headers = {"Authorization": "Bearer " + self.token, "Content-Type": "application/json"}

    def existing_markers(self, task_gid: str) -> set:
        url = API + "/tasks/{}/stories?opt_fields=text&limit=100".format(task_gid)
        found = set()
        while url:
            _s, payload, _h = self.transport.request("GET", url, headers=self._headers)
            for story in payload.get("data") or []:
                text = story.get("text") or ""
                for marker in (MARKER, REOPEN_MARKER):
                    i = text.find(marker)
                    if i >= 0:
                        found.add(text[i:text.find("]", i) + 1])
            nxt = (payload.get("next_page") or {}).get("uri")
            url = nxt
        return found

    def complete(self, task_gid: str) -> dict:
        return self._set_completed(task_gid, True)

    def reopen(self, task_gid: str) -> dict:
        return self._set_completed(task_gid, False)

    def _set_completed(self, task_gid: str, completed: bool) -> dict:
        body = json.dumps({"data": {"completed": completed}}).encode()
        _s, payload, _h = self.transport.request(
            "PUT", API + "/tasks/{}".format(task_gid), headers=self._headers, body=body)
        return payload.get("data") or {}

    def update_comment(self, story_gid: str, text: str) -> dict:
        """Edit a comment this token posted. Used when a stored file moves and
        the SharePoint link in an earlier comment would otherwise go stale."""
        body = json.dumps({"data": {"text": text}}).encode()
        _s, payload, _h = self.transport.request(
            "PUT", API + "/stories/{}".format(story_gid), headers=self._headers, body=body)
        return payload.get("data") or {}

    def stories(self, task_gid: str) -> List[dict]:
        url = API + "/tasks/{}/stories?opt_fields=text,type&limit=100".format(task_gid)
        out: List[dict] = []
        while url:
            _s, payload, _h = self.transport.request("GET", url, headers=self._headers)
            out += [s for s in payload.get("data") or [] if s.get("type") == "comment"]
            url = (payload.get("next_page") or {}).get("uri")
        return out

    def comment(self, task_gid: str, text: str) -> dict:
        body = json.dumps({"data": {"text": text}}).encode()
        _s, payload, _h = self.transport.request(
            "POST", API + "/tasks/{}/stories".format(task_gid), headers=self._headers, body=body)
        return payload.get("data") or {}


def apply(entries: List[dict], writer: AsanaWriter) -> Dict[str, int]:
    """Post each planned comment unless the task already carries its marker."""
    posted = skipped = 0
    seen: Dict[str, set] = {}
    for e in entries:
        gid = e["task_gid"]
        if gid not in seen:
            seen[gid] = writer.existing_markers(gid)
        if e["marker"] in seen[gid]:
            skipped += 1
            continue
        writer.comment(gid, e["text"])
        seen[gid].add(e["marker"])
        posted += 1
    return {"posted": posted, "skipped": skipped}


def refreshed_text(text: str, uri_by_digest: Dict[str, str]) -> Optional[str]:
    """The comment with its SharePoint line pointed at the artifact's current
    location, or None when nothing needs to change."""
    i = text.find(MARKER)
    if i < 0:
        return None
    digest = text[i:text.find("]", i)].rsplit(":", 1)[-1]
    current = uri_by_digest.get(digest)
    if not current:
        return None
    lines = text.split("\n")
    for n, line in enumerate(lines):
        if line.startswith("SharePoint: ") and line[len("SharePoint: "):] != current:
            lines[n] = "SharePoint: " + current
            return "\n".join(lines)
    return None


def refresh_links(nodes: Dict[str, dict], dump: dict, writer: AsanaWriter, confirm: bool = False) -> Dict[str, int]:
    """Repoint every posted evidence comment whose SharePoint link is stale."""
    uri_by_digest: Dict[str, str] = {}
    for node in nodes.values():
        for p in node.get("evidence") or []:
            if p.get("sha256") and p.get("uri"):
                uri_by_digest[p["sha256"][:12]] = p["uri"]
    index = task_index(dump, nodes)
    seen: set = set()
    checked = updated = 0
    for tasks in index.values():
        for task in tasks:
            gid = task.get("gid")
            if not gid or gid in seen:
                continue
            seen.add(gid)
            for story in writer.stories(gid):
                if MARKER not in (story.get("text") or ""):
                    continue
                checked += 1
                new = refreshed_text(story["text"], uri_by_digest)
                if new:
                    updated += 1
                    if confirm:
                        writer.update_comment(story["gid"], new)
    return {"checked": checked, "updated": updated, "confirmed": confirm}


def apply_completions(entries: List[dict], writer: AsanaWriter) -> int:
    done = 0
    for e in entries:
        writer.complete(e["task_gid"])
        done += 1
    return done

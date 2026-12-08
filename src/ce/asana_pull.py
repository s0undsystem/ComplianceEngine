"""Standalone Asana REST puller.

Deliberate constraints, so they are not lost between milestones:

* Compliance Engine talks to Asana over its OWN REST client. The Asana MCP server is a
  development aid for exploring the board; the pipeline never depends on it,
  because ingestion has to be reproducible, idempotent and runnable in CI.
* Credentials do not cross over. The REST puller reads ``ASANA_TOKEN`` from the
  environment and needs READ scope only. MCP tokens do not work here.
* READ-ONLY. :meth:`AsanaClient.get` is the only request method in this module
  and it hard-asserts the HTTP verb, so a create/update/delete cannot be added
  by accident.
* The HTTP client is ``urllib`` from the standard library, not ``requests``.
  Compliance Engine's install story is "only pyyaml is required" and a raw-JSON GET loop
  does not justify breaking it. ``certifi`` is used for the CA bundle when it is
  installed, because framework Python on macOS often has none; TLS verification
  is never disabled.
* Output is ONE raw JSON dump under a git-ignored path. Pull and transform are
  separate steps on purpose: :mod:`ce.qsa_import` and the source miner
  consume that dump rather than the API, so a transform can be re-run offline
  and reviewed without touching Asana again.
"""

from __future__ import annotations

import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional

TOKEN_ENV_VAR = "ASANA_TOKEN"
PORTFOLIO_ENV_VAR = "ASANA_PORTFOLIO_GID"
DUMP_DIR = ".asana-dump"
API_BASE = "https://app.asana.com/api/1.0"

#: The team the twelve QSA requirement boards live under. No portfolio exists,
#: so the team plus a name pattern is the stable anchor - project gids are
#: recreated each assessment year, the naming convention is not.
#: Set ASANA_TEAM_GID (or pass --team) to your own team. Nothing is baked in.
DEFAULT_TEAM_GID = os.environ.get("ASANA_TEAM_GID", "")
DEFAULT_PROJECT_PATTERN = r"^{} PCI Task List".format(__import__("datetime").date.today().year)  # this year's boards only; last year's share the name

#: Asana's documented ceiling is 150 requests/minute on the free tier. Pace
#: below it rather than relying on catching 429s, because a pull is ~1500
#: requests and being throttled halfway through wastes the whole run.
MIN_REQUEST_INTERVAL = 0.45
MAX_RETRIES = 5
MAX_SUBTASK_DEPTH = 3

#: Task fields worth pulling. `permalink_url` is what a source pointer's
#: `seen_at` cites, so an inference can always be traced back to a thread.
TASK_FIELDS = ",".join([
    "name", "completed", "completed_at", "created_at", "modified_at",
    "due_on", "notes", "num_subtasks", "permalink_url",
    "assignee.name", "assignee.gid",
    "custom_fields.name", "custom_fields.display_value", "custom_fields.type",
    "memberships.section.name", "parent.gid",
])
STORY_FIELDS = "text,created_at,created_by.name,resource_subtype,type"
#: Metadata only. Attachment bodies are never downloaded - the repo does not
#: ingest blobs, and a filename like "PaloAlto_ruleset.xlsx" is the signal.
ATTACHMENT_FIELDS = "name,resource_subtype,host,created_at,permanent_url"
PROJECT_FIELDS = ",".join([
    "name", "notes", "archived", "created_at",
    "owner.name", "team.name",
    "custom_field_settings.custom_field.name",
    "custom_field_settings.custom_field.resource_subtype",
    "custom_field_settings.custom_field.gid",
])


# --------------------------------------------------------------------------
# environment
# --------------------------------------------------------------------------


def load_env(repo_root: Optional[Path] = None) -> None:
    """Read ``.env`` into the process environment without overriding it.

    A real environment variable always wins, so CI can inject a token without
    a file and a developer can override the file for one command.
    """
    if repo_root is None:
        repo_root = Path(__file__).resolve().parents[2]
    env_path = Path(repo_root) / ".env"
    if not env_path.is_file():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and value and key not in os.environ:
            os.environ[key] = value


def read_token() -> str:
    """The read-only PAT. Raises with actionable guidance when absent."""
    load_env()
    token = (os.environ.get(TOKEN_ENV_VAR) or "").strip()
    if not token:
        raise RuntimeError(
            "{0} is not set. Put a READ-ONLY Asana personal access token in .env "
            "as {0}=..., or export it. Asana PATs are not scoped, so mint it from "
            "a bot user whose board membership is Viewer - not from an admin "
            "account.".format(TOKEN_ENV_VAR)
        )
    return token


def _ssl_context() -> "ssl.SSLContext":
    """A verifying TLS context that works on a bare macOS venv.

    Framework Python on macOS often ships without a usable CA bundle, so the
    stdlib default raises CERTIFICATE_VERIFY_FAILED. ``certifi`` is used when
    present. Verification is never disabled - a compliance tool that silently
    stops checking certificates would be worse than one that fails loudly.
    """
    try:
        import certifi

        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


# --------------------------------------------------------------------------
# client
# --------------------------------------------------------------------------


class AsanaClient:
    """Minimal read-only Asana client over ``urllib``.

    Handles pagination, paces itself under the rate limit, and honours
    ``Retry-After`` on 429. Every response is returned as parsed JSON.
    """

    def __init__(self, token: str, api_base: str = API_BASE, verbose: bool = True):
        self._token = token
        self._api_base = api_base.rstrip("/")
        self._verbose = verbose
        self._last_request = 0.0
        self._ssl_context = _ssl_context()
        self.request_count = 0

    # -- transport --------------------------------------------------------

    def get(self, path: str, **params) -> dict:
        """Issue one GET. The only request method in this module."""
        url = "{}/{}".format(self._api_base, path.lstrip("/"))
        if params:
            clean = {k: v for k, v in params.items() if v not in (None, "")}
            if clean:
                url = "{}?{}".format(url, urllib.parse.urlencode(clean))
        return self._request(url)

    def _request(self, url: str) -> dict:
        request = urllib.request.Request(url, method="GET")
        assert request.get_method() == "GET", "Compliance Engine never writes to Asana"
        request.add_header("Authorization", "Bearer " + self._token)
        request.add_header("Accept", "application/json")

        for attempt in range(1, MAX_RETRIES + 1):
            self._throttle()
            try:
                with urllib.request.urlopen(
                    request, timeout=60, context=self._ssl_context
                ) as response:
                    self.request_count += 1
                    return json.loads(response.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                wait = self._retry_after(exc, attempt)
                if wait is None:
                    raise RuntimeError(self._http_message(exc, url)) from exc
                self._log("  {} - retrying in {:.0f}s ({}/{})".format(
                    exc.code, wait, attempt, MAX_RETRIES))
                time.sleep(wait)
            except urllib.error.URLError as exc:
                if isinstance(getattr(exc, "reason", None), ssl.SSLCertVerificationError):
                    raise RuntimeError(
                        "TLS certificate verification failed for {}. This Python has "
                        "no usable CA bundle; install certifi into the same "
                        "interpreter (pip install certifi). Verification is not "
                        "disabled by design.".format(url)
                    ) from exc
                if attempt == MAX_RETRIES:
                    raise RuntimeError("network error for {}: {}".format(url, exc)) from exc
                time.sleep(2 ** attempt)
        raise RuntimeError("gave up after {} attempts: {}".format(MAX_RETRIES, url))

    def _throttle(self) -> None:
        gap = time.monotonic() - self._last_request
        if gap < MIN_REQUEST_INTERVAL:
            time.sleep(MIN_REQUEST_INTERVAL - gap)
        self._last_request = time.monotonic()

    @staticmethod
    def _retry_after(exc: urllib.error.HTTPError, attempt: int) -> Optional[float]:
        """Seconds to wait, or ``None`` when the error is not retryable."""
        if exc.code == 429:
            header = exc.headers.get("Retry-After") if exc.headers else None
            try:
                return float(header) if header else min(60.0, 2 ** attempt)
            except (TypeError, ValueError):
                return min(60.0, 2 ** attempt)
        if exc.code >= 500 and attempt < MAX_RETRIES:
            return float(2 ** attempt)
        return None

    @staticmethod
    def _http_message(exc: urllib.error.HTTPError, url: str) -> str:
        detail = ""
        try:
            body = json.loads(exc.read().decode("utf-8"))
            errors = body.get("errors") or []
            detail = "; ".join(e.get("message", "") for e in errors)
        except Exception:  # noqa: BLE001 - the body is best-effort context only
            pass
        if exc.code == 401:
            detail = detail or "token rejected - check {}".format(TOKEN_ENV_VAR)
        return "HTTP {} for {}{}".format(exc.code, url, ": " + detail if detail else "")

    def _log(self, message: str) -> None:
        if self._verbose:
            print(message, file=sys.stderr, flush=True)

    # -- pagination -------------------------------------------------------

    def paginate(self, path: str, **params) -> List[dict]:
        """Follow ``next_page`` to the end and return every record."""
        out: List[dict] = []
        params.setdefault("limit", 100)
        offset = None
        while True:
            page = self.get(path, offset=offset, **params)
            out.extend(page.get("data") or [])
            next_page = page.get("next_page") or {}
            offset = next_page.get("offset")
            if not offset:
                return out


# --------------------------------------------------------------------------
# discovery
# --------------------------------------------------------------------------


def discover_projects(
    client: AsanaClient,
    portfolio_gid: Optional[str] = None,
    team_gid: Optional[str] = None,
    project_gids: Optional[Iterable[str]] = None,
    pattern: str = DEFAULT_PROJECT_PATTERN,
) -> tuple:
    """Find the requirement boards. Returns ``(projects, how)``.

    Three anchors, most explicit first. A portfolio is preferred if one ever
    exists; today none does, so the team plus a name pattern is the default.
    """
    if project_gids:
        gids = [g for g in project_gids if g]
        projects = [client.get("projects/{}".format(g), opt_fields=PROJECT_FIELDS)["data"]
                    for g in gids]
        return projects, {"mode": "explicit", "project_gids": gids}

    if portfolio_gid:
        items = client.paginate(
            "portfolios/{}/items".format(portfolio_gid), opt_fields="name,resource_type"
        )
        gids = [i["gid"] for i in items if i.get("resource_type") == "project"]
        projects = [client.get("projects/{}".format(g), opt_fields=PROJECT_FIELDS)["data"]
                    for g in gids]
        return projects, {"mode": "portfolio", "portfolio_gid": portfolio_gid}

    team = team_gid or DEFAULT_TEAM_GID
    found = client.paginate("projects", team=team, archived="false",
                            opt_fields=PROJECT_FIELDS)
    matcher = re.compile(pattern, re.I)
    projects = sorted(
        (p for p in found if matcher.search(p.get("name") or "")),
        key=_requirement_sort_key,
    )
    return projects, {"mode": "team", "team_gid": team, "pattern": pattern}


def _requirement_sort_key(project: dict):
    """Order boards by requirement number, so 2 precedes 10."""
    match = re.search(r"Requirement\s+(\d+)", project.get("name") or "", re.I)
    return (int(match.group(1)) if match else 999, project.get("name") or "")


# --------------------------------------------------------------------------
# walking
# --------------------------------------------------------------------------


def _fetch_task_detail(client: AsanaClient, task: dict, depth: int, stories: bool) -> dict:
    """Attach stories, attachments and subtasks to one task, in place."""
    gid = task["gid"]
    if stories:
        task["stories"] = [
            s for s in client.paginate("tasks/{}/stories".format(gid),
                                       opt_fields=STORY_FIELDS)
            # Only human comments carry evidence provenance. System stories
            # ("marked complete", "added to project") are noise by the thousand.
            if s.get("resource_subtype") == "comment_added"
        ]
    else:
        task["stories"] = []

    task["attachments"] = client.paginate(
        "tasks/{}/attachments".format(gid), opt_fields=ATTACHMENT_FIELDS
    )

    task["subtasks"] = []
    if task.get("num_subtasks") and depth < MAX_SUBTASK_DEPTH:
        subtasks = client.paginate("tasks/{}/subtasks".format(gid), opt_fields=TASK_FIELDS)
        for subtask in subtasks:
            task["subtasks"].append(_fetch_task_detail(client, subtask, depth + 1, stories))
    return task


def walk_project(client: AsanaClient, project: dict, stories: bool = True) -> dict:
    """Pull one board: sections, tasks, subtasks, custom fields, comments."""
    gid = project["gid"]
    project = dict(project)
    project["sections"] = client.paginate("projects/{}/sections".format(gid),
                                          opt_fields="name")
    tasks = client.paginate("tasks", project=gid, opt_fields=TASK_FIELDS)
    project["tasks"] = [_fetch_task_detail(client, t, 0, stories) for t in tasks]
    return project


def _count(tasks: List[dict], key: str) -> int:
    total = 0
    for task in tasks:
        total += len(task.get(key) or [])
        total += _count(task.get("subtasks") or [], key)
    return total


def _count_tasks(tasks: List[dict]) -> int:
    return len(tasks) + sum(_count_tasks(t.get("subtasks") or []) for t in tasks)


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------


def pull(
    portfolio_gid: Optional[str] = None,
    out_dir: str = DUMP_DIR,
    team_gid: Optional[str] = None,
    project_gids: Optional[Iterable[str]] = None,
    pattern: str = DEFAULT_PROJECT_PATTERN,
    stories: bool = True,
    verbose: bool = True,
) -> str:
    """Pull the QSA boards to a raw JSON dump. Returns the dump path."""
    token = read_token()
    load_env()
    portfolio_gid = portfolio_gid or (os.environ.get(PORTFOLIO_ENV_VAR) or "").strip() or None

    client = AsanaClient(token, verbose=verbose)
    me = client.get("users/me", opt_fields="name,workspaces")["data"]

    projects, how = discover_projects(client, portfolio_gid, team_gid, project_gids, pattern)
    if not projects:
        raise RuntimeError(
            "no boards matched (discovery: {}). Pass --project GID to pin them "
            "explicitly.".format(how)
        )

    if verbose:
        print("pulling {} board(s) as {}".format(len(projects), me.get("name")),
              file=sys.stderr)
        print("discovery: {}".format(how), file=sys.stderr)

    pulled: List[dict] = []
    for i, project in enumerate(projects, 1):
        if verbose:
            print("  [{}/{}] {}".format(i, len(projects), project.get("name")),
                  file=sys.stderr, flush=True)
        pulled.append(walk_project(client, project, stories))

    all_tasks = [t for p in pulled for t in p["tasks"]]
    dump = {
        "pulled_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "api_base": API_BASE,
        "pulled_by": {"gid": me.get("gid"), "name": me.get("name")},
        "discovery": how,
        "stories_included": stories,
        "stats": {
            "projects": len(pulled),
            "tasks_top_level": len(all_tasks),
            "tasks_including_subtasks": _count_tasks(all_tasks),
            "comments": _count(all_tasks, "stories"),
            "attachments": _count(all_tasks, "attachments"),
            "requests": client.request_count,
        },
        "projects": pulled,
    }

    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    path = target / "asana-{}.json".format(dump["pulled_at"].replace(":", "").replace("-", ""))
    path.write_text(json.dumps(dump, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if verbose:
        print("", file=sys.stderr)
        for key, value in dump["stats"].items():
            print("  {:<26} {}".format(key, value), file=sys.stderr)
        print("", file=sys.stderr)
        print("wrote {}".format(path), file=sys.stderr)
    return str(path)

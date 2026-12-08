"""The internal list: what is connected, how, how often, and when it last ran.

Two sources of truth were drifting apart. The scheduled runs in GitHub Actions
knew the real state of every connector and left no record the site could read;
the site was built from whatever had last run on one laptop. ``compose`` joins
the collector definitions with the recorded run state into one document that
the workflows write and commit, so the front end describes the programme
rather than a workstation.

"Mode" is the honest word for how evidence arrives. ``api`` collectors are
automated end to end. ``export`` collectors ingest a file a person produced -
Source Defense's quarterly zip, a firewall ruleset dropped in a folder - and
saying "manual drop" rather than "connected" is the difference between a list
you can trust and one you have to remember caveats for.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Optional

from .collectors.base import now_iso

STATUS_FILE = "status.json"

MODE = {
    "api": "automated",
    "log-query": "automated",
    "export": "manual drop",
    "attestation": "attestation",
}


def _newer(candidate: Optional[str], incumbent: Optional[str]) -> bool:
    """ISO-8601 Z timestamps compare as strings. Missing never beats present."""
    if not candidate:
        return False
    return not incumbent or candidate > incumbent


def compose(definitions: Dict[str, dict], systems: Dict[str, dict],
            run_state: dict, now: Optional[str] = None,
            previous: Optional[dict] = None) -> dict:
    """Join definitions with what actually happened, on top of what was known.

    No single run knows everything. The weekly check learns the store's state
    and the verify verdict; a collection run learns each connector's last run.
    Composing from one run's local state alone let the check overwrite every
    connector as "never run", because its runner had never collected. So the
    committed record is the starting point and each block is replaced only by
    something newer - a stale local file cannot unset what a later run wrote.
    """
    previous = previous or {}
    runs = dict((run_state or {}).get("collectors") or {})
    store = (run_state or {}).get("sharepoint") or {}
    verify = (run_state or {}).get("verify") or {}

    # Collectors: keep the committed last run unless this state is newer.
    for prior in previous.get("collectors") or []:
        current = runs.get(prior["id"]) or {}
        if not _newer(current.get("ran_at"), prior.get("last_run")):
            runs[prior["id"]] = {"status": prior.get("last_status"),
                                 "ran_at": prior.get("last_run"),
                                 "detail": prior.get("last_detail", "")}
    prior_store = previous.get("store") or {}
    if not _newer(store.get("checked_at"), prior_store.get("checked_at")):
        store = {"status": prior_store.get("status"), "site": prior_store.get("site"),
                 "checked_at": prior_store.get("checked_at"),
                 "auth_mode": prior_store.get("auth_mode")}
    if not _newer(verify.get("checked_at"), prior_store.get("verified_at")):
        verify = {"checked_at": prior_store.get("verified_at"),
                  "checked": prior_store.get("artifacts_checked"),
                  "counts": prior_store.get("verdicts")}

    collectors = []
    for collector_id in sorted(definitions):
        d = definitions[collector_id]
        last = runs.get(collector_id) or {}
        collectors.append({
            "id": collector_id,
            "system": d.get("system"),
            "system_name": (systems.get(d.get("system")) or {}).get("name", d.get("system")),
            "mode": MODE.get(d.get("kind"), d.get("kind")),
            "cadence": d.get("cadence"),
            "controls": sorted(c["control"] for c in (d.get("satisfies") or [])),
            "last_status": last.get("status"),
            "last_run": last.get("ran_at"),
            "last_detail": last.get("detail", ""),
            # Active: reached its system and produced an artifact. A `fail`
            # is a finding, not a broken connector, so it counts.
            "active": last.get("status") in ("pass", "fail"),
        })

    by_system: Dict[str, dict] = {}
    for c in collectors:
        s = by_system.setdefault(c["system"], {
            "system": c["system"], "name": c["system_name"], "collectors": 0,
            "modes": set(), "controls": set(), "active": False, "last_run": None})
        s["collectors"] += 1
        s["modes"].add(c["mode"])
        s["controls"].update(c["controls"])
        s["active"] = s["active"] or c["active"]
        if c["last_run"] and (s["last_run"] is None or c["last_run"] > s["last_run"]):
            s["last_run"] = c["last_run"]

    return {
        "written_at": now or now_iso(),
        "store": {
            "kind": "sharepoint",
            "status": store.get("status"),
            "site": store.get("site"),
            "checked_at": store.get("checked_at"),
            "auth_mode": store.get("auth_mode"),
            "verified_at": verify.get("checked_at"),
            "artifacts_checked": verify.get("checked"),
            "verdicts": verify.get("counts"),
        },
        "systems": [
            {**s, "modes": sorted(s["modes"]), "controls": len(s["controls"])}
            for s in sorted(by_system.values(), key=lambda s: (not s["active"], s["name"]))
        ],
        "collectors": collectors,
    }


def write(status: dict, repo_root: Path) -> Path:
    path = Path(repo_root) / STATUS_FILE
    path.write_text(json.dumps(status, indent=2) + "\n", encoding="utf-8")
    return path


def load(repo_root: Path) -> Optional[dict]:
    path = Path(repo_root) / STATUS_FILE
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return None


def render(status: dict) -> str:
    """The list, for a terminal."""
    lines = []
    st = status["store"]
    verdicts = st.get("verdicts") or {}
    lines.append("evidence store   {:<10} {}".format(
        st.get("status") or "unknown", st.get("site") or ""))
    if st.get("verified_at"):
        lines.append("  last verified  {}  {} artifact(s): {}".format(
            st["verified_at"], st.get("artifacts_checked"),
            ", ".join("{} {}".format(v, k) for k, v in sorted(verdicts.items())) or "-"))
    lines.append("")
    lines.append("{:<34}{:<14}{:<11}{:<10}{:<8}{}".format(
        "connector", "mode", "cadence", "last", "ctrls", "system"))
    for c in status["collectors"]:
        lines.append("{:<34}{:<14}{:<11}{:<10}{:<8}{}".format(
            c["id"], c["mode"], c["cadence"] or "-",
            (c["last_status"] or "never")[:9], len(c["controls"]), c["system_name"]))
    return "\n".join(lines)

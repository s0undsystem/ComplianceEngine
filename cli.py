#!/usr/bin/env python3
"""Compliance Engine command line.

    python cli.py validate
    python cli.py query PCI-1.2.4
    python cli.py heatmap [out.html]
    python cli.py app [--serve] [--port 8787]
    python cli.py pull-asana [--team GID] [--project GID ...]
    python cli.py import-qsa <qsa-workbook.csv> [--confirm]
    python cli.py infer-sources <asana-dump.json> [--confirm]
    python cli.py connect | collectors | collect [--confirm]
    python cli.py capture <file> --control PCI-1.2.1.b [--confirm]
    python cli.py seal | verify [--offline] | due [--horizon N]

Only pyyaml is required. jsonschema is optional; without it the loader falls
back to a required-keys-and-shape check.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

def _reexec_in_venv() -> None:
    """Re-run this command under the project venv.

    `python3 cli.py ...` on the system interpreter has no pyyaml. Printing a
    nicer error still left the user to retype the command, so instead hand off
    to the venv interpreter and carry on. A sentinel in the environment makes a
    second failure fatal rather than looping.
    """
    import os

    here = Path(__file__).resolve().parent
    venv_python = here / ".venv" / "bin" / "python"
    if os.environ.get("CE_REEXEC"):
        return
    if not venv_python.exists():
        return
    # sys.prefix, not the binary path: a venv's python is usually a symlink to
    # the same interpreter file, so comparing resolved executables says "already
    # there" when it is not. sys.prefix is what actually differs.
    if Path(sys.prefix).resolve() == (here / ".venv").resolve():
        return
    os.environ["CE_REEXEC"] = "1"
    os.execv(str(venv_python), [str(venv_python), str(Path(__file__).resolve())]
             + sys.argv[1:])


try:
    from ce import loader, heatmap as heatmap_mod  # noqa: E402
    from ce.model import ControlGraph  # noqa: E402
except ImportError as exc:  # pragma: no cover - environment, not logic
    _reexec_in_venv()   # replaces this process when a venv is available
    print("cli.py: missing dependency - {}".format(exc), file=sys.stderr)
    print("", file=sys.stderr)
    if (Path(__file__).resolve().parent / ".venv").exists():
        print("  The project venv exists but is missing dependencies:",
              file=sys.stderr)
        print("      .venv/bin/pip install pyyaml jsonschema certifi",
              file=sys.stderr)
    else:
        print("  No .venv found. Create one:", file=sys.stderr)
        print("      python3 -m venv .venv", file=sys.stderr)
        print("      .venv/bin/pip install pyyaml jsonschema certifi",
              file=sys.stderr)
    raise SystemExit(1)


def asana_pull_pattern() -> str:
    """Default board name pattern, read without importing the puller eagerly."""
    from ce import asana_pull

    return asana_pull.DEFAULT_PROJECT_PATTERN


def cmd_validate(args: argparse.Namespace) -> int:
    nodes, edges, errors = loader.load_graph()
    backend = loader.validation_backend()
    if errors:
        print("FAIL  {} problem(s) in the graph tree:\n".format(len(errors)))
        for err in errors:
            print("  - {}".format(err))
        print("\n({} validation backend)".format(backend))
        return 1
    print(
        "OK    {} node(s), {} edge(s), 0 problems  ({} validation backend)".format(
            len(nodes), len(edges), backend
        )
    )
    return 0


def cmd_query(args: argparse.Namespace) -> int:
    graph, errors = ControlGraph.load()
    node = graph.node(args.id)
    if node is None:
        print("unknown control id: {}".format(args.id), file=sys.stderr)
        known = sorted(graph.nodes)[:10]
        if known:
            print("known ids include: {}".format(", ".join(known)), file=sys.stderr)
        return 1

    print("{}  [{}]".format(node["id"], node.get("kind", "?")))
    print("  framework  {}  ref {}".format(node.get("framework", "?"), node.get("ref", "?")))
    print("  title      {}".format(node.get("title", "")))
    if node.get("parent"):
        print("  parent     {}".format(node["parent"]))
    if node.get("owner"):
        print("  owner      {}".format(node["owner"]))
    if node.get("source_url"):
        print("  source     {}".format(node["source_url"]))

    children = graph.children(args.id)
    if children:
        print("  children   {}".format(", ".join(children)))

    print("  status     {}".format(graph.status_of(args.id)))
    pointers = node.get("evidence") or []
    if pointers:
        print("  evidence   {} pointer(s)".format(len(pointers)))
        for p in pointers:
            line = "    - {:<14} {:<14} {}".format(
                p.get("status", "?"), p.get("collector", "?"), p.get("collected_at", "?")
            )
            print(line)
            if p.get("uri"):
                print("      uri: {}".format(p["uri"]))
    else:
        print("  evidence   none")

    coverage = graph.covered_by(args.id)
    if coverage:
        print("\n  contributes to {} control(s) in other frameworks:".format(len(coverage)))
        for c in coverage:
            print(
                "    -> {:<22} {:<10} {:<20} via {}".format(
                    c.id, c.framework, c.relation, " -> ".join(c.path)
                )
            )
    else:
        print("\n  contributes to no controls in other frameworks")

    if errors:
        print(
            "\n  warning: {} validation problem(s) in the tree "
            "(run `validate`)".format(len(errors)),
            file=sys.stderr,
        )
    return 0


def cmd_heatmap(args: argparse.Namespace) -> int:
    graph, errors = ControlGraph.load()
    if errors:
        print(
            "warning: {} validation problem(s); rendering anyway "
            "(run `validate`)".format(len(errors)),
            file=sys.stderr,
        )
    systems, _system_errors = loader.load_systems()
    path = heatmap_mod.write(graph, args.out, systems=systems)
    print("wrote {}  ({} node(s), {} system(s))".format(
        path, len(graph.nodes), len(systems)))
    return 0


def cmd_app(args: argparse.Namespace) -> int:
    """Build the operator UI, and optionally serve it on localhost."""
    from ce import webapp

    graph, errors = ControlGraph.load()
    if errors:
        print("warning: {} validation problem(s); building anyway".format(len(errors)),
              file=sys.stderr)
    systems, _ = loader.load_systems()
    collectors, _ = loader.load_collectors()
    path = webapp.write(graph, args.out or webapp.DEFAULT_OUTPUT,
                        systems=systems, collectors=collectors)
    wired = len({d.get("system") for d in collectors.values() if d.get("system")})
    print("built {}  ({} controls, {} systems, {} connected)".format(
        path, len(graph.nodes), len(systems), wired))
    if args.serve:
        webapp.serve(path, port=args.port, open_browser=not args.no_open)
    else:
        print("open it directly, or re-run with --serve")
    return 0


def cmd_pull_asana(args: argparse.Namespace) -> int:
    from ce import asana_pull

    try:
        asana_pull.pull(
            portfolio_gid=args.portfolio,
            team_gid=args.team,
            project_gids=args.project or None,
            pattern=args.pattern,
            stories=not args.skip_stories,
        )
    except RuntimeError as exc:
        print("pull-asana: {}".format(exc), file=sys.stderr)
        return 1
    return 0


def cmd_infer_sources(args: argparse.Namespace) -> int:
    from ce import source_infer

    try:
        source_infer.infer_sources(args.dump, confirm=args.confirm)
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print("infer-sources: {}".format(exc), file=sys.stderr)
        return 1
    return 0


def cmd_lanes(args: argparse.Namespace) -> int:
    """Seed shared-responsibility lanes from the 2025 board and stamp systems
    on older pointers."""
    from pathlib import Path as _Path

    from ce import evidence, lanes, source_infer

    nodes, _edges, errors = loader.load_graph()
    if errors:
        print("lanes: fix {} validation problem(s) first".format(len(errors)), file=sys.stderr)
        return 1
    systems, _ = loader.load_systems()
    collectors, _ = loader.load_collectors()
    dump = source_infer.load_dump(_Path(args.dump))
    proposals = lanes.seed(dump, nodes, systems)
    for node_id in sorted(proposals, key=lambda n: [(0, int(x), "") if x.isdigit() else (1, 0, x) for x in n[4:].split(".")]):
        print(node_id)
        for lane in proposals[node_id]:
            print("    {:28} {}".format(lane["lane"], ", ".join(lane["systems"]) or "(no system mapped yet)"))
    print("\n{} shared control(s) proposed".format(len(proposals)))
    if not args.confirm:
        print("Nothing written. Re-run with --confirm.")
        return 0
    added = lanes.apply(proposals, nodes)
    filled = lanes.fill_lane_systems(nodes, systems)
    stamped = lanes.backfill_pointer_systems(nodes, collectors)
    paths = evidence.save_nodes(nodes, loader.REPO_ROOT)
    print("wrote obligations on {} control(s), filled systems on {} lane(s), stamped system on {} pointer(s), {} file(s)".format(
        added, filled, stamped, len(paths)))
    return 0


def cmd_asana_sync(args: argparse.Namespace) -> int:
    """Comment on the QSA board tasks whose controls hold stored evidence."""
    from pathlib import Path as _Path

    from ce import asana_sync, source_infer
    from ce.model import ControlGraph

    graph, errors = ControlGraph.load()
    if errors:
        print("asana-sync: fix {} validation problem(s) first".format(len(errors)), file=sys.stderr)
        return 1
    dump_path = _Path(args.dump) if args.dump else asana_sync.latest_dump(loader.REPO_ROOT / ".asana-dump")
    dump = source_infer.load_dump(dump_path)
    year = str(__import__("datetime").date.today().year)
    stale = [p.get("name") for p in dump.get("projects") or [] if year not in (p.get("name") or "")]
    if stale:
        print("asana-sync: {} looks like another year's boards ({}); re-run pull-asana with the current portfolio first".format(
            dump_path.name, stale[0]), file=sys.stderr)
        return 1
    if getattr(args, "refresh_links", False):
        try:
            writer = asana_sync.AsanaWriter()
        except RuntimeError as exc:
            print("asana-sync: {}".format(exc), file=sys.stderr)
            return 1
        r = asana_sync.refresh_links(graph.nodes, dump, writer, confirm=args.confirm)
        print("{} evidence comment(s) checked, {} {}".format(
            r["checked"], r["updated"], "updated" if args.confirm else "with a stale link (re-run with --confirm)"))
        return 0
    entries = asana_sync.plan(graph, graph.nodes, dump)
    na = asana_sync.na_entries(graph, graph.nodes, dump)
    entries += na
    tasks = {e["task_gid"] for e in entries}
    print("{} comment(s) across {} task(s) from {} ({} not-applicable)".format(len(entries), len(tasks), dump_path.name, len(na)))
    closes = asana_sync.completions(graph, graph.nodes, dump) if args.complete else []
    if args.complete:
        print("{} to mark complete: {} task(s), {} subtask(s)".format(
            len(closes), sum(1 for c in closes if c["kind"] == "task"), sum(1 for c in closes if c["kind"] == "subtask")))
        for c in closes[: args.show]:
            print("  {:8} {:14} {:28} {}".format(c["kind"], c["control"], c["reason"][:28], c["task"][:60]))
    for e in entries[: args.show]:
        print("  {:14} {:9} {:28} {}".format(e["control"], e["status"], e["collector"][:28], e["task"][:70]))
    if len(entries) > args.show:
        print("  ... {} more".format(len(entries) - args.show))
    if not args.confirm:
        print("\nNothing posted. Re-run with --confirm after `cli.py asana-login`.")
        return 0
    try:
        writer = asana_sync.AsanaWriter()
    except RuntimeError as exc:
        print("asana-sync: {}".format(exc), file=sys.stderr)
        return 1
    result = asana_sync.apply(entries, writer)
    print("\nposted {} comment(s), skipped {} already present".format(result["posted"], result["skipped"]))
    if closes:
        print("marked {} complete".format(asana_sync.apply_completions(closes, writer)))
    return 0


def cmd_asana_login(args: argparse.Namespace) -> int:
    """Sign in once through the Asana app so asana-sync can post as you."""
    from ce import asana_sync

    try:
        record = asana_sync.oauth_login()
    except (RuntimeError, KeyError) as exc:
        print("asana-login: {}".format(exc), file=sys.stderr)
        return 1
    print("signed in as {}; refresh token stored in {}".format(record.get("user") or "(unknown)", asana_sync.OAUTH_FILE))
    return 0


def cmd_store_ls(args: argparse.Namespace) -> int:
    """List files under any folder of the evidence library (read-only)."""
    import json as _json

    from ce import sharepoint

    try:
        if args.library:
            os.environ[sharepoint.LIBRARY_ENV] = args.library
        store = sharepoint.SharePointStore.from_env()
        if args.drives:
            print(_json.dumps(store.list_drives(), indent=1))
            return 0
        files = store.walk_library_path(args.path, depth=args.depth)
    except (RuntimeError, Exception) as exc:  # noqa: BLE001
        print("store-ls: {}".format(exc), file=sys.stderr)
        return 1
    print(_json.dumps(files, indent=1))
    return 0


def cmd_task_list(args: argparse.Namespace) -> int:
    """Export every evidence item with its source, status and artifact as CSV (the QSA's review list)."""
    from datetime import datetime, timezone

    from ce import export, loader
    from ce.model import ControlGraph

    graph, errors = ControlGraph.load()
    if errors:
        print("task-list: graph has {} problem(s); run validate".format(len(errors)), file=sys.stderr)
        return 1
    collectors, _ = loader.load_collectors()
    rows = export.rows(graph, collectors)
    text = export.to_csv(rows)
    out = Path(args.out) if args.out else None
    if out:
        out.write_text(text, encoding="utf-8")
        print("task-list: {} item(s) -> {}".format(len(rows), out))
    else:
        sys.stdout.write(text)
    if args.store:
        from ce import sharepoint
        try:
            store = sharepoint.SharePointStore.from_env()
            name = "task-list.{}.csv".format(datetime.now(timezone.utc).strftime("%Y-%m-%d"))
            item = store.upload_path(out or Path(name), "{}/{}".format(sharepoint.EXPORTS, name), text.encode("utf-8"))
            print("task-list: stored as {}".format(item.get("webUrl") or name))
        except Exception as exc:  # noqa: BLE001
            print("task-list: store failed: {}".format(exc), file=sys.stderr)
            return 1
    return 0


def cmd_store_canonical(args: argparse.Namespace) -> int:
    """Move canonical artifacts out of the requirement folders into _Canonical and repoint the graph."""
    from ce import evidence, organize, sharepoint
    from ce.model import ControlGraph

    graph, errors = ControlGraph.load()
    if errors:
        print("store-canonical: graph has {} problem(s); run validate".format(len(errors)), file=sys.stderr)
        return 1
    try:
        store = sharepoint.SharePointStore.from_env()
        report = organize.move_canonicals(store, graph.nodes, confirm=args.confirm)
    except Exception as exc:  # noqa: BLE001
        print("store-canonical: {}".format(exc), file=sys.stderr)
        return 1
    verb = "moved" if args.confirm else "would move"
    print("{} file(s) {} into {}; {} pointer URI(s) {}; {} root requirement folder(s) {}".format(
        len(report["moved"]), verb, sharepoint.CANONICAL, report["repointed"], "repointed" if args.confirm else "to repoint",
        len(report["removed_folders"]), "removed" if args.confirm else "to remove"))
    for folder, name in report["moved"][: args.show]:
        print("  {}/{}".format(folder, name))
    if args.confirm and report["repointed"]:
        paths = evidence.save_nodes(graph.nodes, loader.REPO_ROOT)
        print("wrote {} node file(s)".format(len(paths)))
    if not args.confirm and report["moved"]:
        print("Nothing changed. Re-run with --confirm.")
    return 0


def cmd_store_organize(args: argparse.Namespace) -> int:
    """Reconcile the per-sub-requirement browse folders with the graph's current pointers."""
    from ce import organize, sharepoint
    from ce.model import ControlGraph

    graph, errors = ControlGraph.load()
    if errors:
        print("store-organize: graph has {} problem(s); run validate".format(len(errors)), file=sys.stderr)
        return 1
    try:
        store = sharepoint.SharePointStore.from_env()
        report = organize.reconcile(store, graph.nodes, confirm=args.confirm)
    except Exception as exc:  # noqa: BLE001
        print("store-organize: {}".format(exc), file=sys.stderr)
        return 1
    verb = "copied" if args.confirm else "would copy"
    print("{} folder(s): {} already in place, {} {}, {} {}".format(
        report["folders"], report["kept"], len(report["copied"]), verb, len(report["removed"]),
        "removed" if args.confirm else "would remove"))
    for folder, name in report["copied"][: args.show]:
        print("  + {}/{}".format(folder, name))
    for folder, name in report["removed"][: args.show]:
        print("  - {}/{}".format(folder, name))
    if not args.confirm and (report["copied"] or report["removed"]):
        print("Nothing changed. Re-run with --confirm.")
    return 0


def cmd_store_fetch(args: argparse.Namespace) -> int:
    """Download every file directly under a library folder (read-only)."""
    from pathlib import Path as _Path

    from ce import sharepoint

    try:
        store = sharepoint.SharePointStore.from_env()
        out = _Path(args.out); out.mkdir(parents=True, exist_ok=True)
        n = 0
        for folder in args.path:
            target = out / _Path(folder).name
            target.mkdir(parents=True, exist_ok=True)
            for child in store.list_library_path(folder):
                if "file" in child:
                    (target / child["name"]).write_bytes(store.download(child["id"]))
                    n += 1
        print("fetched {} file(s) into {}".format(n, out))
    except Exception as exc:  # noqa: BLE001
        print("store-fetch: {}".format(exc), file=sys.stderr)
        return 1
    return 0


def cmd_store_reset(args: argparse.Namespace) -> int:
    """Start the evidence store over: delete the engine's folders, clear every pointer."""
    from ce import evidence, reset, sharepoint
    from ce.model import ControlGraph

    graph, errors = ControlGraph.load()
    if errors:
        print("store-reset: graph has {} problem(s); run validate".format(len(errors)), file=sys.stderr)
        return 1
    try:
        store = sharepoint.SharePointStore.from_env()
        report = reset.apply(store, graph.nodes, confirm=args.confirm)
    except Exception as exc:  # noqa: BLE001
        print("store-reset: {}".format(exc), file=sys.stderr)
        return 1
    verb = "deleted" if args.confirm else "would delete"
    for name, entry in sorted(report["folders"].items()):
        print("  {:<16} {:>4} file(s) {:>8.1f} MiB  {}".format(name, entry["files"], entry["bytes"] / 1048576, verb))
    for name in report["strays"]:
        print("  {:<16} not the engine's - left alone".format(name))
    print("{} file(s), {:.1f} MiB {}; {} pointer(s) on {} control(s) {}".format(
        report["files"], report["bytes"] / 1048576, verb,
        report["cleared"]["pointers"], report["cleared"]["controls"], "cleared" if args.confirm else "to clear"))
    if args.confirm:
        paths = evidence.save_nodes(graph.nodes, loader.REPO_ROOT)
        print("wrote {} node file(s). Now run:  python cli.py seal".format(len(paths)))
    else:
        print("Nothing changed. Re-run with --confirm.")
    return 0


def cmd_asana_reopen(args: argparse.Namespace) -> int:
    """Reopen the board tasks the engine will deliver, with one comment saying so."""
    from pathlib import Path as _Path

    from ce import asana_sync, source_infer
    from ce.model import ControlGraph

    graph, errors = ControlGraph.load()
    if errors:
        print("asana-reopen: fix {} validation problem(s) first".format(len(errors)), file=sys.stderr)
        return 1
    definitions, cerrors = loader.load_collectors()
    if cerrors:
        print("asana-reopen: fix {} collector problem(s) first".format(len(cerrors)), file=sys.stderr)
        return 1
    dump_path = _Path(args.dump) if args.dump else asana_sync.latest_dump(loader.REPO_ROOT / ".asana-dump")
    dump = source_infer.load_dump(dump_path)
    entries = asana_sync.reopen_entries(graph, graph.nodes, dump, definitions)
    tasks = [e for e in entries if e["kind"] == "task"]
    subs = [e for e in entries if e["kind"] == "subtask"]
    print("{} task(s) on {} control(s) from {}: {} to reopen, {} already open; {} completed subtask(s) to reopen".format(
        len(tasks), len({e["control"] for e in tasks}), dump_path.name,
        sum(1 for e in tasks if e["completed"]), sum(1 for e in tasks if not e["completed"]), len(subs)))
    for e in entries[: args.show]:
        print("  {:8} {:14} {:9} {}".format(e["kind"], e["control"], "complete" if e["completed"] else "open", e["task"][:70]))
    if len(entries) > args.show:
        print("  ... {} more".format(len(entries) - args.show))
    if not args.confirm:
        print("\nNothing changed. Re-run with --confirm.")
        return 0
    try:
        writer = asana_sync.AsanaWriter()
    except RuntimeError as exc:
        print("asana-reopen: {}".format(exc), file=sys.stderr)
        return 1
    result = asana_sync.apply_reopen(entries, writer)
    print("\nreopened {}, commented {}, skipped {} already marked".format(
        result["reopened"], result["commented"], result["skipped"]))
    return 0


def cmd_azure_diag(args: argparse.Namespace) -> int:
    """What the Microsoft evidence app can read: Graph roles and Azure role assignments."""
    import json as _json

    from ce import msauth

    try:
        identity = msauth.MicrosoftIdentity()
        report = msauth.diagnostics(identity)
    except (RuntimeError, KeyError) as exc:
        print("azure-diag: {}".format(exc), file=sys.stderr)
        return 1
    print(_json.dumps(report, indent=2))
    return 0


def cmd_connect(args: argparse.Namespace) -> int:
    """Test a store's credentials and record the result for the UI."""
    import json as _json
    from datetime import datetime, timezone

    from ce import sharepoint

    state_path = loader.REPO_ROOT / ".connections.json"
    state = {}
    if state_path.is_file():
        state = _json.loads(state_path.read_text(encoding="utf-8"))

    checked = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    mode = sharepoint.detect_auth_mode()
    print("auth mode   {}".format(mode))
    if mode == "github-oidc" and not os.environ.get(sharepoint.GH_TOKEN_ENV):
        print("  note: github-oidc only works inside a GitHub Actions job",
              file=sys.stderr)
    try:
        store = sharepoint.SharePointStore.from_env()
        site = store.site_id()
        drive = store.drive_id()
        folders = [c["name"] for c in store.list_folder() if "folder" in c]
        state["sharepoint"] = {
            "status": "connected", "checked_at": checked, "auth_mode": mode,
            "site_id": site, "drive_id": drive,
            "root": store.root, "folders": sorted(folders),
        }
        print("sharepoint  connected")
        print("  site   {}".format(store.site))
        print("  drive  {}".format(store.library))
        print("  root   {}".format(store.root))
        print("  {} folder(s): {}".format(len(folders), ", ".join(sorted(folders)[:4]) + " ..."))
        # Canonical artifacts live under _Canonical/<requirement folder>; a
        # requirement folder appears there the first time something is filed
        # for it, so only the two fixed folders are required.
        missing = [f for f in (sharepoint.CANONICAL, sharepoint.BROWSE) if f not in folders]
        if missing:
            print("  WARNING missing folder(s): {}".format(", ".join(missing)))
    except sharepoint.ConfigError as exc:
        state["sharepoint"] = {"status": "not-configured", "checked_at": checked,
                               "auth_mode": mode, "error": str(exc)[:200]}
        print("sharepoint  not configured: {}".format(exc), file=sys.stderr)
        state_path.write_text(_json.dumps(state, indent=2) + "\n", encoding="utf-8")
        return 1
    except Exception as exc:  # noqa: BLE001 - any failure is a connection failure
        state["sharepoint"] = {"status": "failing", "checked_at": checked,
                               "auth_mode": mode, "error": str(exc)[:200]}
        print("sharepoint  FAILING: {}".format(exc), file=sys.stderr)
        if "403" in str(exc) or "accessDenied" in str(exc):
            print("", file=sys.stderr)
            print("  A 403 after successful auth almost always means the "
                  "per-site grant is missing.", file=sys.stderr)
            print("  Sites.Selected + admin consent does NOT grant access to "
                  "any site by itself.", file=sys.stderr)
            print("  An admin must also run:", file=sys.stderr)
            print("    Grant-PnPAzureADAppSitePermission -AppId <app-id> "
                  "-DisplayName 'Compliance Engine' -Permissions Write",
                  file=sys.stderr)
        state_path.write_text(_json.dumps(state, indent=2) + "\n", encoding="utf-8")
        return 1

    state_path.write_text(_json.dumps(state, indent=2) + "\n", encoding="utf-8")
    print("")
    print("wrote {}".format(state_path.name))
    return 0


def cmd_capture(args: argparse.Namespace) -> int:
    """Hash a file, store it once, point every named control at it."""
    from pathlib import Path as _Path

    from ce import evidence, sharepoint

    local = _Path(args.file)
    if not local.is_file():
        print("capture: no such file: {}".format(local), file=sys.stderr)
        return 1

    nodes, _edges, errors = loader.load_graph()
    if errors:
        print("capture: fix {} validation problem(s) first".format(len(errors)),
              file=sys.stderr)
        return 1

    digest, size = sharepoint.sha256_of(local)
    controls = args.control
    unknown = [c for c in controls if c not in nodes]
    if unknown:
        print("capture: unknown control(s): {}".format(", ".join(unknown)), file=sys.stderr)
        return 1

    print("artifact  {}".format(local.name))
    print("  sha256  {}".format(digest))
    print("  bytes   {}".format(size))
    print("  folder  {}".format(sharepoint.folder_for(controls[0])))
    for cid in controls:
        print("  -> {:<16} expires in {} day(s)".format(
            cid, evidence.freshness_days(nodes[cid])))

    if not args.confirm:
        print("")
        print("Nothing uploaded. Re-run with --confirm.")
        return 0

    try:
        store = sharepoint.SharePointStore.from_env()
        result = evidence.capture(
            store, local, controls, nodes,
            collector=args.collector, status=args.status, detail=args.detail or "",
            lane=getattr(args, "lane", None))
        store.set_fields(result["item_id"], evidence.field_payload(
            controls, nodes, result["sha256"], result["bytes"], args.collector))
    except (RuntimeError, ValueError) as exc:
        print("capture: {}".format(exc), file=sys.stderr)
        return 1

    evidence.save_nodes(nodes, loader.REPO_ROOT)
    print("")
    print("{} {}".format("reused existing" if result["reused"] else "uploaded", result["name"]))
    print("  {}".format(result["url"]))
    for cid, action in result["controls"].items():
        print("  pointer {} on {}".format(action, cid))
    print("")
    print("Now run:  python cli.py seal")
    return 0


def cmd_provision(args: argparse.Namespace) -> int:
    """Make sure the evidence library has the columns the model writes."""
    from ce import sharepoint

    try:
        store = sharepoint.SharePointStore.from_env()
        columns = store.ensure_columns()
    except RuntimeError as exc:
        print("provision: {}".format(exc), file=sys.stderr)
        return 1
    for name in columns["present"]:
        print("  present  {}".format(name))
    for name in columns["created"]:
        print("  created  {}".format(name))
    print("{} column(s) ready on '{}'".format(
        len(columns["present"]) + len(columns["created"]), store.library))
    return 0


def cmd_seal(args: argparse.Namespace) -> int:
    """Write the evidence manifest - the thing a signed commit notarises."""
    from ce import evidence

    nodes, _edges, errors = loader.load_graph()
    if errors:
        print("seal: fix {} validation problem(s) first".format(len(errors)), file=sys.stderr)
        return 1
    manifest = evidence.build_manifest(nodes, loader.REPO_ROOT)
    path = evidence.write_manifest(manifest, loader.REPO_ROOT)

    print("sealed {} artifact(s), {:.1f} MiB".format(
        manifest["artifact_count"], manifest["total_bytes"] / 1048576))
    print("  manifest sha256  {}".format(manifest["manifest_sha256"]))
    print("  graph commit     {}".format(manifest["graph_commit"] or "<not a git repo>"))
    print("  wrote            {}".format(path.name))
    print("")
    print("Commit it signed so the digests are attributable:")
    print("  git add {} graph/".format(path.name))
    print('  git commit -S -m "seal evidence {}"'.format(manifest["sealed_at"][:10]))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """Re-download every artifact and re-hash it against the manifest."""
    from ce import evidence, sharepoint

    manifest = evidence.load_manifest(loader.REPO_ROOT)
    if manifest is None:
        print("verify: no {} - run `seal` first".format(evidence.MANIFEST), file=sys.stderr)
        return 1

    artifacts = manifest["artifacts"]
    recomputed = evidence.manifest_digest(artifacts)
    if recomputed != manifest["manifest_sha256"]:
        print("verify: MANIFEST ALTERED - recorded {} but the artifact list "
              "hashes to {}".format(manifest["manifest_sha256"][:16], recomputed[:16]),
              file=sys.stderr)
        return 2

    if args.offline:
        print("manifest intact: {} artifact(s), digest {}".format(
            len(artifacts), recomputed[:16]))
        print("(offline - artifact bytes not re-hashed)")
        return 0

    try:
        store = sharepoint.SharePointStore.from_env()
    except RuntimeError as exc:
        print("verify: {}".format(exc), file=sys.stderr)
        return 1

    results = evidence.verify_artifacts(artifacts, store.download)
    counts = evidence.verdict_counts(results)
    _record_state("verify", {"checked_at": evidence.now_iso(),
                             "checked": len(results), "counts": counts})
    print("manifest intact, {} artifact(s) checked".format(len(results)))
    for verdict, n in counts.items():
        print("  {:<14} {}".format(verdict, n))
    bad = [r for r in results if r["verdict"] not in ("ok",)]
    if bad:
        print("")
        for row in bad[:25]:
            print("  {:<12} {}  {}".format(
                row["verdict"], row["control"], row.get("note", "")))
    return 1 if bad else 0


def cmd_due(args: argparse.Namespace) -> int:
    """What needs evidence, and when."""
    from ce import evidence

    nodes, _edges, _errors = loader.load_graph()
    buckets = evidence.due_report(nodes, horizon_days=args.horizon)
    print("evidence queue")
    for name in ("overdue", "due-soon", "current", "never"):
        print("  {:<10} {}".format(name, len(buckets[name])))
    for name in ("overdue", "due-soon"):
        rows = buckets[name]
        if not rows:
            continue
        print("")
        print("{}:".format(name))
        for row in sorted(rows, key=lambda r: r.get("days", 0))[:30]:
            print("  {:>5}d  {:<16} {}".format(
                row.get("days", "?"), row["control"], (row.get("title") or "")[:58]))
    return 0


def cmd_collect(args: argparse.Namespace) -> int:
    """Run collectors, hash what they produce, and point controls at it."""
    from ce import evidence
    from ce.collectors import base as cbase

    definitions, errors = loader.load_collectors()
    if errors:
        print("collect: fix {} validation problem(s) first".format(len(errors)),
              file=sys.stderr)
        return 1
    if not definitions:
        print("no collector definitions under graph/collectors/", file=sys.stderr)
        return 1

    wanted = args.collector or sorted(definitions)
    unknown = [c for c in wanted if c not in definitions]
    if unknown:
        print("collect: unknown collector(s): {}".format(", ".join(unknown)),
              file=sys.stderr)
        return 1

    nodes, _edges, node_errors = loader.load_graph()
    if node_errors:
        print("collect: the graph has {} problem(s)".format(len(node_errors)),
              file=sys.stderr)
        return 1

    runs = []
    for collector_id in wanted:
        definition = definitions[collector_id]
        if definition.get("enabled") is False:
            print("{:<28} disabled".format(collector_id))
            continue
        try:
            impl = cbase.load_implementation(definition)
            result = impl.run()
        except Exception as exc:  # noqa: BLE001 - a broken collector is a finding
            print("{:<28} ERROR  {}".format(collector_id, str(exc)[:90]))
            runs.append((collector_id, definition, None, None, str(exc)))
            continue
        if result.artifact is not None:
            # Every run gets its own file. Same-named uploads replace each
            # other in the store, which would make a quarterly cadence an
            # overwrite rather than a history. Done before the envelope is
            # built so the envelope name follows the payload's.
            result.artifact.filename = evidence.dated_name(result.artifact.filename)
        env = impl.envelope(result, identity="ce-cli", tool_version=_version())
        size = result.artifact.bytes if result.artifact else 0
        print("{:<28} {:<14} {:>9} bytes  {}".format(
            collector_id, result.status, size, result.detail[:44]))
        runs.append((collector_id, definition, result, env, None))

    produced = [r for r in runs if r[2] is not None and r[2].artifact is not None]
    _record_runs(runs)

    if getattr(args, "out", None):
        from ce import evidence as _ev
        from pathlib import Path as _P

        written = 0
        for collector_id, definition, result, env, _err in produced:
            _ev.write_outbox(_P(args.out), result.artifact.filename, result.artifact.data,
                             env.filename, env.data)
            written += 2
        print("")
        print("wrote {} file(s) to {}. Commit and push; the ingest workflow stores them.".format(
            written, args.out))
        return 0

    if not args.confirm:
        print("")
        print("Nothing stored. {} artifact(s) ready. Re-run with --confirm.".format(
            len(produced)))
        return 0
    if not produced:
        print("")
        print("Nothing to store.")
        return 0

    try:
        from ce import sharepoint
        store = sharepoint.SharePointStore.from_env()
    except RuntimeError as exc:
        print("collect: {}".format(exc), file=sys.stderr)
        return 1

    import tempfile
    from pathlib import Path as _Path

    # The library's columns are the store's schema. Provision before the first
    # write rather than discovering their absence as a 400 mid-run.
    try:
        columns = store.ensure_columns()
    except RuntimeError as exc:
        print("collect: {}".format(exc), file=sys.stderr)
        return 1
    if columns["created"]:
        print("provisioned column(s): {}".format(", ".join(columns["created"])))

    stored = superseded = 0
    with tempfile.TemporaryDirectory() as tmp:
        for collector_id, definition, result, env, _err in produced:
            payload_path = _Path(tmp) / result.artifact.filename
            payload_path.write_bytes(result.artifact.data)
            envelope_path = _Path(tmp) / env.filename
            envelope_path.write_bytes(env.data)
            n_stored, n_superseded = _store_pair(
                store, nodes, definition, collector_id, payload_path, envelope_path,
                result.status, result.detail)
            stored += n_stored
            superseded += n_superseded
    evidence.save_nodes(nodes, loader.REPO_ROOT)
    print("")
    print("stored {} file(s){}".format(
        stored, ", superseded {}".format(superseded) if superseded else ""))
    print("Now run:  python cli.py seal")
    return 0


def _record_state(key: str, value: dict) -> None:
    """Merge one block into .connections.json."""
    import json as _j

    state_path = loader.REPO_ROOT / ".connections.json"
    state = {}
    if state_path.is_file():
        try:
            state = _j.loads(state_path.read_text(encoding="utf-8"))
        except ValueError:
            state = {}
    state[key] = value
    state_path.write_text(_j.dumps(state, indent=2) + "\n", encoding="utf-8")


def cmd_status(args: argparse.Namespace) -> int:
    """The internal list: what is connected, how, how often, when it last ran."""
    import json as _j
    from ce import status as _status

    definitions, _ = loader.load_collectors()
    systems, _ = loader.load_systems()
    state_path = loader.REPO_ROOT / ".connections.json"
    run_state = {}
    if state_path.is_file():
        try:
            run_state = _j.loads(state_path.read_text(encoding="utf-8"))
        except ValueError:
            run_state = {}
    composed = _status.compose(definitions, systems, run_state,
                               previous=_status.load(loader.REPO_ROOT))
    print(_status.render(composed))
    if args.write:
        path = _status.write(composed, loader.REPO_ROOT)
        print("")
        print("wrote {}".format(path.name))
    return 0


def _store_pair(store, nodes, definition, collector_id, payload_path, envelope_path,
                status, detail):
    """Store one payload with its envelope and point the claimed controls at it.

    One capture per collector: the payload gets the pointer, the envelope
    rides on it. Capturing them separately gave the envelope its own pointer
    under the same collector, and on the first sealed run every envelope
    superseded its own payload. Returns ``(files stored, items superseded)``.
    """
    from ce import evidence

    controls = [c["control"] for c in definition.get("satisfies") or [] if c["control"] in nodes]
    if not controls:
        print("  {} claims no known control - skipped".format(collector_id))
        return 0, 0
    out = evidence.capture(
        store, payload_path, controls, nodes,
        collector=collector_id, status=status, detail=detail,
        envelope_path=envelope_path, system=definition.get("system"),
        cadence=definition.get("cadence"))
    system = definition.get("system")
    store.set_fields(out["item_id"], evidence.field_payload(
        controls, nodes, out["sha256"], out["bytes"], collector_id, source_system=system))
    store.set_fields(out["envelope_item_id"], evidence.field_payload(
        controls, nodes, out["envelope_sha256"], out["envelope_bytes"], collector_id,
        source_system=system))
    superseded = 0
    for old_id in out.get("superseded") or []:
        # Earlier pair from the same collector: move both files out of the
        # working folder and relabel. Ids are unchanged, so their pointer and
        # manifest rows still resolve.
        try:
            store.supersede(old_id)
            superseded += 1
        except Exception as exc:  # noqa: BLE001 - report, do not abort the run
            print("  could not move superseded item {}: {}".format(old_id, str(exc)[:100]),
                  file=sys.stderr)
    return 2, superseded


def cmd_ingest(args: argparse.Namespace) -> int:
    """Store what `collect --out` wrote somewhere else.

    Every envelope is checked against its payload first; one mismatch refuses
    the whole folder. On --confirm the pairs are stored exactly as a direct
    collection would be and the files are removed from the outbox.
    """
    from pathlib import Path as _Path

    from ce import evidence

    out_dir = _Path(args.dir)
    if not out_dir.is_dir():
        print("ingest: {} is not a directory".format(out_dir), file=sys.stderr)
        return 1
    definitions, errors = loader.load_collectors()
    nodes, _edges, node_errors = loader.load_graph()
    if errors or node_errors:
        print("ingest: fix validation problems first", file=sys.stderr)
        return 1
    try:
        pairs = evidence.outbox_pairs(out_dir)
    except ValueError as exc:
        print("ingest: {}".format(exc), file=sys.stderr)
        return 1
    if not pairs:
        print("outbox is empty")
        return 0
    runs = []
    for pair in pairs:
        env = pair["envelope"]
        collector_id = env.get("collector")
        definition = definitions.get(collector_id)
        if definition is None:
            print("ingest: {} names unknown collector {!r}".format(
                pair["envelope_path"].name, collector_id), file=sys.stderr)
            return 1
        print("{:<28} {:<14} {:>9} bytes  {}  collected {}".format(
            collector_id, env.get("status"), pair["bytes"], pair["payload_path"].name[:40],
            (env.get("collected_at") or "")[:10]))
        runs.append((collector_id, definition, env, pair))
    if not args.confirm:
        print("")
        print("{} verified pair(s). Re-run with --confirm to store.".format(len(pairs)))
        return 0
    try:
        from ce import sharepoint
        store = sharepoint.SharePointStore.from_env()
        store.ensure_columns()
    except RuntimeError as exc:
        print("ingest: {}".format(exc), file=sys.stderr)
        return 1
    stored = superseded = 0
    for collector_id, definition, env, pair in runs:
        n_stored, n_superseded = _store_pair(
            store, nodes, definition, collector_id, pair["payload_path"], pair["envelope_path"],
            env.get("status", "manual"), env.get("detail", ""))
        stored += n_stored
        superseded += n_superseded
        pair["payload_path"].unlink()
        pair["envelope_path"].unlink()
    evidence.save_nodes(nodes, loader.REPO_ROOT)
    _record_ingested(runs)
    print("")
    print("stored {} file(s){}; outbox cleared".format(
        stored, ", superseded {}".format(superseded) if superseded else ""))
    return 0


def _record_ingested(runs) -> None:
    """The run state for an ingested pair is the collection's, not the ingest's."""
    import json as _j

    state_path = loader.REPO_ROOT / ".connections.json"
    state = {}
    if state_path.is_file():
        try:
            state = _j.loads(state_path.read_text(encoding="utf-8"))
        except ValueError:
            state = {}
    collectors = state.setdefault("collectors", {})
    for collector_id, definition, env, pair in runs:
        collectors[collector_id] = {
            "system": definition.get("system"),
            "ran_at": env.get("collected_at"),
            "status": env.get("status", "manual"),
            "detail": (env.get("detail") or "")[:200],
            "bytes": pair["bytes"],
            "ingested_from": "outbox by " + str(env.get("collected_by", "")),
        }
    state_path.write_text(_j.dumps(state, indent=2) + "\n", encoding="utf-8")


def _record_runs(runs) -> None:
    """Remember what each collector last did, in .connections.json.

    A collector DEFINITION existing says nothing about whether anything works.
    Palo Alto has had a definition for weeks and has never collected a byte,
    because the directory it watches does not exist. The UI needs that
    difference, and the only honest source for it is what happened last time
    the thing ran.

    Recorded on dry runs too: reaching the system is what is being noted, and
    that is equally true whether or not the artifact was then stored.
    """
    import json as _j
    from ce.collectors.base import now_iso

    state_path = loader.REPO_ROOT / ".connections.json"
    state = {}
    if state_path.is_file():
        try:
            state = _j.loads(state_path.read_text(encoding="utf-8"))
        except ValueError:
            state = {}
    collectors = state.setdefault("collectors", {})
    for collector_id, definition, result, _env, error in runs:
        collectors[collector_id] = {
            "system": definition.get("system"),
            "ran_at": now_iso(),
            # pass and fail both mean the system was reached and an artifact
            # produced - fail is a finding, not a broken connector. error and
            # not-collected mean nothing came back at all.
            "status": "error" if error else (result.status if result else "error"),
            "detail": (error or (result.detail if result else ""))[:200],
            "bytes": (result.artifact.bytes if result and result.artifact else 0),
        }
    state_path.write_text(_j.dumps(state, indent=2) + "\n", encoding="utf-8")


def _version() -> str:
    from ce import evidence

    return evidence.git_head(loader.REPO_ROOT) or "unversioned"


def cmd_collectors(args: argparse.Namespace) -> int:
    """What is defined, what it claims, and whether it resolves."""
    definitions, errors = loader.load_collectors()
    nodes, _edges, _e = loader.load_graph()
    if errors:
        for err in errors:
            print("  - {}".format(err))
    if not definitions:
        print("no collector definitions under graph/collectors/")
        return 0
    print("{} collector definition(s)".format(len(definitions)))
    print("")
    for collector_id in sorted(definitions):
        d = definitions[collector_id]
        claims = d.get("satisfies") or []
        auto = sum(
            1 for c in claims
            if nodes.get(c["control"], {}).get("method") in ("technical-config", "log-or-result")
        )
        print("{}  [{}]".format(collector_id, d.get("kind", "?")))
        print("  system    {}".format(d.get("system")))
        print("  cadence   {}".format(d.get("cadence", "-")))
        print("  module    {}".format(d.get("module")))
        print("  claims    {} control(s), {} machine-collectable".format(len(claims), auto))
        for c in claims:
            node = nodes.get(c["control"])
            print("    {:<16} {}".format(
                c["control"], (node or {}).get("title", "<unknown control>")[:56]))
        print("")
    return 0


def cmd_import_qsa(args: argparse.Namespace) -> int:
    from ce import qsa_import

    try:
        qsa_import.import_dump(args.dump, confirm=args.confirm)
    except NotImplementedError as exc:
        print("not implemented yet: {}".format(exc), file=sys.stderr)
        return 2
    except (FileNotFoundError, ValueError) as exc:
        print("import-qsa: {}".format(exc), file=sys.stderr)
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ce", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("validate", help="load and validate every node and edge")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("query", help="show one control and what it contributes to")
    p.add_argument("id", help="control id, e.g. PCI-1.2.4")
    p.set_defaults(func=cmd_query)

    p = sub.add_parser("heatmap", help="render the static coverage page")
    p.add_argument("out", nargs="?", default=heatmap_mod.DEFAULT_OUTPUT)
    p.set_defaults(func=cmd_heatmap)

    p = sub.add_parser("app", help="build the operator UI, optionally serve it")
    p.add_argument("out", nargs="?", default=None, help="output path")
    p.add_argument("--serve", action="store_true", help="serve on localhost")
    p.add_argument("--port", type=int, default=8787)
    p.add_argument("--no-open", action="store_true", help="do not open a browser")
    p.set_defaults(func=cmd_app)

    p = sub.add_parser("pull-asana", help="pull the QSA boards to a raw JSON dump")
    p.add_argument("--portfolio", default=None, help="portfolio GID, if one exists")
    p.add_argument("--team", default=None, help="team GID holding the boards")
    p.add_argument("--project", action="append", help="pin a board GID (repeatable)")
    p.add_argument(
        "--pattern",
        default=asana_pull_pattern(),
        help="project name pattern used with --team",
    )
    p.add_argument(
        "--skip-stories",
        action="store_true",
        help="skip comment threads for a fast structural pull",
    )
    p.set_defaults(func=cmd_pull_asana)

    p = sub.add_parser(
        "infer-sources", help="mine an Asana dump for source systems"
    )
    p.add_argument("dump", help="path to a dump written by pull-asana")
    p.add_argument(
        "--confirm",
        action="store_true",
        help="merge pointers into the graph; without it, only a summary is printed",
    )
    p.set_defaults(func=cmd_infer_sources)

    p = sub.add_parser("lanes", help="seed shared-responsibility lanes from the 2025 board")
    p.add_argument("dump", help="path to a dump written by pull-asana")
    p.add_argument("--confirm", action="store_true", help="write obligations into the graph")
    p.set_defaults(func=cmd_lanes)

    p = sub.add_parser("collectors", help="list collector definitions and their claims")
    p.set_defaults(func=cmd_collectors)

    p = sub.add_parser("collect", help="run collectors and store what they produce")
    p.add_argument("--collector", action="append", help="run only this id (repeatable)")
    p.add_argument("--confirm", action="store_true",
                   help="store artifacts; without it, only a dry run")
    p.add_argument("--out", help="write payloads and envelopes here instead of storing "
                                 "(for systems only reachable from this machine)")
    p.set_defaults(func=cmd_collect)

    p = sub.add_parser("ingest", help="verify and store an outbox written by collect --out")
    p.add_argument("dir", nargs="?", default="outbox", help="outbox folder (default outbox/)")
    p.add_argument("--confirm", action="store_true", help="store; without it, only verify")
    p.set_defaults(func=cmd_ingest)

    p = sub.add_parser("asana-sync", help="comment on QSA board tasks whose controls hold stored evidence")
    p.add_argument("dump", nargs="?", default=None, help="Asana dump to use (default: newest in .asana-dump)")
    p.add_argument("--confirm", action="store_true", help="post the comments; without it, only list them")
    p.add_argument("--show", type=int, default=40, help="how many planned comments to list")
    p.add_argument("--refresh-links", action="store_true",
                   help="repoint posted comments whose SharePoint link moved (after store-canonical)")
    p.add_argument("--complete", action="store_true",
                   help="also mark tasks complete when collected, and per-team subtasks when that lane is met")
    p.set_defaults(func=cmd_asana_sync)

    p = sub.add_parser("asana-login", help="sign in once through the Asana app so asana-sync can post")
    p.set_defaults(func=cmd_asana_login)

    p = sub.add_parser("store-ls", help="list files under a library folder (read-only)")
    p.add_argument("path", nargs="?", default="", help="folder path from the library root")
    p.add_argument("--depth", type=int, default=3)
    p.add_argument("--library", default=None, help="document library name (default: the evidence store's)")
    p.add_argument("--drives", action="store_true", help="list the site's document libraries instead")
    p.set_defaults(func=cmd_store_ls)

    p = sub.add_parser("task-list", help="export every evidence item with source, status and artifact as CSV")
    p.add_argument("--out", help="write here (default: stdout)")
    p.add_argument("--store", action="store_true", help="also upload to the evidence library under _Exports/")
    p.set_defaults(func=cmd_task_list)

    p = sub.add_parser("store-canonical", help="move canonical artifacts under _Canonical and repoint the graph")
    p.add_argument("--confirm", action="store_true", help="move and repoint; without it, only list")
    p.add_argument("--show", type=int, default=40)
    p.set_defaults(func=cmd_store_canonical)

    p = sub.add_parser("store-organize", help="make the per-sub-requirement browse folders match the current pointers")
    p.add_argument("--confirm", action="store_true", help="copy and delete; without it, only list")
    p.add_argument("--show", type=int, default=60, help="how many planned changes to list")
    p.set_defaults(func=cmd_store_organize)

    p = sub.add_parser("store-reset", help="start over: delete the engine's folders in the landing zone and clear every pointer")
    p.add_argument("--confirm", action="store_true", help="delete and clear; without it, only report")
    p.set_defaults(func=cmd_store_reset)

    p = sub.add_parser("asana-reopen", help="reopen board tasks on automated controls, with a comment that the engine will deliver them")
    p.add_argument("dump", nargs="?", default=None, help="Asana dump to use (default: newest in .asana-dump)")
    p.add_argument("--confirm", action="store_true", help="reopen and comment; without it, only list")
    p.add_argument("--show", type=int, default=40)
    p.set_defaults(func=cmd_asana_reopen)

    p = sub.add_parser("store-fetch", help="download the files under library folders (read-only)")
    p.add_argument("path", nargs="+", help="library folder paths")
    p.add_argument("--out", default="fetched")
    p.set_defaults(func=cmd_store_fetch)

    p = sub.add_parser("azure-diag", help="list what the Microsoft evidence app can read")
    p.set_defaults(func=cmd_azure_diag)

    p = sub.add_parser("connect", help="test the evidence store and record its status")
    p.set_defaults(func=cmd_connect)

    p = sub.add_parser("capture", help="hash a file, store it, point controls at it")
    p.add_argument("file", help="path to the evidence artifact")
    p.add_argument("--control", action="append", required=True,
                   help="control id to attach it to (repeatable)")
    p.add_argument("--collector", default="manual")
    p.add_argument("--status", default="manual",
                   choices=["pass", "fail", "error", "manual", "not-collected"])
    p.add_argument("--detail", default=None)
    p.add_argument("--confirm", action="store_true",
                   help="upload; without it, only the plan is printed")
    p.add_argument("--lane", help="team lane this evidence satisfies on a shared control")
    p.set_defaults(func=cmd_capture)

    p = sub.add_parser("status", help="what is connected, how, how often, and when it last ran")
    p.add_argument("--write", action="store_true",
                   help="also write status.json for the site and the repo")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("provision", help="create the evidence library's columns if missing")
    p.set_defaults(func=cmd_provision)

    p = sub.add_parser("seal", help="write the evidence manifest")
    p.set_defaults(func=cmd_seal)

    p = sub.add_parser("verify", help="re-hash stored artifacts against the manifest")
    p.add_argument("--offline", action="store_true",
                   help="check manifest integrity only, do not fetch artifacts")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("due", help="evidence that is overdue or expiring")
    p.add_argument("--horizon", type=int, default=30, help="days ahead to warn")
    p.set_defaults(func=cmd_due)

    p = sub.add_parser("import-qsa", help="turn the QSA workbook CSV into node YAML")
    p.add_argument("dump", metavar="csv", help="path to the QSA workbook CSV export")
    p.add_argument(
        "--confirm",
        action="store_true",
        help="write YAML; without it, only the proposed mapping is printed",
    )
    p.set_defaults(func=cmd_import_qsa)

    return parser


def main(argv=None) -> int:
    # Read .env once, here, rather than in each module that wants a
    # credential. It was previously loaded by the SharePoint and Asana
    # clients themselves, which meant `collect` never saw it: a collector
    # reading os.environ found nothing and reported the credential missing
    # while it sat in the file the operator had just edited. Loading it at
    # the entry point means every command sees the same environment, and a
    # new collector inherits that without having to know to ask.
    #
    # load_env does not override anything already set, so a real environment
    # variable - CI, a shell export - still wins over the file.
    from ce.asana_pull import load_env

    load_env()
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

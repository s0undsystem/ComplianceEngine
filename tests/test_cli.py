"""The command line entry point, run the way a person runs it."""

from __future__ import annotations

import os
import subprocess
import sys


def run(repo_root, *args, **env_overrides):
    """Run the CLI the way a person does.

    ``env_overrides`` go into the child environment. Tests that touch
    ``pull-asana`` MUST blank ``ASANA_TOKEN`` - the command is implemented now,
    so a real token in .env would make the test suite pull twelve live boards.
    """
    env = dict(os.environ)
    env.update(env_overrides)
    return subprocess.run(
        [sys.executable, "cli.py", *args],
        cwd=repo_root, capture_output=True, text=True, env=env,
    )


def test_validate_is_clean(repo_root):
    result = run(repo_root, "validate")
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.startswith("OK")


def test_query_shows_the_crosswalk(repo_root):
    result = run(repo_root, "query", "PCI-1.2.4")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "ISO42001-A.6.2.6" in result.stdout
    assert "partially-satisfies" in result.stdout


def test_query_unknown_id_fails_loudly(repo_root):
    result = run(repo_root, "query", "PCI-NOPE")
    assert result.returncode == 1
    assert "unknown control id" in result.stderr


def test_heatmap_writes_the_page(repo_root, tmp_path):
    out = tmp_path / "coverage.html"
    result = run(repo_root, "heatmap", str(out))
    assert result.returncode == 0, result.stdout + result.stderr
    assert out.exists()


def test_pull_asana_without_a_token_says_so_without_traceback(repo_root):
    """Blanked token, so this can never reach the network."""
    result = run(repo_root, "pull-asana", ASANA_TOKEN="")
    assert result.returncode == 1
    assert "ASANA_TOKEN is not set" in result.stderr
    assert "Viewer" in result.stderr, "the message should say how to scope the token"
    assert "Traceback" not in result.stderr


def test_infer_sources_reports_a_missing_dump_without_traceback(repo_root):
    result = run(repo_root, "infer-sources", "nope.json")
    assert result.returncode == 1
    assert "no such dump" in result.stderr
    assert "Traceback" not in result.stderr


def test_import_qsa_reports_a_missing_workbook_without_traceback(repo_root):
    result = run(repo_root, "import-qsa", "nope.csv")
    assert result.returncode == 1
    assert "no such workbook" in result.stderr
    assert "Traceback" not in result.stderr


def test_no_subcommand_is_an_error(repo_root):
    result = run(repo_root)
    assert result.returncode != 0

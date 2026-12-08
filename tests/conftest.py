"""Shared test fixtures."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))


@pytest.fixture
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture
def graph_factory(tmp_path):
    """Build a throwaway graph tree. Returns the graph dir.

    ``files`` maps a path relative to the graph dir to either raw YAML text or
    a Python object that gets dumped.
    """

    def build(files: dict) -> Path:
        graph_dir = tmp_path / "graph"
        for rel, content in files.items():
            path = graph_dir / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            text = content if isinstance(content, str) else yaml.safe_dump(content)
            path.write_text(text, encoding="utf-8")
        graph_dir.mkdir(parents=True, exist_ok=True)
        return graph_dir

    return build


def node(node_id, framework, ref, kind="requirement", **extra):
    """Minimal valid control node."""
    record = {
        "id": node_id,
        "framework": framework,
        "ref": ref,
        "kind": kind,
        "title": "paraphrase for {}".format(node_id),
    }
    record.update(extra)
    return record


def edge(src, dst, relation="satisfies", source="test"):
    return {"from": src, "to": dst, "relation": relation, "source": source}

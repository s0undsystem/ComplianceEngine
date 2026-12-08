"""graph/team.yaml: lanes and gates resolve to known people and cover every requirement."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce import loader  # noqa: E402


def test_team_file_is_valid_and_complete():
    team, errors = loader.load_team()
    assert errors == []
    assert set(team["gates"]) == {str(i) for i in range(1, 13)}
    systems, _ = loader.load_systems()
    owners = {r.get("owner") for r in systems.values() if r.get("owner")}
    missing = owners - set(team["lanes"])
    assert not missing, "system owners with no GRC lane: {}".format(sorted(missing))


def test_unknown_person_is_an_error(tmp_path):
    (tmp_path / "team.yaml").write_text("people: {a: A}\nlanes: {Cloud: b}\ngates: {'1': a}\n")
    _team, errors = loader.load_team(graph_dir=tmp_path)
    assert any("unknown person 'b'" in e for e in errors)

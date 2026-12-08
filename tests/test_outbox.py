"""collect --out / ingest: the envelope is what makes the handoff safe."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce import evidence  # noqa: E402


def pair(tmp_path, name="a.2026-09-28.zip", data=b"payload-bytes", digest=None):
    env = {"collector": "panos-security-policy", "status": "pass", "payload_filename": name,
           "payload_sha256": digest or hashlib.sha256(data).hexdigest(), "collected_at": "2026-09-28T10:00:00Z"}
    evidence.write_outbox(tmp_path, name, data, name.replace(".zip", ".envelope.json"),
                          json.dumps(env).encode())


def test_verified_pair_is_returned(tmp_path):
    pair(tmp_path)
    out = evidence.outbox_pairs(tmp_path)
    assert len(out) == 1 and out[0]["envelope"]["collector"] == "panos-security-policy"
    assert out[0]["bytes"] == len(b"payload-bytes")


def test_tampered_payload_refuses_the_batch(tmp_path):
    pair(tmp_path)
    pair(tmp_path, name="b.2026-09-28.zip", data=b"other", digest="0" * 64)
    with pytest.raises(ValueError) as exc:
        evidence.outbox_pairs(tmp_path)
    assert "b.2026-09-28.envelope.json" in str(exc.value) and "does not match" in str(exc.value)


def test_missing_payload_is_refused(tmp_path):
    (tmp_path / "x.envelope.json").write_text(json.dumps({"payload_filename": "x.zip", "payload_sha256": "0" * 64}))
    with pytest.raises(ValueError, match="missing"):
        evidence.outbox_pairs(tmp_path)


def test_empty_outbox_is_empty(tmp_path):
    assert evidence.outbox_pairs(tmp_path) == []

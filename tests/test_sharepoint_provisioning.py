"""Provisioning the library's columns, and moving superseded artifacts.

Both against a scripted transport. The first real confirm run died on
"Field 'Controls' is not recognized" - the metadata model assumed columns the
library never had - so the columns are declared in code and provisioned
before the first write, and that path is what is pinned here.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce.http import HttpError  # noqa: E402
from ce.sharepoint import COLUMNS, SharePointStore  # noqa: E402


class Scripted:
    """Answers by (method, url fragment); records every call."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []

    def request(self, method, url, headers=None, body=None, expect_json=True):
        # _call JSON-encodes bodies before they reach the transport; decode so
        # the assertions can read what was sent.
        if isinstance(body, (bytes, bytearray)):
            body = json.loads(body.decode("utf-8"))
        self.calls.append((method, url, body))
        for (m, frag), answer in self.routes.items():
            if m == method and frag in url:
                if callable(answer):
                    answer = answer()
                if isinstance(answer, Exception):
                    raise answer
                return 200, answer, {}
        raise HttpError(404, url, "no route for {} {}".format(method, url))


def store(transport):
    s = SharePointStore("tenant", "client", "host:/sites/x", transport=transport,
                        auth_mode="secret")
    s._token, s._site_id, s._drive_id = "t", "SITE", "DRIVE"
    return s


# -- columns ----------------------------------------------------------------


def test_missing_columns_are_created_and_present_ones_left_alone():
    t = Scripted({
        ("GET", "/drives/DRIVE/list"): {"id": "LIST"},
        ("GET", "/sites/SITE/lists/LIST/columns"): {"value": [{"name": "Title"},
                                                              {"name": "Sha256"}]},
        ("POST", "/sites/SITE/lists/LIST/columns"): {"id": "new"},
    })
    result = store(t).ensure_columns()

    assert result["present"] == ["Sha256"]
    assert result["created"] == [c["name"] for c in COLUMNS if c["name"] != "Sha256"]
    posted = [b["name"] for m, u, b in t.calls if m == "POST"]
    assert posted == result["created"]


def test_provisioning_is_idempotent():
    t = Scripted({
        ("GET", "/drives/DRIVE/list"): {"id": "LIST"},
        ("GET", "/sites/SITE/lists/LIST/columns"): {"value": [{"name": c["name"]} for c in COLUMNS]},
    })
    result = store(t).ensure_columns()
    assert result["created"] == []
    assert not any(m == "POST" for m, _u, _b in t.calls)


def test_a_403_becomes_an_instruction_naming_the_columns():
    """Write on the site does not include changing its schema."""
    t = Scripted({
        ("GET", "/drives/DRIVE/list"): {"id": "LIST"},
        ("GET", "/sites/SITE/lists/LIST/columns"): {"value": []},
        ("POST", "/sites/SITE/lists/LIST/columns"): HttpError(403, "u", "Access denied"),
    })
    with pytest.raises(RuntimeError) as exc:
        store(t).ensure_columns()
    message = str(exc.value)
    assert "site owner" in message
    for column in COLUMNS:
        assert column["name"] in message


def test_the_sha256_column_is_indexed():
    """find_by_digest filters on it; an unindexed text column cannot be filtered at scale."""
    sha = next(c for c in COLUMNS if c["name"] == "Sha256")
    assert sha.get("indexed") is True
    assert sha["text"]["maxLength"] == 64


def test_columns_match_what_field_payload_writes():
    from ce import evidence
    node = {"id": "PCI-1.2.1", "ref": "1.2.1", "evidence_types": ["x"],
            "sources": [{"system": "palo-alto-ngfw"}]}
    written = set(evidence.field_payload(["PCI-1.2.1"], {"PCI-1.2.1": node},
                                         "a" * 64, 1, "c"))
    declared = {c["name"] for c in COLUMNS}
    assert written == declared, "a field written with no column is a 400 at runtime"


# -- superseding --------------------------------------------------------------


def test_supersede_moves_the_item_and_relabels_it():
    t = Scripted({
        ("GET", "/_Superseded"): {"id": "FOLDER"},
        ("PATCH", "/drives/DRIVE/items/ITEM/listItem/fields"): {},
        ("PATCH", "/drives/DRIVE/items/ITEM"): {"id": "ITEM", "parentReference": {"id": "FOLDER"}},
    })
    store(t).supersede("ITEM")

    moves = [b for m, u, b in t.calls if m == "PATCH" and u.endswith("/items/ITEM")]
    assert moves == [{"parentReference": {"id": "FOLDER"}}]
    labels = [b for m, u, b in t.calls if m == "PATCH" and u.endswith("/fields")]
    assert labels == [{"Status": "Superseded"}]


def test_the_superseded_folder_is_created_when_absent_and_then_cached():
    created = {"n": 0}

    def make():
        created["n"] += 1
        return {"id": "FOLDER"}

    t = Scripted({
        ("GET", "/_Superseded"): HttpError(404, "u", "not found"),
        ("POST", ":/children"): make,
        ("PATCH", "/listItem/fields"): {},
        ("PATCH", "/drives/DRIVE/items/"): {"id": "x"},
    })
    s = store(t)
    s.supersede("A")
    s.supersede("B")

    assert created["n"] == 1, "folder created once, then remembered"
    body = next(b for m, u, b in t.calls if m == "POST")
    assert body["name"] == "_Superseded" and "folder" in body


def test_the_item_keeps_its_id_so_pointers_still_resolve():
    """Moving must not break verify: it re-hashes by external_id."""
    t = Scripted({
        ("GET", "/_Superseded"): {"id": "FOLDER"},
        ("PATCH", "/listItem/fields"): {},
        ("PATCH", "/drives/DRIVE/items/ITEM"): {"id": "ITEM"},
    })
    moved = store(t).supersede("ITEM")
    assert moved["id"] == "ITEM"


# -- display-name aliasing ----------------------------------------------------
#
# A column typed as "Sha256" came back with the internal name "_x0053_ha256",
# twice. The engine adopts it by display name rather than asking a person to
# fight SharePoint's encoder a third time.


def aliased_store():
    t = Scripted({
        ("GET", "/drives/DRIVE/list"): {"id": "LIST"},
        ("GET", "/sites/SITE/lists/LIST/columns"): {"value": [
            {"name": c["name"], "displayName": c["name"]} for c in COLUMNS if c["name"] != "Sha256"
        ] + [{"name": "_x0053_ha256", "displayName": "Sha256"}]},
        ("PATCH", "/listItem/fields"): {},
        ("GET", "/items/ITEM/listItem"): {"fields": {"_x0053_ha256": "a" * 64, "Collector": "c"}},
    })
    s = store(t)
    return s, t


def test_a_column_shown_under_the_right_name_is_adopted_not_recreated():
    s, t = aliased_store()
    result = s.ensure_columns()
    assert result["created"] == []
    assert "Sha256 (stored as _x0053_ha256)" in result["present"]
    assert not any(m == "POST" for m, _u, _b in t.calls)


def test_writes_go_to_the_aliased_internal_name():
    s, t = aliased_store()
    s.ensure_columns()
    s.set_fields("ITEM", {"Sha256": "a" * 64, "Collector": "c"})
    body = next(b for m, u, b in t.calls if m == "PATCH")
    assert body == {"_x0053_ha256": "a" * 64, "Collector": "c"}


def test_reads_come_back_under_the_canonical_name():
    """find_by_digest asks for Sha256 and must find it whatever SharePoint called it."""
    s, _t = aliased_store()
    s.ensure_columns()
    assert s.item_fields("ITEM")["Sha256"] == "a" * 64

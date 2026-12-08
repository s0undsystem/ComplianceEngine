"""Payment page script inventory.

No network: the transport is injected and returns canned HTML, so the parser
and the authorization comparison are exercised against exact input.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce.collectors.client_side_scripts import (  # noqa: E402
    PaymentPageScriptCollector)


class FakePage:
    def __init__(self, pages):
        self.pages = pages

    def request(self, method, url, headers=None, body=None, expect_json=True):
        html, response_headers = self.pages[url]
        return 200, html.encode(), response_headers


def collector(pages, authorized=None, expect_monitor="", transport=None):
    definition = {
        "id": "scripts", "system": "internal-apps", "kind": "api", "module": "x",
        "config": {"pages": list(pages), "authorized": authorized or [],
                   "expect_monitor": expect_monitor},
        "satisfies": [{"control": "PCI-6.4.3.b"}],
    }
    return PaymentPageScriptCollector(definition, transport)


PAGE = "https://pay.example.org/"


def html(*tags):
    return "<html><head>" + "".join(tags) + "</head><body></body></html>"


# -- parsing ---------------------------------------------------------------


def test_it_finds_external_and_inline_scripts(  ):
    page = html('<script src="/app.js"></script>',
                '<script>var a=1;</script>')
    result = collector([PAGE], transport=FakePage({PAGE: (page, {})})).run()

    scripts = json.loads(result.artifact.data)["pages"][0]["scripts"]
    assert [s["src"] for s in scripts] == ["/app.js", None]
    assert scripts[1]["inline_bytes"] == len("var a=1;")


def test_inline_bodies_are_hashed_never_stored():
    """A payment page inline block can carry keys and personal data."""
    secret = "var apiKey='SUPER_SECRET_VALUE';"
    result = collector(
        [PAGE], transport=FakePage({PAGE: (html("<script>%s</script>" % secret), {})})
    ).run()

    raw = result.artifact.data.decode()
    assert "SUPER_SECRET_VALUE" not in raw
    assert len(json.loads(raw)["pages"][0]["scripts"][0]["inline_sha256"]) == 64


def test_third_party_is_judged_against_the_page_host():
    page = html('<script src="https://cdn.other.example/x.js"></script>',
                '<script src="/local.js"></script>')
    result = collector([PAGE], transport=FakePage({PAGE: (page, {})})).run()

    scripts = json.loads(result.artifact.data)["pages"][0]["scripts"]
    assert scripts[0]["third_party"] is True
    assert scripts[1]["third_party"] is False


def test_sri_presence_is_recorded():
    page = html('<script src="https://cdn.x/a.js" integrity="sha384-abc"></script>',
                '<script src="https://cdn.x/b.js"></script>')
    result = collector([PAGE], transport=FakePage({PAGE: (page, {})})).run()

    scripts = json.loads(result.artifact.data)["pages"][0]["scripts"]
    assert scripts[0]["integrity_pinned"] is True
    assert scripts[1]["integrity_pinned"] is False
    assert result.provenance["third_party_without_sri"] == 1


# -- authorization ---------------------------------------------------------


def test_an_unlisted_script_fails_the_run():
    """The comparison is the 'method to confirm each script is authorized'."""
    page = html('<script src="/_next/static/chunks/a.js"></script>',
                '<script src="https://tracker.example/spy.js"></script>')
    result = collector(
        [PAGE],
        authorized=[{"match": "/_next/static/", "justification": "first-party"}],
        transport=FakePage({PAGE: (page, {})}),
    ).run()

    assert result.status == "fail"
    assert result.provenance["scripts_unauthorized"] == 1
    scripts = json.loads(result.artifact.data)["pages"][0]["scripts"]
    assert scripts[0]["authorized"] is True
    assert scripts[1]["authorized"] is False


def test_the_justification_travels_with_the_script():
    """6.4.3 wants the inventory to carry why each script is necessary."""
    page = html('<script src="/_next/static/chunks/a.js"></script>')
    result = collector(
        [PAGE],
        authorized=[{"match": "/_next/static/",
                     "justification": "First-party application bundle.",
                     "owner": "Web & Mobile"}],
        transport=FakePage({PAGE: (page, {})}),
    ).run()

    entry = json.loads(result.artifact.data)["pages"][0]["scripts"][0]
    assert entry["justification"] == "First-party application bundle."
    assert entry["owner"] == "Web & Mobile"
    assert result.status == "pass"


# -- monitor presence ------------------------------------------------------


def test_source_defense_is_detected_by_its_serving_domain():
    """The corporate domain never appears in the tag; sdiapi.com does."""
    page = html('<script src="//vice-prod.sdiapi.com/vice_loader/abc/def.js"></script>')
    result = collector(
        [PAGE],
        authorized=[{"match": "sdiapi.com", "justification": "monitor"}],
        expect_monitor="source-defense",
        transport=FakePage({PAGE: (page, {})}),
    ).run()

    assert json.loads(result.artifact.data)["pages"][0]["monitors_detected"] == [
        "source-defense"]
    assert result.status == "pass"


def test_a_page_without_the_expected_monitor_fails():
    page = html('<script src="/_next/static/chunks/a.js"></script>')
    result = collector(
        [PAGE],
        authorized=[{"match": "/_next/static/", "justification": "first-party"}],
        expect_monitor="source-defense",
        transport=FakePage({PAGE: (page, {})}),
    ).run()

    assert result.status == "fail"
    assert result.provenance["pages_missing_monitor"] == 1


# -- headers and reachability ----------------------------------------------


def test_security_headers_are_captured():
    result = collector(
        [PAGE],
        transport=FakePage({PAGE: (html(), {"Content-Security-Policy": "default-src 'self'",
                                            "X-Frame-Options": "DENY"})}),
    ).run()

    headers = json.loads(result.artifact.data)["pages"][0]["security_headers"]
    assert headers["content-security-policy"] == "default-src 'self'"
    assert "x-frame-options" not in headers, "only script-relevant headers are kept"


def test_an_unreachable_page_is_a_finding_not_a_crash():
    class Broken:
        def request(self, *a, **kw):
            raise OSError("dns")

    result = collector([PAGE], transport=Broken()).run()
    assert result.status == "fail"
    assert result.provenance["pages_reachable"] == 0


def test_no_pages_configured_raises_rather_than_passing_vacuously():
    with pytest.raises(ValueError):
        collector([], transport=FakePage({})).run()


def test_the_artifact_states_what_it_cannot_see():
    """An inventory that silently omits runtime-injected scripts is worse."""
    result = collector([PAGE], transport=FakePage({PAGE: (html(), {})})).run()
    body = json.loads(result.artifact.data)
    assert "runtime" in body["coverage_note"]
    assert "browser engine" in result.provenance["limitation"]


# -- discovery routes -------------------------------------------------------
#
# Reading <script src> alone reported the client-side security agent as absent
# on pages where the vendor console showed it running. These lock the three
# routes a page can declare a script by.


def test_a_preload_hint_counts_as_a_declared_script():
    page = ('<html><head><link rel="preload" as="script" '
            'href="//vice-prod.sdiapi.com/vice_loader/abc"/></head><body></body></html>')
    result = collector(
        [PAGE], expect_monitor="source-defense",
        authorized=[{"match": "sdiapi.com", "justification": "monitor"}],
        transport=FakePage({PAGE: (page, {})}),
    ).run()

    scripts = json.loads(result.artifact.data)["pages"][0]["scripts"]
    assert scripts[0]["discovery"] == "preload"
    assert result.status == "pass"


def test_a_source_queued_inside_an_inline_block_is_found():
    """How Next.js's <Script> component declares third-party sources."""
    inline = ('(self.__next_s=self.__next_s||[]).push('
              '["//vice-prod.sdiapi.com/vice_loader/abc",{"id":"source-defense-api"}])')
    result = collector(
        [PAGE], expect_monitor="source-defense",
        authorized=[{"match": "sdiapi.com", "justification": "monitor"}],
        transport=FakePage({PAGE: (html("<script>%s</script>" % inline), {})}),
    ).run()

    found = [s for s in json.loads(result.artifact.data)["pages"][0]["scripts"]
             if s["discovery"] == "inline-reference"]
    assert found and "sdiapi.com" in found[0]["src"]
    assert found[0]["authorized"] is True
    # The inline block that queued it is itself a script needing authorization,
    # so the run still fails here. That is correct: 6.4.3 covers ALL scripts.


def test_inline_urls_that_are_not_scripts_are_ignored():
    """Matching every URL in a bundle would flood the inventory with endpoints."""
    inline = 'fetch("https://api.example.org/v1/donations");var i="https://cdn/x.png";'
    result = collector(
        [PAGE], transport=FakePage({PAGE: (html("<script>%s</script>" % inline), {})})
    ).run()

    kinds = [s["discovery"] for s in
             json.loads(result.artifact.data)["pages"][0]["scripts"]]
    assert "inline-reference" not in kinds


def test_every_script_records_how_it_was_found():
    page = html('<script src="/a.js"></script>',
                '<link rel="preload" as="script" href="/b.js"/>')
    result = collector([PAGE], transport=FakePage({PAGE: (page, {})})).run()

    scripts = json.loads(result.artifact.data)["pages"][0]["scripts"]
    assert {s["discovery"] for s in scripts} == {"script-tag", "preload"}


def test_inline_blocks_can_be_authorized_as_a_class():
    """Build-generated inline blocks change hash every deploy.

    Authorizing each one individually would mean a definition change per
    release, so the list allows an `inline:` class entry - and the hashes stay
    in the artifact, so drift is still visible.
    """
    result = collector(
        [PAGE],
        authorized=[{"match": "inline:",
                     "justification": "Framework-emitted inline bootstrap."}],
        transport=FakePage({PAGE: (html("<script>var a=1;</script>"), {})}),
    ).run()

    assert result.status == "pass"
    entry = json.loads(result.artifact.data)["pages"][0]["scripts"][0]
    assert entry["authorized"] is True
    assert len(entry["inline_sha256"]) == 64, "the hash is still recorded"

"""Full-redirect proof: not a payment page, and every donate link lands on the provider."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce.collectors.web_redirect import RedirectCollector  # noqa: E402

CLEAN = b"""<html><body><a href="/give">Donate now</a><a href="/about">About</a>
<script src="/_next/static/app.js"></script></body></html>"""
FORM = b"""<html><body><form method="post" action="/pay"><input name="cardNumber"><input name="cvv"></form></body></html>"""
IFRAME = b"""<html><body><a href="https://donate.giveflow.example/example">Give</a><iframe src="https://checkout.giveflow.example/x"></iframe></body></html>"""


def fake(routes):
    def fetch(url):
        for k in sorted(routes, key=len, reverse=True):
            if url.startswith(k):
                return routes[k]
        return 404, {}, b""
    return fetch


def definition():
    return {"id": "web-redirect-to-giveflow", "system": "internal-apps", "kind": "api", "module": "m",
            "config": {"pages": ["https://donate.example.org/"], "provider_domains": ["giveflow.example"]},
            "satisfies": [{"control": "PCI-6.4.3"}]}


def test_clean_page_with_redirect_chain_passes():
    fetch = fake({
        "https://donate.example.org/give": (302, {"location": "https://go.giveflow.example/example"}, b""),
        "https://go.giveflow.example/example": (301, {"location": "https://donate.giveflow.example/example"}, b""),
        "https://donate.giveflow.example/example": (200, {}, b"<html>card form lives here</html>"),
        "https://donate.example.org/": (200, {}, CLEAN),
    })
    r = RedirectCollector(definition(), fetch=fetch).run()
    assert r.status == "pass"
    body = json.loads(r.artifact.data)
    page = body["pages"][0]
    assert page["is_payment_page"] is False and page["embeds_payment_form"] is False
    link = page["donate_links"][0]
    assert [h["status"] for h in link["chain"]] == [302, 301, 200]
    assert link["final"] == "https://donate.giveflow.example/example" and link["lands_on_provider"]
    assert "1 donate link(s) all land on giveflow.example" in r.detail


def test_card_fields_make_it_a_payment_page():
    r = RedirectCollector(definition(), fetch=fake({"https://donate.example.org/": (200, {}, FORM)})).run()
    assert r.status == "fail"
    assert "card-capturing field 'cardNumber'" in r.detail and "cvv" in r.detail


def test_iframe_is_an_embedded_form_even_from_the_provider():
    fetch = fake({"https://donate.example.org/": (200, {}, IFRAME),
                  "https://donate.giveflow.example/example": (200, {}, b"")})
    r = RedirectCollector(definition(), fetch=fetch).run()
    assert r.status == "fail" and "iframe" in r.detail


def test_link_landing_elsewhere_is_a_finding():
    fetch = fake({"https://donate.example.org/": (200, {}, CLEAN),
                  "https://donate.example.org/give": (302, {"location": "https://evil.example.net/"}, b""),
                  "https://evil.example.net/": (200, {}, b"")})
    r = RedirectCollector(definition(), fetch=fetch).run()
    assert r.status == "fail" and "ends at evil.example.net" in r.detail

"""Full-redirect proof - the evidence behind a 6.4.3 / 11.6.1 Not Applicable.

When donation pages move to a hosted payment page (GiveFlow) by full redirect,
6.4.3 and 11.6.1 stop applying to this entity's pages: both requirements
govern scripts on a *payment page*, and a page that captures no account data
and submits none is not one. The QSA accepts that determination on evidence,
and the evidence is exactly two facts, checked on every page, every quarter:

1. The page is not a payment page and does not embed one. No form field that
   could take a card number, expiry or CVV; no iframe from anywhere; no
   script from a payment provider that could render card fields in place.
   An embedded form or iframe would make the page the *parent* of a payment
   form, and v4.0.1 puts the parent page back in scope.
2. Every donate link on the page actually sends the donor to the provider.
   The redirect chain is followed hop by hop (never auto-followed, so each
   hop is recorded) and the final host must be one of the configured
   provider domains. The page that holds the link is a security-impacting
   system precisely because this target could be changed; recording it
   each quarter is the 11.5.2-style change detection for that risk.

Either fact failing is a finding and fails the run. It reads only what the
server sends, like the script inventory; a card form injected by JavaScript
after load would need a browser engine to see, and the artifact says so.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from typing import Callable, Dict, List, Optional, Tuple

from ..http import ssl_context
from .base import Artifact, Collector, Result, now_iso

#: Input names, ids or autocomplete tokens that would capture account data.
CARD_FIELD = re.compile(
    r"(cc-?(number|exp|csc|name)|card(number|num|_no|-no)?|pan\b|cvv|cvc|csc|"
    r"expir|exp-?(month|year|date)|security-?code)", re.I)
#: Script hosts of payment providers whose JS renders card fields in place.
#: Presence means an embedded form, which is the thing a full redirect is not.
EMBEDDED_PROVIDERS = ("js.stripe.com", "checkout.stripe.com", "js.braintreegateway.com",
                      "www.paypal.com/sdk", "js.squareup.com", "pay.google.com", "applepay",
                      "checkout.giveflow", "js.giveflow", "widget.giveflow", "embed.giveflow")
DONATE_TEXT = re.compile(r"\b(donate|give|giving|gift|support|pledge)\b", re.I)
MAX_HOPS = 8


class _PageFinder(HTMLParser):
    """Inputs, forms, iframes, scripts and anchors on one page."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.inputs: List[dict] = []
        self.forms: List[dict] = []
        self.iframes: List[str] = []
        self.scripts: List[str] = []
        self.anchors: List[dict] = []
        self._anchor: Optional[dict] = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("input", "select", "textarea"):
            self.inputs.append({"tag": tag, "type": a.get("type", ""), "name": a.get("name", ""),
                                "id": a.get("id", ""), "autocomplete": a.get("autocomplete", "")})
        elif tag == "form":
            self.forms.append({"action": a.get("action", ""), "method": a.get("method", "get").lower()})
        elif tag == "iframe":
            self.iframes.append(a.get("src", ""))
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "a":
            self._anchor = {"href": a.get("href", ""), "text": ""}
        elif tag == "button" and a.get("formaction"):
            self.anchors.append({"href": a["formaction"], "text": "button"})

    def handle_data(self, data):
        if self._anchor is not None:
            self._anchor["text"] += data

    def handle_endtag(self, tag):
        if tag == "a" and self._anchor is not None:
            self._anchor["text"] = " ".join(self._anchor["text"].split())[:80]
            self.anchors.append(self._anchor)
            self._anchor = None


def fetch_no_redirect(url: str) -> Tuple[int, Dict[str, str], bytes]:
    """One hop: status, headers, body. 3xx is returned, not followed."""

    class _Stop(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(_Stop, urllib.request.HTTPSHandler(context=ssl_context()))
    req = urllib.request.Request(url, headers={"User-Agent": "ce-evidence/1.0"})
    try:
        with opener.open(req, timeout=30) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read(2_000_000)
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, exc.read(2_000_000) if exc.fp else b""


def _host(url: str) -> str:
    return (urllib.parse.urlparse(url).hostname or "").lower()


def _on_provider(url: str, domains: List[str]) -> bool:
    h = _host(url)
    return any(h == d or h.endswith("." + d) for d in domains)


class RedirectCollector(Collector):
    """Prove each configured page is not a payment page and every donate link
    lands on the hosted provider.

    config:
      ``pages``             pages on this entity's domains to check (required)
      ``provider_domains``  hosts the donor must end up on (required)
      ``link_filter``       regex on link text or href to pick donate links;
                            default matches donate/give/gift or a provider href
    """

    kind = "api"

    def __init__(self, definition: dict, fetch: Optional[Callable] = None):
        super().__init__(definition)
        self.pages = [str(p) for p in (self.config.get("pages") or []) if p]
        self.domains = [str(d).lower() for d in (self.config.get("provider_domains") or []) if d]
        self.link_filter = re.compile(self.config.get("link_filter") or DONATE_TEXT.pattern, re.I)
        self.fetch = fetch or fetch_no_redirect

    def run(self) -> Result:
        if not self.pages or not self.domains:
            raise ValueError("collector {}: config.pages and config.provider_domains are required".format(self.id))
        rows, findings = [], []
        for url in self.pages:
            row = self._page(url)
            rows.append(row)
            findings.extend({"page": url, "finding": f} for f in row["findings"])
        body = {
            "collected_at": now_iso(),
            "determination": "full redirect: pages capture no account data and embed no payment form; "
                             "6.4.3 and 11.6.1 apply to the provider's payment page, not these",
            "provider_domains": self.domains,
            "pages": rows,
            "findings": findings,
            "limits": "HTML as served; a form or iframe injected by JavaScript after load is not visible "
                      "to this parse and would need a browser engine",
        }
        links = sum(len(r["donate_links"]) for r in rows)
        return Result(
            status="fail" if findings else "pass",
            artifact=Artifact(filename="{}.json".format(self.id),
                              data=json.dumps(body, indent=2, sort_keys=True).encode("utf-8") + b"\n"),
            detail=("{} page(s) clean, {} donate link(s) all land on {}".format(
                len(rows), links, ", ".join(self.domains)) if not findings
                    else "{} finding(s) across {} page(s): {}".format(
                        len(findings), len(rows), "; ".join(f["finding"] for f in findings)[:160])),
            provenance={"pages": len(rows), "donate_links": links, "provider_domains": self.domains,
                        "method": "HTML parse of each page as served plus hop-by-hop redirect chain "
                                  "of each donate link, never auto-followed"},
        )

    def _page(self, url: str) -> dict:
        status, headers, body = self.fetch(url)
        finder = _PageFinder()
        try:
            finder.feed(body.decode("utf-8", errors="replace"))
        except Exception:  # noqa: BLE001 - a broken page is still a page; report what parsed
            pass
        findings: List[str] = []
        card_inputs = [i for i in finder.inputs
                       if CARD_FIELD.search(" ".join((i["name"], i["id"], i["autocomplete"])))]
        for i in card_inputs:
            findings.append("card-capturing field {!r}".format(i["name"] or i["id"] or i["autocomplete"]))
        for src in finder.iframes:
            findings.append("iframe {!r}".format(src[:80]))
        for src in finder.scripts:
            if any(p in src.lower() for p in EMBEDDED_PROVIDERS):
                findings.append("payment provider script {!r}".format(src[:80]))
        offsite_posts = [f for f in finder.forms if f["method"] == "post" and f["action"] and not _host(f["action"]).endswith(_host(url))]
        for f in offsite_posts:
            findings.append("form posts off-site to {!r}".format(f["action"][:80]))
        donate = [a for a in finder.anchors
                  if a["href"] and (self.link_filter.search(a["text"]) or self.link_filter.search(a["href"])
                                    or _on_provider(a["href"], self.domains))]
        seen, chains = set(), []
        for a in donate:
            target = urllib.parse.urljoin(url, a["href"])
            if target in seen or _host(target) == "":
                continue
            seen.add(target)
            chain = self._chain(target)
            final = chain[-1]["url"] if chain else target
            ok = _on_provider(final, self.domains)
            chains.append({"text": a["text"], "href": a["href"], "chain": chain, "final": final,
                           "lands_on_provider": ok})
            if not ok:
                findings.append("donate link {!r} ends at {} not the provider".format(a["text"] or a["href"], _host(final)))
        return {
            "url": url, "http_status": status,
            "inputs": finder.inputs, "forms": finder.forms, "iframes": finder.iframes,
            "scripts": finder.scripts, "donate_links": chains,
            "is_payment_page": bool(card_inputs), "embeds_payment_form": bool(finder.iframes) or any(
                any(p in s.lower() for p in EMBEDDED_PROVIDERS) for s in finder.scripts),
            "findings": findings,
        }

    def _chain(self, url: str) -> List[dict]:
        hops = []
        current = url
        for _ in range(MAX_HOPS):
            try:
                status, headers, _body = self.fetch(current)
            except Exception as exc:  # noqa: BLE001 - record the failure as the last hop
                hops.append({"url": current, "status": "error", "detail": str(exc)[:120]})
                break
            hop = {"url": current, "status": status}
            location = headers.get("location")
            if 300 <= status < 400 and location:
                hop["location"] = location
                hops.append(hop)
                current = urllib.parse.urljoin(current, location)
                continue
            hops.append(hop)
            break
        return hops

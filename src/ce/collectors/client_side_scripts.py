"""Payment page script inventory - Requirement 6.4.3.

6.4.3 asks three things of every script that runs in a consumer's browser on a
payment page: that a method confirms each is AUTHORIZED, that a method assures
its INTEGRITY, and that an INVENTORY is maintained with written justification
for why each is necessary. The assessor's ask for 6.4.3.b is simply "provide
inventory records"; for 6.4.3.a it opens with "identify all payment page
scripts that are deployed that run in the consumers browsers".

Identifying them is a machine's job. In 2025 it was eleven screenshots.

How authorization works here
----------------------------
The authorized list lives in the collector definition, in the repository, with
a written justification per entry. That is the inventory 6.4.3 asks for, and
keeping it in a committed file means adding a script to a payment page is a
reviewable diff rather than a change nobody sees. The collector compares what
is actually served against that list; anything unlisted is an unauthorized
script and fails the run. The comparison IS the method 6.4.3.a asks for.

What this does NOT do
---------------------
It is not a tamper-detection mechanism and must not be presented as one.
11.6.1 asks for configuration settings showing a mechanism that alerts on
unauthorized modification, evaluates HTTP headers and page content, and runs at
least weekly - and 11.6.1.b explicitly wants a person able to demonstrate that
configuration. That is the client-side security product's console, not this.

It also reads only what the server sends. Scripts injected later by other
JavaScript are invisible to an HTML parse; catching those needs a real browser
engine. The artifact says so rather than implying full coverage, because an
inventory that silently omits runtime-injected scripts is worse than one that
admits its boundary.
"""

from __future__ import annotations

import hashlib
import json
import re
from html.parser import HTMLParser
from typing import Dict, List, Optional
from urllib.parse import urlparse

from ..http import HttpError, Transport
from .base import Artifact, Collector, Result, now_iso

#: Response headers that bear on client-side script security. CSP is the one
#: that matters - a restrictive script-src is itself an authorization control.
SECURITY_HEADERS = (
    "content-security-policy",
    "content-security-policy-report-only",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)

#: Substrings identifying a client-side security product in a script URL.
#: Presence proves the agent is DEPLOYED on the page - not that it is
#: configured correctly, which is a different question and a different control.
MONITORS = {
    # Source Defense serves its agent from sdiapi.com and calls the loader
    # "vice_loader" - the corporate domain never appears in the tag, which is
    # why matching on sourcedefense.com alone finds nothing.
    "source-defense": ("sdiapi.com", "vice_loader", "sourcedefense.com"),
    "human-security": ("humansecurity.com", "perimeterx"),
    "akamai-script-protection": ("akamai", "akamaihd.net/script"),
    "jscrambler": ("jscrambler.com",),
}


#: A URL inside an inline script body that will be loaded as script. Next.js's
#: <Script> component queues its sources this way - the tag in the HTML is an
#: inline push into self.__next_s, and the actual src never appears as a
#: <script src> attribute anywhere on the page.
_URL_IN_JS = re.compile(
    r"""["'](//[^"'\s]+?|https?://[^"'\s]+?)["']""")


class _ScriptFinder(HTMLParser):
    """Collects every script a page DECLARES, by all three routes.

    Reading <script src> alone is not enough on a modern framework page, and
    the failure is silent. Three routes matter:

    ``script-tag``
        A <script src> element, or an inline block.
    ``preload``
        <link rel="preload" as="script"> - a declaration that the browser will
        fetch and run this, made in the head before the tag exists.
    ``inline-reference``
        A URL inside an inline script body. Heuristic, and labelled as such,
        but it is how Next.js's <Script> component declares third-party
        sources - including, on these payment pages, the client-side security
        agent itself. Missing it reported the monitor as absent on pages where
        the vendor console shows it running.
    """

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.scripts: List[dict] = []
        self._open: Optional[dict] = None
        self._buffer: List[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "link":
            attributes = {k.lower(): (v or "") for k, v in attrs}
            rel = attributes.get("rel", "").lower()
            as_ = attributes.get("as", "").lower()
            href = attributes.get("href")
            if href and (as_ == "script" or "modulepreload" in rel):
                self.scripts.append({
                    "src": href, "integrity": attributes.get("integrity") or None,
                    "crossorigin": attributes.get("crossorigin") or None,
                    "type": None, "nonce_present": False,
                    "async": False, "defer": False,
                    "discovery": "preload",
                })
            return
        if tag.lower() != "script":
            return
        attributes = {k.lower(): (v or "") for k, v in attrs}
        record = {
            "src": attributes.get("src") or None,
            "integrity": attributes.get("integrity") or None,
            "crossorigin": attributes.get("crossorigin") or None,
            "type": attributes.get("type") or None,
            "nonce_present": "nonce" in attributes,
            "async": "async" in attributes,
            "defer": "defer" in attributes,
        }
        record["discovery"] = "script-tag"
        if record["src"]:
            self.scripts.append(record)
            self._open = None
        else:
            self._open = record
            self._buffer = []

    def handle_data(self, data):
        if self._open is not None:
            self._buffer.append(data)

    def handle_endtag(self, tag):
        if tag.lower() != "script" or self._open is None:
            return
        body = "".join(self._buffer)
        # The body is hashed and measured, never stored. Inline blocks on a
        # payment page can carry keys, tokens and personal data, and an
        # evidence store is the wrong place for any of it.
        self._open["inline_sha256"] = hashlib.sha256(
            body.encode("utf-8", "replace")).hexdigest()
        self._open["inline_bytes"] = len(body.encode("utf-8", "replace"))
        self.scripts.append(self._open)
        # Sources this inline block will load. Only .js and known loader paths
        # count - matching every URL in a bundle would flood the inventory with
        # API endpoints and image hosts, which are not scripts.
        for match in _URL_IN_JS.finditer(body):
            url = match.group(1)
            if not (url.endswith(".js") or "loader" in url.lower()):
                continue
            self.scripts.append({
                "src": url, "integrity": None, "crossorigin": None,
                "type": None, "nonce_present": False, "async": False,
                "defer": False, "discovery": "inline-reference",
            })
        self._open = None
        self._buffer = []


class PaymentPageScriptCollector(Collector):
    """Enumerate scripts on each payment page and check them against the list.

    config:
      ``pages``       full URLs to fetch (required)
      ``authorized``  list of {match, justification, owner} (required for a pass)
      ``expect_monitor``  monitor key that must be present, e.g. source-defense
    """

    kind = "api"

    def __init__(self, definition: dict, transport: Optional[Transport] = None):
        super().__init__(definition)
        self.transport = transport or Transport(min_interval=0.5)
        self.pages = [str(p).strip() for p in (self.config.get("pages") or []) if p]
        self.authorized = list(self.config.get("authorized") or [])
        self.expect_monitor = (self.config.get("expect_monitor") or "").strip()

    # -- helpers ----------------------------------------------------------

    def _authorization(self, script: dict) -> Optional[dict]:
        """The authorized-list entry covering this script, if any."""
        target = script.get("src") or ("inline:" + (script.get("inline_sha256") or ""))
        for entry in self.authorized:
            pattern = str(entry.get("match") or "")
            if not pattern:
                continue
            if pattern in target or re.search(re.escape(pattern), target):
                return entry
        return None

    @staticmethod
    def _monitors_in(scripts: List[dict]) -> List[str]:
        found = []
        for key, needles in MONITORS.items():
            for script in scripts:
                src = (script.get("src") or "").lower()
                if any(needle in src for needle in needles):
                    found.append(key)
                    break
        return sorted(found)

    def _page(self, url: str) -> dict:
        try:
            status, body, headers = self.transport.request(
                "GET", url,
                headers={"User-Agent": "Compliance-Engine",
                         "Accept": "text/html"},
                expect_json=False)
        except HttpError as exc:
            return {"url": url, "reachable": False,
                    "detail": "HTTP {}".format(exc.status)}
        except Exception as exc:  # noqa: BLE001 - DNS, TLS, timeout are all data
            return {"url": url, "reachable": False,
                    "detail": type(exc).__name__}

        html = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
        finder = _ScriptFinder()
        finder.feed(html)
        page_host = (urlparse(url).hostname or "").lower()

        scripts = []
        for script in finder.scripts:
            src = script.get("src")
            host = (urlparse(src).hostname or "").lower() if src else None
            entry = self._authorization(script)
            scripts.append(dict(
                script,
                third_party=bool(host) and host != page_host,
                host=host,
                authorized=entry is not None,
                justification=(entry or {}).get("justification"),
                owner=(entry or {}).get("owner"),
                # SRI is the integrity method 6.4.3 asks about. Absence on a
                # third-party script is the interesting case: the content can
                # change under you with no signal.
                integrity_pinned=bool(script.get("integrity")),
            ))

        lower = {k.lower(): v for k, v in (headers or {}).items()}
        return {
            "url": url,
            "reachable": True,
            "status": status,
            "script_count": len(scripts),
            "scripts": scripts,
            "monitors_detected": self._monitors_in(scripts),
            "security_headers": {
                name: lower.get(name) for name in SECURITY_HEADERS
                if lower.get(name)
            },
        }

    # -- run --------------------------------------------------------------

    def run(self) -> Result:
        if not self.pages:
            raise ValueError(
                "collector {}: config.pages must list at least one payment "
                "page URL".format(self.id))

        pages = [self._page(url) for url in self.pages]
        reachable = [p for p in pages if p.get("reachable")]
        unreachable = [p["url"] for p in pages if not p.get("reachable")]
        unauthorized = [
            {"page": p["url"], "src": s.get("src"),
             "inline_sha256": s.get("inline_sha256")}
            for p in reachable for s in p["scripts"] if not s["authorized"]
        ]
        missing_monitor = []
        if self.expect_monitor:
            missing_monitor = [
                p["url"] for p in reachable
                if self.expect_monitor not in p["monitors_detected"]
            ]
        unpinned = [
            s for p in reachable for s in p["scripts"]
            if s.get("third_party") and not s["integrity_pinned"]
        ]

        body = {
            "collected_at": now_iso(),
            "pages": pages,
            "authorized_list": self.authorized,
            "expect_monitor": self.expect_monitor or None,
            "coverage_note": "server-rendered HTML only; scripts injected at "
                             "runtime by other JavaScript are not visible to "
                             "this method",
        }

        problems = []
        if unreachable:
            problems.append("{} page(s) unreachable".format(len(unreachable)))
        if unauthorized:
            problems.append("{} unauthorized script(s)".format(len(unauthorized)))
        if missing_monitor:
            problems.append("{} page(s) without {}".format(
                len(missing_monitor), self.expect_monitor))

        return Result(
            status="fail" if problems else "pass",
            artifact=Artifact(
                filename="payment-page-scripts.json",
                data=json.dumps(body, indent=2, sort_keys=True).encode("utf-8") + b"\n",
                content_type="application/json",
            ),
            detail="; ".join(problems) if problems else
                   "{} script(s) across {} page(s), all authorized".format(
                       sum(p["script_count"] for p in reachable), len(reachable)),
            provenance={
                "pages_requested": len(self.pages),
                "pages_reachable": len(reachable),
                "scripts_total": sum(p["script_count"] for p in reachable),
                "scripts_unauthorized": len(unauthorized),
                "third_party_without_sri": len(unpinned),
                "monitors_expected": self.expect_monitor or "none",
                "pages_missing_monitor": len(missing_monitor),
                "method": "HTTP GET, server-rendered HTML parsed for <script>",
                "limitation": "runtime-injected scripts are not observable "
                              "without a browser engine",
                "redaction": "inline script bodies are hashed and measured, "
                             "never stored",
            },
        )

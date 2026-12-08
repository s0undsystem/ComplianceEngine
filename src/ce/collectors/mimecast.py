"""Mimecast Awareness Training: phishing simulations and the awareness programme.

The API application is scoped to the Awareness Training product, so this is
what it can read: every phishing campaign with its template, landing page
and outcome counts, the per-user outcome of each campaign (sent, opened,
clicked, reported) with the training modules assigned and completed, and the
company safe-score roll-up that shows programme coverage per person. It is
the phishing-simulation and programme-records evidence for 12.6.3; nothing
here touches mail content or gateway policy.

Auth is OAuth client credentials against ``/oauth/token``; the token lives
for thirty minutes and is minted per run. Every call is a POST with a JSON
body, paginated through ``meta.pagination.next``.

Request kinds (``kind`` on each entry under ``config.requests``):

``post``          POST ``path`` with ``body`` (default ``{"data": []}``),
                  following pagination.
``per_campaign``  POST ``path`` once per campaign returned by the request
                  named in ``campaigns``, with ``{"id": <campaign id>}``;
                  rows are grouped by campaign.
"""

from __future__ import annotations

import json
import os
import urllib.parse
from typing import Dict, List, Optional

from ..http import HttpError, Transport
from .base import Artifact, Collector, Result, now_iso

BASE_ENV, ID_ENV, SECRET_ENV = "MIMECAST_API_BASE", "MIMECAST_CLIENT_ID", "MIMECAST_CLIENT_SECRET"
DEFAULT_BASE = "https://api.services.mimecast.com"


class MimecastClient:
    def __init__(self, transport: Optional[Transport] = None):
        self.base = (os.environ.get(BASE_ENV) or DEFAULT_BASE).strip().rstrip("/")
        self.client_id = (os.environ.get(ID_ENV) or "").strip()
        self.secret = (os.environ.get(SECRET_ENV) or "").strip()
        self.transport = transport or Transport(min_interval=0.25)
        self._token: Optional[str] = None
        if not self.client_id or not self.secret:
            raise RuntimeError("Mimecast needs {} and {}".format(ID_ENV, SECRET_ENV))

    def token(self) -> str:
        if self._token is None:
            body = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": self.client_id,
                                           "client_secret": self.secret}).encode()
            _s, payload, _h = self.transport.request(
                "POST", self.base + "/oauth/token",
                headers={"Content-Type": "application/x-www-form-urlencoded"}, body=body)
            self._token = payload["access_token"]
        return self._token

    def post(self, path: str, body: Optional[dict] = None, page_size: int = 500) -> List[dict]:
        """All rows of a paginated Mimecast call. A ``fail`` array in the
        payload is raised as an HTTP 400 so the caller records it."""
        body = dict(body or {"data": []})
        body.setdefault("meta", {}).setdefault("pagination", {})["pageSize"] = page_size
        rows: List[dict] = []
        while True:
            _s, payload, _h = self.transport.request(
                "POST", self.base + path,
                headers={"Authorization": "Bearer " + self.token(), "Content-Type": "application/json",
                         "Accept": "application/json"},
                body=json.dumps(body).encode())
            fails = payload.get("fail") or []
            if fails:
                err = (fails[0].get("errors") or [{}])[0]
                raise HttpError(400, self.base + path, "{}: {}".format(err.get("code"), err.get("message")))
            rows.extend(payload.get("data") or [])
            nxt = ((payload.get("meta") or {}).get("pagination") or {}).get("next")
            if not nxt:
                return rows
            body["meta"]["pagination"]["pageToken"] = nxt


class MimecastCollector(Collector):
    kind = "api"

    def __init__(self, definition: dict, client: Optional[MimecastClient] = None):
        super().__init__(definition)
        self.requests = list(self.config.get("requests") or [])
        self._client = client

    @property
    def client(self) -> MimecastClient:
        if self._client is None:
            self._client = MimecastClient()
        return self._client

    def run(self) -> Result:
        if not self.requests:
            raise ValueError("collector {}: config.requests is empty".format(self.id))
        try:
            client = self.client
        except RuntimeError as exc:
            return Result(status="not-collected", detail=str(exc))
        sections: Dict[str, object] = {}
        errors: List[dict] = []
        counts: Dict[str, int] = {}
        for req in self.requests:
            name = req["name"]
            try:
                kind = req.get("kind", "post")
                if kind == "post":
                    rows = client.post(req["path"], req.get("body"))
                    counts[name] = len(rows)
                elif kind == "per_campaign":
                    campaigns = sections.get(req["campaigns"]) or []
                    rows = {}
                    for c in campaigns:
                        if not isinstance(c, dict) or not c.get("id"):
                            continue
                        items = client.post(req["path"], {"data": [{"id": c["id"]}]})
                        flat = [i for r in items for i in (r.get("items") or [r])]
                        rows[c.get("name") or c["id"]] = flat
                    counts[name] = sum(len(v) for v in rows.values())
                else:
                    raise ValueError("unknown request kind {!r}".format(kind))
            except HttpError as exc:
                errors.append({"request": name, "status": exc.status, "detail": (exc.detail or "")[:200]})
                sections[name] = {"error": "HTTP {}".format(exc.status), "detail": (exc.detail or "")[:200]}
                continue
            except Exception as exc:  # noqa: BLE001
                errors.append({"request": name, "status": "error", "detail": str(exc)[:200]})
                sections[name] = {"error": str(exc)[:200]}
                continue
            sections[name] = rows
        if errors and not counts:
            return Result(status="error", detail="every request failed: " + "; ".join(
                "{} ({})".format(e["request"], e["status"]) for e in errors), provenance={"errors": errors})
        body = {"collected_at": now_iso(), "api": client.base, "requests": [dict(r) for r in self.requests],
                "counts": counts, "errors": errors, "data": sections}
        detail = ", ".join("{} {}".format(n, c) for n, c in counts.items())
        if errors:
            detail += "; {} request(s) failed: {}".format(len(errors), ", ".join(e["request"] for e in errors))
        return Result(
            status="pass",
            artifact=Artifact(filename="{}.json".format(self.id),
                              data=json.dumps(body, indent=2, sort_keys=True, default=str).encode("utf-8") + b"\n"),
            detail=detail[:300],
            provenance={"api": client.base, "product": "Awareness Training", "requests": len(self.requests),
                        "succeeded": len(counts), "failed": len(errors),
                        "auth": "OAuth client credentials, application scoped to the Awareness Training product"},
        )

"""Salesforce: security settings, access model, sessions and the setup audit trail.

In 2025 every Salesforce item was a Word document written by the Salesforce
team describing a setting. The same settings are readable through the API,
so this collector reads them: Security Health Check (score, and every
setting beside Salesforce's recommended value), the access model (profiles,
permission sets, assignments, roles), the user population with last login,
every session's TLS protocol and cipher from LoginHistory, and the setup
audit trail for account lifecycle events. Configuration and metadata about
access only: no account, donor or payment records are queried, and the
integration user has no write permission to grant.

Authentication is the OAuth JWT bearer flow: a short assertion signed with
the private key in ``SALESFORCE_PRIVATE_KEY_FILE``, verified by Salesforce
against the certificate on the Connected App, exchanged for a token for the
API-only integration user. No stored secret. The sandbox and production
differ only in the login URL, token endpoint, username and consumer key.

Request kinds (``kind`` on each entry under ``config.requests``):

``soql``      a query against the REST query endpoint, following
              ``nextRecordsUrl``. ``{since}`` in the text becomes an ISO
              datetime ``window_days`` ago (default 92; a request may carry
              its own ``window_days``).
``tooling``   the same against the Tooling API (Security Health Check lives
              there).
``rest``      GET a path under ``/services/data/vXX.X``.
"""

from __future__ import annotations

import json
import os
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional

from ..http import HttpError, Transport
from .base import Artifact, Collector, Result, now_iso

API_VERSION = "v61.0"
LOGIN_ENV, TOKEN_ENV, KEY_ENV, USER_ENV, PK_ENV = (
    "SALESFORCE_LOGIN_URL", "SALESFORCE_TOKEN_URL", "SALESFORCE_CONSUMER_KEY",
    "SALESFORCE_USERNAME", "SALESFORCE_PRIVATE_KEY_FILE")
JWT_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"


class SalesforceIdentity:
    """A token for the integration user, minted once per run via JWT bearer."""

    def __init__(self, transport: Optional[Transport] = None):
        self.login_url = (os.environ.get(LOGIN_ENV) or "https://login.salesforce.com").strip().rstrip("/")
        self.token_url = (os.environ.get(TOKEN_ENV) or "").strip() or self.login_url + "/services/oauth2/token"
        self.consumer_key = (os.environ.get(KEY_ENV) or "").strip()
        self.username = (os.environ.get(USER_ENV) or "").strip()
        self.key_file = os.path.expanduser((os.environ.get(PK_ENV) or "~/.config/ce/salesforce.key").strip())
        self.transport = transport or Transport(min_interval=0.2)
        self._token: Optional[str] = None
        self.instance_url: Optional[str] = None
        missing = [n for n, v in ((KEY_ENV, self.consumer_key), (USER_ENV, self.username)) if not v]
        if missing:
            raise RuntimeError("Salesforce identity needs " + ", ".join(missing))
        if not Path(self.key_file).is_file():
            raise RuntimeError("Salesforce private key not found at {}".format(self.key_file))

    def assertion(self) -> str:
        import jwt  # pyjwt[crypto]
        now = int(time.time())
        claims = {"iss": self.consumer_key, "sub": self.username, "aud": self.login_url, "exp": now + 180}
        return jwt.encode(claims, Path(self.key_file).read_text(), algorithm="RS256")

    def token(self) -> str:
        if self._token is None:
            body = urllib.parse.urlencode({"grant_type": JWT_GRANT, "assertion": self.assertion()}).encode()
            _s, payload, _h = self.transport.request(
                "POST", self.token_url, headers={"Content-Type": "application/x-www-form-urlencoded"}, body=body)
            self._token = payload["access_token"]
            self.instance_url = payload.get("instance_url", "").rstrip("/")
        return self._token

    def get(self, path: str):
        token = self.token()
        url = path if path.startswith("http") else self.instance_url + path
        _s, payload, _h = self.transport.request("GET", url, headers={"Authorization": "Bearer " + token})
        return payload

    def query(self, soql: str, tooling: bool = False) -> List[dict]:
        base = "/services/data/{}/{}query?q=".format(API_VERSION, "tooling/" if tooling else "")
        payload = self.get(base + urllib.parse.quote(soql, safe=""))
        rows: List[dict] = list(payload.get("records") or [])
        while not payload.get("done", True) and payload.get("nextRecordsUrl"):
            payload = self.get(payload["nextRecordsUrl"])
            rows.extend(payload.get("records") or [])
        return [_strip(r) for r in rows]


def _strip(row):
    """Drop the ``attributes`` noise Salesforce adds to every record, recursively."""
    if isinstance(row, dict):
        return {k: _strip(v) for k, v in row.items() if k != "attributes"}
    if isinstance(row, list):
        return [_strip(v) for v in row]
    return row


class SalesforceCollector(Collector):
    """Run the definition's requests against the org."""

    kind = "api"

    def __init__(self, definition: dict, identity: Optional[SalesforceIdentity] = None):
        super().__init__(definition)
        self.requests = list(self.config.get("requests") or [])
        self.window_days = int(self.config.get("window_days") or 92)
        self._identity = identity

    @property
    def identity(self) -> SalesforceIdentity:
        if self._identity is None:
            self._identity = SalesforceIdentity()
        return self._identity

    def run(self) -> Result:
        if not self.requests:
            raise ValueError("collector {}: config.requests is empty".format(self.id))
        try:
            identity = self.identity
        except RuntimeError as exc:
            return Result(status="not-collected", detail=str(exc), provenance={"requests": len(self.requests)})
        def since_for(days: int) -> str:
            return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        since = since_for(self.window_days)
        sections: Dict[str, object] = {}
        errors: List[dict] = []
        counts: Dict[str, int] = {}
        for req in self.requests:
            name = req["name"]
            try:
                kind = req.get("kind", "soql")
                if kind in ("soql", "tooling"):
                    window = since_for(int(req["window_days"])) if req.get("window_days") else since
                    rows = identity.query(req["query"].replace("{since}", window), tooling=(kind == "tooling"))
                elif kind == "rest":
                    payload = identity.get("/services/data/{}{}".format(API_VERSION, req["path"]))
                    rows = payload if isinstance(payload, list) else [payload]
                else:
                    raise ValueError("unknown request kind {!r}".format(kind))
            except HttpError as exc:
                errors.append({"request": name, "status": exc.status, "detail": (exc.detail or "")[:200]})
                sections[name] = {"error": "HTTP {}".format(exc.status), "detail": (exc.detail or "")[:200]}
                continue
            except Exception as exc:  # noqa: BLE001 - one bad query must not sink the snapshot
                errors.append({"request": name, "status": "error", "detail": str(exc)[:200]})
                sections[name] = {"error": str(exc)[:200]}
                continue
            sections[name] = rows
            counts[name] = len(rows)
        if errors and not counts:
            return Result(status="error", detail="every request failed: " + "; ".join(
                "{} ({})".format(e["request"], e["status"]) for e in errors),
                provenance={"requests": len(self.requests), "errors": errors})
        body = {"collected_at": now_iso(), "org": identity.instance_url, "user": identity.username,
                "window_since": since, "api_version": API_VERSION,
                "requests": [dict(r) for r in self.requests], "counts": counts, "errors": errors, "data": sections}
        detail = ", ".join("{} {}".format(n, c) for n, c in counts.items())
        if errors:
            detail += "; {} request(s) failed: {}".format(len(errors), ", ".join(e["request"] for e in errors))
        return Result(
            status="pass",
            artifact=Artifact(filename="{}.json".format(self.id),
                              data=json.dumps(body, indent=2, sort_keys=True, default=str).encode("utf-8") + b"\n"),
            detail=detail[:300],
            provenance={"org": identity.instance_url, "user": identity.username, "requests": len(self.requests),
                        "succeeded": len(counts), "failed": len(errors),
                        "auth": "OAuth JWT bearer, API-only integration user, no stored secret",
                        "note": "configuration and access metadata only; no account, donor or payment records"},
        )

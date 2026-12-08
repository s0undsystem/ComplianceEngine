"""GitHub App authentication, with a personal token as the fallback.

A personal access token is owned by a PERSON. Handing one over means a
developer's credential ends up doing automation: it carries their access, it
attributes every call to them, and it dies when they leave or rotate it. That
is the wrong shape for evidence collection, and it is why every compliance
vendor that reads GitHub - Drata and Vanta among them - installs an App
instead.

An App belongs to nobody. It is installed on the organisation, scoped to named
repositories, visible in the org's own settings, and revocable in one click. It
consumes no seat. When a maintainer leaves, nothing happens.

The exchange
------------
1. Sign a short JWT with the App's RSA private key. It proves "I am App N".
2. Trade it for an INSTALLATION token, scoped to one installation.
3. Use that token as a bearer for an hour, then repeat.

Installation tokens expire in an hour, which is the quiet advantage: there is
no long-lived secret sitting in a `.env` at all. The private key is the only
durable material, and it never leaves this process.

Signing needs RS256, so this is the one part of the engine that needs a crypto
library. It is an OPTIONAL extra rather than a core dependency - the install
story stays "only pyyaml is required", and a runtime without it degrades to a
clear message rather than an ImportError halfway through a collection run.
"""

from __future__ import annotations

import os
import time
from typing import Optional, Tuple

from .http import HttpError, Transport

API = "https://api.github.com"
ACCEPT = "application/vnd.github+json"
API_VERSION = "2022-11-28"

APP_ID_ENV = "GITHUB_APP_ID"
INSTALLATION_ENV = "GITHUB_APP_INSTALLATION_ID"
KEY_ENV = "GITHUB_APP_PRIVATE_KEY"
KEY_FILE_ENV = "GITHUB_APP_PRIVATE_KEY_FILE"
TOKEN_ENV = "GITHUB_TOKEN"

#: GitHub rejects a JWT older than ten minutes. Nine leaves room for clock
#: skew in both directions without ever presenting an expired assertion.
JWT_TTL = 9 * 60
#: Renew this long before the installation token actually expires, so a slow
#: collection run cannot have a token die mid-flight.
RENEW_MARGIN = 5 * 60

AUTH_MODES = ("github-app", "token")


class GitHubAuthError(RuntimeError):
    """Authentication is not configured, or cannot be completed."""


def detect_auth_mode() -> str:
    """Which credential this runtime can present, strongest first.

    An App outranks a personal token deliberately: if both are configured, the
    one that is not somebody's personal credential wins.
    """
    # An App id set at all means the operator intended an App. Falling back to
    # token mode because the key could not be read would replace a precise
    # complaint - "that PEM path does not exist" - with a generic one about
    # having no credential, and send somebody looking in the wrong place.
    if (os.environ.get(APP_ID_ENV) or "").strip():
        return "github-app"
    return "token"


def _private_key() -> Optional[str]:
    """The App's PEM, from the environment or a file it points at.

    A file is the better habit locally - a multi-line PEM in a `.env` is easy
    to corrupt - but CI secrets are strings, so both are accepted.
    """
    inline = os.environ.get(KEY_ENV)
    if inline and inline.strip():
        # A PEM pasted into an env var often arrives with literal \n.
        return inline.strip().replace("\\n", "\n")
    path = (os.environ.get(KEY_FILE_ENV) or "").strip()
    if path:
        expanded = os.path.expanduser(path)
        if os.path.isfile(expanded):
            with open(expanded, "r", encoding="utf-8") as handle:
                return handle.read()
        raise GitHubAuthError(
            "{} points at {}, which does not exist".format(KEY_FILE_ENV, path))
    return None


class GitHubAuth:
    """Supplies an Authorization header, refreshing an installation token."""

    def __init__(self, transport: Optional[Transport] = None,
                 mode: Optional[str] = None, now=time.time):
        self.transport = transport or Transport(min_interval=0.15)
        self.mode = mode or detect_auth_mode()
        self.now = now
        self._token: Optional[str] = None
        self._expires_at: float = 0.0

    # -- public -----------------------------------------------------------

    def header(self) -> str:
        """``Bearer <token>``, minted or reused as appropriate."""
        if self.mode == "token":
            token = (os.environ.get(TOKEN_ENV) or "").strip()
            if not token:
                raise GitHubAuthError(
                    "no GitHub credential. Set {} and {} for an App, or {} for "
                    "a personal token.".format(APP_ID_ENV, KEY_ENV, TOKEN_ENV))
            return "Bearer " + token
        return "Bearer " + self._installation_token()

    def describe(self) -> dict:
        """What the envelope should record about how this run authenticated."""
        if self.mode == "token":
            return {"auth_mode": "token",
                    "auth_note": "personal access token; calls are attributed "
                                 "to the account that issued it"}
        return {
            "auth_mode": "github-app",
            "app_id": (os.environ.get(APP_ID_ENV) or "").strip(),
            "installation_id": (os.environ.get(INSTALLATION_ENV) or "").strip(),
            "auth_note": "GitHub App installation token, valid one hour; no "
                         "long-lived credential and no personal account involved",
        }

    # -- the exchange -----------------------------------------------------

    def _installation_token(self) -> str:
        if self._token and self.now() < self._expires_at - RENEW_MARGIN:
            return self._token
        installation = (os.environ.get(INSTALLATION_ENV) or "").strip()
        if not installation:
            installation = str(self._sole_installation())
        status, payload, _headers = self.transport.request(
            "POST",
            "{}/app/installations/{}/access_tokens".format(API, installation),
            headers={
                "Authorization": "Bearer " + self._app_jwt(),
                "Accept": ACCEPT,
                "X-GitHub-Api-Version": API_VERSION,
                "User-Agent": "Compliance-Engine",
            },
        )
        if status not in (200, 201) or not (payload or {}).get("token"):
            raise GitHubAuthError(
                "installation {} did not return a token".format(installation))
        self._token = payload["token"]
        # Trust the server's expiry rather than assuming an hour.
        self._expires_at = _parse_expiry(payload.get("expires_at"), self.now())
        return self._token

    def _sole_installation(self) -> int:
        """The installation id, when the App is installed exactly once.

        Convenience for the common case. If the App is installed on more than
        one organisation this refuses rather than guessing - collecting
        evidence from the wrong org would be worse than failing.
        """
        status, payload, _h = self.transport.request(
            "GET", API + "/app/installations",
            headers={"Authorization": "Bearer " + self._app_jwt(),
                     "Accept": ACCEPT,
                     "X-GitHub-Api-Version": API_VERSION,
                     "User-Agent": "Compliance-Engine"})
        installations = payload if isinstance(payload, list) else []
        if len(installations) == 1:
            return installations[0]["id"]
        raise GitHubAuthError(
            "the App has {} installations; set {} to say which one".format(
                len(installations), INSTALLATION_ENV))

    def _app_jwt(self) -> str:
        key = _private_key()
        app_id = (os.environ.get(APP_ID_ENV) or "").strip()
        if not (key and app_id):
            raise GitHubAuthError(
                "github-app mode needs {} and one of {} / {}".format(
                    APP_ID_ENV, KEY_ENV, KEY_FILE_ENV))
        try:
            import jwt  # noqa: PLC0415 - optional extra, imported where used
        except ImportError as exc:
            raise GitHubAuthError(
                "GitHub App auth needs PyJWT with its crypto extra. Install "
                "the 'github' extra, or use a personal token via {} "
                "instead.".format(TOKEN_ENV)) from exc
        issued = int(self.now()) - 60  # backdated against clock skew
        return jwt.encode(
            {"iat": issued, "exp": issued + JWT_TTL, "iss": app_id},
            key, algorithm="RS256")


def _parse_expiry(stamp: Optional[str], fallback_now: float) -> float:
    """``expires_at`` as an epoch, or an hour from now if it cannot be read."""
    if not stamp:
        return fallback_now + 3600
    try:
        from datetime import datetime, timezone

        cleaned = stamp.replace("Z", "+00:00")
        return datetime.fromisoformat(cleaned).replace(
            tzinfo=timezone.utc).timestamp()
    except Exception:  # noqa: BLE001 - a bad stamp must not fail the run
        return fallback_now + 3600

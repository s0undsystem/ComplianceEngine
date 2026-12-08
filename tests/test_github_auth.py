"""GitHub App authentication.

No network and no real App. The transport is injected and the clock is passed
in, so token caching and renewal are exercised deterministically rather than by
waiting an hour.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ce.github_auth import (  # noqa: E402
    APP_ID_ENV, INSTALLATION_ENV, KEY_ENV, KEY_FILE_ENV, TOKEN_ENV,
    GitHubAuth, GitHubAuthError, detect_auth_mode)

jwt = pytest.importorskip("jwt", reason="GitHub App auth needs the github extra")
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402


@pytest.fixture(scope="module")
def pem():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()).decode()


class Recorder:
    def __init__(self, token="ghs_installation", expires="2030-01-01T01:00:00Z"):
        self.calls = []
        self.token = token
        self.expires = expires
        self.mints = 0

    def request(self, method, url, headers=None, body=None, expect_json=True):
        self.calls.append((method, url, dict(headers or {})))
        if url.endswith("/access_tokens"):
            self.mints += 1
            return 201, {"token": self.token, "expires_at": self.expires}, {}
        if url.endswith("/app/installations"):
            return 200, [{"id": 555}], {}
        return 200, {}, {}


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for var in (APP_ID_ENV, INSTALLATION_ENV, KEY_ENV, KEY_FILE_ENV, TOKEN_ENV):
        monkeypatch.delenv(var, raising=False)


# -- mode detection ---------------------------------------------------------


def test_an_app_outranks_a_personal_token(monkeypatch, pem):
    """If both are configured, the credential that is nobody's personal one wins."""
    monkeypatch.setenv(TOKEN_ENV, "ghp_personal")
    monkeypatch.setenv(APP_ID_ENV, "12345")
    monkeypatch.setenv(KEY_ENV, pem)
    assert detect_auth_mode() == "github-app"


def test_a_token_alone_is_token_mode(monkeypatch):
    monkeypatch.setenv(TOKEN_ENV, "ghp_personal")
    assert detect_auth_mode() == "token"


def test_no_credential_at_all_explains_both_options(monkeypatch):
    auth = GitHubAuth(Recorder(), mode="token")
    with pytest.raises(GitHubAuthError) as exc:
        auth.header()
    assert APP_ID_ENV in str(exc.value)
    assert TOKEN_ENV in str(exc.value)


# -- the exchange -----------------------------------------------------------


def test_it_trades_a_signed_jwt_for_an_installation_token(monkeypatch, pem):
    monkeypatch.setenv(APP_ID_ENV, "12345")
    monkeypatch.setenv(INSTALLATION_ENV, "999")
    monkeypatch.setenv(KEY_ENV, pem)
    recorder = Recorder()
    auth = GitHubAuth(recorder, now=lambda: 1_000_000.0)

    assert auth.header() == "Bearer ghs_installation"
    method, url, headers = recorder.calls[0]
    assert method == "POST" and url.endswith("/app/installations/999/access_tokens")
    # The assertion presented is a real RS256 JWT issued by this app id.
    presented = headers["Authorization"].removeprefix("Bearer ")
    claims = jwt.decode(presented, options={"verify_signature": False})
    assert claims["iss"] == "12345"
    assert claims["exp"] > claims["iat"]


def test_the_installation_token_is_reused_until_it_nears_expiry(monkeypatch, pem):
    monkeypatch.setenv(APP_ID_ENV, "12345")
    monkeypatch.setenv(INSTALLATION_ENV, "999")
    monkeypatch.setenv(KEY_ENV, pem)
    recorder = Recorder(expires="2030-01-01T01:00:00Z")
    clock = {"t": 1_000_000.0}
    auth = GitHubAuth(recorder, now=lambda: clock["t"])

    auth.header()
    auth.header()
    auth.header()
    assert recorder.mints == 1, "a valid token must not be re-minted per call"


def test_it_renews_before_the_token_actually_expires(monkeypatch, pem):
    """Renewal margin exists so a long run cannot have a token die mid-flight."""
    import datetime

    monkeypatch.setenv(APP_ID_ENV, "12345")
    monkeypatch.setenv(INSTALLATION_ENV, "999")
    monkeypatch.setenv(KEY_ENV, pem)
    expiry = datetime.datetime(2030, 1, 1, 1, 0, tzinfo=datetime.timezone.utc)
    recorder = Recorder(expires="2030-01-01T01:00:00Z")
    clock = {"t": expiry.timestamp() - 3600}
    auth = GitHubAuth(recorder, now=lambda: clock["t"])

    auth.header()
    assert recorder.mints == 1
    clock["t"] = expiry.timestamp() - 60      # inside the renewal margin
    auth.header()
    assert recorder.mints == 2


def test_a_single_installation_is_discovered_rather_than_demanded(monkeypatch, pem):
    monkeypatch.setenv(APP_ID_ENV, "12345")
    monkeypatch.setenv(KEY_ENV, pem)
    recorder = Recorder()
    auth = GitHubAuth(recorder, now=lambda: 1_000_000.0)

    assert auth.header() == "Bearer ghs_installation"
    assert any(u.endswith("/app/installations") for _m, u, _h in recorder.calls)


def test_several_installations_refuses_rather_than_guessing(monkeypatch, pem):
    """Collecting evidence from the wrong organisation is worse than failing."""
    monkeypatch.setenv(APP_ID_ENV, "12345")
    monkeypatch.setenv(KEY_ENV, pem)

    class Many(Recorder):
        def request(self, method, url, headers=None, body=None, expect_json=True):
            if url.endswith("/app/installations"):
                return 200, [{"id": 1}, {"id": 2}], {}
            return super().request(method, url, headers, body, expect_json)

    auth = GitHubAuth(Many(), now=lambda: 1_000_000.0)
    with pytest.raises(GitHubAuthError) as exc:
        auth.header()
    assert INSTALLATION_ENV in str(exc.value)


# -- key handling -----------------------------------------------------------


def test_a_pem_from_a_file_is_accepted(monkeypatch, pem, tmp_path):
    path = tmp_path / "app.pem"
    path.write_text(pem)
    monkeypatch.setenv(APP_ID_ENV, "12345")
    monkeypatch.setenv(INSTALLATION_ENV, "999")
    monkeypatch.setenv(KEY_FILE_ENV, str(path))
    assert GitHubAuth(Recorder(), now=lambda: 1_000_000.0).header()


def test_escaped_newlines_in_an_env_var_pem_are_repaired(monkeypatch, pem):
    """A PEM pasted into a .env commonly arrives with literal backslash-n."""
    monkeypatch.setenv(APP_ID_ENV, "12345")
    monkeypatch.setenv(INSTALLATION_ENV, "999")
    monkeypatch.setenv(KEY_ENV, pem.replace("\n", "\\n"))
    assert GitHubAuth(Recorder(), now=lambda: 1_000_000.0).header()


def test_a_missing_key_file_says_so(monkeypatch):
    monkeypatch.setenv(APP_ID_ENV, "12345")
    monkeypatch.setenv(KEY_FILE_ENV, "/nowhere/app.pem")
    with pytest.raises(GitHubAuthError) as exc:
        GitHubAuth(Recorder()).header()
    assert "does not exist" in str(exc.value)


# -- what the envelope records ----------------------------------------------


def test_the_envelope_records_which_credential_was_used(monkeypatch, pem):
    monkeypatch.setenv(APP_ID_ENV, "12345")
    monkeypatch.setenv(INSTALLATION_ENV, "999")
    monkeypatch.setenv(KEY_ENV, pem)
    described = GitHubAuth(Recorder()).describe()
    assert described["auth_mode"] == "github-app"
    assert described["app_id"] == "12345"

    monkeypatch.delenv(APP_ID_ENV)
    monkeypatch.setenv(TOKEN_ENV, "ghp_x")
    described = GitHubAuth(Recorder(), mode="token").describe()
    assert described["auth_mode"] == "token"
    assert "attributed to the account" in described["auth_note"]

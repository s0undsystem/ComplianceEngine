"""Shared HTTP plumbing for the collectors and stores.

stdlib ``urllib`` rather than ``requests``: Compliance Engine's install story is "only
pyyaml is required" and a JSON API loop does not justify breaking it.

TLS verification is never disabled. ``certifi`` supplies the CA bundle when it
is installed, because framework Python on macOS frequently ships without one
and the stdlib default then raises CERTIFICATE_VERIFY_FAILED. A compliance tool
that silently stopped checking certificates would be worse than one that fails
loudly, so the failure path explains the fix instead of working around it.
"""

from __future__ import annotations

import json
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional, Tuple

_SSL_CONTEXT: Optional[ssl.SSLContext] = None


def ssl_context() -> ssl.SSLContext:
    """A verifying TLS context, built once."""
    global _SSL_CONTEXT
    if _SSL_CONTEXT is None:
        try:
            import certifi

            _SSL_CONTEXT = ssl.create_default_context(cafile=certifi.where())
        except ImportError:
            _SSL_CONTEXT = ssl.create_default_context()
    return _SSL_CONTEXT


class HttpError(RuntimeError):
    """A non-retryable HTTP failure, carrying whatever the server explained."""

    def __init__(self, status: int, url: str, detail: str = ""):
        self.status = status
        self.url = url
        self.detail = detail
        super().__init__("HTTP {} for {}{}".format(
            status, url, ": " + detail if detail else ""))


class Transport:
    """Rate-paced HTTP with retry on 429 and 5xx.

    Injectable: tests pass a fake with the same ``request`` signature, so the
    clients above can be exercised without a live tenant or credentials.
    """

    def __init__(self, min_interval: float = 0.0, max_retries: int = 5,
                 verbose: bool = False, ca_file: Optional[str] = None):
        self.min_interval = min_interval
        self.max_retries = max_retries
        self.verbose = verbose
        # A private CA for endpoints that do not chain to a public root - a
        # firewall's management interface, typically. Verification still
        # happens; it just trusts this file instead of the system bundle.
        self._context = ssl.create_default_context(cafile=ca_file) if ca_file else None
        self._last = 0.0
        self.request_count = 0

    def request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[bytes] = None,
        expect_json: bool = True,
    ) -> Tuple[int, Any, Dict[str, str]]:
        """Returns ``(status, parsed_or_bytes, response_headers)``."""
        for attempt in range(1, self.max_retries + 1):
            self._throttle()
            req = urllib.request.Request(url, method=method, data=body)
            for key, value in (headers or {}).items():
                req.add_header(key, value)
            try:
                with urllib.request.urlopen(
                    req, timeout=120, context=self._context or ssl_context()
                ) as response:
                    self.request_count += 1
                    raw = response.read()
                    payload = _maybe_json(raw) if expect_json else raw
                    return response.status, payload, dict(response.headers)
            except urllib.error.HTTPError as exc:
                wait = self._retry_after(exc, attempt)
                if wait is None:
                    raise HttpError(exc.code, url, _explain(exc)) from exc
                self._log("  {} - retrying in {:.0f}s ({}/{})".format(
                    exc.code, wait, attempt, self.max_retries))
                time.sleep(wait)
            except urllib.error.URLError as exc:
                if isinstance(getattr(exc, "reason", None), ssl.SSLCertVerificationError):
                    raise RuntimeError(
                        "TLS certificate verification failed for {}. Either this "
                        "Python has no usable CA bundle (install certifi into the "
                        "same interpreter) or the endpoint uses a private CA - pass "
                        "its certificate as ca_file. Verification is not disabled "
                        "by design.".format(url)
                    ) from exc
                if attempt == self.max_retries:
                    raise RuntimeError("network error for {}: {}".format(url, exc)) from exc
                time.sleep(2 ** attempt)
        raise RuntimeError("gave up after {} attempts: {}".format(self.max_retries, url))

    def _throttle(self) -> None:
        if not self.min_interval:
            return
        gap = time.monotonic() - self._last
        if gap < self.min_interval:
            time.sleep(self.min_interval - gap)
        self._last = time.monotonic()

    def _retry_after(self, exc: urllib.error.HTTPError, attempt: int) -> Optional[float]:
        if exc.code in (429, 503):
            header = exc.headers.get("Retry-After") if exc.headers else None
            try:
                return float(header) if header else min(60.0, 2 ** attempt)
            except (TypeError, ValueError):
                return min(60.0, 2 ** attempt)
        if exc.code >= 500 and attempt < self.max_retries:
            return float(2 ** attempt)
        return None

    def _log(self, message: str) -> None:
        if self.verbose:
            print(message, file=sys.stderr, flush=True)


def _maybe_json(raw: bytes) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return raw


def _explain(exc: urllib.error.HTTPError) -> str:
    """Pull the API's own error message out of the body, best effort."""
    try:
        raw = exc.read().decode("utf-8")
    except Exception:  # noqa: BLE001 - context only, never the failure itself
        return ""
    try:
        body = json.loads(raw)
    except ValueError:
        # PAN-OS answers in XML: <response status='error' code='403'>
        # <result><msg>API Error: Invalid Credential</msg></result></response>.
        # The <msg> is the whole diagnosis, so surface it rather than a bare
        # status code.
        import re

        found = re.search(r"<msg>(.*?)</msg>", raw, re.S)
        return found.group(1).strip() if found else ""
    if isinstance(body, list):
        # Salesforce shape: a list of {"errorCode", "message"}.
        first = body[0] if body and isinstance(body[0], dict) else {}
        return "{}: {}".format(first.get("errorCode", "error"), first.get("message", ""))[:300] if first else raw[:300]
    if not isinstance(body, dict):
        return raw[:300]
    error = body.get("error")
    if isinstance(error, dict):
        return str(error.get("message", ""))
    if isinstance(error, str):
        # OAuth2 shape: `error` is a short code and the prose lives in
        # error_description. This is how every token-endpoint failure
        # arrives, and the AADSTS number in it is the entire diagnosis -
        # without this branch an auth failure reads as a bare HTTP 401.
        # The description continues into trace and correlation ids on
        # later lines; the first line is the part that names the cause.
        description = str(body.get("error_description") or "").strip()
        if description:
            return "{}: {}".format(error, description.splitlines()[0].strip())
        return error
    if isinstance(body.get("errors"), list):
        return "; ".join(e.get("message", "") for e in body["errors"])
    return ""

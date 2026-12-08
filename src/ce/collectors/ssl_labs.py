"""Qualys SSL Labs collector - transit encryption across the public estate.

The 2025 assessment filed eight PDFs against 6.5.2 - `brand_ssl_server_test_1..4`
and `kl_ssl_server_test_1..4` - plus a hand-maintained certificate inventory
spreadsheet against 4.2.1.1.b. Both are point-in-time views of one host at a
time, assembled by hand.

One run here covers every public interface at once and returns the certificate
inventory as a by-product, which is the difference between a spreadsheet
somebody maintains and a population somebody can verify.

Two things to know about the API before reading further:

* **v3 is gone.** It was deprecated on 31 December 2023. v4 requires a one-time
  registration and the registered address is sent as an ``email`` header on
  every call. It is free, but it is not anonymous, so the address lives in the
  environment like any other credential.
* **Assessments are slow and shared.** A cold scan takes one to three minutes
  per host and the service is a free public good. This collector asks for a
  cached result first and only forces a new assessment when the cache is older
  than the cadence requires.
"""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

from ..http import HttpError, Transport
from .base import Artifact, Collector, Result, now_iso

API = "https://api.ssllabs.com/api/v4"
EMAIL_ENV = "SSLLABS_EMAIL"

#: Grades good enough for 4.2.1. Anything below is a finding, not a warning:
#: PCI DSS v4 requires strong cryptography on public transmission, and a B
#: means a known weakness is reachable.
ACCEPTABLE = ("A+", "A", "A-")

#: Protocols that must NOT be offered. TLS 1.0 and 1.1 are prohibited outright;
#: SSL 2 and 3 have been prohibited for far longer.
FORBIDDEN_PROTOCOLS = ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1")

TERMINAL = ("READY", "ERROR")


class SslLabsCollector(Collector):
    """Assess every public interface and record grades, protocols and certs.

    config:
      ``hosts``          hostnames to assess (required)
      ``max_age_hours``  accept a cached assessment this new, default 168
      ``poll_seconds``   gap between status polls, default 20
      ``poll_limit``     give up after this many polls per host, default 30
      ``publish``        never set this true; results would become public
    """

    kind = "api"

    def __init__(self, definition: dict, transport: Optional[Transport] = None,
                 sleep=time.sleep):
        super().__init__(definition)
        # Injectable transport and clock: a test must not wait three minutes
        # per host, and must not reach the live service at all.
        self.transport = transport or Transport(min_interval=1.0)
        self.sleep = sleep
        self.hosts = [str(h).strip() for h in (self.config.get("hosts") or []) if h]

    def run(self) -> Result:
        if not self.hosts:
            raise ValueError(
                "collector {}: config.hosts must list at least one hostname".format(
                    self.id))
        email = (os.environ.get(EMAIL_ENV) or "").strip()
        if not email:
            return Result(
                status="not-collected",
                detail="{} is not set. SSL Labs API v4 needs a one-time "
                       "registration; v3 was deprecated in 2023.".format(EMAIL_ENV),
                provenance={"hosts_requested": len(self.hosts), "api": API},
            )

        max_age = int(self.config.get("max_age_hours") or 168)
        rows: List[dict] = []
        for host in self.hosts:
            rows.append(self._assess(host, email, max_age))

        failing = [r["host"] for r in rows if not r["meets_requirement"]]
        body = {
            "collected_at": now_iso(),
            "api": API,
            "acceptable_grades": list(ACCEPTABLE),
            "forbidden_protocols": list(FORBIDDEN_PROTOCOLS),
            "hosts": rows,
        }
        return Result(
            status="pass" if not failing else "fail",
            artifact=Artifact(
                filename="ssl-labs-assessment.json",
                data=json.dumps(body, indent=2, sort_keys=True).encode("utf-8") + b"\n",
                content_type="application/json",
            ),
            detail=("all {} host(s) grade {} or better with no prohibited "
                    "protocols".format(len(rows), ACCEPTABLE[-1]) if not failing
                    else "{} of {} host(s) failing: {}".format(
                        len(failing), len(rows), ", ".join(failing))),
            provenance={
                "api": API,
                "hosts_requested": len(self.hosts),
                "hosts_returned": len(rows),
                "hosts_failing": len(failing),
                "max_age_hours": max_age,
                "query": "GET /analyze?host=&all=done&fromCache=on",
                "authenticated_as": email,
                "note": "assessments are not published; results stay private "
                        "to the registered address",
            },
        )

    # -- one host ---------------------------------------------------------

    def _assess(self, host: str, email: str, max_age: int) -> dict:
        """Poll one host to a terminal state and flatten what matters."""
        params = "?host={}&all=done&fromCache=on&maxAge={}".format(host, max_age)
        payload: Dict = {}
        for poll in range(int(self.config.get("poll_limit") or 30)):
            try:
                _status, payload, _h = self.transport.request(
                    "GET", API + "/analyze" + params, headers={"email": email})
            except HttpError as exc:
                return {"host": host, "status": "ERROR", "meets_requirement": False,
                        "detail": "API error: {}".format(exc.detail or exc.status)}
            state = (payload or {}).get("status")
            if state in TERMINAL:
                break
            # Still DNS or IN_PROGRESS. A cold assessment takes one to three
            # minutes, so this is the normal path, not an error path.
            self.sleep(float(self.config.get("poll_seconds") or 20))
        else:
            return {"host": host, "status": "TIMEOUT", "meets_requirement": False,
                    "detail": "assessment did not finish within the poll limit"}

        if (payload or {}).get("status") == "ERROR":
            return {"host": host, "status": "ERROR", "meets_requirement": False,
                    "detail": payload.get("statusMessage", "assessment failed")}

        endpoints = []
        for ep in (payload.get("endpoints") or []):
            details = ep.get("details") or {}
            protocols = sorted(
                "{} {}".format(p.get("name"), p.get("version"))
                for p in (details.get("protocols") or [])
            )
            endpoints.append({
                "ip": ep.get("ipAddress"),
                "grade": ep.get("grade"),
                "has_warnings": bool(ep.get("hasWarnings")),
                "protocols": protocols,
                "prohibited_protocols": [
                    p for p in protocols if p in FORBIDDEN_PROTOCOLS
                ],
            })

        certs = [
            {
                "subject": c.get("subject"),
                "issuer": c.get("issuerSubject"),
                "not_before": _when(c.get("notBefore")),
                "not_after": _when(c.get("notAfter")),
                "days_until_expiry": _days_left(c.get("notAfter")),
                "key_alg": c.get("keyAlg"),
                "key_size": c.get("keySize"),
                "sig_alg": c.get("sigAlg"),
                # 4.2.1.1 asks for an inventory of trusted keys and
                # certificates. This IS that inventory, generated.
            }
            for c in (payload.get("certs") or [])
        ]

        grades_ok = bool(endpoints) and all(
            e["grade"] in ACCEPTABLE for e in endpoints)
        protocols_ok = not any(e["prohibited_protocols"] for e in endpoints)
        return {
            "host": host,
            "status": payload.get("status"),
            "endpoints": endpoints,
            "certs": certs,
            "meets_requirement": grades_ok and protocols_ok,
            "detail": "" if grades_ok and protocols_ok else _why(
                endpoints, grades_ok, protocols_ok),
        }


def _when(epoch_ms) -> Optional[str]:
    """SSL Labs dates are epoch milliseconds. An assessor reading
    ``"not_after": 1796083200000`` learns nothing, so store both."""
    if not isinstance(epoch_ms, (int, float)):
        return None
    return datetime.fromtimestamp(epoch_ms / 1000, timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _days_left(epoch_ms) -> Optional[int]:
    """Days until expiry. Renewal is an operational fact the evidence should
    carry - a certificate valid on the day of collection and expired by the
    time an assessor opens the file is a question nobody wants to answer."""
    if not isinstance(epoch_ms, (int, float)):
        return None
    delta = datetime.fromtimestamp(epoch_ms / 1000, timezone.utc) - datetime.now(
        timezone.utc)
    return delta.days


def _why(endpoints: List[dict], grades_ok: bool, protocols_ok: bool) -> str:
    reasons = []
    if not endpoints:
        return "no endpoints assessed"
    if not grades_ok:
        reasons.append("grade(s) {}".format(
            ", ".join(sorted({str(e["grade"]) for e in endpoints}))))
    if not protocols_ok:
        bad = sorted({p for e in endpoints for p in e["prohibited_protocols"]})
        reasons.append("prohibited protocol(s) {}".format(", ".join(bad)))
    return "; ".join(reasons)

"""Classify QSA rows: how a control can be proven, and what kind of system holds it.

Two independent axes, both derived from the QSA workbook and both ours:

``method``
    Whether a collector could ever satisfy this procedure - the axis that decides
    what can be automated at all. ``technical-config`` and ``log-or-result`` are
    machine-collectable; ``observation`` never is, because somebody has to be
    watched doing the thing.

``technology``
    Which *category* of system holds the evidence - ``nsc``, ``ids-ips``, ``fim``.
    Deliberately not a product: the QSA workbook names no vendors anywhere, only
    control categories, so claiming a product here would be invention. The
    category is the bridge - it says which system to go looking for, and
    ``sources`` on the node records the product once a human or an Asana thread
    confirms it.

Rule order matters and is load-bearing; see ``_METHOD_RULES``.
"""

from __future__ import annotations

import re
from typing import Dict, List, Tuple

#: Ordered (method, pattern) rules matched against the evidence-bucket label.
#: First match wins, so the sequence encodes the distinctions we care about:
#:
#: * ``observation`` first - "observe" and "interview" are never ambiguous.
#: * documents before configuration, so that "system configuration STANDARDS"
#:   (a document somebody authors) does not land in the same bucket as
#:   "configuration SETTINGS" (what the box actually reports). Getting this
#:   backwards would claim half of Requirement 2 is automatable when it is not.
#: * configuration before logs, so "audit log configurations" reads as config
#:   while a bare "log data" reads as output.
_METHOD_RULES: Tuple[Tuple[str, str], ...] = (
    ("observation", r"OBSERV|INTERVIEW|DEMONSTRAT"),
    (
        "third-party-report",
        r"\bASV\b|PENETRATION|PEN TEST|SCAN REPORT|SCAN AND RESCAN|"
        r"WIRELESS ASSESSMENT|SCOPE OF WORK",
    ),
    (
        "policy-document",
        r"STANDARD|POLIC|PROCEDURE|METHODOLOG|METHOLOG|\bPLAN\b|TRAINING|"
        r"AGREEMENT|ACKNOWLEDG|DIAGRAM|INVENTOR|TARGETED RISK ANALYSIS|"
        r"GUIDANCE|DOCUMENT",
    ),
    (
        "technical-config",
        r"CONFIGURAT|SETTINGS|SYSTEM COMPONENTS|PRIVILEGES|ACCOUNT|FILE|"
        r"DATA STORE|DATA SOURCE|REPOSITOR|KEY STORAGE|DISPLAY|TRANSMISSION|"
        r"TRANMISSION|MECHANISM|ENCRYPTION PROCESS|SEGMENTATION CONTROL|"
        r"ACCESS CONTROL|ACCESS LISTS?|IMPLENTED CONTROL|IMPLEMENTED CONTROL",
    ),
    ("log-or-result", r"\bLOG|RESULT|MONITOR|\bAUDIT|SCAN|EVALUATION|REVIEW"),
    (
        "policy-document",
        r"RECORD|\bLISTS?\b|EVIDENCE|MATERIAL|CONTENT|PROGRAM|APPROVAL|\bDATA\b|"
        r"SOURCES|CONTROLS",
    ),
)

#: How automatable each method is. When one procedure demands several artifact
#: kinds we report the MOST automatable, because that is the actionable signal -
#: it says a collector could carry part of this procedure. Procedures that mix
#: buckets are listed in the review report so the summary is not mistaken for
#: "fully automatable".
METHOD_AUTOMATABILITY = {
    "technical-config": 5,
    "log-or-result": 4,
    "third-party-report": 3,
    "policy-document": 2,
    "observation": 1,
    "unclassified": 0,
}

#: Control-category slugs, matched against the QSA task + guidance text.
#: Acronyms and terms of art only - no vendor names, because the workbook has none.
_TECHNOLOGY_RULES: Tuple[Tuple[str, str], ...] = (
    ("nsc", r"\bNSCs?\b|network security control"),
    ("ids-ips", r"\bIDS\b|\bIPS\b|intrusion-detection|intrusion-prevention|IDS/IPS"),
    ("fim", r"\bFIM\b|file integrity monitoring|change-detection mechanism|"
            r"change- and tamper-detection|change and tamper-detection"),
    ("asv-scan", r"\bASV\b|approved scanning vendor"),
    ("vuln-scan", r"vulnerability scan|scan tool|internal scan|external scan|rescan"),
    ("pen-test", r"penetration test|pen test"),
    ("anti-malware", r"anti-malware|antimalware|malware"),
    ("time-sync", r"time-synchronization|time synchronization|time server|\bNTP\b"),
    ("wireless", r"wireless|Wi-Fi|\bWAPs?\b|\bSNMP\b"),
    ("poi-device", r"\bPOI\b|point-of-interaction"),
    ("hsm", r"\bHSMs?\b|hardware security module|secure cryptographic device|\bSCDs?\b"),
    ("mfa", r"\bMFA\b|multi-factor|authentication factor"),
    ("access-control", r"access control system|deny all|least privilege|user account list"),
    ("waf", r"web-based attack|public-facing web application|automated technical solution"),
    ("audit-log", r"audit log|logging system|log review|log data"),
    ("key-management", r"cryptographic key|key-management|key management|key custodian|"
                       r"cryptoperiod"),
    ("physical-badging", r"\bbadge|video camera|physical access control mechanism|visitor log"),
    ("change-management", r"change control|change management|change-management"),
    ("secure-development", r"code review|bespoke and custom|software development|"
                           r"pre-production"),
    ("data-discovery", r"\bPAN\b|cardholder data|account data|\bSAD\b"),
)

_METHOD_COMPILED = tuple((m, re.compile(p, re.I)) for m, p in _METHOD_RULES)
_TECH_COMPILED = tuple((t, re.compile(p, re.I)) for t, p in _TECHNOLOGY_RULES)


def method_for(evidence_type: str) -> str:
    """Bucket one QSA evidence-bucket label into a ``method``."""
    label = (evidence_type or "").upper()
    if not label.strip():
        return "unclassified"
    for method, pattern in _METHOD_COMPILED:
        if pattern.search(label):
            return method
    return "unclassified"


def dominant_method(methods) -> str:
    """The most automatable of several methods. See :data:`METHOD_AUTOMATABILITY`."""
    candidates = [m for m in methods if m]
    if not candidates:
        return "unclassified"
    return max(candidates, key=lambda m: METHOD_AUTOMATABILITY.get(m, 0))


def technologies_for(*texts: str) -> List[str]:
    """Control-category slugs named anywhere in the given QSA text."""
    blob = " \n".join(t for t in texts if t)
    if not blob.strip():
        return []
    return sorted({slug for slug, pattern in _TECH_COMPILED if pattern.search(blob)})


def method_counts(nodes) -> Dict[str, int]:
    """Tally ``method`` across an iterable of node dicts, for reporting."""
    counts: Dict[str, int] = {}
    for node in nodes:
        method = node.get("method")
        if method:
            counts[method] = counts.get(method, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))

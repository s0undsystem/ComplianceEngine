"""Generate node titles in OUR words.

The QSA workbook's ``Task`` column is verbatim PCI DSS requirement text and its
``Description`` column adds the assessor's own proprietary guidance. Neither may
be committed (see the README). So titles here are *composed*, never copied:

* A procedure title is built from a verb we choose plus the artifact noun phrase
  the QSA used to label the evidence bucket - "Examine the audit log
  configurations." A two-or-three-word artifact label such as "audit log
  configurations" is a factual descriptor of a file type, not the expressive
  prose the licence covers, and it is what makes the tree navigable. The
  requirement and testing-procedure sentences themselves never appear.

* A requirement or sub-requirement has no artifact label to work from, so its
  title is structural: a topic word we wrote for its top-level requirement plus
  its own ref. These are placeholders by design - :mod:`ce.qsa_import`
  counts them in the review report so nobody mistakes them for real paraphrase.

Verbatim source text stays in the git-ignored sidecar the importer writes, so it
is readable locally and never committed.
"""

from __future__ import annotations

import re
from typing import List

#: Our own short topic label for each of the twelve PCI DSS requirements.
#: Deliberately plain descriptors, not the standard's section headings.
REQUIREMENT_TOPICS = {
    "1": "Network security controls",
    "2": "Secure configuration",
    "3": "Stored account data",
    "4": "Account data in transit",
    "5": "Malware defences",
    "6": "Secure development and change control",
    "7": "Access by business need",
    "8": "Identification and authentication",
    "9": "Physical access",
    "10": "Logging and monitoring",
    "11": "Security testing",
    "12": "Governance and programme management",
}

#: Verbs a testing procedure opens with, mapped to the verb we use in a title.
#: The QSA text supplies which one applies; the sentence around it is ours.
PROCEDURE_VERBS = {
    "examine": "Examine",
    "inspect": "Examine",
    "review": "Review",
    "interview": "Interview",
    "observe": "Observe",
}

#: Fallback verb per method, used when the procedure text opens with something
#: conditional ("If ...", "Additional testing procedure ...").
METHOD_VERBS = {
    "observation": "Observe",
    "third-party-report": "Review",
}
DEFAULT_VERB = "Examine"

#: Phrases that already open with a determiner read wrong with "the" in front.
#: Kept deliberately short - "the documentation" and "the policies and
#: procedures" are both fine, so only real determiners belong here.
_ARTICLE_EXEMPT = re.compile(r"^(?:a|an|the|any|all|other|additional|two|three)\s")

#: Acronyms flattened by lowercasing the QSA label, restored on the way out.
#: Without this a title reads "logging into system components in the cde".
_ACRONYMS = (
    "CDE", "PAN", "SAD", "CHD", "NSC", "NSCs", "POI", "ASV", "MFA", "HSM", "SCD",
    "SNMP", "IDS", "IPS", "FIM", "TPSP", "TPSPs", "CVSS", "QSA", "IP", "HTTP",
    "PCI DSS", "PCI", "DSS", "SAQ", "AOC", "ROC", "TRA", "VPN", "WAP", "WAPs",
)
_ACRONYM_RES = tuple(
    (re.compile(r"\b{}\b".format(re.escape(a.lower())), re.I), a) for a in _ACRONYMS
)

#: "OBSERVATION OF THE ..." is the act, not the artifact. Observing an
#: "observation of processes" is nonsense, so the wrapper noun comes off.
_OBSERVATION_WRAPPER = re.compile(
    r"^observations?(?:\(s\))?\s+of\s+(?:the\s+|a\s+|an\s+)?", re.I
)


def slugify(text: str) -> str:
    """Lowercase hyphenated slug, safe for the schema's ``^[a-z0-9-]+$`` patterns."""
    slug = re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")
    return slug or "unclassified"


def requirement_topic(ref: str) -> str:
    """Our topic label for whichever top-level requirement ``ref`` sits under."""
    return REQUIREMENT_TOPICS.get(ref.split(".")[0], "PCI DSS")


def requirement_title(ref: str, kind: str) -> str:
    """Structural placeholder title for a requirement or sub-requirement.

    Carries enough to navigate by - topic plus ref - and nothing that pretends
    to restate the requirement. A human replaces these with real paraphrase.
    """
    topic = requirement_topic(ref)
    if "." not in ref:
        return topic
    return "{} - {} {}".format(topic, kind.replace("-", " "), ref)


def artifact_phrase(evidence_type: str) -> str:
    """Turn a QSA evidence-bucket label into a lowercase noun phrase."""
    phrase = re.sub(r"\s+", " ", (evidence_type or "").strip().lower())
    # The QSA labels carry a few typos; fix the ones we have actually seen so a
    # generated title does not inherit them.
    for wrong, right in (
        ("implented", "implemented"),
        ("methology", "methodology"),
        ("tranmissions", "transmissions"),
        ("proccess", "process"),
        ("â€™", "'"),
        # The QSA writes optional plurals as "observation(s)" / "methodology(is)".
        # Resolve them so a generated sentence reads as English.
        ("(is)", "ies"),
        ("(s)", "s"),
    ):
        phrase = phrase.replace(wrong, right)
    phrase = re.sub(r"\bmethodologyies\b", "methodologies", phrase)
    return phrase


def restore_acronyms(text: str) -> str:
    """Put the capitals back on acronyms that lowercasing flattened."""
    for pattern, acronym in _ACRONYM_RES:
        text = pattern.sub(acronym, text)
    return text


def procedure_title(evidence_types, verb: str | None = None, method: str | None = None) -> str:
    """Compose a testing-procedure title from a verb and the artifact labels.

    ``evidence_types`` is the list of raw QSA labels for the procedure; several
    rows can demand several artifacts for one procedure, and the title names
    them all so the node is self-describing.
    """
    phrases = [artifact_phrase(e) for e in evidence_types if e]
    phrases = [p for p in dict.fromkeys(phrases) if p]
    chosen = verb or METHOD_VERBS.get(method or "", DEFAULT_VERB)

    if not phrases:
        return "{} the evidence for this testing procedure.".format(chosen)

    if chosen == "Observe":
        phrases = [_OBSERVATION_WRAPPER.sub("", p) for p in phrases]
        phrases = [p for p in dict.fromkeys(phrases) if p] or ["the process being performed"]

    joined = _join(phrases)
    # An interview questions people, not documents. "Interview the scope of
    # work" is nonsense, so the artifact becomes the subject discussed.
    if chosen == "Interview":
        return restore_acronyms("Interview responsible personnel about {}.".format(joined))
    return restore_acronyms("{} {}.".format(chosen, joined))


def _join(phrases: List[str]) -> str:
    """Join artifact phrases, articling only the first - "the x and y" reads
    better than "the x and the y"."""
    parts = [_with_article(phrases[0])] + list(phrases[1:])
    if len(parts) == 1:
        return parts[0]
    if len(parts) == 2:
        return "{} and {}".format(*parts)
    return "{}, and {}".format(", ".join(parts[:-1]), parts[-1])


def _with_article(phrase: str) -> str:
    return phrase if _ARTICLE_EXEMPT.match(phrase) else "the " + phrase

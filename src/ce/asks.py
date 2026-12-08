"""What the assessor actually wants for a control, as structured facts.

The workbook's guidance section tells you how to satisfy each procedure - which
sample, whose sign-off, how much history. That text is the assessor's own
proprietary guidance and is not committed, so this module reduces it to a
vocabulary of flags instead. A flag is a fact about the requirement ("the QSA
picks the sample", "twelve months of history"), not a quotation of it, and it
is queryable in a way prose never is.

Each flag is deliberately narrow. A pattern that fires on ordinary phrasing
would put a requirement on a control that does not have one, which is worse
than leaving it unflagged.
"""

from __future__ import annotations

import re
from typing import Dict, List, Tuple

#: (slug, label, pattern). ``label`` is what a UI shows.
FLAGS: Tuple[Tuple[str, str, str], ...] = (
    ("qsa-sampled", "QSA picks the sample",
     r"selected by (?:the )?QSA|QSA[- ]selected|sample(?:s)? selected|sampled by (?:the )?QSA"),
    ("provide-inventory", "Full inventory or list required",
     r"\bprovide (?:a |the )?(?:full )?(?:list|inventory)\b|\bidentify all\b|\blist of all\b"),
    ("named-person", "A named person must be available",
     r"provide person|provide name of|person\(s\) (?:that|who)|"
     r"provide systems? admin|who can demonstrate|provide access to and name"),
    ("qsa-observes", "QSA observes the process",
     r"QSA (?:to|will) observe|facilitate observation"),
    ("history-12-months", "12 months of history",
     r"(?:every|last|of) 12 months|12 months of|in the last year"),
    ("cadence-quarterly", "Quarterly cadence",
     r"90-92 days|every three months|every 90 days"),
    ("cadence-6-months", "Six-month cadence",
     r"every six months|every 6 months"),
    ("all-in-scope", "All in-scope components",
     r"all system components|entire in-scope|all in-scope|for all NSC"),
    ("third-party-aoc", "Third-party AOC needed",
     r"\bAOC\b|attestation of compliance"),
    ("reuses-other-evidence", "Satisfied by evidence from another procedure",
     r"evidence requested from|will be used unless|will help determine|"
     r"evidence requested (?:from|in) \d"),
    ("targeted-risk-analysis", "Targeted risk analysis required",
     r"\bTRA'?s?\b|targeted risk analysis"),
    ("rescan-required", "Passing rescan required",
     r"\bre-?scan\b"),
    ("signed-attestation", "Signed attestation or acknowledgement",
     r"signed by|acknowledg(?:e|ment)|attest to this fact|written or electronic"),
)

_COMPILED = tuple((slug, label, re.compile(pattern, re.I)) for slug, label, pattern in FLAGS)

FLAG_LABELS: Dict[str, str] = {slug: label for slug, label, _ in FLAGS}

_GUIDANCE_SPLIT = re.compile(r"Assessor\s*Guidance", re.I)
#: Numbered asks inside a guidance block: "1. Provide ...", "2. Identify ...".
_NUMBERED = re.compile(r"(?:^|\n)\s*(\d{1,2})[.)]\s+\S", re.M)


def guidance_of(description: str) -> str:
    """The assessor-guidance half of a Description, or empty."""
    parts = _GUIDANCE_SPLIT.split(description or "")
    return parts[1].strip() if len(parts) > 1 else ""


def flags_for(*texts: str) -> List[str]:
    """Structural requirement flags present in the given guidance text."""
    blob = " \n".join(t for t in texts if t)
    if not blob.strip():
        return []
    return [slug for slug, _label, pattern in _COMPILED if pattern.search(blob)]


def ask_count(guidance: str) -> int:
    """How many discrete numbered asks the guidance makes.

    Zero numbered items still means one ask - the unnumbered sentence.
    """
    if not (guidance or "").strip():
        return 0
    numbers = {int(n) for n in _NUMBERED.findall(guidance)}
    return len(numbers) or 1

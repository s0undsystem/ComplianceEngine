"""Collectors produce evidence ARTIFACTS on a schedule.

A collector answers many controls with one artifact - see :mod:`ce.collectors.base`.
Definitions live under ``graph/collectors/``; credentials come from the
environment and never from a definition.
"""

from .base import Artifact, Collector, Result, load_implementation, now_iso, sha256_bytes

__all__ = [
    "Artifact", "Collector", "Result",
    "load_implementation", "now_iso", "sha256_bytes",
]

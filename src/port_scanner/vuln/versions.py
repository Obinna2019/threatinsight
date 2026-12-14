"""Comparing software version strings such as ``8.9p1``, ``1.0.1f`` or ``2.4.49``."""

from __future__ import annotations

import re

_TOKEN = re.compile(r"\d+|[a-z]+")

VersionKey = tuple[tuple[int, int | str], ...]


def version_key(version: str) -> VersionKey:
    """Turn a version into a sortable key.

    Numbers compare numerically and letters compare alphabetically, and a
    trailing letter makes a version newer: ``1.0.1 < 1.0.1f < 1.0.1g < 1.0.2``
    and ``9.3p1 < 9.3p2 < 9.4``.
    """
    key: list[tuple[int, int | str]] = []
    for token in _TOKEN.findall(version.lower()):
        key.append((1, int(token)) if token.isdigit() else (0, token))
    return tuple(key)


def in_range(version: str, minimum: str | None, below: str | None) -> bool:
    """True if ``minimum <= version < below`` (either bound may be ``None``)."""
    key = version_key(version)
    if not key:
        return False
    if minimum is not None and key < version_key(minimum):
        return False
    return below is None or key < version_key(below)

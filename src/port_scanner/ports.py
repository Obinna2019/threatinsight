"""Parsing and validation of port specifications."""

from __future__ import annotations

import logging

from port_scanner.constants import MAX_PORT, MIN_PORT, RESERVED_PORT_LIMIT

logger = logging.getLogger(__name__)


class PortSpecError(ValueError):
    """Raised when a port or port range is invalid."""


def validate_port(port: int) -> int:
    if not MIN_PORT <= port <= MAX_PORT:
        raise PortSpecError(f"Port {port} is outside {MIN_PORT}-{MAX_PORT}")
    return port


def port_range(start: int, end: int) -> list[int]:
    """Return the inclusive range ``start``..``end`` after validating it."""
    validate_port(start)
    validate_port(end)
    if start > end:
        raise PortSpecError(f"Start port ({start}) is greater than end port ({end})")
    return list(range(start, end + 1))


def parse_port_spec(spec: str) -> tuple[int, ...]:
    """Parse a string such as ``"22,80,443,8000-8100"`` into sorted unique ports.

    Raises:
        PortSpecError: if any part of the spec is invalid or nothing is left.
    """
    ports: set[int] = set()
    for raw in spec.split(","):
        part = raw.strip()
        if not part:
            continue
        try:
            if "-" in part:
                start_s, end_s = part.split("-", 1)
                ports.update(port_range(int(start_s), int(end_s)))
            else:
                ports.add(validate_port(int(part)))
        except ValueError as exc:  # includes PortSpecError
            if isinstance(exc, PortSpecError):
                raise
            raise PortSpecError(f"Invalid port or range: {part!r}") from exc
    if not ports:
        raise PortSpecError(f"No ports found in {spec!r}")
    return tuple(sorted(ports))


def warn_if_reserved(ports: tuple[int, ...]) -> None:
    if ports and ports[0] < RESERVED_PORT_LIMIT:
        logger.debug(
            "Port list includes reserved ports (0-%d); some systems restrict these.",
            RESERVED_PORT_LIMIT - 1,
        )

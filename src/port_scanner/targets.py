"""Collecting and resolving scan targets."""

from __future__ import annotations

import ipaddress
import logging
import socket
from collections.abc import Iterable
from pathlib import Path

logger = logging.getLogger(__name__)

MAX_RANGE_HOSTS = 65536


class TargetError(ValueError):
    """Raised when a target specification is invalid."""


def read_target_file(path: Path) -> list[str]:
    """Read one target per line, skipping blanks and ``#`` comments."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise TargetError(f"Cannot read target file {path}: {exc.strerror}") from exc
    targets = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            targets.append(line)
    return targets


def expand_ip_range(cidr: str) -> list[str]:
    """Expand CIDR notation (e.g. ``192.168.1.0/24``) into host addresses."""
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:
        raise TargetError(f"Invalid IP range {cidr!r}: {exc}") from exc
    if network.num_addresses > MAX_RANGE_HOSTS:
        raise TargetError(f"IP range {cidr} is too large (max {MAX_RANGE_HOSTS} addresses)")
    hosts = [str(ip) for ip in network.hosts()]
    return hosts or [str(network.network_address)]


def dedupe(targets: Iterable[str]) -> list[str]:
    """Remove duplicates while keeping the original order."""
    return list(dict.fromkeys(targets))


def resolve(target: str) -> str | None:
    """Resolve a hostname to an IPv4 address, or return ``None`` if it fails."""
    try:
        address = socket.gethostbyname(target)
    except (socket.gaierror, UnicodeError):
        logger.warning("Could not resolve hostname: %s", target)
        return None
    if address != target:
        logger.info("Resolved %s to %s", target, address)
    return address

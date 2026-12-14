"""Typed data structures shared across the package."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, replace
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """How serious a finding is, from most to least severe."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    def __str__(self) -> str:
        return self.value

    @property
    def rank(self) -> int:
        """Higher is more severe (critical = 4, info = 0)."""
        return len(SEVERITY_ORDER) - 1 - SEVERITY_ORDER.index(self)

    @classmethod
    def from_cvss(cls, score: float) -> Severity:
        """Map a CVSS base score to a severity using the CVSS v3 bands."""
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.INFO


SEVERITY_ORDER: tuple[Severity, ...] = tuple(Severity)


@dataclass(slots=True)
class Finding:
    """One vulnerability or misconfiguration found on a port."""

    id: str
    title: str
    severity: Severity
    description: str = ""
    remediation: str = ""
    evidence: str = ""
    cvss: float | None = None
    references: list[str] = field(default_factory=list)
    source: str = "check"  # "check" (active test), "rule" (version match) or "nvd"
    confirmed: bool = False  # True when an active test proved it, not just a version match

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


class PortState(str, Enum):
    """Outcome of probing one TCP port."""

    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    ERROR = "error"

    def __str__(self) -> str:
        return self.value


@dataclass(slots=True)
class PortResult:
    """Result of scanning a single port."""

    port: int
    state: PortState = PortState.CLOSED
    service: str = "unknown"
    response_time: float | None = None
    banner: str | None = None
    security_note: str | None = None
    error: str | None = None
    product: str | None = None
    version: str | None = None
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["state"] = self.state.value
        data["findings"] = [f.to_dict() for f in self.findings]
        return data


@dataclass(slots=True)
class TargetResult:
    """All port results for one target host."""

    target: str
    address: str | None = None
    results: list[PortResult] = field(default_factory=list)

    @property
    def open_ports(self) -> list[PortResult]:
        return sorted((r for r in self.results if r.state is PortState.OPEN), key=lambda r: r.port)

    @property
    def findings(self) -> list[tuple[PortResult, Finding]]:
        """Every finding on this target, most severe first."""
        pairs = [(r, f) for r in self.results for f in r.findings]
        return sorted(pairs, key=lambda p: (-p[1].severity.rank, p[0].port, p[1].id))

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "address": self.address,
            "results": [r.to_dict() for r in sorted(self.results, key=lambda r: r.port)],
        }


@dataclass(frozen=True, slots=True)
class ScanConfig:
    """Settings that control how a scan runs."""

    ports: tuple[int, ...]
    timeout: float = 1.0
    threads: int = 100
    service_detection: bool = False

    def __post_init__(self) -> None:
        if self.timeout <= 0:
            raise ValueError("timeout must be greater than 0")
        if self.threads < 1:
            raise ValueError("threads must be at least 1")


@dataclass(frozen=True, slots=True)
class ResultFilter:
    """Which results to keep for display and output."""

    show_open: bool = False
    show_closed: bool = False
    show_filtered: bool = False
    service: str | None = None
    min_severity: Severity = Severity.INFO

    def matches(self, result: PortResult) -> bool:
        wanted = {
            state
            for state, enabled in (
                (PortState.OPEN, self.show_open),
                (PortState.CLOSED, self.show_closed),
                (PortState.FILTERED, self.show_filtered),
            )
            if enabled
        }
        if wanted and result.state not in wanted:
            return False
        return not self.service or self.service.lower() in result.service.lower()

    def apply(self, results: list[TargetResult]) -> list[TargetResult]:
        return [
            TargetResult(t.target, t.address,
                         [self._trim_findings(r) for r in t.results if self.matches(r)])
            for t in results
        ]

    def _trim_findings(self, result: PortResult) -> PortResult:
        if self.min_severity is Severity.INFO:
            return result
        floor = self.min_severity.rank
        return replace(result, findings=[f for f in result.findings if f.severity.rank >= floor])

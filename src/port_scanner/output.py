"""Formatting scan results for the console and for files."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import TextIO

from port_scanner.models import Severity, TargetResult


class OutputFormat(str, Enum):
    TXT = "txt"
    CSV = "csv"
    JSON = "json"

    def __str__(self) -> str:
        return self.value


CSV_FIELDS = ["target", "address", "port", "state", "service", "product", "version",
              "response_time", "banner", "security_note", "findings"]


def _ms(seconds: float | None) -> str:
    return f"{seconds * 1000:.1f} ms" if seconds is not None else ""


def render_text(
    results: list[TargetResult],
    *,
    security_notes: bool = True,
    banners: bool = False,
) -> str:
    out = io.StringIO()
    for target in results:
        label = target.target
        if target.address and target.address != target.target:
            label += f" ({target.address})"
        out.write(f"\nTarget: {label}\n{'-' * 60}\n")
        if target.address is None:
            out.write("Could not resolve host\n")
            continue
        shown = sorted(target.results, key=lambda r: r.port)
        if not shown:
            out.write("No matching ports\n")
            continue
        out.write(f"{'PORT':<8}{'STATE':<10}{'SERVICE':<15}{'RESPONSE':<12}\n")
        for r in shown:
            out.write(f"{r.port:<8}{r.state.value:<10}{r.service:<15}{_ms(r.response_time):<12}\n")

        open_ports = target.open_ports
        notes = [r for r in open_ports if r.security_note]
        if security_notes and notes:
            out.write("\nSecurity notes:\n")
            for r in notes:
                out.write(f"  - Port {r.port} ({r.service}): {r.security_note}\n")
        with_banner = [r for r in open_ports if r.banner]
        if banners and with_banner:
            out.write("\nService banners:\n")
            for r in with_banner:
                first_line = (r.banner or "").splitlines()[0][:100]
                out.write(f"  - Port {r.port} ({r.service}): {first_line}\n")
        _write_findings(out, target)
    return out.getvalue()


def _write_findings(out: io.StringIO, target: TargetResult) -> None:
    findings = target.findings
    detected = [r for r in target.open_ports if r.product]
    if detected:
        out.write("\nDetected software:\n")
        for r in detected:
            out.write(f"  - Port {r.port}: {r.product} {r.version or '(version unknown)'}\n")
    if not findings:
        return
    out.write(f"\nVulnerabilities and misconfigurations ({len(findings)}):\n")
    for r, f in findings:
        score = f" CVSS {f.cvss:.1f}" if f.cvss is not None else ""
        basis = "confirmed" if f.confirmed else "version match, verify"
        out.write(f"  [{f.severity.value.upper()}] port {r.port}/{r.service}  {f.id}{score}"
                  f"  ({basis})\n")
        out.write(f"      {f.title}\n")
        if f.evidence:
            out.write(f"      Evidence: {f.evidence}\n")
        if f.remediation:
            out.write(f"      Fix: {f.remediation}\n")


def severity_counts(results: list[TargetResult]) -> dict[Severity, int]:
    counts = {s: 0 for s in Severity}
    for target in results:
        for _, finding in target.findings:
            counts[finding.severity] += 1
    return counts


def format_counts(counts: dict[Severity, int]) -> str:
    parts = [f"{n} {s.value}" for s, n in counts.items() if n]
    return ", ".join(parts) if parts else "none"


def render_csv(results: list[TargetResult]) -> str:
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=CSV_FIELDS, extrasaction="ignore")
    writer.writeheader()
    for target in results:
        for r in sorted(target.results, key=lambda r: r.port):
            row = r.to_dict()
            row.update(target=target.target, address=target.address or "",
                       findings="; ".join(f"{f.id} ({f.severity.value})" for f in r.findings))
            writer.writerow({k: "" if v is None else v for k, v in row.items()})
    return out.getvalue()


def render_json(results: list[TargetResult]) -> str:
    payload = {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "summary": {s.value: n for s, n in severity_counts(results).items()},
        "targets": [t.to_dict() for t in results],
    }
    return json.dumps(payload, indent=2)


def render(results: list[TargetResult], fmt: OutputFormat, **text_options: bool) -> str:
    if fmt is OutputFormat.CSV:
        return render_csv(results)
    if fmt is OutputFormat.JSON:
        return render_json(results)
    header = f"Port Scan Results - {datetime.now():%Y-%m-%d %H:%M:%S}\n{'=' * 60}\n"
    return header + render_text(results, **text_options)


def write_results(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="")


def print_summary(results: list[TargetResult], elapsed: float, stream: TextIO,
                  *, findings: bool = False) -> None:
    scanned = sum(len(t.results) for t in results)
    open_count = sum(len(t.open_ports) for t in results)
    stream.write(
        f"\nScan completed in {elapsed:.2f}s: {len(results)} target(s), "
        f"{scanned} port(s) probed, {open_count} open\n"
    )
    if findings:
        stream.write(f"Findings: {format_counts(severity_counts(results))}\n")

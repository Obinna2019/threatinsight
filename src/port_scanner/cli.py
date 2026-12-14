"""Command-line interface: ``port-scanner`` / ``python -m port_scanner``."""

from __future__ import annotations

import argparse
import ipaddress
import logging
import sys
import time
from collections.abc import Sequence
from pathlib import Path

from port_scanner import __version__
from port_scanner.banner import APP_NAME, print_banner
from port_scanner.constants import SCAN_MODES
from port_scanner.logging_config import configure_logging
from port_scanner.models import ResultFilter, ScanConfig, Severity, TargetResult
from port_scanner.output import OutputFormat, print_summary, render, render_text, write_results
from port_scanner.ports import PortSpecError, parse_port_spec, port_range, warn_if_reserved
from port_scanner.scanner import PortScanner
from port_scanner.targets import TargetError, dedupe, expand_ip_range, read_target_file, resolve
from port_scanner.vuln import VulnOptions, VulnScanner

logger = logging.getLogger("port_scanner.cli")

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_FINDINGS = 3
EXIT_INTERRUPTED = 130

DISCLAIMER = "Only scan hosts and networks you own or have written permission to test."


def _positive_float(value: str) -> float:
    number = float(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return number


def _thread_count(value: str) -> int:
    number = int(value)
    if not 1 <= number <= 1000:
        raise argparse.ArgumentTypeError("must be between 1 and 1000")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="threatinsight",
        description=f"{APP_NAME}: scan TCP ports on one or more hosts and check "
                    "open services for known vulnerabilities.",
        epilog=DISCLAIMER,
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    targets = parser.add_argument_group("targets (at least one required)")
    targets.add_argument("-t", "--target", action="append", default=[],
                         help="hostname or IP address; repeat for several")
    targets.add_argument("-f", "--target-file", type=Path,
                         help="file with one target per line (# starts a comment)")
    targets.add_argument("-r", "--ip-range", help="CIDR range, e.g. 192.168.1.0/24")

    ports = parser.add_argument_group("ports")
    port_choice = ports.add_mutually_exclusive_group()
    port_choice.add_argument("-p", "--ports", "--custom-ports", dest="ports",
                             help="ports and ranges, e.g. '22,80,443,8000-8100'")
    port_choice.add_argument("-m", "--scan-mode", choices=sorted(SCAN_MODES),
                             help="preset port list (default: quick)")
    port_choice.add_argument("--range", nargs=2, type=int, metavar=("START", "END"),
                             help="scan every port from START to END")

    scan = parser.add_argument_group("scan options")
    scan.add_argument("--timeout", type=_positive_float, default=1.0,
                      help="connect timeout in seconds")
    scan.add_argument("--threads", type=_thread_count, default=100,
                      help="concurrent connections per target")
    scan.add_argument("--service-detection", action="store_true",
                      help="try to read a banner from open ports")
    scan.add_argument("--security-scan", action="store_true",
                      help="show generic security notes for well-known ports")

    vuln = parser.add_argument_group("vulnerability scanning")
    vuln.add_argument("--vuln-scan", "--vuln", action="store_true",
                      help="fingerprint open ports and check them for known CVEs and "
                           "misconfigurations (uses the 'vuln' port list unless -p/-m/--range)")
    vuln.add_argument("--cve-lookup", action="store_true",
                      help="also query the NVD online for CVEs matching detected versions")
    vuln.add_argument("--nvd-api-key", default=None,
                      help="NVD API key for faster lookups (default: $NVD_API_KEY)")
    vuln.add_argument("--vuln-timeout", type=_positive_float, default=3.0,
                      help="timeout in seconds for each vulnerability probe")
    vuln.add_argument("--min-severity", type=Severity, choices=list(Severity),
                      default=Severity.INFO, help="hide findings below this severity")
    vuln.add_argument("--fail-on", type=Severity, choices=list(Severity),
                      help=f"exit with code {EXIT_FINDINGS} if any finding is at least this severe")
    vuln.add_argument("--authorized", action="store_true",
                      help="confirm you have written permission to test public (internet) "
                           "addresses; required for --vuln-scan on non-private targets")

    out = parser.add_argument_group("output")
    out.add_argument("-o", "--output-file", type=Path, help="also save results to this file")
    out.add_argument("--output-format", type=OutputFormat, choices=list(OutputFormat),
                     default=OutputFormat.TXT, help="format for --output-file")
    out.add_argument("--log-file", type=Path, help="write a detailed debug log to this file")
    verbosity = out.add_mutually_exclusive_group()
    verbosity.add_argument("-v", "--verbose", action="count", default=0,
                           help="more log output (-v info, -vv debug)")
    verbosity.add_argument("-q", "--quiet", action="store_true", help="only log errors")
    out.add_argument("--no-banner", action="store_true", help="do not print the startup banner")

    filters = parser.add_argument_group("filters (default: show open ports only)")
    filters.add_argument("--show-open", action="store_true", help="show open ports")
    filters.add_argument("--show-closed", action="store_true", help="show closed ports")
    filters.add_argument("--show-filtered", action="store_true", help="show filtered ports")
    filters.add_argument("--show-all", action="store_true", help="show every port result")
    filters.add_argument("--service-filter", help="only show services whose name contains this")
    return parser


def resolve_ports(args: argparse.Namespace) -> tuple[int, ...]:
    if args.ports:
        return parse_port_spec(args.ports)
    if args.range:
        return tuple(port_range(*args.range))
    default_mode = "vuln" if args.vuln_scan else "quick"
    return SCAN_MODES[args.scan_mode or default_mode]


def collect_targets(args: argparse.Namespace) -> list[str]:
    targets: list[str] = list(args.target)
    if args.target_file:
        targets.extend(read_target_file(args.target_file))
    if args.ip_range:
        targets.extend(expand_ip_range(args.ip_range))
    return dedupe(targets)


def build_filter(args: argparse.Namespace) -> ResultFilter:
    if args.show_all:
        return ResultFilter(service=args.service_filter)
    any_state = args.show_open or args.show_closed or args.show_filtered
    return ResultFilter(
        show_open=args.show_open or not any_state,
        show_closed=args.show_closed,
        show_filtered=args.show_filtered,
        service=args.service_filter,
        min_severity=args.min_severity,
    )


def public_targets(targets: list[str]) -> list[str]:
    """Targets that resolve to a public (internet-routable) address."""
    public = []
    for target in targets:
        address = resolve(target)
        if address is None:
            continue
        try:
            if ipaddress.ip_address(address).is_global:
                public.append(target)
        except ValueError:
            continue
    return public


def worst_severity(results: list[TargetResult]) -> Severity | None:
    ranks = [f.severity for t in results for _, f in t.findings]
    return max(ranks, key=lambda s: s.rank) if ranks else None


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not (args.target or args.target_file or args.ip_range):
        parser.error("give at least one of --target, --target-file or --ip-range")

    if not args.no_banner and not args.quiet:
        print_banner(__version__)

    configure_logging(-1 if args.quiet else args.verbose, args.log_file)

    try:
        ports = resolve_ports(args)
        targets = collect_targets(args)
        config = ScanConfig(ports=ports, timeout=args.timeout, threads=args.threads,
                            service_detection=args.service_detection)
    except (PortSpecError, TargetError, ValueError) as exc:
        logger.error("%s", exc)
        return EXIT_USAGE
    if not targets:
        logger.error("No targets to scan")
        return EXIT_USAGE
    if args.cve_lookup and not args.vuln_scan:
        parser.error("--cve-lookup needs --vuln-scan")
    if args.vuln_scan and not args.authorized:
        public = public_targets(targets)
        if public:
            logger.error("Refusing to run vulnerability checks against public address(es): %s. "
                         "Re-run with --authorized only if you have written permission to test "
                         "them.", ", ".join(public[:5]) + (" ..." if len(public) > 5 else ""))
            return EXIT_USAGE

    warn_if_reserved(ports)
    logger.debug("Options: %s", vars(args))

    started = time.perf_counter()
    try:
        results = PortScanner(config).scan(targets)
        if args.vuln_scan:
            options = VulnOptions(timeout=args.vuln_timeout, cve_lookup=args.cve_lookup,
                                  nvd_api_key=args.nvd_api_key)
            VulnScanner(options).assess(results)
    except KeyboardInterrupt:
        logger.warning("Scan interrupted")
        return EXIT_INTERRUPTED
    elapsed = time.perf_counter() - started

    shown = build_filter(args).apply(results)
    sys.stdout.write(render_text(shown, security_notes=args.security_scan,
                                 banners=args.service_detection))
    print_summary(results, elapsed, sys.stdout,
                  findings=args.vuln_scan)

    if args.output_file:
        try:
            write_results(args.output_file,
                          render(shown, args.output_format, security_notes=True,
                                 banners=args.service_detection))
        except OSError as exc:
            logger.error("Could not write %s: %s", args.output_file, exc)
            return EXIT_ERROR
        logger.info("Saved %s results to %s", args.output_format.value, args.output_file)

    if all(t.address is None for t in results):
        return EXIT_ERROR
    worst = worst_severity(shown)
    if args.fail_on and worst and worst.rank >= args.fail_on.rank:
        return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())

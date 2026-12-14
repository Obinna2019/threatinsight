"""Core scanning logic."""

from __future__ import annotations

import contextlib
import logging
import socket
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed

from port_scanner.constants import COMMON_PORTS, HTTP_PORTS, SECURITY_CHECKS
from port_scanner.models import PortResult, PortState, ScanConfig, TargetResult
from port_scanner.targets import resolve

logger = logging.getLogger(__name__)

BANNER_BYTES = 1024


def grab_banner(sock: socket.socket, host: str, port: int) -> str | None:
    """Try to read a service banner from an already connected socket.

    Many services (SSH, FTP, SMTP) speak first, so we listen briefly. If they
    stay silent and the port is a typical HTTP port, we send a HEAD request.
    """
    try:
        data = b""
        with contextlib.suppress(TimeoutError):
            data = sock.recv(BANNER_BYTES)
        if not data and port in HTTP_PORTS:
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii", "ignore"))
            data = sock.recv(BANNER_BYTES)
    except OSError as exc:
        logger.debug("Banner grab on port %d failed: %s", port, exc)
        return None
    banner = data.decode("utf-8", errors="replace").strip()
    return banner or None


def scan_port(host: str, port: int, timeout: float, service_detection: bool = False) -> PortResult:
    """Probe one TCP port with a full connect and report its state."""
    result = PortResult(
        port=port,
        service=COMMON_PORTS.get(port, "unknown"),
        security_note=SECURITY_CHECKS.get(port),
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            started = time.perf_counter()
            sock.connect((host, port))
            result.response_time = time.perf_counter() - started
            result.state = PortState.OPEN
            if service_detection:
                result.banner = grab_banner(sock, host, port)
    except TimeoutError:
        result.state = PortState.FILTERED
    except ConnectionRefusedError:
        result.state = PortState.CLOSED
    except OSError as exc:
        result.state = PortState.ERROR
        result.error = str(exc)
    return result


ProgressCallback = Callable[[PortResult], None]


class PortScanner:
    """Scan many ports on one or more targets using a thread pool."""

    def __init__(self, config: ScanConfig, on_result: ProgressCallback | None = None) -> None:
        self.config = config
        self.on_result = on_result

    def scan_target(self, target: str) -> TargetResult:
        address = resolve(target)
        outcome = TargetResult(target=target, address=address)
        if address is None:
            return outcome

        ports = self.config.ports
        logger.info("Scanning %d ports on %s", len(ports), target)
        workers = min(self.config.threads, len(ports)) or 1
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(
                    scan_port, address, port, self.config.timeout, self.config.service_detection
                ): port
                for port in ports
            }
            for future in as_completed(futures):
                port = futures[future]
                try:
                    result = future.result()
                except Exception:  # defensive: a worker should never raise
                    logger.exception("Unexpected error scanning %s:%d", target, port)
                    continue
                outcome.results.append(result)
                if result.state is PortState.OPEN:
                    logger.info("Port %d is open on %s (%s)", port, target, result.service)
                else:
                    logger.debug("Port %d is %s on %s", port, result.state, target)
                if self.on_result:
                    self.on_result(result)
        outcome.results.sort(key=lambda r: r.port)
        return outcome

    def scan(self, targets: Iterable[str]) -> list[TargetResult]:
        targets = list(targets)
        logger.info("Starting scan of %d target(s)", len(targets))
        return [self.scan_target(t) for t in targets]

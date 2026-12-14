"""Runs fingerprinting and vulnerability checks against open ports."""

from __future__ import annotations

import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from port_scanner.constants import HTTP_PORTS, SCAN_MODES
from port_scanner.models import Finding, PortResult, TargetResult
from port_scanner.vuln import checks, fingerprint, lifecycle, probes
from port_scanner.vuln.fingerprint import ServiceInfo
from port_scanner.vuln.nvd import NvdClient
from port_scanner.vuln.rules import match_rules

logger = logging.getLogger(__name__)

TLS_PORTS = frozenset({443, 465, 636, 993, 995, 2376, 3269, 5986, 6443, 8443, 9443})
SERVICE_NAMES = {
    139: "NetBIOS", 1433: "MSSQL", 1521: "Oracle", 2375: "Docker", 2376: "Docker-TLS",
    5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}
VULN_PORTS: tuple[int, ...] = SCAN_MODES["vuln"]


@dataclass(frozen=True, slots=True)
class VulnOptions:
    timeout: float = 3.0
    workers: int = 20
    cve_lookup: bool = False
    nvd_api_key: str | None = None


@dataclass(slots=True)
class _PortContext:
    host: str
    address: str
    result: PortResult
    timeout: float
    findings: list[Finding]
    services: list[ServiceInfo]

    def add(self, items: list[Finding]) -> None:
        self.findings.extend(items)


ProgressCallback = Callable[[str, PortResult], None]


class VulnScanner:
    """Assess open ports for known vulnerabilities and insecure configuration."""

    def __init__(self, options: VulnOptions | None = None,
                 on_result: ProgressCallback | None = None,
                 nvd: NvdClient | None = None) -> None:
        self.options = options or VulnOptions()
        self.on_result = on_result
        self.nvd = nvd
        if self.nvd is None and self.options.cve_lookup:
            self.nvd = NvdClient(api_key=self.options.nvd_api_key)

    def assess(self, targets: list[TargetResult]) -> list[TargetResult]:
        """Add findings to every open port, in place. Returns ``targets``."""
        jobs = [(t, r) for t in targets if t.address for r in t.open_ports]
        if not jobs:
            return targets
        logger.info("Checking %d open port(s) for vulnerabilities", len(jobs))
        with ThreadPoolExecutor(max_workers=max(1, min(self.options.workers, len(jobs)))) as pool:
            futures = {pool.submit(self.assess_port, t.target, t.address or t.target, r): (t, r)
                       for t, r in jobs}
            for future in as_completed(futures):
                target, result = futures[future]
                try:
                    future.result()
                except Exception:  # one broken probe must not stop the scan
                    logger.exception("Vulnerability checks failed on %s:%d",
                                     target.target, result.port)
                if self.on_result:
                    self.on_result(target.target, result)
        return targets

    def assess_port(self, host: str, address: str, result: PortResult) -> PortResult:
        """Fingerprint one open port and attach findings to ``result``."""
        ctx = _PortContext(host, address, result, self.options.timeout, [], [])
        port = result.port
        if result.service == "unknown" and port in SERVICE_NAMES:
            result.service = SERVICE_NAMES[port]

        ctx.add(checks.exposure_findings(port))

        banner = result.banner or ""
        if banner.startswith("HTTP/"):  # a HEAD reply from the port scan: use the web checks
            banner = ""
        if not banner and port not in HTTP_PORTS and port not in TLS_PORTS:
            banner = probes.read_banner(address, port, ctx.timeout)
            result.banner = banner.strip() or None

        if banner:
            self._check_banner(ctx, banner)
        elif port == 6379 or result.service.lower() == "redis":
            self._check_redis(ctx)
        elif port == 11211 or result.service.lower() == "memcached":
            self._check_memcached(ctx)
        else:
            self._check_web(ctx)

        for service in ctx.services:
            ctx.add(match_rules(service))
            ctx.add(lifecycle.lifecycle_findings(service))
            if self.nvd and service.cpe:
                ctx.add(self.nvd.lookup(service.cpe))

        if ctx.services:
            main = ctx.services[0]
            result.product, result.version = main.product, main.version
        result.findings = _dedupe(ctx.findings)
        return result

    # --- protocol handlers -------------------------------------------------

    def _check_banner(self, ctx: _PortContext, banner: str) -> None:
        info = fingerprint.from_banner(banner)
        if info:
            ctx.services.append(info)
        if banner.startswith("SSH-"):
            ctx.result.service = "SSH" if ctx.result.service == "unknown" else ctx.result.service
            ctx.add(checks.ssh_protocol_findings(banner))
            algorithms = probes.ssh_algorithms(ctx.address, ctx.result.port, ctx.timeout)
            ctx.add(checks.ssh_algorithm_findings(algorithms))
        elif banner.startswith("220") and "SMTP" in banner.upper():
            if ctx.result.service == "unknown":
                ctx.result.service = "SMTP"
        elif banner.startswith("220") and ("FTP" in banner.upper() or ctx.result.port == 21):
            if ctx.result.service == "unknown":
                ctx.result.service = "FTP"
            allowed, reply = probes.ftp_anonymous_login(ctx.address, ctx.result.port, ctx.timeout)
            ctx.add(checks.ftp_anonymous_finding(allowed, reply))
        elif banner.startswith("RFB "):
            ctx.result.service = "VNC"

    def _check_web(self, ctx: _PortContext) -> None:
        port = ctx.result.port
        tls_info = probes.tls_handshake(ctx.host, ctx.address, port, ctx.timeout) \
            if port in TLS_PORTS or port not in HTTP_PORTS else None
        if tls_info:
            ctx.add(checks.tls_findings(tls_info))
        use_tls = tls_info is not None
        resp = probes.http_get(ctx.host, ctx.address, port, ctx.timeout, tls=use_tls)
        if resp is None:
            return
        if ctx.result.service == "unknown":
            ctx.result.service = "HTTPS" if use_tls else "HTTP"
        ctx.services.extend(fingerprint.from_http_headers(resp.headers))
        if "You Know, for Search" in resp.body:
            version = checks.json_get(resp.body, "version", "number")
            ctx.services.insert(0, ServiceInfo("Elasticsearch", version, raw="GET /"))
        ctx.add(checks.http_findings(resp))
        if port in (2375, 2376):
            ctx.add(checks.docker_api_finding(
                probes.http_get(ctx.host, ctx.address, port, ctx.timeout, tls=use_tls,
                                path="/version")))
        else:
            ctx.add(checks.git_exposure_finding(
                probes.http_get(ctx.host, ctx.address, port, ctx.timeout, tls=use_tls,
                                path="/.git/HEAD")))
            for secret_path in checks.SECRET_FILE_PATHS:
                reply = probes.http_get(ctx.host, ctx.address, port, ctx.timeout, tls=use_tls,
                                        path=secret_path)
                ctx.add(checks.exposed_file_finding(secret_path, reply))

    def _check_redis(self, ctx: _PortContext) -> None:
        reply = probes.send_and_read(ctx.address, ctx.result.port, b"PING\r\n", ctx.timeout)
        ctx.add(checks.redis_finding(reply))
        if reply.startswith("+PONG"):
            info = probes.send_and_read(ctx.address, ctx.result.port, b"INFO server\r\n",
                                        ctx.timeout)
            ctx.services.append(ServiceInfo("Redis", checks.redis_version(info), raw="INFO"))
        elif reply:
            ctx.services.append(ServiceInfo("Redis", None, raw=reply.strip()))

    def _check_memcached(self, ctx: _PortContext) -> None:
        reply = probes.send_and_read(ctx.address, ctx.result.port, b"stats\r\n", ctx.timeout)
        found, version = checks.memcached_finding(reply)
        ctx.add(found)
        if found:
            ctx.services.append(ServiceInfo("Memcached", version, raw="stats"))


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """Drop repeats of the same ID (built-in rules win over NVD), most severe first."""
    seen: dict[str, Finding] = {}
    for finding in findings:
        if finding.id not in seen or (seen[finding.id].source == "nvd" and finding.source != "nvd"):
            seen[finding.id] = finding
    return sorted(seen.values(), key=lambda f: (-f.severity.rank, f.id))


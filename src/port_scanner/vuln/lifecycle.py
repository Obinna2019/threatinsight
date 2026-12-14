"""Outdated-software and end-of-life checks for detected products.

For each product we fingerprint, this compares the detected version against the
latest stable release and the oldest still-supported branch (as of December
2026). It produces:

- OUTDATED-SOFTWARE when a newer stable release exists (informational: running
  behind means missing security fixes).
- EOL-SOFTWARE when the whole branch is past its vendor end-of-life date.

These are read-only conclusions drawn from the version string. Linux distro
builds backport fixes, so findings on a distro build are marked unconfirmed.
"""

from __future__ import annotations

from dataclasses import dataclass

from port_scanner.models import Finding, Severity
from port_scanner.vuln.fingerprint import ServiceInfo
from port_scanner.vuln.versions import version_key


@dataclass(frozen=True, slots=True)
class Lifecycle:
    product: str
    latest: str  # latest stable release
    # A version is end of life if it is below this; None means no branch is EOL yet.
    eol_below: str | None = None
    eol_note: str = ""

    def outdated(self, version: str) -> bool:
        return version_key(version) < version_key(self.latest)

    def end_of_life(self, version: str) -> bool:
        return self.eol_below is not None and version_key(version) < version_key(self.eol_below)


# Latest stable / supported-branch data, December 2026. Review periodically.
LIFECYCLES: dict[str, Lifecycle] = {
    "OpenSSH": Lifecycle("OpenSSH", "10.2p1"),
    "Apache httpd": Lifecycle("Apache httpd", "2.4.65", "2.4",
                              "httpd 2.2 and earlier are end of life (since 2018)."),
    "nginx": Lifecycle("nginx", "1.29.3", "1.26",
                       "nginx branches before 1.26 no longer receive fixes."),
    "Microsoft IIS": Lifecycle("Microsoft IIS", "10.0", "8.5",
                               "IIS 7.x and earlier ship on end-of-life Windows Server versions."),
    "lighttpd": Lifecycle("lighttpd", "1.4.80"),
    "OpenSSL": Lifecycle("OpenSSL", "3.5.4", "3.0",
                         "OpenSSL 1.x reached end of life in September 2023."),
    "PHP": Lifecycle("PHP", "8.4.14", "8.3",
                     "PHP 8.2 and earlier no longer receive security fixes."),
    "vsftpd": Lifecycle("vsftpd", "3.0.5"),
    "ProFTPD": Lifecycle("ProFTPD", "1.3.9"),
    "Pure-FTPd": Lifecycle("Pure-FTPd", "1.0.52"),
    "Exim": Lifecycle("Exim", "4.98.2", "4.96",
                      "Exim branches before 4.96 no longer receive fixes."),
    "Postfix": Lifecycle("Postfix", "3.10.4", "3.8",
                         "Postfix branches before 3.8 are end of life."),
    "MySQL": Lifecycle("MySQL", "9.2.0", "8.0",
                       "MySQL 5.7 and earlier reached end of life in 2023."),
    "MariaDB": Lifecycle("MariaDB", "11.4.5", "10.6",
                         "MariaDB branches before 10.6 (LTS) no longer receive fixes."),
    "Redis": Lifecycle("Redis", "8.2.2", "7.2",
                       "Redis branches before 7.2 no longer receive fixes."),
    "Dropbear SSH": Lifecycle("Dropbear SSH", "2025.88"),
    "Elasticsearch": Lifecycle("Elasticsearch", "8.17.0", "7.0",
                               "Elasticsearch 6.x and earlier are end of life."),
    "Memcached": Lifecycle("Memcached", "1.6.38"),
}


def lifecycle_findings(service: ServiceInfo) -> list[Finding]:
    spec = LIFECYCLES.get(service.product)
    if spec is None or not service.version:
        return []
    findings: list[Finding] = []
    distro_note = ""
    if service.distro_patched:
        distro_note = (" The banner shows a distribution build, which may backport "
                       "fixes onto this version; confirm against the package changelog.")
    detected = f"{service.product} {service.version}"
    if spec.end_of_life(service.version):
        findings.append(Finding(
            id=f"EOL-{service.product.split()[0].upper()}",
            title=f"{detected} is end of life and no longer gets security fixes",
            severity=Severity.MEDIUM,
            description=(spec.eol_note or "This release is past its vendor end-of-life date.")
            + distro_note,
            remediation=f"Upgrade to a supported release (latest is {spec.latest}).",
            evidence=f"{detected} detected; EOL below {spec.eol_below}",
            source="rule", confirmed=False))
    elif spec.outdated(service.version):
        findings.append(Finding(
            id=f"OUTDATED-{service.product.split()[0].upper()}",
            title=f"{detected} is behind the latest release ({spec.latest})",
            severity=Severity.INFO,
            description="Running behind the latest stable release means missing the newest "
                        "security and bug fixes." + distro_note,
            remediation=f"Review the changelog and plan an upgrade toward {spec.latest}.",
            evidence=f"{detected} detected; latest is {spec.latest}",
            source="rule", confirmed=False))
    return findings

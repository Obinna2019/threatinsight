"""Built-in list of well-known vulnerabilities, matched by product version.

This is deliberately short: famous, high-impact issues that show up on real
networks and in training labs. Use ``--cve-lookup`` to query the NVD for the
full list. Linux distributions often backport fixes without changing the
version in the banner, so a version match is a lead to verify, not proof.

End-of-life entries reflect vendor support status as of December 2026.
"""

from __future__ import annotations

from dataclasses import dataclass

from port_scanner.models import Finding, Severity
from port_scanner.vuln.fingerprint import ServiceInfo
from port_scanner.vuln.versions import in_range

NVD = "https://nvd.nist.gov/vuln/detail/"

Range = tuple[str | None, str | None]  # (first affected, first fixed); None = open-ended


@dataclass(frozen=True, slots=True)
class VersionRule:
    id: str
    product: str
    affected: tuple[Range, ...]
    severity: Severity
    title: str
    remediation: str
    cvss: float | None = None
    description: str = ""

    def matches(self, service: ServiceInfo) -> bool:
        if service.product != self.product or not service.version:
            return False
        return any(in_range(service.version, low, high) for low, high in self.affected)

    def to_finding(self, service: ServiceInfo) -> Finding:
        refs = [NVD + self.id] if self.id.startswith("CVE-") else []
        note = ""
        if service.distro_patched:
            note = (" The banner shows a distribution build, which may already include a "
                    "backported fix; check the package changelog.")
        return Finding(
            id=self.id,
            title=self.title,
            severity=self.severity,
            description=(self.description or self.title) + note,
            remediation=self.remediation,
            evidence=f"{service.product} {service.version} detected ({service.raw.strip()[:80]})",
            cvss=self.cvss,
            references=refs,
            source="rule",
            confirmed=False,
        )


C, H, M = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM

RULES: tuple[VersionRule, ...] = (
    # --- FTP ---
    VersionRule("CVE-2011-2523", "vsftpd", (("2.3.4", "2.3.5"),), C,
                "vsftpd 2.3.4 backdoor gives a root shell",
                "Replace vsftpd with a clean, current release.", 9.8,
                "The vsftpd 2.3.4 source was trojaned: a username ending in ':)' opens a "
                "shell on port 6200."),
    VersionRule("CVE-2015-3306", "ProFTPD", (("1.3.5", "1.3.5a"),), C,
                "ProFTPD mod_copy lets anyone copy files without logging in",
                "Upgrade ProFTPD or disable mod_copy.", 9.8),
    # --- SSH ---
    VersionRule("CVE-2024-6387", "OpenSSH", ((None, "4.4p1"), ("8.5p1", "9.8p1")), H,
                "OpenSSH 'regreSSHion' signal handler race allows remote code execution",
                "Upgrade OpenSSH to 9.8p1 or later, or set LoginGraceTime 0 as a stopgap.", 8.1),
    VersionRule("CVE-2018-15473", "OpenSSH", ((None, "7.8"),), M,
                "OpenSSH username enumeration",
                "Upgrade OpenSSH to 7.8 or later.", 5.3),
    VersionRule("CVE-2016-6515", "OpenSSH", ((None, "7.3"),), H,
                "OpenSSH denial of service via very long passwords",
                "Upgrade OpenSSH to 7.3 or later.", 7.5),
    VersionRule("CVE-2016-7406", "Dropbear SSH", ((None, "2016.74"),), C,
                "Dropbear format string bug allows remote code execution",
                "Upgrade Dropbear to 2016.74 or later.", 9.8),
    # --- Web servers ---
    VersionRule("CVE-2021-41773", "Apache httpd", (("2.4.49", "2.4.50"),), H,
                "Apache 2.4.49 path traversal (and RCE when CGI is enabled)",
                "Upgrade Apache httpd to the latest 2.4 release.", 7.5),
    VersionRule("CVE-2021-42013", "Apache httpd", (("2.4.49", "2.4.51"),), C,
                "Apache 2.4.49/2.4.50 path traversal and remote code execution",
                "Upgrade Apache httpd to the latest 2.4 release.", 9.8),
    VersionRule("CVE-2021-44790", "Apache httpd", (("2.4.0", "2.4.52"),), C,
                "Apache mod_lua multipart parser buffer overflow",
                "Upgrade Apache httpd to 2.4.52 or later.", 9.8),
    VersionRule("CVE-2023-25690", "Apache httpd", (("2.4.0", "2.4.56"),), C,
                "Apache mod_proxy HTTP request smuggling",
                "Upgrade Apache httpd to 2.4.56 or later.", 9.8),
    VersionRule("CVE-2024-38476", "Apache httpd", (("2.4.0", "2.4.60"),), C,
                "Apache backend response headers can trigger SSRF or local script execution",
                "Upgrade Apache httpd to 2.4.60 or later.", 9.8),
    VersionRule("CVE-2013-2028", "nginx", (("1.3.9", "1.4.1"),), H,
                "nginx chunked transfer encoding stack overflow",
                "Upgrade nginx.", 7.5),
    VersionRule("CVE-2021-23017", "nginx", (("0.6.18", "1.20.1"),), H,
                "nginx DNS resolver off-by-one (exploitable when 'resolver' is configured)",
                "Upgrade nginx to 1.20.1 or later.", 7.7),
    VersionRule("CVE-2017-7269", "Microsoft IIS", (("6.0", "7.0"),), C,
                "IIS 6.0 WebDAV buffer overflow allows remote code execution",
                "Retire IIS 6.0 (Windows Server 2003); it is long out of support.", 9.8),
    VersionRule("CVE-2014-0160", "OpenSSL", (("1.0.1", "1.0.1g"),), H,
                "OpenSSL 'Heartbleed' leaks server memory, including private keys",
                "Upgrade OpenSSL, then replace certificates and keys.", 7.5),
    # --- Mail ---
    VersionRule("CVE-2019-10149", "Exim", (("4.87", "4.92"),), C,
                "Exim 'Return of the WIZard' remote command execution",
                "Upgrade Exim to the latest release.", 9.8),
    VersionRule("CVE-2020-28017", "Exim", ((None, "4.94.2"),), C,
                "Exim '21Nails' memory corruption bugs allow remote code execution",
                "Upgrade Exim to 4.94.2 or later.", 9.8),
    VersionRule("CVE-2023-42115", "Exim", ((None, "4.96.1"),), C,
                "Exim AUTH EXTERNAL out-of-bounds write allows remote code execution",
                "Upgrade Exim to 4.96.1 or later.", 9.8),
    # --- Databases and caches ---
    VersionRule("CVE-2025-49844", "Redis", ((None, "6.2.20"), ("7.0", "7.2.11"), ("7.4", "7.4.6"),
                                           ("8.0", "8.0.4"), ("8.2", "8.2.2")), C,
                "Redis Lua use-after-free ('RediShell') allows remote code execution",
                "Upgrade Redis, require authentication, and restrict EVAL via ACLs.", 9.9,
                "An attacker who can run Lua scripts can escape the sandbox. Without "
                "authentication that means anyone who can reach the port."),
)


def match_rules(service: ServiceInfo) -> list[Finding]:
    """Return a finding for every built-in rule that matches this service."""
    return [rule.to_finding(service) for rule in RULES if rule.matches(service)]

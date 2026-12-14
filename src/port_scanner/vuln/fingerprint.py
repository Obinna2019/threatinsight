"""Working out which product and version a service banner belongs to."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# product name -> (CPE vendor, CPE product), used for NVD lookups.
CPE_NAMES: dict[str, tuple[str, str]] = {
    "OpenSSH": ("openbsd", "openssh"),
    "Dropbear SSH": ("dropbear_ssh_project", "dropbear_ssh"),
    "Apache httpd": ("apache", "http_server"),
    "nginx": ("f5", "nginx"),
    "Microsoft IIS": ("microsoft", "internet_information_services"),
    "lighttpd": ("lighttpd", "lighttpd"),
    "OpenSSL": ("openssl", "openssl"),
    "PHP": ("php", "php"),
    "vsftpd": ("beasts", "vsftpd"),
    "ProFTPD": ("proftpd", "proftpd"),
    "Pure-FTPd": ("pureftpd", "pure-ftpd"),
    "Exim": ("exim", "exim"),
    "Postfix": ("postfix", "postfix"),
    "MySQL": ("oracle", "mysql"),
    "MariaDB": ("mariadb", "mariadb"),
    "Redis": ("redis", "redis"),
    "Memcached": ("memcached", "memcached"),
    "Elasticsearch": ("elastic", "elasticsearch"),
}


@dataclass(slots=True)
class ServiceInfo:
    """A product and version detected on a port."""

    product: str
    version: str | None = None
    # Distro builds (e.g. "Ubuntu-3ubuntu0.10") often backport security fixes
    # without changing the upstream version, so version matches are less certain.
    distro_patched: bool = False
    raw: str = ""
    extra: dict[str, str] = field(default_factory=dict)

    @property
    def cpe(self) -> str | None:
        """CPE 2.3 name for this product and version, if we know the vendor."""
        names = CPE_NAMES.get(self.product)
        if names is None or not self.version:
            return None
        vendor, product = names
        version = self.version
        update = "*"
        if self.product == "OpenSSH" and (m := re.fullmatch(r"([\d.]+)(p\d+)", version)):
            version, update = m.group(1), m.group(2)
        return f"cpe:2.3:a:{vendor}:{product}:{version}:{update}:*:*:*:*:*:*"


_DISTRO = re.compile(r"ubuntu|debian|deb\d|el\d|centos|red ?hat|fedora|freebsd", re.IGNORECASE)

# (regex, product). The first group must be the version when present.
_BANNER_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"SSH-[\d.]+-OpenSSH_([\w.]+)", re.I), "OpenSSH"),
    (re.compile(r"SSH-[\d.]+-dropbear_([\w.]+)", re.I), "Dropbear SSH"),
    (re.compile(r"\(vsFTPd ([\d.]+)\)", re.I), "vsftpd"),
    (re.compile(r"ProFTPD ([\d.]+[a-z]?\w*)", re.I), "ProFTPD"),
    (re.compile(r"Pure-FTPd", re.I), "Pure-FTPd"),
    (re.compile(r"Exim ([\d.]+)", re.I), "Exim"),
    (re.compile(r"ESMTP Postfix", re.I), "Postfix"),
    (re.compile(r"([\d.]+)-MariaDB", re.I), "MariaDB"),
    (re.compile(r"^RFB (\d{3}\.\d{3})"), "VNC"),
]

_HTTP_SERVER_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"Apache/([\d.]+)", re.I), "Apache httpd"),
    (re.compile(r"nginx/([\d.]+)", re.I), "nginx"),
    (re.compile(r"Microsoft-IIS/([\d.]+)", re.I), "Microsoft IIS"),
    (re.compile(r"lighttpd/([\d.]+)", re.I), "lighttpd"),
]


def from_banner(banner: str) -> ServiceInfo | None:
    """Identify a service from the text it sends when you connect."""
    for pattern, product in _BANNER_PATTERNS:
        match = pattern.search(banner)
        if match:
            version = match.group(1) if match.groups() else None
            first_line = banner.splitlines()[0] if banner else ""
            return ServiceInfo(product, version, bool(_DISTRO.search(first_line)), first_line)
    mysql = parse_mysql_greeting(banner)
    if mysql:
        return mysql
    return None


def parse_mysql_greeting(banner: str) -> ServiceInfo | None:
    """MySQL sends a binary greeting with the server version as a C string."""
    match = re.search(r"\n(\d+\.\d+\.\d+)([\w.+~-]*)\x00", banner)
    if not match:
        return None
    version, suffix = match.group(1), match.group(2)
    if "mariadb" in suffix.lower():
        inner = re.search(r"(\d+\.\d+\.\d+)-MariaDB", match.group(0), re.I)
        return ServiceInfo("MariaDB", inner.group(1) if inner else None, raw=match.group(0).strip())
    return ServiceInfo("MySQL", version, bool(_DISTRO.search(suffix)), match.group(0).strip())


def from_http_headers(headers: dict[str, str]) -> list[ServiceInfo]:
    """Identify the web server (and modules such as OpenSSL or PHP) from headers."""
    found: list[ServiceInfo] = []
    server = headers.get("server", "")
    distro = bool(_DISTRO.search(server))
    for pattern, product in _HTTP_SERVER_PATTERNS:
        if match := pattern.search(server):
            found.append(ServiceInfo(product, match.group(1), distro, server))
            break
    if match := re.search(r"OpenSSL/([\w.]+)", server, re.I):
        found.append(ServiceInfo("OpenSSL", match.group(1), distro, server))
    powered = headers.get("x-powered-by", "")
    if match := re.search(r"PHP/([\d.]+)", powered or server, re.I):
        found.append(ServiceInfo("PHP", match.group(1), distro, powered or server))
    return found

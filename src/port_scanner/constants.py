"""Static data: well-known services, security notes and scan modes."""

from __future__ import annotations

from typing import Final

COMMON_PORTS: Final[dict[int, str]] = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
}

SECURITY_CHECKS: Final[dict[int, str]] = {
    21: "FTP might allow anonymous access",
    22: "SSH should use key-based authentication",
    23: "Telnet sends data in cleartext and is insecure",
    25: "SMTP should be secured with TLS",
    53: "DNS should be protected against zone transfers",
    80: "HTTP transmits data in cleartext",
    445: "SMB has had critical vulnerabilities (e.g., EternalBlue)",
    3306: "MySQL should restrict remote access",
    3389: "RDP should use Network Level Authentication",
}

MIN_PORT: Final = 0
MAX_PORT: Final = 65535
RESERVED_PORT_LIMIT: Final = 1024  # ports below this usually need admin rights

HTTP_PORTS: Final[frozenset[int]] = frozenset({80, 443, 8000, 8008, 8080, 8443, 8888})

SCAN_MODES: Final[dict[str, tuple[int, ...]]] = {
    "quick": (20, 21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 8080, 8443),
    "common": tuple(sorted(COMMON_PORTS)),
    "thorough": tuple(range(1, MAX_PORT + 1)),
    # Ports that the vulnerability checks know how to examine.
    "vuln": (21, 22, 23, 25, 80, 110, 139, 143, 443, 445, 465, 587, 993, 995, 1433, 1521, 2375,
             2376, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 8888, 9200, 11211, 27017),
}

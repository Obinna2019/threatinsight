"""Turning probe results into findings. These functions do no network I/O."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from port_scanner.models import Finding, Severity
from port_scanner.vuln.probes import HttpResponse, TlsInfo

# Ports whose mere exposure is worth reporting: port -> (id, title, severity, remediation)
EXPOSED_SERVICES: dict[int, tuple[str, str, Severity, str]] = {
    23: ("EXPOSED-TELNET", "Telnet is enabled: logins and data cross the network in cleartext",
         Severity.HIGH, "Disable Telnet and use SSH."),
    21: ("EXPOSED-FTP", "FTP sends credentials in cleartext", Severity.LOW,
         "Use SFTP or FTPS instead of plain FTP."),
    445: ("EXPOSED-SMB", "SMB file sharing is reachable", Severity.MEDIUM,
          "Block SMB at the network edge and make sure SMBv1 is disabled."),
    139: ("EXPOSED-NETBIOS", "NetBIOS session service is reachable", Severity.MEDIUM,
          "Block NetBIOS at the network edge."),
    3389: ("EXPOSED-RDP", "Remote Desktop is reachable", Severity.MEDIUM,
           "Put RDP behind a VPN or gateway and require Network Level Authentication."),
    5900: ("EXPOSED-VNC", "VNC remote desktop is reachable", Severity.MEDIUM,
           "Put VNC behind a VPN or SSH tunnel and require a strong password."),
    1433: ("EXPOSED-DB", "Microsoft SQL Server is reachable over the network", Severity.LOW,
           "Allow database connections only from application servers."),
    1521: ("EXPOSED-DB", "Oracle database listener is reachable over the network", Severity.LOW,
           "Allow database connections only from application servers."),
    3306: ("EXPOSED-DB", "MySQL/MariaDB is reachable over the network", Severity.LOW,
           "Bind MySQL to localhost or firewall it to application servers."),
    5432: ("EXPOSED-DB", "PostgreSQL is reachable over the network", Severity.LOW,
           "Restrict access in pg_hba.conf and the firewall."),
    27017: ("EXPOSED-DB", "MongoDB is reachable over the network", Severity.MEDIUM,
            "Enable authentication and bind MongoDB to trusted interfaces."),
}

SECURITY_HEADERS = {
    "x-content-type-options": "X-Content-Type-Options",
    "content-security-policy": "Content-Security-Policy",
}
CERT_EXPIRY_WARNING = timedelta(days=30)


def exposure_findings(port: int) -> list[Finding]:
    entry = EXPOSED_SERVICES.get(port)
    if entry is None:
        return []
    finding_id, title, severity, fix = entry
    return [Finding(finding_id, title, severity, remediation=fix,
                    evidence=f"TCP port {port} is open", confirmed=True)]


def ssh_protocol_findings(banner: str) -> list[Finding]:
    if re.match(r"SSH-1\.(?!99)", banner):
        return [Finding("SSH-PROTOCOL-1", "Server only supports SSH protocol 1", Severity.HIGH,
                        "SSH protocol 1 has known cryptographic weaknesses.",
                        "Disable protocol 1 and upgrade the SSH server.",
                        evidence=banner.splitlines()[0], confirmed=True)]
    return []


def http_findings(resp: HttpResponse) -> list[Finding]:
    """Checks on the response to ``GET /``."""
    findings: list[Finding] = []
    evidence = f"HTTP{'S' if resp.tls else ''} {resp.status} {resp.reason}".strip()

    missing = [label for key, label in SECURITY_HEADERS.items() if key not in resp.headers]
    csp = resp.headers.get("content-security-policy", "")
    if "x-frame-options" not in resp.headers and "frame-ancestors" not in csp:
        missing.append("X-Frame-Options")
    if missing:
        findings.append(Finding(
            "HTTP-MISSING-HEADERS", "Missing HTTP security headers", Severity.LOW,
            "These headers protect browsers against MIME sniffing, clickjacking and "
            "script injection: " + ", ".join(missing) + ".",
            "Add the missing headers in the web server or application config.",
            evidence=evidence, confirmed=True))
    if resp.tls and "strict-transport-security" not in resp.headers:
        findings.append(Finding(
            "HTTP-NO-HSTS", "HTTPS site does not send Strict-Transport-Security", Severity.LOW,
            remediation="Send 'Strict-Transport-Security: max-age=31536000'.",
            evidence=evidence, confirmed=True))

    server = resp.headers.get("server", "")
    powered = resp.headers.get("x-powered-by", "")
    if re.search(r"\d", server) or powered:
        shown = "; ".join(v for v in (f"Server: {server}" if server else "",
                                       f"X-Powered-By: {powered}" if powered else "") if v)
        findings.append(Finding(
            "HTTP-VERSION-DISCLOSURE", "Web server reveals software versions", Severity.INFO,
            remediation="Hide versions (e.g. 'ServerTokens Prod' in Apache, "
                        "'server_tokens off' in nginx, 'expose_php = Off').",
            evidence=shown, confirmed=True))

    if re.search(r"<title>\s*(Index of /|Directory listing for /)", resp.body, re.I):
        findings.append(Finding(
            "HTTP-DIR-LISTING", "Directory listing is enabled", Severity.MEDIUM,
            "Anyone can browse files in the web root.",
            "Disable automatic indexes ('Options -Indexes' in Apache, 'autoindex off' in nginx).",
            evidence="GET / returned a directory index", confirmed=True))

    if "You Know, for Search" in resp.body:
        version = json_get(resp.body, "version", "number")
        findings.append(Finding(
            "ELASTICSEARCH-NO-AUTH", "Elasticsearch answers without authentication",
            Severity.HIGH, "Anyone who can reach this port can read and delete every index.",
            "Enable Elasticsearch security (authentication and TLS) and firewall the port.",
            evidence=f"GET / returned cluster info{f' (version {version})' if version else ''}",
            confirmed=True))
    return findings


def git_exposure_finding(resp: HttpResponse | None) -> list[Finding]:
    """Checks the response to ``GET /.git/HEAD``."""
    if resp and resp.status == 200 and resp.body.lstrip().startswith("ref: refs/"):
        return [Finding(
            "HTTP-GIT-EXPOSED", "The .git folder is downloadable from the web root",
            Severity.HIGH, "Attackers can rebuild the source code and any secrets committed to it.",
            "Block access to /.git in the web server and remove it from the web root.",
            evidence="GET /.git/HEAD returned a git ref", confirmed=True)]
    return []


def docker_api_finding(resp: HttpResponse | None) -> list[Finding]:
    """Checks the response to ``GET /version`` on a Docker API port."""
    if resp and resp.status == 200 and "ApiVersion" in resp.body:
        version = json_get(resp.body, "Version")
        return [Finding(
            "DOCKER-API-NO-AUTH", "Docker Engine API is open without authentication",
            Severity.CRITICAL,
            "Anyone who can reach this port can start containers and take over the host.",
            "Close the TCP socket, or protect it with mutual TLS (port 2376).",
            evidence=f"GET /version answered{f' (Docker {version})' if version else ''}",
            confirmed=True)]
    return []


def tls_findings(info: TlsInfo, now: datetime | None = None) -> list[Finding]:
    findings: list[Finding] = []
    now = now or datetime.now(timezone.utc)
    if info.verify_error:
        severity = Severity.HIGH if "expired" in info.verify_error.lower() else Severity.MEDIUM
        findings.append(Finding(
            "TLS-CERT-INVALID", f"TLS certificate is not trusted: {info.verify_error}", severity,
            "Clients will see warnings, and users learn to click through them.",
            "Install a certificate from a trusted CA that matches the hostname.",
            evidence=info.verify_error, confirmed=True))
    elif info.not_after and info.not_after - now < CERT_EXPIRY_WARNING:
        findings.append(Finding(
            "TLS-CERT-EXPIRING", "TLS certificate expires within 30 days", Severity.LOW,
            remediation="Renew the certificate, ideally with automatic renewal.",
            evidence=f"notAfter {info.not_after:%Y-%m-%d}", confirmed=True))
    if info.legacy_protocols:
        findings.append(Finding(
            "TLS-LEGACY-PROTOCOL", "Server accepts deprecated TLS versions", Severity.MEDIUM,
            "TLS 1.0 and 1.1 were deprecated in RFC 8996.",
            "Allow only TLS 1.2 and 1.3.",
            evidence="Accepted: " + ", ".join(info.legacy_protocols), confirmed=True))
    if info.weak_ciphers:
        findings.append(Finding(
            "TLS-WEAK-CIPHER", "Server accepts weak TLS ciphers", Severity.MEDIUM,
            "These cipher families (RC4, 3DES, NULL, EXPORT) are broken or offer no real "
            "encryption.",
            "Allow only strong AEAD ciphers (AES-GCM, ChaCha20-Poly1305).",
            evidence="Accepted: " + ", ".join(info.weak_ciphers), confirmed=True))
    if info.weak_rsa_key:
        findings.append(Finding(
            "TLS-WEAK-KEY", f"TLS certificate uses a {info.key_bits}-bit RSA key", Severity.MEDIUM,
            "RSA keys under 2048 bits no longer provide adequate protection.",
            "Reissue the certificate with at least a 2048-bit RSA key or an ECDSA P-256 key.",
            evidence=f"{info.key_bits}-bit RSA public key", confirmed=True))
    if info.weak_signature:
        findings.append(Finding(
            "TLS-WEAK-SIGNATURE",
            f"TLS certificate is signed with {info.signature_algorithm}", Severity.MEDIUM,
            "SHA-1 and MD5 signatures are considered broken and are rejected by modern browsers.",
            "Reissue the certificate with a SHA-256 (or stronger) signature.",
            evidence=info.signature_algorithm or "weak signature algorithm", confirmed=True))
    return findings


SSH_WEAK_ALGORITHMS: dict[str, tuple[str, str]] = {
    # algorithm name -> (name-list it belongs to, why it is weak)
    "ssh-rsa": ("host key", "uses SHA-1 signatures"),
    "ssh-dss": ("host key", "1024-bit DSA, broken"),
    "diffie-hellman-group1-sha1": ("key exchange", "1024-bit group with SHA-1"),
    "diffie-hellman-group14-sha1": ("key exchange", "SHA-1 based"),
    "diffie-hellman-group-exchange-sha1": ("key exchange", "SHA-1 based"),
    "3des-cbc": ("cipher", "64-bit block cipher, CBC"),
    "arcfour": ("cipher", "RC4, broken"),
    "arcfour128": ("cipher", "RC4, broken"),
    "arcfour256": ("cipher", "RC4, broken"),
    "aes128-cbc": ("cipher", "CBC mode is vulnerable to padding attacks"),
    "aes256-cbc": ("cipher", "CBC mode is vulnerable to padding attacks"),
    "blowfish-cbc": ("cipher", "64-bit block cipher, CBC"),
    "cast128-cbc": ("cipher", "64-bit block cipher, CBC"),
    "none": ("cipher", "no encryption"),
    "hmac-md5": ("MAC", "MD5, broken"),
    "hmac-md5-96": ("MAC", "MD5, broken"),
    "hmac-sha1": ("MAC", "SHA-1 based"),
    "hmac-sha1-96": ("MAC", "SHA-1 based"),
}


def ssh_algorithm_findings(algorithms: dict[str, list[str]]) -> list[Finding]:
    """Flag weak host-key, key-exchange, cipher and MAC algorithms a server offers."""
    offered = {
        "host key": algorithms.get("server_host_key_algorithms", []),
        "key exchange": algorithms.get("kex_algorithms", []),
        "cipher": algorithms.get("encryption_algorithms_server_to_client", []),
        "MAC": algorithms.get("mac_algorithms_server_to_client", []),
    }
    weak: dict[str, list[str]] = {}
    for name, (category, _why) in SSH_WEAK_ALGORITHMS.items():
        if name in offered.get(category, []):
            weak.setdefault(category, []).append(name)
    if not weak:
        return []
    detail = "; ".join(f"{cat}: {', '.join(names)}" for cat, names in weak.items())
    severity = Severity.MEDIUM if any(c in weak for c in ("cipher", "key exchange")) \
        else Severity.LOW
    return [Finding(
        "SSH-WEAK-ALGORITHMS", "SSH server offers weak algorithms", severity,
        "The server still advertises outdated SSH algorithms: " + detail + ".",
        "Restrict the server to modern algorithms (for example remove ssh-rsa, CBC ciphers, "
        "SHA-1 MACs and group1/group14-sha1 key exchange in sshd_config).",
        evidence=detail, confirmed=True)]


def redis_finding(reply: str) -> list[Finding]:
    """Checks the reply to ``PING``."""
    if reply.startswith("+PONG"):
        return [Finding(
            "REDIS-NO-AUTH", "Redis accepts commands without a password", Severity.CRITICAL,
            "Anyone who can reach this port can read or wipe data, and often get code "
            "execution on the host.",
            "Set 'requirepass' or ACLs, enable protected-mode, and bind to trusted interfaces.",
            evidence="PING returned +PONG without authentication", confirmed=True)]
    return []


def redis_version(info_reply: str) -> str | None:
    match = re.search(r"redis_version:([\d.]+)", info_reply)
    return match.group(1) if match else None


def memcached_finding(reply: str) -> tuple[list[Finding], str | None]:
    """Checks the reply to ``stats``. Returns findings and the version, if any."""
    match = re.search(r"STAT version ([\w.]+)", reply)
    if not match:
        return [], None
    return [Finding(
        "MEMCACHED-NO-AUTH", "Memcached is open without authentication", Severity.HIGH,
        "Anyone can read or change cached data. If UDP is also open, it can be abused "
        "for DDoS amplification.",
        "Bind memcached to localhost or a private interface, and disable UDP ('-U 0').",
        evidence="'stats' answered without authentication", confirmed=True)], match.group(1)


def ftp_anonymous_finding(allowed: bool, reply: str) -> list[Finding]:
    if not allowed:
        return []
    return [Finding(
        "FTP-ANONYMOUS", "FTP allows anonymous login", Severity.MEDIUM,
        "Anyone can log in and list, download, or possibly upload files.",
        "Disable anonymous access ('anonymous_enable=NO' in vsftpd).",
        evidence=reply.splitlines()[0] if reply else "230 login accepted", confirmed=True)]


# Sensitive paths probed on web servers, each with a signature that confirms the
# response really is that file (not a catch-all 200 page). (path, id, title, severity,
# signature test on the body).
SECRET_FILES: tuple[tuple[str, str, str, Severity | None, Callable[[str], bool]], ...] = (
    ("/.env", "HTTP-EXPOSED-ENV", "Environment file (.env) is downloadable", None,
     lambda b: bool(re.search(r"(?mi)^[A-Z0-9_]+ *=", b))
     and bool(re.search(r"(?i)(secret|password|api[_-]?key|token|db_)", b))),
    ("/.git/config", "HTTP-EXPOSED-GITCONFIG", "Git config is downloadable", None,
     lambda b: "[core]" in b or "[remote " in b),
    ("/.htpasswd", "HTTP-EXPOSED-HTPASSWD", "Apache .htpasswd (password hashes) is downloadable",
     None, lambda b: bool(re.search(r"(?m)^[^:\s]+:\$?[\w./$]+$", b))),
    ("/.aws/credentials", "HTTP-EXPOSED-AWS", "AWS credentials file is downloadable", None,
     lambda b: "aws_access_key_id" in b.lower()),
    ("/id_rsa", "HTTP-EXPOSED-PRIVKEY", "Private SSH key (id_rsa) is downloadable", None,
     lambda b: "PRIVATE KEY" in b),
    ("/server.key", "HTTP-EXPOSED-TLSKEY", "TLS private key (server.key) is downloadable", None,
     lambda b: "PRIVATE KEY" in b),
    ("/backup.sql", "HTTP-EXPOSED-DBDUMP", "Database dump (backup.sql) is downloadable", None,
     lambda b: bool(re.search(r"(?i)(INSERT INTO|CREATE TABLE|DROP TABLE)", b))),
    ("/.DS_Store", "HTTP-EXPOSED-DSSTORE", "macOS .DS_Store (reveals filenames) is downloadable",
     Severity.LOW, lambda b: b.startswith("\x00\x00\x00\x01Bud1") or "Bud1" in b[:16]),
)
SECRET_FILE_PATHS: tuple[str, ...] = tuple(entry[0] for entry in SECRET_FILES)


def exposed_file_finding(path: str, resp: HttpResponse | None) -> list[Finding]:
    """Report a sensitive file only when the response body matches its signature."""
    if resp is None or resp.status != 200:
        return []
    for file_path, finding_id, title, severity, signature in SECRET_FILES:
        if file_path != path:
            continue
        if not signature(resp.body):
            return []
        return [Finding(
            finding_id, title, severity or Severity.HIGH,
            "This file should not be reachable from the web and often contains credentials, "
            "keys or source code.",
            f"Block access to {file_path} and move secrets out of the web root.",
            evidence=f"GET {file_path} returned 200 with matching content", confirmed=True)]
    return []


def json_get(text: str, *keys: str) -> str | None:
    try:
        value: object = json.loads(text)
    except ValueError:
        return None
    for key in keys:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value if isinstance(value, str) else None

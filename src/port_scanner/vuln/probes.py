"""Small, read-only network probes used by the vulnerability checks.

Every probe opens its own short-lived connection, sends at most one harmless
request, and never sends credentials other than the public "anonymous" FTP
login. None of them change anything on the target.
"""

from __future__ import annotations

import contextlib
import logging
import socket
import ssl
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timezone

from port_scanner.vuln import certparse

logger = logging.getLogger(__name__)

MAX_READ = 64 * 1024
USER_AGENT = "port-scanner-vuln/2.1"


def _connect(address: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((address, port), timeout=timeout)


def _recv_some(sock: socket.socket, limit: int = 4096) -> bytes:
    with contextlib.suppress(TimeoutError, OSError):
        return sock.recv(limit)
    return b""


def _recv_all(sock: socket.socket | ssl.SSLSocket, limit: int = MAX_READ) -> bytes:
    chunks: list[bytes] = []
    total = 0
    with contextlib.suppress(TimeoutError, OSError):
        while total < limit:
            chunk = sock.recv(min(8192, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    return b"".join(chunks)


def _decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def unverified_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def read_banner(address: str, port: int, timeout: float) -> str:
    """Connect and return whatever the service says first (may be empty)."""
    try:
        with _connect(address, port, timeout) as sock:
            sock.settimeout(min(timeout, 2.0))
            return _decode(_recv_some(sock))
    except OSError as exc:
        logger.debug("Banner read on %s:%d failed: %s", address, port, exc)
        return ""


def send_and_read(address: str, port: int, payload: bytes, timeout: float) -> str:
    """Send one request and return the reply (empty string on any error)."""
    try:
        with _connect(address, port, timeout) as sock:
            sock.sendall(payload)
            return _decode(_recv_some(sock, MAX_READ))
    except OSError as exc:
        logger.debug("Probe on %s:%d failed: %s", address, port, exc)
        return ""


@dataclass(slots=True)
class HttpResponse:
    status: int
    reason: str
    headers: dict[str, str]  # lower-cased names
    body: str
    tls: bool


def http_get(host: str, address: str, port: int, timeout: float, *, tls: bool,
             path: str = "/") -> HttpResponse | None:
    """Send ``GET path`` and parse the response, or return ``None`` if not HTTP."""
    request = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n"
               "Accept: */*\r\nConnection: close\r\n\r\n").encode("ascii", "ignore")
    try:
        with _connect(address, port, timeout) as raw:
            sock: socket.socket | ssl.SSLSocket = raw
            if tls:
                sni = host if not _is_ip(host) else None
                sock = unverified_context().wrap_socket(raw, server_hostname=sni)
            sock.sendall(request)
            data = _recv_all(sock)
    except (OSError, ssl.SSLError) as exc:
        logger.debug("HTTP%s probe on %s:%d failed: %s", "S" if tls else "", address, port, exc)
        return None
    return parse_http_response(_decode(data), tls=tls)


def parse_http_response(text: str, *, tls: bool = False) -> HttpResponse | None:
    if not text.startswith("HTTP/"):
        return None
    head, _, body = text.partition("\r\n\r\n")
    lines = head.split("\r\n")
    parts = lines[0].split(" ", 2)
    try:
        status = int(parts[1])
    except (IndexError, ValueError):
        return None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            key = name.strip().lower()
            headers[key] = f"{headers[key]}, {value.strip()}" if key in headers else value.strip()
    return HttpResponse(status, parts[2] if len(parts) > 2 else "", headers, body, tls)


@dataclass(slots=True)
class TlsInfo:
    version: str | None = None
    cipher: str | None = None
    verify_error: str | None = None
    not_after: datetime | None = None
    legacy_protocols: list[str] = field(default_factory=list)
    weak_ciphers: list[str] = field(default_factory=list)
    key_type: str | None = None
    key_bits: int | None = None
    signature_algorithm: str | None = None
    weak_rsa_key: bool = False
    weak_signature: bool = False


def _is_ip(value: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6 if ":" in value else socket.AF_INET, value)
    except OSError:
        return False
    return True


def tls_handshake(host: str, address: str, port: int, timeout: float) -> TlsInfo | None:
    """Return TLS details, or ``None`` if the port does not speak TLS."""
    sni = None if _is_ip(host) else host
    info = TlsInfo()
    try:
        with _connect(address, port, timeout) as raw, \
                unverified_context().wrap_socket(raw, server_hostname=sni) as tls:
            info.version = tls.version()
            cipher = tls.cipher()
            info.cipher = cipher[0] if cipher else None
            der = tls.getpeercert(binary_form=True)
            if der:
                facts = certparse.parse_certificate(der)
                info.key_type = facts.key_type
                info.key_bits = facts.key_bits
                info.signature_algorithm = facts.signature_algorithm
                info.weak_rsa_key = facts.weak_rsa_key
                info.weak_signature = facts.weak_signature
    except (OSError, ssl.SSLError) as exc:
        logger.debug("TLS handshake on %s:%d failed: %s", address, port, exc)
        return None

    # Second handshake with full verification to learn why a certificate is untrusted.
    ctx = ssl.create_default_context()
    ctx.check_hostname = sni is not None
    try:
        with _connect(address, port, timeout) as raw, \
                ctx.wrap_socket(raw, server_hostname=sni) as tls:
            cert = tls.getpeercert()
            if cert and isinstance(cert.get("notAfter"), str):
                stamp = ssl.cert_time_to_seconds(str(cert["notAfter"]))
                info.not_after = datetime.fromtimestamp(stamp, tz=timezone.utc)
    except ssl.SSLCertVerificationError as exc:
        info.verify_error = exc.verify_message or str(exc)
    except (OSError, ssl.SSLError) as exc:
        logger.debug("Verified TLS handshake on %s:%d failed: %s", address, port, exc)

    info.legacy_protocols = legacy_protocols(sni, address, port, timeout)
    info.weak_ciphers = weak_ciphers(sni, address, port, timeout)
    return info


# OpenSSL cipher groups that are considered weak if a server still accepts them.
_WEAK_CIPHER_GROUPS: tuple[tuple[str, str], ...] = (
    ("RC4", "RC4"),
    ("3DES", "3DES"),
    ("NULL", "eNULL:aNULL"),
    ("EXPORT", "EXPORT"),
)


def weak_ciphers(sni: str | None, address: str, port: int, timeout: float) -> list[str]:
    """Which weak cipher families the server still negotiates (best effort)."""
    accepted = []
    for label, spec in _WEAK_CIPHER_GROUPS:
        try:
            ctx = unverified_context()
            ctx.set_ciphers(f"{spec}:@SECLEVEL=0")
        except ssl.SSLError:
            continue  # the local OpenSSL build cannot offer these at all
        try:
            with _connect(address, port, timeout) as raw, \
                    ctx.wrap_socket(raw, server_hostname=sni):
                accepted.append(label)
        except (OSError, ssl.SSLError):
            continue
    return accepted


def legacy_protocols(sni: str | None, address: str, port: int, timeout: float) -> list[str]:
    """Which of TLS 1.0 and 1.1 the server still accepts.

    Best effort: if the local OpenSSL build cannot offer these versions at all,
    the test is skipped and reports nothing.
    """
    accepted = []
    for name, version in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            ctx = unverified_context()
            with warnings.catch_warnings():  # testing old versions is the whole point here
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = version
                ctx.maximum_version = version
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError) as exc:
            logger.debug("Local TLS library cannot test %s: %s", name, exc)
            continue
        try:
            with _connect(address, port, timeout) as raw, \
                    ctx.wrap_socket(raw, server_hostname=sni):
                accepted.append(name)
        except (OSError, ssl.SSLError):
            continue
    return accepted


SSH_MSG_KEXINIT = 20
_KEXINIT_FIELDS = (
    "kex_algorithms", "server_host_key_algorithms",
    "encryption_algorithms_client_to_server", "encryption_algorithms_server_to_client",
    "mac_algorithms_client_to_server", "mac_algorithms_server_to_client",
    "compression_algorithms_client_to_server", "compression_algorithms_server_to_client",
    "languages_client_to_server", "languages_server_to_client",
)


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks: list[bytes] = []
    got = 0
    while got < count:
        chunk = sock.recv(count - got)
        if not chunk:
            break
        chunks.append(chunk)
        got += len(chunk)
    return b"".join(chunks)


def ssh_algorithms(address: str, port: int, timeout: float) -> dict[str, list[str]]:
    """Read the SSH server's KEXINIT and return the algorithm name-lists it offers.

    Does the SSH identification exchange and reads the first (unencrypted)
    KEXINIT packet. No authentication is attempted. Returns an empty dict if the
    service is not SSH or does not answer in time.
    """
    try:
        with _connect(address, port, timeout) as sock:
            sock.settimeout(timeout)
            banner = b""
            while b"\n" not in banner and len(banner) < 1024:
                part = sock.recv(256)
                if not part:
                    break
                banner += part
            if not banner.startswith(b"SSH-"):
                return {}
            sock.sendall(b"SSH-2.0-portscanner_vuln\r\n")
            # Skip any extra lines the server sends before the binary KEXINIT.
            leftover = banner.split(b"\n", 1)[1] if b"\n" in banner else b""
            packet = _read_ssh_packet(sock, leftover)
    except OSError as exc:
        logger.debug("SSH algorithm probe on %s:%d failed: %s", address, port, exc)
        return {}
    return _parse_kexinit(packet)


def _read_ssh_packet(sock: socket.socket, buffered: bytes) -> bytes:
    data = buffered
    while len(data) < 4:
        chunk = sock.recv(4096)
        if not chunk:
            return b""
        data += chunk
    length = int.from_bytes(data[:4], "big")
    if not 1 <= length <= 65536:
        return b""
    data = data[4:]
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            break
        data += chunk
    if not data:
        return b""
    padding = data[0]
    return data[1:len(data) - padding]


def _parse_kexinit(payload: bytes) -> dict[str, list[str]]:
    if len(payload) < 17 or payload[0] != SSH_MSG_KEXINIT:
        return {}
    pos = 17  # message type byte + 16-byte cookie
    result: dict[str, list[str]] = {}
    for field_name in _KEXINIT_FIELDS:
        if pos + 4 > len(payload):
            break
        size = int.from_bytes(payload[pos:pos + 4], "big")
        pos += 4
        raw = payload[pos:pos + size].decode("ascii", "ignore")
        pos += size
        result[field_name] = [name for name in raw.split(",") if name]
    return result


def ftp_anonymous_login(address: str, port: int, timeout: float) -> tuple[bool, str]:
    """Try the public 'anonymous' FTP login. Returns (allowed, server reply)."""
    try:
        with _connect(address, port, timeout) as sock:
            greeting = _decode(_recv_some(sock))
            if not greeting.startswith("220"):
                return False, greeting
            sock.sendall(b"USER anonymous\r\n")
            reply = _decode(_recv_some(sock))
            if reply.startswith("331"):
                sock.sendall(b"PASS anonymous@example.com\r\n")
                reply = _decode(_recv_some(sock))
            with contextlib.suppress(OSError):
                sock.sendall(b"QUIT\r\n")
            return reply.startswith("230"), reply.strip()
    except OSError as exc:
        logger.debug("FTP probe on %s:%d failed: %s", address, port, exc)
        return False, ""

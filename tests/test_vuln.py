"""Tests for the vulnerability scanning subpackage.

Network tests run against small fake services on 127.0.0.1, so no internet
access is needed.
"""

from __future__ import annotations

import json
import shutil
import socket
import ssl
import subprocess
import threading
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from port_scanner.cli import main
from port_scanner.models import Finding, PortResult, PortState, ResultFilter, Severity, TargetResult
from port_scanner.vuln import VulnOptions, VulnScanner, checks, fingerprint, nvd
from port_scanner.vuln.probes import HttpResponse, TlsInfo, parse_http_response
from port_scanner.vuln.rules import match_rules
from port_scanner.vuln.versions import in_range, version_key

Handler = Callable[[socket.socket], None]


def _serve(handler: Handler, wrap: ssl.SSLContext | None = None) -> Iterator[int]:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(16)
    server.settimeout(0.2)
    stop = threading.Event()

    def loop() -> None:
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except (TimeoutError, OSError):
                continue
            threading.Thread(target=_handle, args=(conn,), daemon=True).start()

    def _handle(conn: socket.socket) -> None:
        try:
            if wrap is not None:
                conn = wrap.wrap_socket(conn, server_side=True)
            with conn:
                conn.settimeout(2)
                handler(conn)
        except (OSError, ssl.SSLError):
            pass

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    yield server.getsockname()[1]
    stop.set()
    thread.join(timeout=1)
    server.close()


@pytest.fixture
def serve() -> Iterator[Callable[..., int]]:
    gens: list[Iterator[int]] = []

    def start(handler: Handler, wrap: ssl.SSLContext | None = None) -> int:
        gen = _serve(handler, wrap)
        gens.append(gen)
        return next(gen)

    yield start
    for gen in gens:
        next(gen, None)


def _ids(findings: list[Finding]) -> set[str]:
    return {f.id for f in findings}


# --- fake services -----------------------------------------------------------

def ssh_server(conn: socket.socket) -> None:
    conn.sendall(b"SSH-2.0-OpenSSH_9.6p1\r\n")


def vsftpd_server(conn: socket.socket) -> None:
    conn.sendall(b"220 (vsFTPd 2.3.4)\r\n")
    for line in conn.makefile("rb"):
        if line.startswith(b"USER"):
            conn.sendall(b"331 Please specify the password.\r\n")
        elif line.startswith(b"PASS"):
            conn.sendall(b"230 Login successful.\r\n")
        elif line.startswith(b"QUIT"):
            conn.sendall(b"221 Goodbye.\r\n")
            return


def redis_server(conn: socket.socket) -> None:
    for line in conn.makefile("rb"):
        if line.startswith(b"PING"):
            conn.sendall(b"+PONG\r\n")
        elif line.startswith(b"INFO"):
            body = b"# Server\r\nredis_version:7.2.4\r\n"
            conn.sendall(b"$%d\r\n%s\r\n" % (len(body), body))


def http_server(conn: socket.socket) -> None:
    request = conn.recv(4096).decode(errors="replace").split(" ")
    if len(request) < 2:  # a probe that only did a TLS handshake
        return
    path = request[1]
    if path == "/.git/HEAD":
        body = "ref: refs/heads/main\n"
    else:
        body = "<html><title>Index of /</title><a href='a.txt'>a.txt</a></html>"
    conn.sendall((f"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix) OpenSSL/1.0.1e\r\n"
                  f"X-Powered-By: PHP/7.4.3\r\nContent-Length: {len(body)}\r\n"
                  f"Connection: close\r\n\r\n{body}").encode())


# --- versions ----------------------------------------------------------------

@pytest.mark.parametrize("low, high", [
    ("1.0.1", "1.0.1f"), ("1.0.1f", "1.0.1g"), ("1.0.1g", "1.0.2"),
    ("9.3p1", "9.3p2"), ("9.3p2", "9.4p1"), ("2.4.9", "2.4.49"), ("7.2.4", "7.2.11"),
])
def test_version_ordering(low: str, high: str) -> None:
    assert version_key(low) < version_key(high)


def test_in_range() -> None:
    assert in_range("8.5p1", "8.5p1", "9.8p1")
    assert not in_range("9.8p1", "8.5p1", "9.8p1")
    assert in_range("3.0", None, "4.4p1")
    assert not in_range("", None, None)


# --- fingerprinting ----------------------------------------------------------

def test_openssh_fingerprint_and_cpe() -> None:
    info = fingerprint.from_banner("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n")
    assert info is not None
    assert (info.product, info.version, info.distro_patched) == ("OpenSSH", "8.9p1", True)
    assert info.cpe == "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"


def test_mysql_and_mariadb_greetings() -> None:
    mysql = fingerprint.from_banner("J\x00\x00\x00\n8.0.36-0ubuntu0.22.04.1\x00\x08\x00\x00")
    assert mysql is not None and (mysql.product, mysql.version) == ("MySQL", "8.0.36")
    maria = fingerprint.from_banner("Y\x00\x00\x00\n5.5.5-10.6.12-MariaDB-0+deb11u1\x00")
    assert maria is not None and (maria.product, maria.version) == ("MariaDB", "10.6.12")


def test_http_header_fingerprint() -> None:
    found = fingerprint.from_http_headers(
        {"server": "Apache/2.4.49 (Unix) OpenSSL/1.0.1e", "x-powered-by": "PHP/7.4.3"})
    assert [(s.product, s.version) for s in found] == [
        ("Apache httpd", "2.4.49"), ("OpenSSL", "1.0.1e"), ("PHP", "7.4.3")]


# --- version rules -----------------------------------------------------------

@pytest.mark.parametrize("product, version, expected, absent", [
    ("vsftpd", "2.3.4", {"CVE-2011-2523"}, set()),
    ("vsftpd", "3.0.5", set(), {"CVE-2011-2523"}),
    ("OpenSSH", "9.6p1", {"CVE-2024-6387"}, {"CVE-2018-15473"}),
    ("OpenSSH", "9.8p1", set(), {"CVE-2024-6387"}),
    ("OpenSSH", "8.4p1", set(), {"CVE-2024-6387"}),
    ("OpenSSH", "7.4p1", {"CVE-2018-15473"}, {"CVE-2024-6387"}),
    ("Apache httpd", "2.4.49", {"CVE-2021-41773", "CVE-2021-42013"}, set()),
    ("Apache httpd", "2.4.62", set(), {"CVE-2024-38476", "CVE-2021-42013"}),
    ("Redis", "7.2.10", {"CVE-2025-49844"}, set()),
    ("Redis", "7.2.11", set(), {"CVE-2025-49844"}),
    ("Redis", "7.4.5", {"CVE-2025-49844"}, set()),
    ("Redis", "8.2.2", set(), {"CVE-2025-49844"}),
    ("OpenSSL", "1.0.1f", {"CVE-2014-0160"}, set()),
    ("OpenSSL", "1.0.1g", set(), {"CVE-2014-0160"}),
])
def test_version_rules(product: str, version: str, expected: set[str], absent: set[str]) -> None:
    ids = _ids(match_rules(fingerprint.ServiceInfo(product, version)))
    assert expected <= ids
    assert not (absent & ids)


def test_distro_build_is_flagged_as_unconfirmed() -> None:
    info = fingerprint.from_banner("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.4")
    assert info is not None
    [finding] = [f for f in match_rules(info) if f.id == "CVE-2024-6387"]
    assert not finding.confirmed and "backported" in finding.description


# --- pure checks -------------------------------------------------------------

def test_http_findings_for_bare_response() -> None:
    resp = parse_http_response("HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n\r\n<p>hi</p>",
                               tls=True)
    assert resp is not None
    ids = _ids(checks.http_findings(resp))
    assert ids == {"HTTP-MISSING-HEADERS", "HTTP-NO-HSTS", "HTTP-VERSION-DISCLOSURE"}


def test_http_findings_for_hardened_response() -> None:
    resp = HttpResponse(200, "OK", {
        "server": "nginx", "x-content-type-options": "nosniff",
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "strict-transport-security": "max-age=31536000"}, "", tls=True)
    assert checks.http_findings(resp) == []


def test_elasticsearch_and_docker_detection() -> None:
    es = HttpResponse(200, "OK", {}, json.dumps(
        {"version": {"number": "7.10.2"}, "tagline": "You Know, for Search"}), False)
    assert "ELASTICSEARCH-NO-AUTH" in _ids(checks.http_findings(es))
    docker = HttpResponse(200, "OK", {}, '{"Version":"24.0.7","ApiVersion":"1.43"}', False)
    [finding] = checks.docker_api_finding(docker)
    assert finding.severity is Severity.CRITICAL and "24.0.7" in finding.evidence


def test_tls_findings() -> None:
    now = datetime(2026, 12, 14, tzinfo=timezone.utc)
    soon = TlsInfo(version="TLSv1.3", not_after=now + timedelta(days=5),
                   legacy_protocols=["TLSv1.0"])
    assert _ids(checks.tls_findings(soon, now)) == {"TLS-CERT-EXPIRING", "TLS-LEGACY-PROTOCOL"}
    expired = TlsInfo(verify_error="certificate has expired")
    [finding] = checks.tls_findings(expired, now)
    assert finding.severity is Severity.HIGH


def test_redis_and_memcached_replies() -> None:
    assert _ids(checks.redis_finding("+PONG\r\n")) == {"REDIS-NO-AUTH"}
    assert checks.redis_finding("-NOAUTH Authentication required.\r\n") == []
    found, version = checks.memcached_finding("STAT pid 1\r\nSTAT version 1.6.21\r\nEND\r\n")
    assert _ids(found) == {"MEMCACHED-NO-AUTH"} and version == "1.6.21"


def test_exposure_findings() -> None:
    assert _ids(checks.exposure_findings(23)) == {"EXPOSED-TELNET"}
    assert checks.exposure_findings(12345) == []


# --- NVD client --------------------------------------------------------------

NVD_SAMPLE = {
    "vulnerabilities": [
        {"cve": {"id": "CVE-2023-0001", "descriptions": [{"lang": "en", "value": "Low bug. More."}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 3.1}}]}}},
        {"cve": {"id": "CVE-2023-0002", "descriptions": [{"lang": "en", "value": "Bad bug."}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}}},
        {"cve": {"id": "CVE-2023-0003", "descriptions": [], "metrics": {}}},
    ]
}


def test_nvd_parse_response() -> None:
    findings = nvd.parse_response(NVD_SAMPLE, max_results=2)
    assert [f.id for f in findings] == ["CVE-2023-0002", "CVE-2023-0001"]
    assert findings[0].severity is Severity.CRITICAL and findings[0].title == "Bad bug."
    assert findings[1].severity is Severity.LOW


def test_nvd_client_uses_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client = nvd.NvdClient(api_key="", cache_dir=tmp_path)
    cpe = "cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*"
    client._store(cpe, NVD_SAMPLE)

    def no_network(*_: object, **__: object) -> None:
        raise AssertionError("should not hit the network")

    monkeypatch.setattr(nvd.urllib.request, "urlopen", no_network)
    assert "CVE-2023-0002" in _ids(client.lookup(cpe))


# --- engine against fake services ---------------------------------------------

def _assess(port: int, service: str = "unknown", nvd_client: nvd.NvdClient | None = None
            ) -> PortResult:
    result = PortResult(port, PortState.OPEN, service)
    return VulnScanner(VulnOptions(timeout=2.0), nvd=nvd_client).assess_port(
        "127.0.0.1", "127.0.0.1", result)


def test_engine_ssh(serve: Callable[..., int]) -> None:
    result = _assess(serve(ssh_server))
    assert (result.service, result.product, result.version) == ("SSH", "OpenSSH", "9.6p1")
    assert "CVE-2024-6387" in _ids(result.findings)


def test_engine_ssh_with_cached_nvd(serve: Callable[..., int], tmp_path: Path) -> None:
    client = nvd.NvdClient(api_key="", cache_dir=tmp_path)
    client._store("cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*", NVD_SAMPLE)
    result = _assess(serve(ssh_server), nvd_client=client)
    assert {"CVE-2024-6387", "CVE-2023-0002"} <= _ids(result.findings)
    assert result.findings[0].severity is Severity.CRITICAL  # sorted most severe first


def test_engine_vsftpd_backdoor_and_anonymous(serve: Callable[..., int]) -> None:
    result = _assess(serve(vsftpd_server))
    assert result.service == "FTP"
    assert {"CVE-2011-2523", "FTP-ANONYMOUS"} <= _ids(result.findings)
    anon = next(f for f in result.findings if f.id == "FTP-ANONYMOUS")
    assert anon.confirmed


def test_engine_redis(serve: Callable[..., int]) -> None:
    result = _assess(serve(redis_server), service="Redis")
    assert (result.product, result.version) == ("Redis", "7.2.4")
    assert {"REDIS-NO-AUTH", "CVE-2025-49844"} <= _ids(result.findings)


def test_engine_http(serve: Callable[..., int]) -> None:
    result = _assess(serve(http_server))
    assert result.service == "HTTP" and result.product == "Apache httpd"
    ids = _ids(result.findings)
    assert {"CVE-2021-42013", "CVE-2014-0160", "EOL-PHP", "HTTP-DIR-LISTING",
            "HTTP-GIT-EXPOSED", "HTTP-MISSING-HEADERS"} <= ids


@pytest.fixture
def self_signed(tmp_path: Path) -> ssl.SSLContext:
    if shutil.which("openssl") is None:
        pytest.skip("openssl command not available")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    return ctx


def test_engine_https_self_signed(serve: Callable[..., int], self_signed: ssl.SSLContext) -> None:
    result = _assess(serve(http_server, wrap=self_signed))
    assert result.service == "HTTPS"
    ids = _ids(result.findings)
    assert {"TLS-CERT-INVALID", "HTTP-NO-HSTS", "CVE-2021-42013"} <= ids


def test_scanner_assess_only_open_ports(serve: Callable[..., int]) -> None:
    port = serve(ssh_server)
    target = TargetResult("127.0.0.1", "127.0.0.1",
                          [PortResult(port, PortState.OPEN), PortResult(1, PortState.CLOSED)])
    VulnScanner(VulnOptions(timeout=2.0)).assess([target])
    assert target.results[0].findings and not target.results[1].findings


def test_min_severity_filter() -> None:
    result = PortResult(22, PortState.OPEN, "SSH", findings=[
        Finding("A", "a", Severity.CRITICAL), Finding("B", "b", Severity.LOW)])
    [target] = ResultFilter(min_severity=Severity.HIGH).apply([TargetResult("h", "h", [result])])
    assert [f.id for f in target.results[0].findings] == ["A"]
    assert len(result.findings) == 2  # original untouched


# --- CLI ---------------------------------------------------------------------

def test_cli_refuses_public_targets_without_authorized() -> None:
    assert main(["-t", "8.8.8.8", "--vuln-scan", "-p", "53"]) == 2


def test_cli_cve_lookup_needs_vuln_scan() -> None:
    with pytest.raises(SystemExit) as exc:
        main(["-t", "127.0.0.1", "-p", "22", "--cve-lookup"])
    assert exc.value.code == 2


def test_cli_vuln_scan(serve: Callable[..., int], tmp_path: Path,
                       capsys: pytest.CaptureFixture[str]) -> None:
    port = serve(ssh_server)
    out = tmp_path / "report.json"
    code = main(["-t", "127.0.0.1", "-p", str(port), "--vuln-scan", "--fail-on", "high",
                 "-o", str(out), "--output-format", "json"])
    assert code == 3
    text = capsys.readouterr().out
    assert "CVE-2024-6387" in text and "OpenSSH 9.6p1" in text and "Findings: 1 high" in text
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["summary"]["high"] == 1
    [port_data] = data["targets"][0]["results"]
    assert port_data["findings"][0]["id"] == "CVE-2024-6387"


def test_cli_vuln_scan_csv_and_threshold(serve: Callable[..., int], tmp_path: Path) -> None:
    port = serve(ssh_server)
    out = tmp_path / "report.csv"
    code = main(["-t", "127.0.0.1", "-p", str(port), "--vuln-scan", "--fail-on", "critical",
                 "-o", str(out), "--output-format", "csv"])
    assert code == 0
    assert "CVE-2024-6387 (high)" in out.read_text(encoding="utf-8")


# --- new detection coverage: lifecycle, crypto, secret files -----------------

from port_scanner.vuln import certparse, lifecycle  # noqa: E402


@pytest.mark.parametrize("product, version, expected_id", [
    ("OpenSSL", "1.0.2u", "EOL-OPENSSL"),
    ("PHP", "7.4.3", "EOL-PHP"),
    ("MySQL", "5.7.40", "EOL-MYSQL"),
    ("Apache httpd", "2.2.34", "EOL-APACHE"),
    ("OpenSSH", "8.9p1", "OUTDATED-OPENSSH"),
    ("nginx", "1.27.0", "OUTDATED-NGINX"),
    ("nginx", "1.18.0", "EOL-NGINX"),
])
def test_lifecycle_findings(product: str, version: str, expected_id: str) -> None:
    ids = _ids(lifecycle.lifecycle_findings(fingerprint.ServiceInfo(product, version)))
    assert expected_id in ids


def test_lifecycle_latest_is_clean() -> None:
    assert lifecycle.lifecycle_findings(fingerprint.ServiceInfo("OpenSSH", "10.2p1")) == []
    assert lifecycle.lifecycle_findings(fingerprint.ServiceInfo("Unknownd", "1.0")) == []


def test_lifecycle_outdated_is_info_eol_is_medium() -> None:
    [outdated] = lifecycle.lifecycle_findings(fingerprint.ServiceInfo("nginx", "1.27.0"))
    assert outdated.severity is Severity.INFO
    [eol] = lifecycle.lifecycle_findings(fingerprint.ServiceInfo("PHP", "7.4.3"))
    assert eol.severity is Severity.MEDIUM


def _make_cert(tmp_path: Path, bits: int, digest: str) -> bytes:
    if shutil.which("openssl") is None:
        pytest.skip("openssl command not available")
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", f"rsa:{bits}", "-nodes", "-days", "1",
                    f"-{digest}", "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True)
    return ssl.PEM_cert_to_DER_cert(cert.read_text())


def test_certparse_weak_rsa_and_sha1(tmp_path: Path) -> None:
    facts = certparse.parse_certificate(_make_cert(tmp_path, 1024, "sha1"))
    assert facts.key_type == "RSA" and facts.key_bits == 1024
    assert facts.weak_rsa_key and facts.weak_signature


def test_certparse_strong_cert(tmp_path: Path) -> None:
    facts = certparse.parse_certificate(_make_cert(tmp_path, 2048, "sha256"))
    assert facts.key_bits == 2048 and not facts.weak_rsa_key and not facts.weak_signature


def test_certparse_handles_garbage() -> None:
    facts = certparse.parse_certificate(b"not a certificate")
    assert facts.key_bits is None and not facts.weak_signature


def test_tls_crypto_findings() -> None:
    info = TlsInfo(version="TLSv1.2", weak_ciphers=["RC4", "3DES"],
                   key_type="RSA", key_bits=1024, weak_rsa_key=True,
                   signature_algorithm="sha1WithRSAEncryption", weak_signature=True)
    ids = _ids(checks.tls_findings(info, datetime(2026, 12, 14, tzinfo=timezone.utc)))
    assert {"TLS-WEAK-CIPHER", "TLS-WEAK-KEY", "TLS-WEAK-SIGNATURE"} <= ids


def test_ssh_algorithm_findings() -> None:
    algorithms = {
        "server_host_key_algorithms": ["ssh-ed25519", "ssh-rsa"],
        "kex_algorithms": ["curve25519-sha256", "diffie-hellman-group14-sha1"],
        "encryption_algorithms_server_to_client": ["aes256-gcm@openssh.com", "3des-cbc",
                                                    "aes128-cbc"],
        "mac_algorithms_server_to_client": ["hmac-sha2-256", "hmac-md5"],
    }
    [finding] = checks.ssh_algorithm_findings(algorithms)
    assert finding.id == "SSH-WEAK-ALGORITHMS" and finding.severity is Severity.MEDIUM
    assert "3des-cbc" in finding.evidence and "ssh-rsa" in finding.evidence


def test_ssh_algorithm_findings_clean() -> None:
    assert checks.ssh_algorithm_findings({
        "server_host_key_algorithms": ["ssh-ed25519"],
        "kex_algorithms": ["curve25519-sha256"],
        "encryption_algorithms_server_to_client": ["chacha20-poly1305@openssh.com"],
        "mac_algorithms_server_to_client": ["hmac-sha2-256"],
    }) == []


def test_exposed_file_finding_signatures() -> None:
    from port_scanner.vuln.probes import HttpResponse as HR
    env = HR(200, "OK", {}, "DB_PASSWORD=hunter2\nAPI_KEY=abc\n", False)
    assert "HTTP-EXPOSED-ENV" in _ids(checks.exposed_file_finding("/.env", env))
    # A catch-all HTML page must not be reported as a .env file.
    html = HR(200, "OK", {}, "<!DOCTYPE html><html>app</html>", False)
    assert checks.exposed_file_finding("/.env", html) == []
    key = HR(200, "OK", {}, "-----BEGIN PRIVATE KEY-----\nMII...\n", False)
    assert "HTTP-EXPOSED-PRIVKEY" in _ids(checks.exposed_file_finding("/id_rsa", key))
    assert checks.exposed_file_finding("/id_rsa", HR(404, "Not Found", {}, "", False)) == []


# --- SSH KEXINIT parsing and probe -------------------------------------------

def _name_list(*names: str) -> bytes:
    body = ",".join(names).encode()
    return len(body).to_bytes(4, "big") + body


def _kexinit_payload(host_keys: list[str], kex: list[str], ciphers: list[str],
                     macs: list[str]) -> bytes:
    payload = bytes([20]) + b"\x00" * 16
    payload += _name_list(*kex)
    payload += _name_list(*host_keys)
    payload += _name_list(*ciphers) + _name_list(*ciphers)   # c2s, s2c
    payload += _name_list(*macs) + _name_list(*macs)
    payload += _name_list("none") + _name_list("none")       # compression
    payload += _name_list() + _name_list()                   # languages
    payload += b"\x00" + b"\x00\x00\x00\x00"
    return payload


def _kexinit_packet(payload: bytes) -> bytes:
    padding = b"\x00" * 8
    data = bytes([len(padding)]) + payload + padding
    return len(data).to_bytes(4, "big") + data


def test_parse_kexinit() -> None:
    from port_scanner.vuln.probes import _parse_kexinit
    payload = _kexinit_payload(["ssh-rsa"], ["curve25519-sha256"], ["aes256-cbc"], ["hmac-md5"])
    parsed = _parse_kexinit(payload)
    assert parsed["server_host_key_algorithms"] == ["ssh-rsa"]
    assert parsed["encryption_algorithms_server_to_client"] == ["aes256-cbc"]


def weak_ssh_server(conn: socket.socket) -> None:
    conn.sendall(b"SSH-2.0-OpenSSH_7.4\r\n")
    conn.recv(256)  # client identification
    conn.sendall(_kexinit_packet(_kexinit_payload(
        ["rsa-sha2-512", "ssh-rsa"], ["curve25519-sha256", "diffie-hellman-group14-sha1"],
        ["aes256-gcm@openssh.com", "3des-cbc"], ["hmac-sha2-256", "hmac-md5"])))


def test_ssh_algorithms_probe(serve: Callable[..., int]) -> None:
    from port_scanner.vuln.probes import ssh_algorithms
    algorithms = ssh_algorithms("127.0.0.1", serve(weak_ssh_server), timeout=2.0)
    assert "ssh-rsa" in algorithms["server_host_key_algorithms"]
    assert "3des-cbc" in algorithms["encryption_algorithms_server_to_client"]


def test_engine_ssh_weak_algorithms(serve: Callable[..., int]) -> None:
    port = serve(weak_ssh_server)
    result = _assess(port)
    ids = _ids(result.findings)
    assert "SSH-WEAK-ALGORITHMS" in ids


def env_web_server(conn: socket.socket) -> None:
    request = conn.recv(4096).decode(errors="replace").split(" ")
    if len(request) < 2:
        return
    path = request[1]
    if path == "/.env":
        body = "DB_HOST=localhost\nDB_PASSWORD=s3cret\nAPI_KEY=xyz\n"
    else:
        body = "<html>home</html>"
    conn.sendall((f"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n"
                  f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}").encode())


def test_engine_detects_exposed_env(serve: Callable[..., int]) -> None:
    result = _assess(serve(env_web_server))
    ids = _ids(result.findings)
    assert "HTTP-EXPOSED-ENV" in ids
    assert "EOL-NGINX" in ids  # 1.18.0 is end of life


# --- startup banner ----------------------------------------------------------

import io  # noqa: E402

from port_scanner import __version__  # noqa: E402
from port_scanner.banner import print_banner, render_banner  # noqa: E402


def test_render_banner_is_ascii_and_named() -> None:
    text = render_banner(__version__)
    assert "ThreatInsight" in text and __version__ in text
    text.encode("cp1252")  # must not raise: safe on Windows consoles


def test_print_banner_skips_non_tty() -> None:
    stream = io.StringIO()  # not a tty
    print_banner(__version__, stream)
    assert stream.getvalue() == ""
    print_banner(__version__, stream, force=True)
    assert "ThreatInsight" in stream.getvalue()


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_cli_no_banner_flag_is_accepted(open_port: int) -> None:
    assert main(["-t", "127.0.0.1", "-p", str(open_port), "--no-banner"]) == 0

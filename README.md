# ThreatInsight

[![CI](https://github.com/Obinna2019/threatinsight/actions/workflows/security.yml/badge.svg)](https://github.com/Obinna2019/threatinsight/actions/workflows/security.yml)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Checks](https://img.shields.io/badge/mypy%20%7C%20ruff%20%7C%20bandit-clean-brightgreen)](https://github.com/Obinna2019/threatinsight/actions)
[![Coverage](https://img.shields.io/badge/coverage-~85%25-brightgreen)](https://github.com/Obinna2019/threatinsight/actions)

> Enhanced Port Scanner (package version)

A multithreaded TCP connect scanner that can also check open services for known
vulnerabilities and insecure configuration, with TXT/CSV/JSON reports. This is the
packaged rewrite of `improved_port_scanner.py`.

> Only scan hosts and networks you own or have written permission to test.

## Design and security

ThreatInsight is built as a small, typed Python package with a clear separation of
concerns, and it treats everything it reads from the network as hostile input.

**Architecture**

- `scanner.py` does the concurrent TCP connect scan and returns typed results.
- `vuln/` is the assessment layer. `engine.py` drives per-port checks; `probes.py`
  holds the read-only network probes; `fingerprint.py` identifies products and
  versions; `checks.py` turns probe output into findings; `rules.py` and
  `lifecycle.py` hold the CVE and end-of-life knowledge; `certparse.py` is a
  minimal X.509/DER parser; `nvd.py` is an optional, cached NVD client.
- `cli.py`, `output.py` and `report` formatting sit on top; the core is usable as
  a library without the CLI.

**Security posture** (full threat model in [SECURITY.md](SECURITY.md))

- Every banner, HTTP header, TLS certificate, SSH KEXINIT packet and NVD response
  is untrusted. All reads are size-bounded, all sockets have timeouts, and the
  three binary/text parsers are covered by **property-based fuzz tests**.
- Active, intrusive behaviour is opt-in, and vulnerability scans of public
  addresses are refused without an explicit `--authorized` flag.
- No runtime dependencies, so the dependency attack surface is minimal.

**Quality gates** (enforced in CI across Linux, macOS and Windows on Python
3.11-3.13): `pytest` (105 tests, ~85% branch coverage, floor of 80%),
`mypy --strict`, `ruff` with security rules, `bandit`, and `pip-audit`.

## Install

Requires Python 3.10 or newer. No third-party runtime dependencies.

```bash
git clone https://github.com/Obinna2019/threatinsight
cd threatinsight
python -m pip install -e ".[dev]"   # editable install with test tools
```

This adds a `threatinsight` command (and `port-scanner` as an alias). You can also run
`python -m port_scanner`. On launch it prints an ASCII `ThreatInsight` banner to stderr;
turn it off with `--no-banner`, and it is skipped automatically when output is piped.

## Usage

```bash
threatinsight -t 127.0.0.1                          # quick scan, open ports only
port-scanner -t example.com -p "22,80,443,8000-8100"
port-scanner -t 192.168.1.1 -m common --service-detection --security-scan
port-scanner -t 10.0.0.1 --range 1 1024 --show-all
port-scanner -f ../example_targets.txt --timeout 2 --threads 50
port-scanner -r 192.168.1.0/24 -o results.json --output-format json
port-scanner -t 127.0.0.1 -vv --log-file logs/scan.log
```

Run `port-scanner --help` for every option.

## Vulnerability scanning

Add `--vuln-scan` to go beyond open ports. For every open port the scanner:

1. **Fingerprints the service.** It reads the banner (SSH, FTP, SMTP, MySQL, VNC),
   sends one `GET /` to web ports, and does a TLS handshake where TLS is spoken.
   It reads product and version from banners and from `Server` / `X-Powered-By`
   headers (Apache, nginx, IIS, OpenSSL, PHP, OpenSSH, Dropbear, vsftpd, ProFTPD,
   Exim, Postfix, MySQL, MariaDB, Redis, Memcached, Elasticsearch).
2. **Runs safe, read-only checks** for common misconfigurations:
   - Redis or Memcached answering without a password
   - Elasticsearch or the Docker Engine API open without authentication
   - Anonymous FTP login (the only login it ever tries)
   - Exposed `.git` folder, directory listing, missing security headers, missing HSTS,
     software version disclosure
   - Exposed secret and key files on web servers, verified by content: `.env`, `.git/config`,
     `.htpasswd`, `.aws/credentials`, `id_rsa`, `server.key`, `backup.sql`, `.DS_Store`
   - Risky services reachable at all: Telnet, SMB, NetBIOS, RDP, VNC, databases
3. **Checks cryptography:**
   - TLS certificates: untrusted, expired, soon-to-expire, short RSA keys (< 2048 bits),
     and SHA-1 / MD5 signatures
   - TLS protocols and ciphers: TLS 1.0/1.1 still accepted, and weak cipher families
     (RC4, 3DES, NULL, EXPORT) still negotiable
   - SSH: weak host-key, key-exchange, cipher and MAC algorithms offered (ssh-rsa, CBC
     ciphers, SHA-1 MACs, group1/group14-sha1), read from the server's KEXINIT
4. **Checks for outdated software.** For every product it identifies, it flags releases that
   are end of life or behind the current stable release (data current as of December 2026).
5. **Matches versions against known CVEs.** A built-in list covers high-impact issues
   such as the vsftpd 2.3.4 backdoor, OpenSSH regreSSHion (CVE-2024-6387), the Apache
   2.4.49/2.4.50 path traversal, Heartbleed, and Exim and Redis RCEs. Add `--cve-lookup` to also query the
   [NVD](https://nvd.nist.gov/developers/vulnerabilities) for every CVE that matches the
   detected version (needs internet; set `NVD_API_KEY` for faster lookups; results are
   cached for 24 hours in `~/.cache/port_scanner/nvd`).

```bash
port-scanner -t 192.168.1.10 --vuln-scan                     # vuln port list, all findings
port-scanner -r 192.168.1.0/24 --vuln-scan --min-severity medium
port-scanner -t 10.0.0.5 -p 22,80,443 --vuln-scan --cve-lookup -o report.json --output-format json
port-scanner -t 10.0.0.5 --vuln-scan --fail-on high          # exit code 3 if anything high+
```

Each finding has a severity (critical, high, medium, low, info), evidence, a fix, and
whether it was **confirmed** by a direct test (for example a downloadable `.env`, a weak SSH
algorithm the server advertised, or a short certificate key) or is only a **version match**.
Version matches include CVE rules and the end-of-life / outdated-software checks. Linux
distributions often backport security fixes without changing the version number
(for example `OpenSSH_8.9p1 Ubuntu-3ubuntu0.10`), so treat version matches as leads to
verify, not proof. The scanner says so on findings from distro builds.

Sample output against local test services:

```
Vulnerabilities and misconfigurations (14):
  [CRITICAL] port 21/FTP  CVE-2011-2523 CVSS 9.8  (version match, verify)
      vsftpd 2.3.4 backdoor gives a root shell
      Evidence: vsftpd 2.3.4 detected (220 (vsFTPd 2.3.4))
      Fix: Replace vsftpd with a clean, current release.
  [HIGH] port 80/HTTP  HTTP-GIT-EXPOSED  (confirmed)
      The .git folder is downloadable from the web root
  ...
Findings: 5 critical, 4 high, 4 medium, 1 low, 1 info
```

**Safety.** The checks never exploit anything or change data on the target. Even so,
`--vuln-scan` refuses to run against public (internet) addresses unless you pass
`--authorized`, to confirm you have written permission to test them.

### Changes from the original script

| Before | Now |
| --- | --- |
| `-t`, `-f`, `-r` were mutually exclusive | Combine them freely; `-t` can repeat |
| `--start-port/--end-port` were ignored (scan mode always won) | `--range START END` |
| `-p/--custom-ports` | `-p/--ports` (old name still works) |
| Always wrote `logs/scan_*.log` in the current folder | Opt in with `--log-file PATH` |
| Logs and results mixed on stdout | Logs go to stderr, results to stdout |
| Box-drawing banner crashed on Windows consoles (cp1252) | Plain ASCII output |
| Sockets leaked on failed connects | Sockets always closed |
| No exit codes | `0` ok, `1` error, `2` bad input, `3` findings at `--fail-on` level, `130` interrupted |
| Static per-port "security notes" only | `--vuln-scan`: fingerprinting, misconfiguration checks, CVE matching |

## Layout

```
src/port_scanner/
  cli.py             argument parsing and the main() entry point
  scanner.py         PortScanner and scan_port()
  models.py          typed dataclasses: ScanConfig, PortResult, TargetResult, ResultFilter
  ports.py           port spec parsing/validation
  targets.py         target files, CIDR expansion, DNS resolution
  output.py          text/CSV/JSON rendering
  logging_config.py  logger setup for the CLI
  constants.py       service names, security notes, scan modes
  vuln/
    engine.py        VulnScanner: runs probes and checks on each open port
    probes.py        read-only network probes (banner, HTTP, TLS, FTP, Redis...)
    fingerprint.py   product/version detection and CPE names
    checks.py        turns probe results into findings (no network I/O)
    rules.py         built-in CVE rules matched by version
    lifecycle.py     outdated / end-of-life version data per product
    certparse.py     minimal DER/X.509 parser (key size, signature algorithm)
    versions.py      version comparison (8.9p1, 1.0.1f, 2.4.49)
    nvd.py           optional NVD CVE API client with cache
tests/               pytest suite (fake local services, no network needed)
```

## Use as a library

```python
from port_scanner import PortScanner, ScanConfig

results = PortScanner(ScanConfig(ports=(22, 80, 443), timeout=0.5)).scan(["127.0.0.1"])
for target in results:
    print(target.target, [p.port for p in target.open_ports])

from port_scanner.vuln import VulnOptions, VulnScanner

VulnScanner(VulnOptions(timeout=3)).assess(results)
for target in results:
    for port, finding in target.findings:
        print(port.port, finding.severity, finding.id, finding.title)
```

## Development

```bash
pytest           # tests, including property-based fuzzing of the parsers
mypy             # strict type checking
ruff check .     # lint, including Bandit security rules (S)
bandit -r src -ll  # static security analysis
pip-audit        # dependency vulnerability audit
```

See [SECURITY.md](SECURITY.md) for the threat model and assurance measures. CI
(`.github/workflows/security.yml`) runs all of the above plus CodeQL on every
push and pull request across Linux, macOS and Windows. A `.pre-commit-config.yaml`
runs ruff and gitleaks (secret scanning) on each commit.



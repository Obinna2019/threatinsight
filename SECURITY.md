# Security policy

## Scope and intended use

ThreatInsight is a **read-only** network vulnerability and exposure scanner. It
must only be run against systems you own or have **written authorisation** to
test. Scanning hosts without permission may be illegal. The tool refuses to run
its vulnerability checks against public (internet-routable) addresses unless you
pass `--authorized` to confirm you have that permission.

## Threat model

ThreatInsight reads attacker-controlled data by design: every banner, HTTP
header, TLS certificate, SSH KEXINIT packet and NVD response comes from a host
being scanned or from a remote API, any of which may be hostile.

- **Assets:** the machine running the scan, the operator's NVD API key, and the
  integrity of the scan report.
- **Trust boundaries:** everything read from a scanned host or the NVD API is
  untrusted. CLI arguments are supplied by the operator and are validated.
- **Primary risks and mitigations:**
  - *Malicious responses crashing or hanging the scanner.* All reads are size-
    bounded and all sockets have timeouts; the binary/text parsers
    (`certparse`, the SSH KEXINIT reader, the HTTP parser) are fuzz-tested.
  - *Resource exhaustion.* Concurrency and per-probe timeouts are bounded; CIDR
    ranges are capped.
  - *Scanning an unauthorised target.* The `--authorized` guard blocks public
    addresses by default.
  - *Secret leakage.* The NVD API key is read from `$NVD_API_KEY`, sent only as
    a request header, and never written to logs or the report.
  - *SSRF via the NVD client.* The API host is a hardcoded HTTPS constant, the
    scheme is verified before each request, and the CPE is URL-encoded.

## Assurance measures

- `ruff` (including Bandit security rules), `bandit`, and `mypy --strict` run
  clean, enforced in CI across Linux, macOS and Windows on Python 3.11-3.13.
- `pip-audit` reports no known vulnerabilities in the dependency closure (the
  tool has no runtime dependencies).
- The untrusted-input parsers are covered by property-based fuzz tests
  (`tests/test_fuzz.py`).
- GitHub CodeQL and Dependabot run on the repository.

No software can be guaranteed 100% free of bugs or vulnerabilities; these
measures reduce residual risk to a low, continuously-monitored level.

## Reporting a vulnerability

If you find a security issue in ThreatInsight itself, please report it privately
to the maintainer rather than opening a public issue. We aim to acknowledge
reports within a few days.

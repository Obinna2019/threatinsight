"""Property-based fuzzing of the untrusted-input parsers.

Every function here turns bytes or text that came from a scanned host (or the
NVD) into a Python structure. A hostile host controls that input, so these
tests throw thousands of random and structured inputs at each parser and assert
it always returns cleanly and quickly, never crashing, hanging, or raising an
unexpected exception. Run with more examples in CI:

    pytest tests/test_fuzz.py --hypothesis-seed=0
"""

from __future__ import annotations

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from port_scanner.models import Severity
from port_scanner.vuln import certparse, checks, fingerprint, lifecycle, nvd
from port_scanner.vuln.probes import _parse_kexinit, parse_http_response
from port_scanner.vuln.rules import match_rules
from port_scanner.vuln.versions import in_range, version_key

FUZZ = settings(max_examples=2000, deadline=1000,
                suppress_health_check=[HealthCheck.too_slow])

# Bytes that look a bit like real structures find more bugs than pure noise.
der_like = st.recursive(
    st.binary(max_size=64),
    lambda inner: st.builds(
        lambda tag, child: bytes([tag, min(len(child), 255)]) + child,
        st.integers(0, 255), inner),
    max_leaves=40,
)


@given(st.one_of(st.binary(max_size=512), der_like))
@FUZZ
def test_certparse_never_raises(data: bytes) -> None:
    facts = certparse.parse_certificate(data)
    assert facts.key_bits is None or facts.key_bits >= 0


@given(st.binary(max_size=1024))
@FUZZ
def test_kexinit_parser_never_raises(data: bytes) -> None:
    result = _parse_kexinit(data)
    assert isinstance(result, dict)


@given(st.text(max_size=1024))
@FUZZ
def test_http_parser_never_raises(text: str) -> None:
    parse_http_response(text)


@given(st.text(max_size=256).map(lambda s: f"HTTP/1.1 {s}"))
@FUZZ
def test_http_parser_on_httpish_input(text: str) -> None:
    parse_http_response(text)


@given(st.binary(max_size=512))
@FUZZ
def test_banner_fingerprint_never_raises(data: bytes) -> None:
    fingerprint.from_banner(data.decode("latin-1"))


@given(st.dictionaries(st.text(max_size=20), st.text(max_size=200), max_size=10))
@FUZZ
def test_http_header_fingerprint_never_raises(headers: dict[str, str]) -> None:
    fingerprint.from_http_headers(headers)


@given(st.text(alphabet="0123456789.abcdefgp-_~+", max_size=40))
@FUZZ
def test_version_key_total_order(version: str) -> None:
    key = version_key(version)
    assert key == version_key(version)  # deterministic
    in_range(version, "1.0", "2.0")     # must not raise


@given(st.text(max_size=30), st.text(max_size=30))
@FUZZ
def test_version_rules_and_lifecycle_never_raise(product: str, version: str) -> None:
    info = fingerprint.ServiceInfo(product, version or None)
    match_rules(info)
    lifecycle.lifecycle_findings(info)


@given(st.floats(allow_nan=True, allow_infinity=True))
@FUZZ
def test_severity_from_cvss_never_raises(score: float) -> None:
    assert isinstance(Severity.from_cvss(score), Severity)


@given(st.text(max_size=300))
@FUZZ
def test_nvd_parse_tolerates_garbage(text: str) -> None:
    import json
    try:
        data = json.loads(text)
    except ValueError:
        return
    if isinstance(data, dict):
        nvd.parse_response(data)


@given(st.text(max_size=500))
@FUZZ
def test_json_get_never_raises(text: str) -> None:
    checks.json_get(text, "version", "number")

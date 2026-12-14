"""A tiny, read-only X.509 / DER parser.

Just enough ASN.1 to pull the public-key size and the signature algorithm out
of a DER certificate, so the TLS checks can flag short RSA keys and SHA-1 or
MD5 signatures without a third-party dependency. It never validates anything;
it only reads fields.
"""

from __future__ import annotations

from dataclasses import dataclass

# Object identifiers we care about, by dotted string.
SIG_ALGORITHMS: dict[str, str] = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.10040.4.3": "dsa-with-sha1",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
}
WEAK_SIG_ALGORITHMS = {
    "1.2.840.113549.1.1.4", "1.2.840.113549.1.1.5", "1.2.840.10040.4.3", "1.2.840.10045.4.1",
}
RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
EC_PUBLIC_KEY = "1.2.840.10045.2.1"

_SEQUENCE = 0x30
_INTEGER = 0x02
_BIT_STRING = 0x03
_OID = 0x06


@dataclass(slots=True)
class CertFacts:
    signature_algorithm: str | None = None
    signature_oid: str | None = None
    key_type: str | None = None  # "RSA", "EC" or None
    key_bits: int | None = None  # RSA modulus size in bits

    @property
    def weak_signature(self) -> bool:
        return self.signature_oid in WEAK_SIG_ALGORITHMS

    @property
    def weak_rsa_key(self) -> bool:
        return self.key_type == "RSA" and self.key_bits is not None and self.key_bits < 2048


def _read_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    """Return (tag, value, next_pos) for the TLV at ``pos``."""
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    return tag, data[pos:pos + length], pos + length


def _children(value: bytes) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(value):
        tag, inner, pos = _read_tlv(value, pos)
        out.append((tag, inner))
    return out


def _decode_oid(value: bytes) -> str:
    if not value:
        return ""
    first = value[0]
    parts = [str(first // 40), str(first % 40)]
    current = 0
    for byte in value[1:]:
        current = (current << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(current))
            current = 0
    return ".".join(parts)


def parse_certificate(der: bytes) -> CertFacts:
    """Extract key and signature facts from a DER certificate. Best effort."""
    facts = CertFacts()
    try:
        _, cert, _ = _read_tlv(der, 0)
        top = _children(cert)
        tbs = next(v for tag, v in top if tag == _SEQUENCE)

        # Outer signatureAlgorithm is the second SEQUENCE in the certificate.
        sequences = [v for tag, v in top if tag == _SEQUENCE]
        if len(sequences) >= 2:
            oid = next((v for tag, v in _children(sequences[1]) if tag == _OID), None)
            if oid is not None:
                facts.signature_oid = _decode_oid(oid)
                facts.signature_algorithm = SIG_ALGORITHMS.get(facts.signature_oid,
                                                               facts.signature_oid)

        _read_public_key(tbs, facts)
    except (IndexError, StopIteration, ValueError):
        pass
    return facts


def _read_public_key(tbs: bytes, facts: CertFacts) -> None:
    for tag, value in _children(tbs):
        if tag != _SEQUENCE:
            continue
        kids = _children(value)
        if len(kids) != 2 or kids[0][0] != _SEQUENCE or kids[1][0] != _BIT_STRING:
            continue
        alg_oid = next((v for t, v in _children(kids[0][1]) if t == _OID), None)
        if alg_oid is None:
            continue
        oid = _decode_oid(alg_oid)
        if oid == RSA_ENCRYPTION:
            facts.key_type = "RSA"
            facts.key_bits = _rsa_key_bits(kids[1][1])
            return
        if oid == EC_PUBLIC_KEY:
            facts.key_type = "EC"
            return


def _rsa_key_bits(bit_string: bytes) -> int | None:
    # A BIT STRING's first byte counts unused bits; the rest is an RSAPublicKey SEQUENCE.
    inner = bit_string[1:]
    tag, seq, _ = _read_tlv(inner, 0)
    if tag != _SEQUENCE:
        return None
    modulus = next(((t, v) for t, v in _children(seq)), None)
    if modulus is None or modulus[0] != _INTEGER:
        return None
    return int.from_bytes(modulus[1].lstrip(b"\x00"), "big").bit_length()

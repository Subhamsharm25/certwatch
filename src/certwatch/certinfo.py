"""Turn DER/PEM certificate bytes into a CertInfo."""

from __future__ import annotations

import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from .model import CertInfo

_PEM_CERT = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


def _name(n: x509.Name) -> str:
    cns = n.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return str(cns[0].value) if cns else n.rfc4514_string()


def _key(cert: x509.Certificate) -> tuple[str, int]:
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return "EC", pub.curve.key_size
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", 456
    return type(pub).__name__, 0


def info(cert: x509.Certificate) -> CertInfo:
    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns = tuple(sans.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        dns = ()
    key_type, bits = _key(cert)
    algo = cert.signature_hash_algorithm
    return CertInfo(
        subject=_name(cert.subject),
        issuer=_name(cert.issuer),
        serial=format(cert.serial_number, "x"),
        sha256=cert.fingerprint(hashes.SHA256()).hex(),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        dns_names=dns,
        key_type=key_type,
        key_bits=bits,
        signature_hash=algo.name if algo else None,
        self_signed=cert.issuer == cert.subject,
    )


def from_der(der: bytes) -> CertInfo:
    return info(x509.load_der_x509_certificate(der))


def certs_from_pem(data: bytes) -> list[x509.Certificate]:
    """Every certificate in a PEM bundle, in order (leaf first by convention)."""
    return [x509.load_pem_x509_certificate(block) for block in _PEM_CERT.findall(data)]


def key_matches(cert: x509.Certificate, key_pem: bytes) -> bool:
    """True when the private key belongs to the certificate's public key."""
    key = serialization.load_pem_private_key(key_pem, password=None)
    fmt = serialization.PublicFormat.SubjectPublicKeyInfo
    enc = serialization.Encoding.DER
    return key.public_key().public_bytes(enc, fmt) == cert.public_key().public_bytes(enc, fmt)


def hostname_matches(hostname: str, dns_names: tuple[str, ...]) -> bool:
    """RFC 6125 matching: exact, or a single left-most wildcard label (*.example.com)."""
    host = hostname.lower().rstrip(".")
    for pattern in dns_names:
        p = pattern.lower().rstrip(".")
        if p == host:
            return True
        if p.startswith("*.") and "." in host:
            label, rest = host.split(".", 1)
            if label and rest == p[2:]:
                return True
    return False

"""A throwaway PKI for tests, the compose demo and the Kubernetes demo.

`python -m certwatch.testpki OUT_DIR` writes a demo CA and one server certificate per scenario.
Nothing here is a real secret: keys are generated fresh on every run and live only in OUT_DIR.
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

# name -> (valid-from offset days, valid-to offset days, SAN list, key bits)
SCENARIOS: dict[str, tuple[float, float, list[str], int]] = {
    "healthy": (-10, 80, ["healthy.demo.test"], 2048),
    "expiring": (-85, 5, ["expiring.demo.test"], 2048),  # inside the 7-day critical window
    "warning": (-70, 20, ["warning.demo.test"], 2048),  # inside the 30-day warning window
    "expired": (-90, -2, ["expired.demo.test"], 2048),
    "wronghost": (-10, 80, ["other.demo.test"], 2048),  # served for wronghost.demo.test
}


def _pem_key(key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey) -> bytes:
    s = serialization
    return key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())


def make_ca(cn: str = "certwatch demo CA") -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=365))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True
        )  # keyCertSign + cRLSign
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert, key


def make_leaf(
    ca: x509.Certificate,
    ca_key: ec.EllipticCurvePrivateKey,
    cn: str,
    sans: list[str],
    start_days: float,
    end_days: float,
    key_bits: int = 2048,
    sig_hash: hashes.HashAlgorithm | None = None,
    key: rsa.RSAPrivateKey | None = None,
) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=key_bits)
    now = datetime.now(UTC)
    b = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)]))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=start_days))
        .not_valid_after(now + timedelta(days=end_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
    )
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    return b.sign(ca_key, sig_hash or hashes.SHA256()), key


def pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def write_demo(out: Path) -> dict[str, dict[str, str]]:
    """Write ca.crt plus <scenario>.crt/.key; also a key-mismatch pair for the Kubernetes demo."""
    out.mkdir(parents=True, exist_ok=True)
    ca, ca_key = make_ca()
    (out / "ca.crt").write_bytes(pem(ca))
    index: dict[str, dict[str, str]] = {}
    for name, (start, end, sans, bits) in SCENARIOS.items():
        cert, key = make_leaf(ca, ca_key, sans[0], sans, start, end, bits)
        (out / f"{name}.crt").write_bytes(pem(cert))
        (out / f"{name}.key").write_bytes(_pem_key(key))
        index[name] = {"crt": f"{name}.crt", "key": f"{name}.key", "san": sans[0]}
    # A botched rotation: new certificate uploaded with the old key.
    cert, _ = make_leaf(ca, ca_key, "rotated.demo.test", ["rotated.demo.test"], -1, 89)
    (out / "mismatch.crt").write_bytes(pem(cert))
    (out / "mismatch.key").write_bytes((out / "healthy.key").read_bytes())
    index["mismatch"] = {"crt": "mismatch.crt", "key": "mismatch.key", "san": "rotated.demo.test"}
    (out / "index.json").write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    return index


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python -m certwatch.testpki OUT_DIR")
    idx = write_demo(Path(sys.argv[1]))
    print(f"wrote demo CA and {len(idx)} certificates to {sys.argv[1]}")

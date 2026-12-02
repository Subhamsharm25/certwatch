from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from certwatch import certinfo
from certwatch.checks import RULES, Policy, evaluate, run_checks
from certwatch.model import CertInfo, Severity, Target
from certwatch.testpki import make_ca, make_leaf

NOW = datetime(2026, 12, 2, 9, 0, tzinfo=UTC)
FIXTURES = Path(__file__).parent / "fixtures"


def cert(days_left: float = 90, **kw) -> CertInfo:
    base = dict(
        subject="svc.example.com",
        issuer="CA",
        serial="1",
        sha256="00",
        not_before=NOW - timedelta(days=10),
        not_after=NOW + timedelta(days=days_left),
        dns_names=("svc.example.com",),
        key_type="RSA",
        key_bits=2048,
        signature_hash="sha256",
        self_signed=False,
    )
    base.update(kw)
    return CertInfo(**base)


def rules(t: Target, policy: Policy | None = None) -> set[str]:
    return {f.rule for f in evaluate(t, NOW, policy or Policy())}


@pytest.mark.parametrize(
    ("days", "expected"),
    [
        (90, set()),
        (30.5, set()),
        (30, {"CW-EXPIRY-WARN"}),
        (7.01, {"CW-EXPIRY-WARN"}),
        (7, {"CW-EXPIRY-CRITICAL"}),
        (0.01, {"CW-EXPIRY-CRITICAL"}),
        (0, {"CW-EXPIRED"}),
        (-400, {"CW-EXPIRED"}),
    ],
)
def test_expiry_windows_are_inclusive_and_exclusive(days: float, expected: set[str]) -> None:
    assert rules(Target("file", "f", cert=cert(days))) == expected


def test_each_expiry_state_gets_exactly_one_expiry_rule() -> None:
    expiry = {"CW-EXPIRED", "CW-EXPIRY-CRITICAL", "CW-EXPIRY-WARN"}
    for d in range(-5, 40):
        assert len(rules(Target("file", "f", cert=cert(d))) & expiry) <= 1


def test_not_yet_valid() -> None:
    t = Target("file", "f", cert=cert(not_before=NOW + timedelta(hours=3)))
    assert rules(t) == {"CW-NOT-YET-VALID"}


def test_hostname_only_checked_for_endpoints() -> None:
    assert rules(Target("file", "f", cert=cert())) == set()
    assert rules(Target("endpoint", "h:443", hostname="svc.example.com", cert=cert())) == set()
    assert rules(Target("endpoint", "h:443", hostname="api.example.com", cert=cert())) == {"CW-HOSTNAME"}


def test_weak_key_and_signature() -> None:
    assert rules(Target("file", "f", cert=cert(key_bits=1024))) == {"CW-WEAK-KEY"}
    assert rules(Target("file", "f", cert=cert(key_type="EC", key_bits=224))) == {"CW-WEAK-KEY"}
    assert rules(Target("file", "f", cert=cert(key_type="EC", key_bits=256))) == set()
    assert rules(Target("file", "f", cert=cert(signature_hash="sha1"))) == {"CW-WEAK-SIGNATURE"}
    assert rules(Target("file", "f", cert=cert(key_type="Ed25519", key_bits=256, signature_hash=None))) == set()


def test_source_error_untrusted_and_key_mismatch() -> None:
    assert rules(Target("endpoint", "x:1", error="refused")) == {"CW-SOURCE"}
    assert rules(Target("file", "f")) == {"CW-SOURCE"}
    assert rules(Target("file", "f", cert=cert(), verify_error="unable to get local issuer")) == {"CW-UNTRUSTED"}
    assert rules(Target("k8s-secret", "ns/s", cert=cert(), key_matches=False)) == {"CW-KEY-MISMATCH"}
    assert rules(Target("k8s-secret", "ns/s", cert=cert(), key_matches=True)) == set()


def test_policy_validation_and_custom_windows() -> None:
    with pytest.raises(ValueError):
        Policy(warn_days=5, critical_days=10)
    with pytest.raises(ValueError):
        Policy(warn_days=5, critical_days=-1)
    assert rules(Target("file", "f", cert=cert(50)), Policy(60, 14)) == {"CW-EXPIRY-WARN"}


def test_run_checks_sorts_worst_first() -> None:
    ts = [Target("file", "a", cert=cert(20)), Target("file", "b", cert=cert(-1)), Target("file", "c", cert=cert())]
    res = run_checks(ts, NOW, Policy())
    assert [f.rule for f in res.findings] == ["CW-EXPIRED", "CW-EXPIRY-WARN"]
    assert res.worst() is Severity.CRITICAL
    assert run_checks([ts[2]], NOW, Policy()).worst() is None


def test_every_rule_has_a_severity_and_text() -> None:
    for sev, text in RULES.values():
        assert isinstance(sev, Severity) and text


def test_severity_parse() -> None:
    assert Severity.parse("high") is Severity.HIGH
    with pytest.raises(ValueError):
        Severity.parse("urgent")


# ------------------------------------------------------------ certinfo on real certificates
@pytest.mark.parametrize(
    ("host", "sans", "ok"),
    [
        ("a.example.com", ("a.example.com",), True),
        ("A.Example.COM.", ("a.example.com",), True),
        ("a.example.com", ("*.example.com",), True),
        ("a.b.example.com", ("*.example.com",), False),  # wildcard covers one label only
        ("example.com", ("*.example.com",), False),
        ("a.example.com", ("b.example.com",), False),
        ("a.example.com", (), False),
    ],
)
def test_hostname_matching(host: str, sans: tuple[str, ...], ok: bool) -> None:
    assert certinfo.hostname_matches(host, sans) is ok


def test_info_reads_real_certificates() -> None:
    ca, ca_key = make_ca()
    leaf, key = make_leaf(ca, ca_key, "svc", ["svc.test", "*.svc.test"], -1, 30, key_bits=2048)
    i = certinfo.info(leaf)
    assert i.subject == "svc" and i.issuer == "certwatch demo CA"
    assert i.dns_names == ("svc.test", "*.svc.test")
    assert (i.key_type, i.key_bits, i.signature_hash, i.self_signed) == ("RSA", 2048, "sha256", False)
    assert len(i.sha256) == 64
    ca_i = certinfo.info(ca)
    assert ca_i.self_signed and ca_i.key_type == "EC" and ca_i.key_bits == 256 and ca_i.dns_names == ()


def test_weak_real_certificate_is_flagged() -> None:
    """Fixture made with `openssl req -x509 -sha1 -newkey rsa:1024` (key discarded); modern
    cryptography refuses to sign with SHA-1, which is exactly why such certificates are worth finding."""
    [legacy] = certinfo.certs_from_pem((FIXTURES / "legacy-sha1-rsa1024.pem").read_bytes())
    t = Target("file", "legacy.pem", cert=certinfo.info(legacy))
    assert (t.cert.key_bits, t.cert.signature_hash, t.cert.self_signed) == (1024, "sha1", True)
    assert {f.rule for f in evaluate(t, datetime.now(UTC), Policy())} == {"CW-WEAK-KEY", "CW-WEAK-SIGNATURE"}


def test_key_types() -> None:
    from cryptography.hazmat.primitives.asymmetric import dsa, ed448

    class Fake:
        def __init__(self, pub):
            self.pub = pub

        def public_key(self):
            return self.pub

    assert certinfo._key(Fake(ec.generate_private_key(ec.SECP384R1()).public_key())) == ("EC", 384)
    assert certinfo._key(Fake(ed25519.Ed25519PrivateKey.generate().public_key())) == ("Ed25519", 256)
    assert certinfo._key(Fake(ed448.Ed448PrivateKey.generate().public_key())) == ("Ed448", 456)
    assert certinfo._key(Fake(dsa.generate_private_key(1024).public_key())) == ("DSA", 1024)
    assert certinfo._key(Fake(object())) == ("object", 0)


def test_key_matches() -> None:
    ca, ca_key = make_ca()
    leaf, key = make_leaf(ca, ca_key, "a", ["a"], -1, 30)
    other, other_key = make_leaf(ca, ca_key, "b", ["b"], -1, 30)
    from cryptography.hazmat.primitives import serialization as s

    pem = key.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
    assert certinfo.key_matches(leaf, pem)
    assert not certinfo.key_matches(other, pem)

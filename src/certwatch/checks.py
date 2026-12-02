"""Rules: each looks at one Target and returns findings."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from .certinfo import hostname_matches
from .model import Finding, ScanResult, Severity, Target

RULES = {
    "CW-SOURCE": (Severity.CRITICAL, "source could not be reached or parsed"),
    "CW-EXPIRED": (Severity.CRITICAL, "certificate has expired"),
    "CW-NOT-YET-VALID": (Severity.CRITICAL, "certificate is not valid yet (clock skew or early deploy)"),
    "CW-EXPIRY-CRITICAL": (Severity.CRITICAL, "certificate expires within the critical window"),
    "CW-EXPIRY-WARN": (Severity.WARNING, "certificate expires within the warning window"),
    "CW-HOSTNAME": (Severity.CRITICAL, "certificate does not cover the hostname clients use"),
    "CW-UNTRUSTED": (Severity.CRITICAL, "chain does not verify against the trust store"),
    "CW-KEY-MISMATCH": (Severity.CRITICAL, "Kubernetes secret: tls.key does not belong to tls.crt"),
    "CW-WEAK-KEY": (Severity.HIGH, "key below 2048-bit RSA/DSA or 256-bit EC"),
    "CW-WEAK-SIGNATURE": (Severity.HIGH, "signed with SHA-1 or MD5"),
}


@dataclass(frozen=True)
class Policy:
    warn_days: float = 30.0
    critical_days: float = 7.0

    def __post_init__(self) -> None:
        if not 0 <= self.critical_days <= self.warn_days:
            raise ValueError("need 0 <= critical_days <= warn_days")


def _f(rule: str, t: Target, msg: str) -> Finding:
    return Finding(rule, RULES[rule][0], t.name, msg)


def evaluate(t: Target, now: datetime, policy: Policy) -> list[Finding]:
    if t.error or t.cert is None:
        return [_f("CW-SOURCE", t, t.error or "no certificate")]
    c = t.cert
    out: list[Finding] = []
    days_left = (c.not_after - now).total_seconds() / 86400
    if days_left <= 0:
        out.append(_f("CW-EXPIRED", t, f"{c.subject} expired {-days_left:.1f} days ago ({c.not_after:%Y-%m-%d})"))
    elif days_left <= policy.critical_days:
        out.append(_f("CW-EXPIRY-CRITICAL", t, f"{c.subject} expires in {days_left:.1f} days ({c.not_after:%Y-%m-%d})"))
    elif days_left <= policy.warn_days:
        out.append(_f("CW-EXPIRY-WARN", t, f"{c.subject} expires in {days_left:.1f} days ({c.not_after:%Y-%m-%d})"))
    if c.not_before > now:
        out.append(_f("CW-NOT-YET-VALID", t, f"{c.subject} is valid from {c.not_before:%Y-%m-%d %H:%M} UTC"))
    if t.hostname and not hostname_matches(t.hostname, c.dns_names):
        out.append(_f("CW-HOSTNAME", t, f"{t.hostname!r} not in SANs {list(c.dns_names)}"))
    if t.verify_error:
        out.append(_f("CW-UNTRUSTED", t, t.verify_error))
    if t.key_matches is False:
        out.append(_f("CW-KEY-MISMATCH", t, "private key and certificate public key differ"))
    weak = (c.key_type in ("RSA", "DSA") and c.key_bits < 2048) or (c.key_type == "EC" and c.key_bits < 256)
    if weak:
        out.append(_f("CW-WEAK-KEY", t, f"{c.key_type} {c.key_bits}-bit key"))
    if c.signature_hash in ("sha1", "md5"):
        out.append(_f("CW-WEAK-SIGNATURE", t, f"signature uses {c.signature_hash}"))
    return out


def run_checks(targets: list[Target], now: datetime, policy: Policy) -> ScanResult:
    res = ScanResult(scanned_at=now, targets=targets)
    for t in targets:
        res.findings.extend(evaluate(t, now, policy))
    res.findings.sort(key=lambda f: (-f.severity, f.target, f.rule))
    return res

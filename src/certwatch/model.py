"""Data model shared by sources, checks and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    WARNING = 1
    HIGH = 2
    CRITICAL = 3

    @classmethod
    def parse(cls, name: str) -> Severity:
        try:
            return cls[name.upper()]
        except KeyError as exc:
            raise ValueError(f"unknown severity {name!r}; choose from {[s.name for s in cls]}") from exc


@dataclass(frozen=True)
class CertInfo:
    """The facts about one leaf certificate that the checks need."""

    subject: str
    issuer: str
    serial: str
    sha256: str
    not_before: datetime
    not_after: datetime
    dns_names: tuple[str, ...]
    key_type: str  # "RSA", "EC", "Ed25519", ...
    key_bits: int
    signature_hash: str | None  # "sha256", "sha1", None for Ed25519
    self_signed: bool


@dataclass
class Target:
    """One thing that was scanned: an endpoint, a file or a Kubernetes secret."""

    kind: str  # "endpoint" | "file" | "k8s-secret"
    name: str  # host:port, path#index, namespace/secret
    hostname: str | None = None  # name the certificate must cover (endpoints)
    cert: CertInfo | None = None
    error: str | None = None  # could not reach / parse the source
    verify_error: str | None = None  # chain did not verify against the trust store
    key_matches: bool | None = None  # k8s secrets: does tls.key belong to tls.crt?


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: Severity
    target: str
    message: str


@dataclass
class ScanResult:
    scanned_at: datetime
    targets: list[Target] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def worst(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

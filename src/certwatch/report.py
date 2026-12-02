"""Reports: a human table, JSON, and Prometheus exposition text."""

from __future__ import annotations

from .model import ScanResult, Target


def _days_left(t: Target, res: ScanResult) -> float | None:
    return None if t.cert is None else (t.cert.not_after - res.scanned_at).total_seconds() / 86400


def to_dict(res: ScanResult) -> dict:
    return {
        "scanned_at": res.scanned_at.isoformat(),
        "worst": res.worst().name if res.worst() is not None else None,
        "targets": [
            {
                "kind": t.kind,
                "name": t.name,
                "ok": t.error is None,
                "error": t.error,
                "subject": t.cert.subject if t.cert else None,
                "issuer": t.cert.issuer if t.cert else None,
                "not_after": t.cert.not_after.isoformat() if t.cert else None,
                "days_left": round(d, 2) if (d := _days_left(t, res)) is not None else None,
                "dns_names": list(t.cert.dns_names) if t.cert else [],
                "sha256": t.cert.sha256 if t.cert else None,
            }
            for t in res.targets
        ],
        "findings": [
            {"rule": f.rule, "severity": f.severity.name, "target": f.target, "message": f.message}
            for f in res.findings
        ],
    }


def to_text(res: ScanResult) -> str:
    lines = [f"certwatch scan at {res.scanned_at:%Y-%m-%d %H:%M:%S} UTC - {len(res.targets)} certificate source(s)"]
    for t in res.targets:
        d = _days_left(t, res)
        state = "ERROR" if d is None else f"{d:8.1f} d"
        subject = t.cert.subject if t.cert else (t.error or "")
        lines.append(f"  {state:>10}  {t.kind:<10} {t.name:<40} {subject}")
    if res.findings:
        lines.append(f"{len(res.findings)} finding(s):")
        lines += [f"  [{f.severity.name:<8}] {f.rule:<19} {f.target}: {f.message}" for f in res.findings]
    else:
        lines.append("no findings")
    return "\n".join(lines) + "\n"


def _esc(v: str) -> str:
    return v.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _labels(**kv: str) -> str:
    return "{" + ",".join(f'{k}="{_esc(v)}"' for k, v in kv.items()) + "}"


def to_prometheus(res: ScanResult) -> str:
    """Exposition format. Metric names are what deploy/prometheus/certwatch-rules.yml alerts on."""
    out = [
        "# HELP certwatch_cert_expiry_seconds Seconds until the certificate expires (negative = expired).",
        "# TYPE certwatch_cert_expiry_seconds gauge",
    ]
    for t in res.targets:
        if t.cert:
            secs = (t.cert.not_after - res.scanned_at).total_seconds()
            labels = _labels(kind=t.kind, target=t.name, subject=t.cert.subject)
            out.append(f"certwatch_cert_expiry_seconds{labels} {secs:.0f}")
    out += [
        "# HELP certwatch_cert_not_after_timestamp_seconds Certificate notAfter as a Unix timestamp.",
        "# TYPE certwatch_cert_not_after_timestamp_seconds gauge",
    ]
    for t in res.targets:
        if t.cert:
            ts = t.cert.not_after.timestamp()
            out.append(f"certwatch_cert_not_after_timestamp_seconds{_labels(kind=t.kind, target=t.name)} {ts:.0f}")
    out += [
        "# HELP certwatch_source_up 1 if the source was read and a certificate parsed, else 0.",
        "# TYPE certwatch_source_up gauge",
    ]
    out += [f"certwatch_source_up{_labels(kind=t.kind, target=t.name)} {0 if t.error else 1}" for t in res.targets]
    out += [
        "# HELP certwatch_finding 1 for each active finding (rule, severity, target).",
        "# TYPE certwatch_finding gauge",
    ]
    out += [
        f"certwatch_finding{_labels(rule=f.rule, severity=f.severity.name.lower(), target=f.target)} 1"
        for f in res.findings
    ]
    out += [
        "# HELP certwatch_last_scan_timestamp_seconds When the last scan finished.",
        "# TYPE certwatch_last_scan_timestamp_seconds gauge",
        f"certwatch_last_scan_timestamp_seconds {res.scanned_at.timestamp():.0f}",
    ]
    return "\n".join(out) + "\n"

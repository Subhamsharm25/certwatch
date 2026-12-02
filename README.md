# certwatch

[![ci](https://github.com/Subhamsharm25/certwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/Subhamsharm25/certwatch/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Find the TLS certificate that is about to take production down, before it does.** certwatch reads
certificates from live TLS endpoints, PEM files and Kubernetes `kubernetes.io/tls` secrets, flags the
ones that are expired, expiring, served for the wrong hostname, untrusted, weak, or paired with the
wrong private key, and exports Prometheus metrics with a set of **unit-tested alert rules**.

It runs as a one-shot CI/CronJob report (`certwatch scan`, exit code gate, JSON) or as a Prometheus
exporter (`certwatch serve`).

## The problem

Expired certificates are one of the most common causes of avoidable outages, and they keep happening
to well-run companies: renewal automation (cert-manager, ACME clients, a cloud provider's managed
certs) fails *silently*, a certificate was issued by hand two years ago and its owner left, or a
rotation uploaded a new certificate with the old key. The failure only appears when every client
starts rejecting the handshake at once.

Platform and SRE teams solve this with an inventory plus alerting on time-to-expiry. Commercial
tools (and blackbox_exporter's `probe_ssl_earliest_cert_expiry`) cover endpoints; certwatch is a small,
readable implementation that also covers what lives **inside the cluster** (TLS secrets, including
key/certificate mismatches) and ships its alert rules with tests.

```mermaid
flowchart LR
    ep[TLS endpoints<br/>host:port/SNI] --> cw
    pem[PEM files / bundles] --> cw
    k8s[(Kubernetes TLS secrets<br/>list-only Role)] --> cw
    cw{certwatch<br/>checks} --> scan[scan: text / JSON<br/>exit 1 on CRITICAL/HIGH]
    cw --> exp[serve: /metrics]
    exp --> prom[Prometheus<br/>certwatch-rules.yml]
    prom --> am[Alertmanager:<br/>page / ticket]
```

## How it works

* **Endpoints** are read with two handshakes: one that does not verify (so an expired or untrusted
  certificate is still read and reported), and one that verifies only the chain against the system
  store or `--ca-file`. Expiry and hostname are separate findings with clear messages, so an expired
  certificate is not also reported as "untrusted".
* **Kubernetes**: in-cluster, certwatch lists `type=kubernetes.io/tls` secrets with its service-account
  token (a Role with only `list` on `secrets` in its namespace). Offline, it reads
  `kubectl get secrets -o json`. It checks that `tls.key` really belongs to `tls.crt`.
* **Alerts use `notAfter - time()`**, not a "seconds left" snapshot, so they keep counting down between
  scans and still fire if the scanner itself dies (which has its own `CertwatchStale` alert).

### Rules

| Rule | Severity | Fires when |
|---|---|---|
| `CW-SOURCE` | CRITICAL | endpoint unreachable, file unreadable, secret unparsable |
| `CW-EXPIRED` | CRITICAL | `notAfter` has passed |
| `CW-NOT-YET-VALID` | CRITICAL | `notBefore` is in the future (clock skew, early deploy) |
| `CW-EXPIRY-CRITICAL` | CRITICAL | expires within `--critical-days` (default 7) |
| `CW-EXPIRY-WARN` | WARNING | expires within `--warn-days` (default 30) |
| `CW-HOSTNAME` | CRITICAL | endpoint name not covered by the SANs (RFC 6125 wildcard rules) |
| `CW-UNTRUSTED` | CRITICAL | chain does not verify against the trust store |
| `CW-KEY-MISMATCH` | CRITICAL | Kubernetes secret's `tls.key` is not the certificate's key |
| `CW-WEAK-KEY` | HIGH | RSA/DSA < 2048 bit or EC < 256 bit |
| `CW-WEAK-SIGNATURE` | HIGH | SHA-1 or MD5 signature |

### Metrics and alerts

| Metric | Meaning |
|---|---|
| `certwatch_cert_not_after_timestamp_seconds{kind,target}` | expiry time (alerts use this) |
| `certwatch_cert_expiry_seconds{kind,target,subject}` | seconds left at scan time |
| `certwatch_finding{rule,severity,target}` | 1 per active finding |
| `certwatch_source_up{kind,target}` | 0 if a source could not be read |
| `certwatch_last_scan_timestamp_seconds` | scanner liveness |

[`deploy/prometheus/certwatch-rules.yml`](deploy/prometheus/certwatch-rules.yml): `CertificateExpired`
(page), `CertificateExpiresVerySoon` (< 7 d, page), `CertificateExpiresSoon` (< 30 d, ticket),
`CertificateProblem` (hostname/trust/key/crypto, ticket), `CertificateSourceDown`, `CertwatchStale`,
`CertwatchAbsent`. [`certwatch-rules.test.yml`](deploy/prometheus/certwatch-rules.test.yml) tests every
alert with `promtool test rules`, including "the scanner stopped and the expiry alert still fires".

## Use it

```bash
pip install .
certwatch scan --endpoint example.com --endpoint 10.0.0.5:8443/api.internal --path /etc/ssl/private \
               --warn-days 30 --critical-days 7 --json report.json --fail-on high
certwatch scan --k8s-json <(kubectl get secrets -A -o json)       # offline cluster audit
certwatch serve --endpoint example.com --interval 300               # /metrics on :9115
certwatch --list-rules
```

Kubernetes (namespace `certwatch`, image `certwatch:local`): `kubectl apply -k deploy/k8s` creates the
ServiceAccount, the list-only Role, a daily `certwatch-report` CronJob (JSON logs) and the
`certwatch-exporter` Deployment + Service (`prometheus.io/scrape` annotations).

## Pipeline

`ci.py` is the only place the steps live; [GitHub Actions](.github/workflows/ci.yml) and the
[Jenkinsfile](Jenkinsfile) (Linux or Windows agents) just call its stages.

| Stage | What it proves |
|---|---|
| `lint` | ruff lint + format |
| `unit` | 60+ tests incl. real TLS handshakes on 127.0.0.1 against a generated PKI; coverage ≥ 90 % |
| `rules` | `promtool check rules` + `promtool test rules` on the alert rules |
| `build` | multi-stage, non-root image, base pinned by digest |
| `scan` | Trivy: no fixable HIGH/CRITICAL CVEs |
| `compose` | nginx serves 5 certificate scenarios; the one-shot scan must return exactly the expected findings, `/metrics` must report them, and a real Prometheus loading the shipped rules must raise exactly the expected alerts |
| `k8s` | on k3d: TLS secrets (healthy, expiring, expired, wrong key) + manifests; RBAC must be list-only; the CronJob report and the in-cluster exporter must flag exactly the bad secrets; namespace deleted afterwards |

```bash
python -m venv .venv && .venv/bin/pip install -e ".[dev]"   # Windows: .venv\Scripts\...
python ci.py all            # or: python ci.py lint unit rules
docker compose up -d        # after `python -m certwatch.testpki demo-pki`; Prometheus on :19090
```

## Scope and honest limits

* All certificates in tests and demos come from a **throwaway demo PKI** generated on every run
  (`certwatch.testpki`); no real keys are stored. The one committed fixture is a public SHA-1/RSA-1024
  test certificate whose key was discarded.
* The Kubernetes stage runs against a **local k3d cluster**, not a managed cloud cluster. The in-cluster
  API path is the same code, but EKS/AKS/GKE specifics (IRSA, private API endpoints) are not exercised.
* Endpoint checks look at the **leaf** certificate. An intermediate that expires before the leaf is
  caught only indirectly (`CW-UNTRUSTED` once it has expired). No OCSP/CRL revocation checks.
* `CW-UNTRUSTED` reflects the trust store certwatch runs with, which may differ from your clients'.
* Not a discovery tool: you list the endpoints. Certificates in Ingress controllers, load balancers or
  cloud certificate managers are only seen through the endpoints that serve them.

## Research directions

* **Predicting renewal failure**, not just expiry: ACME renewals normally happen at ~2/3 of lifetime;
  a certificate still unrenewed past that point is a stronger early signal than a fixed 30-day window.
  How much earlier would that warn on real fleets, at what false-positive rate?
* **Short-lived certificates** (47-day public TLS lifetimes are coming): what scan interval and alert
  windows keep detection latency well under the renewal margin?
* **Inventory completeness**: combining CT logs, Ingress objects and endpoint scans to measure how
  many serving certificates a team does not know it has.

## License

MIT © 2026 Subham Sharma. See [CITATION.cff](CITATION.cff) to cite.

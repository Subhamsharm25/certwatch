#!/usr/bin/env python3
"""Single source of truth for the pipeline (Jenkinsfile, GitHub Actions and laptops run these).

python ci.py lint      ruff lint + format check
python ci.py unit      unit tests (real TLS handshakes on 127.0.0.1), coverage >= 90%
python ci.py rules     promtool: check + unit-test the Prometheus alert rules
python ci.py build     container image certwatch:local
python ci.py scan      Trivy: fail on fixable HIGH/CRITICAL CVEs in the image
python ci.py compose   nginx with 5 certificate scenarios + exporter + Prometheus: the one-shot scan,
                       /metrics and the alerts Prometheus raises must all match the scenarios
python ci.py k8s       k3d: TLS secrets + CronJob + exporter with a list-only Role; report and metrics
                       must flag the expired, expiring and key-mismatch secrets (namespace removed after)
python ci.py all       everything above, in order
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PY = sys.executable
REPORTS = ROOT / "reports"
PKI = ROOT / "demo-pki"
IMAGE = "certwatch:local"
NS = "certwatch"
TRIVY = "aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
PROMETHEUS = "prom/prometheus:v3.8.0@sha256:d936808bdea528155c0154a922cd42fd75716b8bb7ba302641350f9f3eaeba09"
ENV = {**os.environ, "MSYS_NO_PATHCONV": "1"}

# What each compose endpoint must produce (scenario -> expected rules), see certwatch/testpki.py.
COMPOSE_ENDPOINTS = {
    "healthy.demo.test:8441": set(),
    "expiring.demo.test:8442": {"CW-EXPIRY-CRITICAL"},
    "warning.demo.test:8443": {"CW-EXPIRY-WARN"},
    "expired.demo.test:8444": {"CW-EXPIRED"},
    "wronghost.demo.test:8445": {"CW-HOSTNAME"},
}
# alert -> (state, target) Prometheus must report from the live exporter ("for:" keeps some pending).
COMPOSE_ALERTS = {
    ("CertificateExpired", "expired.demo.test:8444"): "firing",
    ("CertificateExpiresVerySoon", "expiring.demo.test:8442"): "pending",
    ("CertificateExpiresSoon", "warning.demo.test:8443"): "pending",
    ("CertificateProblem", "wronghost.demo.test:8445"): "pending",
}
K8S_SECRETS = {  # secret name -> (cert file, key file, expected rules)
    "healthy": ("healthy.crt", "healthy.key", set()),
    "expiring": ("expiring.crt", "expiring.key", {"CW-EXPIRY-CRITICAL"}),
    "expired": ("expired.crt", "expired.key", {"CW-EXPIRED"}),
    "rotated-wrong-key": ("mismatch.crt", "mismatch.key", {"CW-KEY-MISMATCH"}),
}


def run(*cmd: str, check: bool = True, capture: bool = False, stdin: str | None = None) -> subprocess.CompletedProcess:
    print(f"\n$ {' '.join(cmd)}", flush=True)
    res = subprocess.run(cmd, cwd=ROOT, env=ENV, text=True, capture_output=capture, input=stdin)
    if check and res.returncode != 0:
        if capture:
            print(res.stdout, res.stderr, sep="\n")
        raise SystemExit(f"command failed ({res.returncode}): {' '.join(cmd)}")
    return res


def by_target(findings: list[dict]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for f in findings:
        out.setdefault(f["target"], set()).add(f["rule"])
    return out


def poll(what: str, fn, timeout: float = 120, every: float = 3):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            ok, last = fn()
            if ok:
                return last
        except OSError as exc:
            last = exc
        time.sleep(every)
    raise SystemExit(f"timed out waiting for {what}; last state: {last}")


def http_get(url: str) -> str:
    with urllib.request.urlopen(url, timeout=5) as r:  # noqa: S310 (localhost only)
        return r.read().decode()


# ------------------------------------------------------------------ stages
def lint() -> None:
    run(PY, "-m", "ruff", "check", "src", "tests", "ci.py")
    run(PY, "-m", "ruff", "format", "--check", "src", "tests", "ci.py")


def unit() -> None:
    run(PY, "-m", "pytest", "-q", "--cov=certwatch", "--cov-report=term-missing", "--cov-fail-under=90",
        "--junitxml=reports/unit.xml")  # fmt: skip


def rules() -> None:
    mount = ["-v", f"{ROOT / 'deploy' / 'prometheus'}:/rules:ro", "-w", "/rules", "--entrypoint", "promtool"]
    run("docker", "run", "--rm", "--memory", "256m", *mount, PROMETHEUS, "check", "rules", "certwatch-rules.yml")
    run("docker", "run", "--rm", "--memory", "256m", *mount, PROMETHEUS, "test", "rules", "certwatch-rules.test.yml")


def build() -> None:
    run("docker", "build", "-t", IMAGE, ".")


def scan() -> None:
    cache = ROOT / ".trivy-cache"
    cache.mkdir(exist_ok=True)
    run("docker", "run", "--rm", "-v", "/var/run/docker.sock:/var/run/docker.sock", "-v", f"{cache}:/root/.cache/trivy",
        TRIVY, "image", "--quiet", "--exit-code", "1", "--severity", "HIGH,CRITICAL", "--ignore-unfixed",
        "--scanners", "vuln", IMAGE)  # fmt: skip


def demo_pki() -> None:
    run(PY, "-m", "certwatch.testpki", str(PKI))


def compose() -> None:
    demo_pki()
    try:
        run("docker", "compose", "up", "-d", "--wait", "--no-build")
        # 1. One-shot scan in a container on the same network: exact findings, exit 1 on CRITICAL.
        eps = [f"--endpoint={e}" for e in COMPOSE_ENDPOINTS]
        opts = ["--ca-file=/pki/ca.crt", "--json=-", "--quiet", "--fail-on=critical"]
        cmd = ["docker", "compose", "run", "--rm", "--no-deps", "-T", "exporter", "scan", *eps, *opts]
        res = run(*cmd, check=False, capture=True)
        assert res.returncode == 1, f"scan should fail on CRITICAL findings, exit {res.returncode}: {res.stderr}"
        report = json.loads(res.stdout)
        (REPORTS / "compose-scan.json").write_text(res.stdout, encoding="utf-8")
        got = {t: by_target(report["findings"]).get(t, set()) for t in COMPOSE_ENDPOINTS}
        assert got == COMPOSE_ENDPOINTS, f"findings drifted\n  expected {COMPOSE_ENDPOINTS}\n  got      {got}"
        assert all(t["ok"] for t in report["targets"]), report["targets"]
        print(f"compose: one-shot scan -> {len(report['findings'])} findings exactly as expected, exit 1")

        # 2. The exporter's /metrics (what Prometheus scrapes).
        metrics = http_get("http://127.0.0.1:19115/metrics")
        (REPORTS / "compose-metrics.prom").write_text(metrics, encoding="utf-8")
        for ep in COMPOSE_ENDPOINTS:
            assert f'certwatch_source_up{{kind="endpoint",target="{ep}"}} 1' in metrics, ep
        assert metrics.count("certwatch_finding{") == 4, metrics
        print("compose: /metrics reports all 5 endpoints up and 4 findings")

        # 3. Prometheus scrapes it and evaluates the shipped rules: the alerts must match the scenarios.
        def alerts() -> tuple[bool, dict]:
            data = json.loads(http_get("http://127.0.0.1:19090/api/v1/alerts"))["data"]["alerts"]
            got = {(a["labels"]["alertname"], a["labels"].get("target")): a["state"] for a in data}
            return all(got.get(k) == v for k, v in COMPOSE_ALERTS.items()), got

        got_alerts = poll("Prometheus alerts", alerts, timeout=120)
        unexpected = {k for k in got_alerts if k[1] == "healthy.demo.test:8441" or k[0].startswith("Certwatch")}
        assert not unexpected, f"alerts that should not exist: {unexpected}"
        rules_health = json.loads(http_get("http://127.0.0.1:19090/api/v1/rules"))["data"]["groups"][0]["rules"]
        assert all(r["health"] == "ok" for r in rules_health), rules_health
        print(f"compose: Prometheus raised {sorted(got_alerts.items())}")
    finally:
        run("docker", "compose", "logs", "--no-color", "--tail", "20", "exporter", check=False)
        run("docker", "compose", "down", "-v", "--remove-orphans", check=False)


def _secret_manifest(name: str, crt: str, key: str) -> dict:
    b64 = lambda p: base64.b64encode((PKI / p).read_bytes()).decode()  # noqa: E731
    return {"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/tls",
            "metadata": {"name": name, "namespace": NS, "labels": {"certwatch-demo": "true"}},
            "data": {"tls.crt": b64(crt), "tls.key": b64(key)}}  # fmt: skip


def k8s() -> None:
    ctx = run("kubectl", "config", "current-context", capture=True).stdout.strip()
    if not ctx.startswith("k3d-"):
        raise SystemExit(f"k8s stage needs a k3d cluster context, current is {ctx!r}")
    demo_pki()
    run("k3d", "image", "import", IMAGE, "-c", ctx.removeprefix("k3d-"))
    try:
        ns = run("kubectl", "create", "namespace", NS, "--dry-run=client", "-o", "json", capture=True).stdout
        run("kubectl", "apply", "-f", "-", stdin=ns)
        # kubectl create secret tls refuses a mismatched key, so secrets are applied as manifests (a botched
        # rotation through the API or GitOps is exactly how real clusters end up with one).
        items = [_secret_manifest(n, c, k) for n, (c, k, _) in K8S_SECRETS.items()]
        items.append({"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
                      "metadata": {"name": "not-tls", "namespace": NS}, "stringData": {"x": "demo"}})  # fmt: skip
        run("kubectl", "apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
        run("kubectl", "apply", "-k", "deploy/k8s")

        # Least privilege: the service account can list secrets in its namespace and nothing else.
        sa = f"system:serviceaccount:{NS}:certwatch"
        for verb, extra, want in [("list", ["-n", NS], "yes"), ("get", ["-n", NS], "no"),
                                  ("list", ["-n", "default"], "no"), ("create", ["-n", NS], "no")]:  # fmt: skip
            got = run("kubectl", "auth", "can-i", verb, "secrets", "--as", sa, *extra, check=False, capture=True)
            assert got.stdout.strip() == want, f"can-i {verb} secrets {extra}: {got.stdout.strip()} (want {want})"
        print("k8s: RBAC is list-only, own namespace only")

        run("kubectl", "-n", NS, "rollout", "status", "deploy/certwatch-exporter", "--timeout=180s")
        run("kubectl", "-n", NS, "delete", "job", "certwatch-ci", "--ignore-not-found")
        run("kubectl", "-n", NS, "create", "job", "certwatch-ci", "--from=cronjob/certwatch-report")
        run("kubectl", "-n", NS, "wait", "--for=condition=complete", "job/certwatch-ci", "--timeout=180s")
        logs = run("kubectl", "-n", NS, "logs", "job/certwatch-ci", capture=True).stdout
        (REPORTS / "k8s-report.json").write_text(logs, encoding="utf-8")
        report = json.loads(logs)
        want = {f"{NS}/{n}": rules for n, (_, _, rules) in K8S_SECRETS.items()}
        got = {t["name"]: by_target(report["findings"]).get(t["name"], set()) for t in report["targets"]}
        assert got == want, f"CronJob report drifted\n  expected {want}\n  got      {got}"
        print(f"k8s: CronJob report flagged exactly {sorted((k, sorted(v)) for k, v in want.items() if v)}")

        probe = "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:9115/metrics').read().decode())"
        metrics = run("kubectl", "-n", NS, "exec", "deploy/certwatch-exporter", "--", "python", "-c", probe,
                      capture=True).stdout  # fmt: skip
        (REPORTS / "k8s-metrics.prom").write_text(metrics, encoding="utf-8")
        assert f'certwatch_finding{{rule="CW-KEY-MISMATCH",severity="critical",target="{NS}/rotated-wrong-key"}} 1' in (
            metrics
        ), metrics
        assert metrics.count('certwatch_source_up{kind="k8s-secret"') == len(K8S_SECRETS), metrics
        print("k8s: exporter /metrics in-cluster matches the report")
    finally:
        run("kubectl", "-n", NS, "logs", "deploy/certwatch-exporter", "--tail=20", check=False)
        if os.environ.get("CERTWATCH_KEEP_NS") != "1":
            run("kubectl", "delete", "namespace", NS, "--ignore-not-found", "--wait=false", check=False)


STAGES = {
    "lint": lint,
    "unit": unit,
    "rules": rules,
    "build": build,
    "scan": scan,
    "compose": compose,
    "k8s": k8s,
}


def main(argv: list[str]) -> int:
    names = list(STAGES) if argv in ([], ["all"]) else argv
    unknown = [n for n in names if n not in STAGES]
    if unknown:
        print(f"unknown stage(s) {unknown}; choose from {list(STAGES)} or all")
        return 2
    REPORTS.mkdir(exist_ok=True)
    for n in names:
        t0 = time.monotonic()
        print(f"\n===== stage: {n} =====", flush=True)
        STAGES[n]()
        print(f"===== {n} passed in {time.monotonic() - t0:.1f}s =====", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

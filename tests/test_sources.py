from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from certwatch import sources
from certwatch.checks import Policy, evaluate


def b64(p: Path) -> str:
    return base64.b64encode(p.read_bytes()).decode()


@pytest.mark.parametrize(
    ("spec", "want"),
    [
        ("example.com", ("example.com", 443, "example.com")),
        ("example.com:8443", ("example.com", 8443, "example.com")),
        ("10.0.0.5:443/api.example.com", ("10.0.0.5", 443, "api.example.com")),
        ("[::1]:8443", ("::1", 8443, "::1")),
        ("[::1]", ("::1", 443, "::1")),
    ],
)
def test_parse_endpoint(spec: str, want: tuple[str, int, str]) -> None:
    assert sources.parse_endpoint(spec) == want


@pytest.mark.parametrize("spec", ["", ":443", "host:0", "host:70000"])
def test_parse_endpoint_rejects(spec: str) -> None:
    with pytest.raises(ValueError):
        sources.parse_endpoint(spec)


def test_bad_endpoint_spec_is_a_source_error() -> None:
    assert sources.scan_endpoint("host:notaport").error


# ------------------------------------------------------------ live TLS endpoints (local listener)
def test_endpoint_healthy_trusted(pki: Path, serve) -> None:
    with serve(pki / "healthy.crt", pki / "healthy.key") as port:
        t = sources.scan_endpoint(f"127.0.0.1:{port}/healthy.demo.test", ca_file=str(pki / "ca.crt"))
    assert t.error is None and t.verify_error is None
    assert t.cert and t.cert.subject == "healthy.demo.test" and t.hostname == "healthy.demo.test"
    assert evaluate(t, datetime.now(UTC), Policy()) == []


def test_endpoint_untrusted_without_ca(pki: Path, serve) -> None:
    with serve(pki / "healthy.crt", pki / "healthy.key") as port:
        t = sources.scan_endpoint(f"127.0.0.1:{port}/healthy.demo.test")  # system store: demo CA unknown
    assert t.cert is not None and t.verify_error
    assert {f.rule for f in evaluate(t, datetime.now(UTC), Policy())} == {"CW-UNTRUSTED"}


def test_endpoint_expired_is_read_and_not_double_counted(pki: Path, serve) -> None:
    with serve(pki / "expired.crt", pki / "expired.key") as port:
        t = sources.scan_endpoint(f"127.0.0.1:{port}/expired.demo.test", ca_file=str(pki / "ca.crt"))
    assert t.cert is not None and t.verify_error is None  # expiry is its own finding, not "untrusted"
    assert {f.rule for f in evaluate(t, datetime.now(UTC), Policy())} == {"CW-EXPIRED"}


def test_endpoint_wrong_host(pki: Path, serve) -> None:
    with serve(pki / "wronghost.crt", pki / "wronghost.key") as port:
        t = sources.scan_endpoint(f"127.0.0.1:{port}/wronghost.demo.test", ca_file=str(pki / "ca.crt"))
    assert {f.rule for f in evaluate(t, datetime.now(UTC), Policy())} == {"CW-HOSTNAME"}


def test_endpoint_refused() -> None:
    t = sources.scan_endpoint("127.0.0.1:1", timeout=1)
    assert t.cert is None and t.error


def test_endpoint_not_tls(serve) -> None:
    import socket
    import threading

    srv = socket.create_server(("127.0.0.1", 0))
    port = srv.getsockname()[1]

    def answer() -> None:
        c, _ = srv.accept()
        c.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
        c.close()

    threading.Thread(target=answer, daemon=True).start()
    t = sources.scan_endpoint(f"127.0.0.1:{port}", timeout=2)
    srv.close()
    assert t.cert is None and t.error  # SSLError on Linux, connection aborted on Windows


# ------------------------------------------------------------ files
def test_scan_dir_reads_every_pem(pki: Path) -> None:
    ts = sources.scan_path(str(pki))
    names = {Path(t.name).name for t in ts}
    assert {"ca.crt", "healthy.crt", "expired.crt", "mismatch.crt"} <= names
    assert all(t.cert for t in ts)  # *.key files are not picked up


def test_scan_bundle_and_bad_files(pki: Path, tmp_path: Path) -> None:
    bundle = tmp_path / "chain.pem"
    bundle.write_bytes((pki / "healthy.crt").read_bytes() + (pki / "ca.crt").read_bytes())
    ts = sources.scan_path(str(bundle))
    assert [t.name.rsplit("#", 1)[1] for t in ts] == ["0", "1"]
    junk = tmp_path / "junk.pem"
    junk.write_text("not a cert")
    assert sources.scan_path(str(junk))[0].error
    assert sources.scan_path(str(tmp_path / "missing.pem"))[0].error
    broken = tmp_path / "broken.crt"
    broken.write_text("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    assert sources.scan_path(str(broken))[0].error


# ------------------------------------------------------------ kubernetes secrets
def secret(ns: str, name: str, crt: str, key: str, type_: str = "kubernetes.io/tls") -> dict:
    return {"metadata": {"namespace": ns, "name": name}, "type": type_, "data": {"tls.crt": crt, "tls.key": key}}


def test_secret_list(pki: Path, tmp_path: Path) -> None:
    doc = {
        "kind": "SecretList",
        "items": [
            secret("web", "ok", b64(pki / "healthy.crt"), b64(pki / "healthy.key")),
            secret("web", "rotated", b64(pki / "mismatch.crt"), b64(pki / "mismatch.key")),
            secret("web", "nokey", b64(pki / "healthy.crt"), ""),
            secret("web", "garbage", base64.b64encode(b"nope").decode(), ""),
            secret("web", "opaque", "", "", type_="Opaque"),
            {"type": "kubernetes.io/tls", "metadata": {}, "data": None},
        ],
    }
    f = tmp_path / "secrets.json"
    f.write_text(json.dumps(doc))
    ts = {t.name: t for t in sources.scan_k8s_json(str(f))}
    assert set(ts) == {"web/ok", "web/rotated", "web/nokey", "web/garbage", "?/?"}
    assert ts["web/ok"].key_matches is True
    assert ts["web/rotated"].key_matches is False
    assert ts["web/nokey"].key_matches is False
    assert ts["web/garbage"].error and ts["?/?"].error


def test_secret_json_unreadable(tmp_path: Path) -> None:
    (tmp_path / "x.json").write_text("{not json")
    assert sources.scan_k8s_json(str(tmp_path / "x.json"))[0].error
    assert sources.scan_k8s_json(str(tmp_path / "missing.json"))[0].kind == "k8s-json"


def test_in_cluster_requires_cluster(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    [t] = sources.scan_k8s("web")
    assert t.kind == "k8s-api" and "KUBERNETES_SERVICE_HOST" in t.error


def test_in_cluster_api_call(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, pki: Path) -> None:
    """The request the pod makes: right URL, field selector and bearer token."""
    (tmp_path / "token").write_text("demo-token\n")
    (tmp_path / "ca.crt").write_bytes((pki / "ca.crt").read_bytes())
    monkeypatch.setattr(sources, "SA_DIR", tmp_path)
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "fd00::1")
    seen = {}

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, *a):
            return json.dumps({"items": [secret("web", "ok", b64(pki / "healthy.crt"), b64(pki / "healthy.key"))]})

    def fake_urlopen(req, timeout, context):
        seen["url"], seen["auth"] = req.full_url, req.headers["Authorization"]
        return Resp()

    monkeypatch.setattr(sources.urllib.request, "urlopen", fake_urlopen)
    [t] = sources.scan_k8s("web")
    assert seen["url"] == "https://[fd00::1]:443/api/v1/namespaces/web/secrets?fieldSelector=type%3Dkubernetes.io%2Ftls"
    assert seen["auth"] == "Bearer demo-token"
    assert t.name == "web/ok" and t.key_matches
    sources.scan_k8s(None)
    assert seen["url"].startswith("https://[fd00::1]:443/api/v1/secrets?")

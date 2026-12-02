"""Where certificates come from: TLS endpoints, PEM files, Kubernetes TLS secrets."""

from __future__ import annotations

import base64
import json
import os
import socket
import ssl
import urllib.parse
import urllib.request
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm

from . import certinfo
from .model import Target

SA_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")


# ------------------------------------------------------------------ endpoints
def parse_endpoint(spec: str) -> tuple[str, int, str]:
    """'host[:port][/sni]' -> (host, port, server name). Port defaults to 443."""
    sni = None
    if "/" in spec:
        spec, sni = spec.split("/", 1)
    if spec.startswith("["):  # [::1]:8443
        host, _, rest = spec[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") else 443
    elif spec.count(":") == 1:
        host, p = spec.split(":")
        port = int(p)
    else:
        host, port = spec, 443
    if not host or not 0 < port < 65536:
        raise ValueError(f"bad endpoint {spec!r}")
    return host, port, sni or host


def _handshake(host: str, port: int, sni: str, ctx: ssl.SSLContext, timeout: float) -> bytes:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=sni) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise ssl.SSLError("server sent no certificate")
    return der


def scan_endpoint(spec: str, ca_file: str | None = None, timeout: float = 5.0) -> Target:
    """Fetch the leaf certificate without trusting it, then check the chain separately.

    Two handshakes on purpose: an expired or untrusted certificate must still be read and reported,
    which a verifying client refuses to do.
    """
    try:
        host, port, sni = parse_endpoint(spec)
    except ValueError as exc:
        return Target("endpoint", spec, error=str(exc))
    t = Target("endpoint", f"{host}:{port}", hostname=sni)
    raw = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    raw.check_hostname = False
    raw.verify_mode = ssl.CERT_NONE
    try:
        t.cert = certinfo.from_der(_handshake(host, port, sni, raw, timeout))
    except (OSError, ValueError) as exc:
        t.error = f"{type(exc).__name__}: {exc}"
        return t
    # Chain check only (hostname and expiry are separate findings with clearer messages).
    verify = ssl.create_default_context(cafile=ca_file)
    verify.check_hostname = False
    try:
        _handshake(host, port, sni, verify, timeout)
    except ssl.SSLCertVerificationError as exc:
        if exc.verify_code not in (10, 9):  # X509_V_ERR_CERT_HAS_EXPIRED / CERT_NOT_YET_VALID
            t.verify_error = exc.verify_message or str(exc)
    except OSError as exc:
        t.verify_error = f"{type(exc).__name__}: {exc}"
    return t


# ------------------------------------------------------------------ files
def scan_path(path: str) -> list[Target]:
    """Every *.pem/*.crt/*.cer under a directory (or the one file given). Each cert in a bundle counts."""
    p = Path(path)
    files = sorted(f for f in p.rglob("*") if f.suffix.lower() in {".pem", ".crt", ".cer"}) if p.is_dir() else [p]
    out: list[Target] = []
    for f in files:
        try:
            certs = certinfo.certs_from_pem(f.read_bytes())
            if not certs:
                raise ValueError("no PEM certificate found")
        except (OSError, ValueError) as exc:
            out.append(Target("file", str(f), error=f"{type(exc).__name__}: {exc}"))
            continue
        for i, c in enumerate(certs):
            out.append(Target("file", f"{f}#{i}" if len(certs) > 1 else str(f), cert=certinfo.info(c)))
    return out


# ------------------------------------------------------------------ kubernetes
def targets_from_secret_list(doc: dict) -> list[Target]:
    """Targets from a v1 SecretList (the API response, or `kubectl get secrets -o json`)."""
    out: list[Target] = []
    for s in doc.get("items", []):
        if s.get("type") != "kubernetes.io/tls":
            continue
        meta = s.get("metadata", {})
        name = f"{meta.get('namespace', '?')}/{meta.get('name', '?')}"
        data = s.get("data") or {}
        try:
            crt = base64.b64decode(data.get("tls.crt", ""))
            certs = certinfo.certs_from_pem(crt)
            if not certs:
                raise ValueError("tls.crt holds no PEM certificate")
            t = Target("k8s-secret", name, cert=certinfo.info(certs[0]))
            key = base64.b64decode(data.get("tls.key", ""))
            t.key_matches = certinfo.key_matches(certs[0], key) if key else False
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            t = Target("k8s-secret", name, error=f"{type(exc).__name__}: {exc}")
        out.append(t)
    return out


def fetch_secret_list(namespace: str | None, timeout: float = 10.0) -> dict:
    """List TLS secrets through the API server using the pod's service account (in-cluster)."""
    host = os.environ.get("KUBERNETES_SERVICE_HOST")
    port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
    if not host:
        raise RuntimeError("not running in a cluster (KUBERNETES_SERVICE_HOST unset); use --k8s-json instead")
    token = (SA_DIR / "token").read_text().strip()
    path = f"/api/v1/namespaces/{urllib.parse.quote(namespace)}/secrets" if namespace else "/api/v1/secrets"
    query = urllib.parse.urlencode({"fieldSelector": "type=kubernetes.io/tls"})
    if ":" in host:
        host = f"[{host}]"
    req = urllib.request.Request(f"https://{host}:{port}{path}?{query}", headers={"Authorization": f"Bearer {token}"})
    ctx = ssl.create_default_context(cafile=str(SA_DIR / "ca.crt"))
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:  # noqa: S310 (fixed https URL)
        return json.load(resp)


def scan_k8s(namespace: str | None) -> list[Target]:
    try:
        return targets_from_secret_list(fetch_secret_list(namespace))
    except (OSError, RuntimeError, ValueError) as exc:
        return [Target("k8s-api", namespace or "*", error=f"{type(exc).__name__}: {exc}")]


def scan_k8s_json(path: str) -> list[Target]:
    try:
        return targets_from_secret_list(json.loads(Path(path).read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        return [Target("k8s-json", path, error=f"{type(exc).__name__}: {exc}")]

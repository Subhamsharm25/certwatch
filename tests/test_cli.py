from __future__ import annotations

import json
import re
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from certwatch import __main__ as cli
from certwatch import report
from certwatch.checks import Policy, run_checks
from certwatch.model import CertInfo, Target
from certwatch.testpki import write_demo

NOW = datetime(2026, 12, 2, tzinfo=UTC)
PROM_LINE = re.compile(r'^[a-z_]+(\{([a-z_]+="([^"\\]|\\.)*",?)*\})? -?\d+(\.\d+)?$')


def test_list_rules_and_usage_errors(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["--list-rules"]) == 0
    assert "CW-EXPIRED" in capsys.readouterr().out
    assert cli.main([]) == 2
    assert cli.main(["scan"]) == 2
    assert cli.main(["scan", "--path", "x", "--warn-days", "1", "--critical-days", "5"]) == 2
    assert cli.main(["scan", "--path", "x", "--fail-on", "nope"]) == 2


def test_scan_files_writes_json_and_prom(pki: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    js, prom = tmp_path / "r" / "scan.json", tmp_path / "r" / "scan.prom"
    code = cli.main(["scan", "--path", str(pki), "--json", str(js), "--prom", str(prom)])
    assert code == 1  # expired + expiring certificates are CRITICAL
    doc = json.loads(js.read_text())
    rules = {(Path(f["target"]).stem, f["rule"]) for f in doc["findings"]}
    assert rules == {("expired", "CW-EXPIRED"), ("expiring", "CW-EXPIRY-CRITICAL"), ("warning", "CW-EXPIRY-WARN")}
    assert doc["worst"] == "CRITICAL" and len(doc["targets"]) == 7
    text = prom.read_text()
    assert all(PROM_LINE.match(line) for line in text.splitlines() if not line.startswith("#"))
    assert 'certwatch_finding{rule="CW-EXPIRED",severity="critical"' in text
    assert "certwatch scan at" in capsys.readouterr().out


def test_fail_on_threshold(pki: Path, tmp_path: Path) -> None:
    only_warning = tmp_path / "w"
    only_warning.mkdir()
    (only_warning / "warning.crt").write_bytes((pki / "warning.crt").read_bytes())
    assert cli.main(["scan", "--path", str(only_warning), "--quiet"]) == 0  # WARNING < HIGH
    assert cli.main(["scan", "--path", str(only_warning), "--quiet", "--fail-on", "warning"]) == 1
    assert cli.main(["scan", "--path", str(only_warning), "--quiet", "--warn-days", "10"]) == 0
    assert cli.main(["scan", "--path", str(pki), "--quiet", "--fail-on", "never"]) == 0  # CRITICALs present


def test_json_to_stdout_moves_text_to_stderr(pki: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cli.main(["scan", "--path", str(pki / "healthy.crt"), "--json", "-"])
    out, err = capsys.readouterr()
    assert json.loads(out)["findings"] == [] and "no findings" in err


def test_endpoint_and_k8s_json_sources(pki: Path, serve, tmp_path: Path) -> None:
    (tmp_path / "s.json").write_text(json.dumps({"items": []}))
    with serve(pki / "healthy.crt", pki / "healthy.key") as port:
        code = cli.main(
            [
                "scan",
                "--quiet",
                "--endpoint",
                f"127.0.0.1:{port}/healthy.demo.test",
                "--ca-file",
                str(pki / "ca.crt"),
                "--k8s-json",
                str(tmp_path / "s.json"),
                "--json",
                str(tmp_path / "o.json"),
            ]
        )
    assert code == 0
    assert json.loads((tmp_path / "o.json").read_text())["targets"][0]["kind"] == "endpoint"


def test_k8s_namespace_source_outside_cluster(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    out = tmp_path / "o.json"
    assert cli.main(["scan", "--quiet", "--k8s-namespace", "*", "--json", str(out)]) == 1
    assert json.loads(out.read_text())["findings"][0]["rule"] == "CW-SOURCE"


def test_exporter_serves_latest_scan(tmp_path: Path) -> None:
    pki = tmp_path / "pki"
    write_demo(pki)
    args = cli.build_parser().parse_args(
        ["serve", "--path", str(pki / "healthy.crt"), "--listen", "127.0.0.1", "--port", "0", "--interval", "3600"]
    )
    srv, exp = cli.make_server(args)
    import threading

    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    try:
        body = urllib.request.urlopen(base + "/metrics", timeout=5).read().decode()
        assert 'certwatch_source_up{kind="file"' in body and "certwatch_last_scan_timestamp_seconds" in body
        assert urllib.request.urlopen(base + "/healthz", timeout=5).read() == b"ok\n"
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(base + "/other", timeout=5)
        # a rescan picks up new state
        args.path.append(str(pki / "expired.crt"))
        exp.refresh()
        assert "CW-EXPIRED" in urllib.request.urlopen(base + "/metrics", timeout=5).read().decode()
    finally:
        exp.stop.set()
        srv.shutdown()
        srv.server_close()


def test_exporter_loop_rescans() -> None:
    calls = []

    class Fake(cli.Exporter):
        def refresh(self) -> None:
            calls.append(1)
            if len(calls) >= 2:
                self.stop.set()

    args = cli.build_parser().parse_args(["serve", "--path", "x", "--interval", "0.01"])
    Fake(args).loop()
    assert len(calls) == 2


def test_cmd_serve_shuts_down_cleanly(monkeypatch: pytest.MonkeyPatch, pki: Path) -> None:
    def interrupted(self) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli.ThreadingHTTPServer, "serve_forever", interrupted)
    assert cli.main(["serve", "--path", str(pki / "healthy.crt"), "--listen", "127.0.0.1", "--port", "0"]) == 0


def test_prometheus_label_escaping() -> None:
    c = CertInfo('we"ird\\name\n', "ca", "1", "0", NOW, NOW + timedelta(days=1), (), "RSA", 2048, "sha256", False)
    res = run_checks([Target("file", "a", cert=c), Target("endpoint", "b:1", error="refused")], NOW, Policy())
    text = report.to_prometheus(res)
    assert 'subject="we\\"ird\\\\name\\n"' in text
    assert 'certwatch_source_up{kind="endpoint",target="b:1"} 0' in text
    assert all(PROM_LINE.match(line) for line in text.splitlines() if not line.startswith("#"))
    assert report.to_dict(res)["targets"][1]["days_left"] is None
    assert "ERROR" in report.to_text(res)

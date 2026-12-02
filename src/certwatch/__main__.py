"""certwatch CLI.

  certwatch scan  [sources] [--json F] [--prom F] [--fail-on SEV]   one scan, exit 1 if a finding >= SEV
  certwatch serve [sources] [--port 9115] [--interval 300]           Prometheus exporter on /metrics

Sources (repeatable, combine freely):
  --endpoint host[:port][/sni]   live TLS endpoint (default port 443)
  --path FILE_OR_DIR             PEM files (*.pem, *.crt, *.cer)
  --k8s-namespace NS             TLS secrets via the API server (in-cluster; "*" = all namespaces)
  --k8s-json FILE                `kubectl get secrets -o json` output (offline)
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__, report, sources
from .checks import RULES, Policy, run_checks
from .model import ScanResult, Severity, Target


def collect(args: argparse.Namespace) -> list[Target]:
    targets: list[Target] = []
    for ep in args.endpoint:
        targets.append(sources.scan_endpoint(ep, ca_file=args.ca_file, timeout=args.timeout))
    for p in args.path:
        targets += sources.scan_path(p)
    for ns in args.k8s_namespace:
        targets += sources.scan_k8s(None if ns == "*" else ns)
    for f in args.k8s_json:
        targets += sources.scan_k8s_json(f)
    return targets


def scan_once(args: argparse.Namespace) -> ScanResult:
    return run_checks(collect(args), datetime.now(UTC), Policy(args.warn_days, args.critical_days))


def _write(path: str, text: str) -> None:
    if path == "-":
        sys.stdout.write(text)
    else:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text, encoding="utf-8")


def cmd_scan(args: argparse.Namespace) -> int:
    res = scan_once(args)
    if args.json:
        _write(args.json, json.dumps(report.to_dict(res), indent=2) + "\n")
    if args.prom:
        _write(args.prom, report.to_prometheus(res))
    if not args.quiet:
        (sys.stderr if "-" in (args.json, args.prom) else sys.stdout).write(report.to_text(res))
    worst = res.worst()
    if args.fail_on.lower() == "never" or worst is None:
        return 0
    return 1 if worst >= Severity.parse(args.fail_on) else 0


class Exporter:
    """Scans on a timer; /metrics serves the latest result (scrapes never trigger a scan)."""

    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.body = b"# no scan yet\n"
        self.lock = threading.Lock()
        self.stop = threading.Event()

    def refresh(self) -> None:
        text = report.to_prometheus(scan_once(self.args))
        with self.lock:
            self.body = text.encode()

    def loop(self) -> None:
        while not self.stop.wait(self.args.interval):
            self.refresh()

    def handler(self) -> type[BaseHTTPRequestHandler]:
        exporter = self

        class H(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 (http.server API)
                if self.path in ("/metrics", "/metrics/"):
                    with exporter.lock:
                        body, ctype = exporter.body, "text/plain; version=0.0.4"
                    code = 200
                elif self.path == "/healthz":
                    body, ctype, code = b"ok\n", "text/plain", 200
                else:
                    body, ctype, code = b"see /metrics\n", "text/plain", 404
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a: object) -> None:  # keep container logs for scans, not scrapes
                pass

        return H


def make_server(args: argparse.Namespace) -> tuple[ThreadingHTTPServer, Exporter]:
    exp = Exporter(args)
    exp.refresh()
    srv = ThreadingHTTPServer((args.listen, args.port), exp.handler())
    threading.Thread(target=exp.loop, daemon=True).start()
    return srv, exp


def cmd_serve(args: argparse.Namespace) -> int:
    srv, exp = make_server(args)
    print(f"certwatch {__version__} serving /metrics on {args.listen}:{srv.server_port}, rescan every {args.interval}s")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        exp.stop.set()
        srv.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="certwatch", description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--version", action="version", version=f"certwatch {__version__}")
    p.add_argument("--list-rules", action="store_true", help="print the rule catalogue and exit")
    sub = p.add_subparsers(dest="cmd")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--endpoint", action="append", default=[], metavar="HOST[:PORT][/SNI]")
    common.add_argument("--path", action="append", default=[], metavar="FILE_OR_DIR")
    common.add_argument("--k8s-namespace", action="append", default=[], metavar="NS")
    common.add_argument("--k8s-json", action="append", default=[], metavar="FILE")
    common.add_argument("--ca-file", help="trust store for endpoint chain checks (default: system store)")
    common.add_argument("--timeout", type=float, default=5.0)
    common.add_argument("--warn-days", type=float, default=30.0)
    common.add_argument("--critical-days", type=float, default=7.0)
    s = sub.add_parser("scan", parents=[common], help="scan once and report")
    s.add_argument("--json", help="write a JSON report ('-' = stdout)")
    s.add_argument("--prom", help="write Prometheus text, e.g. for the node_exporter textfile collector")
    s.add_argument(
        "--fail-on",
        default="HIGH",
        help="exit 1 when a finding is at least this severe (default HIGH; 'never' always exits 0)",
    )
    s.add_argument("--quiet", action="store_true")
    e = sub.add_parser("serve", parents=[common], help="Prometheus exporter")
    e.add_argument("--listen", default="0.0.0.0")
    e.add_argument("--port", type=int, default=9115)
    e.add_argument("--interval", type=float, default=300.0, help="seconds between scans")
    return p


def main(argv: list[str] | None = None) -> int:
    p = build_parser()
    args = p.parse_args(argv)
    if args.list_rules:
        for rule, (sev, text) in RULES.items():
            print(f"{rule:<19} {sev.name:<8} {text}")
        return 0
    if args.cmd is None:
        p.print_help()
        return 2
    try:
        Policy(args.warn_days, args.critical_days)
        if args.cmd == "scan":
            if args.fail_on.lower() != "never":
                Severity.parse(args.fail_on)
    except ValueError as exc:
        print(f"certwatch: {exc}", file=sys.stderr)
        return 2
    if not (args.endpoint or args.path or args.k8s_namespace or args.k8s_json):
        print("certwatch: give at least one source (--endpoint, --path, --k8s-namespace, --k8s-json)", file=sys.stderr)
        return 2
    return cmd_scan(args) if args.cmd == "scan" else cmd_serve(args)


if __name__ == "__main__":
    sys.exit(main())

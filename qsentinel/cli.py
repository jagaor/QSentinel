"""QSentinel command-line interface."""

import argparse
import sys
from pathlib import Path

from qsentinel import __version__
from qsentinel.models import ScanReport, Severity
from qsentinel.reporter import html_report, markdown_report
from qsentinel.scanner import code_scanner, network_scanner


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="qsentinel",
        description="Post-Quantum Cryptography Migration Analyzer",
    )
    p.add_argument("--version", action="version", version=f"qsentinel {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    # scan-code
    sc = sub.add_parser("scan-code", help="Scan a source-code path")
    sc.add_argument("path", help="File or directory to scan")
    sc.add_argument("--output", "-o", help="Output report file (defaults to stdout)")
    sc.add_argument("--format", "-f", choices=["md", "html", "json"], default="md")

    # scan-net
    sn = sub.add_parser("scan-net", help="Scan TLS endpoint(s)")
    sn.add_argument("hosts", nargs="+", help="host[:port] (default port 443)")
    sn.add_argument("--output", "-o")
    sn.add_argument("--format", "-f", choices=["md", "html", "json"], default="md")

    # gui
    sg = sub.add_parser("gui", help="Launch web GUI (opens browser)")
    sg.add_argument("--port", "-p", type=int, default=7474)
    sg.add_argument("--no-browser", action="store_true")

    # scan-all
    sa = sub.add_parser("scan-all", help="Scan code + network in one pass")
    sa.add_argument("path", help="Source path")
    sa.add_argument("--hosts", nargs="*", default=[], help="host[:port] list")
    sa.add_argument("--output", "-o")
    sa.add_argument("--format", "-f", choices=["md", "html", "json"], default="md")

    return p


def _emit(report: ScanReport, fmt: str, out: str | None) -> None:
    if fmt == "md":
        text = markdown_report.render(report)
    elif fmt == "html":
        text = html_report.render(report)
    elif fmt == "json":
        import json
        text = json.dumps(
            {
                "target": report.target,
                "files_scanned": report.files_scanned,
                "hosts_scanned": report.hosts_scanned,
                "summary": report.by_severity(),
                "findings": [f.to_dict() for f in report.findings],
            },
            indent=2,
        )
    else:
        raise ValueError(f"Unknown format: {fmt}")

    if out:
        Path(out).write_text(text, encoding="utf-8")
        print(f"[+] Report written to {out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")


def _print_console_summary(report: ScanReport) -> None:
    counts = report.by_severity()
    sys.stderr.write("\n=== QSentinel scan complete ===\n")
    sys.stderr.write(f"Target:        {report.target}\n")
    sys.stderr.write(f"Files scanned: {report.files_scanned}\n")
    sys.stderr.write(f"Hosts scanned: {report.hosts_scanned}\n")
    for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM,
                Severity.LOW, Severity.INFO]:
        sys.stderr.write(f"  {sev.value:8s} : {counts[sev.value]}\n")
    sys.stderr.write(f"Total findings: {len(report.findings)}\n\n")


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.command == "gui":
        from qsentinel.gui.server import run as gui_run
        gui_run(port=args.port, open_browser=not args.no_browser)
        return 0

    if args.command == "scan-code":
        report = code_scanner.scan_path(args.path)
    elif args.command == "scan-net":
        report = network_scanner.scan_hosts(args.hosts)
    elif args.command == "scan-all":
        code_rep = code_scanner.scan_path(args.path)
        if args.hosts:
            net_rep = network_scanner.scan_hosts(args.hosts)
            code_rep.findings.extend(net_rep.findings)
            code_rep.hosts_scanned = net_rep.hosts_scanned
        report = code_rep
    else:
        return 2

    _print_console_summary(report)
    _emit(report, args.format, args.output)

    # Exit code: 1 if any CRITICAL/HIGH, else 0
    return 1 if report.critical_high() > 0 else 0


if __name__ == "__main__":
    sys.exit(main())

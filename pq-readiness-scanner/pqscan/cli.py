"""Command line entry point.

    pqscan github.com example.org:8443 ./src
    pqscan --hosts-file hosts.txt --path ../service --out reports/
    pqscan ./repo --fail-on P1          # CI gate: exit 2 if any P1 finding

Positional targets that exist on disk are scanned as code; everything else
is treated as a TLS endpoint (host, host:port, or https:// URL).
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import json
import os
import ssl
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import __version__, cbom, report
from .codescan import scan_path
from .models import PRIORITIES, ScanResult
from .risk import Assumptions, score_all
from .tls import scan_host


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pqscan",
        description="Inventory quantum-vulnerable cryptography in TLS endpoints and source code, "
                    "and write a CycloneDX CBOM plus a migration-priority report.")
    p.add_argument("targets", nargs="*", help="hosts (host[:port] or URL) and/or paths")
    p.add_argument("--host", action="append", default=[], help="TLS endpoint (repeatable)")
    p.add_argument("--hosts-file", help="file with one host[:port] per line")
    p.add_argument("--path", action="append", default=[], help="directory or file to scan")
    p.add_argument("-o", "--out", default="pqscan-out",
                   help="output directory (default: ./pqscan-out)")
    p.add_argument("--formats", default="html,md,cbom,json",
                   help="comma list of html, md, cbom, json (default: all)")
    g = p.add_argument_group("risk assumptions (Mosca's inequality)")
    g.add_argument("--shelf-life", type=float, default=7.0,
                   help="years the protected data must stay confidential (default 7)")
    g.add_argument("--migration", type=float, default=5.0,
                   help="years you expect migration to take (default 5)")
    g.add_argument("--deadline", type=int, default=2035,
                   help="year quantum-vulnerable crypto must be gone (default 2035, NIST IR 8547 draft)")
    t = p.add_argument_group("TLS scanning")
    t.add_argument("--timeout", type=float, default=6.0, help="per-handshake timeout, seconds")
    t.add_argument("--no-suites", action="store_true",
                   help="skip TLS 1.2 cipher-suite enumeration (faster, fewer handshakes)")
    p.add_argument("--fail-on", choices=["P1", "P2", "P3", "never"], default="never",
                   help="exit with status 2 if any finding is at or above this priority")
    p.add_argument("-q", "--quiet", action="store_true", help="no terminal summary")
    p.add_argument("--version", action="version", version=f"pqscan {__version__}")
    return p


def run(args: argparse.Namespace) -> ScanResult:
    hosts = list(args.host)
    paths = list(args.path)
    for t in args.targets:
        (paths if os.path.exists(t) else hosts).append(t)
    if args.hosts_file:
        for line in Path(args.hosts_file).read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                hosts.append(line)

    assumptions = Assumptions(args.shelf_life, args.migration, args.deadline)
    result = ScanResult(started=_now(), assumptions=assumptions.as_dict(),
                        tool={"name": "pqscan", "version": __version__,
                              "openssl": ssl.OPENSSL_VERSION})

    if hosts:
        with ThreadPoolExecutor(max_workers=4) as pool:
            for host_result, findings in pool.map(
                    lambda h: scan_host(h, timeout=args.timeout,
                                        enumerate_suites=not args.no_suites), hosts):
                result.hosts.append(host_result)
                result.findings.extend(findings)
    for p in paths:
        findings, n = scan_path(p)
        result.code_roots.append(p)
        result.files_scanned += n
        result.findings.extend(findings)

    score_all(result.findings, assumptions)
    result.finished = _now()
    return result


def write_outputs(result: ScanResult, out: str, formats: set[str]) -> list[str]:
    os.makedirs(out, exist_ok=True)
    written = []
    if "cbom" in formats:
        path = os.path.join(out, "cbom.cdx.json")
        cbom.write(result, path)
        written.append(path)
    if "html" in formats:
        path = os.path.join(out, "report.html")
        Path(path).write_text(report.html(result), encoding="utf-8")
        written.append(path)
    if "md" in formats:
        path = os.path.join(out, "report.md")
        Path(path).write_text(report.markdown(result), encoding="utf-8")
        written.append(path)
    if "json" in formats:
        path = os.path.join(out, "findings.json")
        data = [{**dataclasses.asdict(f), "id": f.id, "replacement": f.alg.replacement,
                 "threat": f.alg.threat} for f in result.findings]
        Path(path).write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
        written.append(path)
    return written


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not (args.targets or args.host or args.path or args.hosts_file):
        parser.print_usage(sys.stderr)
        print("pqscan: give at least one host or path", file=sys.stderr)
        return 1
    if sys.stdout.encoding and sys.stdout.encoding.lower() not in ("utf-8", "utf8"):
        sys.stdout.reconfigure(errors="replace")

    result = run(args)
    formats = {f.strip() for f in args.formats.split(",") if f.strip()}
    written = write_outputs(result, args.out, formats)

    if not args.quiet:
        print(report.terminal(result))
        print()
        for w in written:
            print(f"  wrote {w}")

    if args.fail_on != "never":
        limit = PRIORITIES.index(args.fail_on)
        if any(f.priority in PRIORITIES[:limit + 1] for f in result.findings):
            return 2
    return 0

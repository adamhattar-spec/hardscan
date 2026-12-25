import argparse
import os
import sys

from . import __version__, baseline, report, scanner
from .model import SEVERITIES, printable


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="hardscan", description="Find leaked secrets, risky code and vulnerable dependencies.",
        epilog="Exit codes: 0 clean, 1 findings at or above --fail-on, 2 usage error or incomplete scan.")
    p.add_argument("paths", nargs="*", default=["."], help="files or folders (default: current folder)")
    p.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument("--sarif-file", metavar="FILE", help="also write a SARIF report to FILE")
    p.add_argument("--online", action="store_true",
                   help="look up known vulnerabilities; sends public package names and versions to osv.dev")
    p.add_argument("--history", action="store_true",
                   help="also search old commits on every branch, tag and stash for secrets (needs git)")
    p.add_argument("--all", action="store_true",
                   help="rate and list findings in tests, docs, examples and third-party files like any other")
    p.add_argument("--fail-on", choices=SEVERITIES, default="medium", help="lowest severity that fails (default: medium)")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip matching paths; repeatable")
    p.add_argument("--baseline", metavar="FILE", help="hide findings accepted in FILE")
    p.add_argument("--write-baseline", metavar="FILE", help="save current findings as accepted, to a new FILE")
    p.add_argument("--no-inline-ignore", action="store_true",
                   help="disregard hardscan:ignore[RULE] comments; use for code you do not trust")
    p.add_argument("--max-mb", type=int, default=25, help="largest file to read (default: 25)")
    p.add_argument("--version", action="version", version=__version__)
    args = p.parse_args(argv)
    if args.max_mb < 1:
        p.error("--max-mb must be at least 1")
    for path in args.paths:
        if not os.path.exists(path):
            p.error("no such file or folder: " + printable(path))

    result = scanner.scan(args.paths, args.exclude, args.max_mb * 1024 * 1024,
                          not args.no_inline_ignore, args.online, args.history,
                          args.all)
    try:
        if args.baseline:
            baseline.apply(args.baseline, result)
        result.findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.path, f.line))
        if args.write_baseline:
            baseline.write(args.write_baseline, result.findings)
            print("Wrote %d accepted finding(s)." % len(result.findings), file=sys.stderr)
    except (OSError, ValueError) as e:
        p.error("baseline: " + printable(str(e)))

    if args.sarif_file:
        try:
            with open(args.sarif_file, "w", encoding="utf-8") as f:
                f.write(report.sarif(result) + "\n")
        except OSError as e:
            p.error("--sarif-file: " + printable(str(e)))
    if args.format == "json":
        print(report.as_json(result))
    elif args.format == "sarif":
        print(report.sarif(result))
    else:
        print(report.text(result, sys.stdout.isatty() and "NO_COLOR" not in os.environ))
    if result.incomplete:
        return 2
    if args.write_baseline:
        return 0
    limit = SEVERITIES.index(args.fail_on)
    return int(any(SEVERITIES.index(f.severity) >= limit for f in result.findings))

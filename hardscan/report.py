import json
import os
from collections import Counter
from urllib.parse import quote

from . import __version__
from .model import SEVERITIES, printable

COLOURS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m"}


def text(result, colour=False):
    out = []
    shown = [f for f in result.findings if not f.context]
    for f in shown:
        label = f.severity.upper().ljust(8)
        if colour:
            label = COLOURS[f.severity] + label + "\033[0m"
        commit = " (commit %s)" % printable(f.commit[:12]) if f.commit else ""
        out.append("%s %s:%d%s  %s  [%s]" % (label, printable(f.path), f.line, commit, printable(f.title), f.rule))
        if f.evidence:
            out.append("         found: " + printable(f.evidence))
        out.append("         fix:   " + printable(f.fix))
    if out:
        out.append("")
    counts = Counter(f.severity for f in shown)
    summary = ", ".join("%d %s" % (counts[s], s) for s in reversed(SEVERITIES) if counts[s])
    old = " and %d old version(s) from git history" % result.versions if result.versions else ""
    out.append("%d file(s)%s scanned. Findings: %s." % (result.files, old, summary or "none"))
    lowered = len(result.findings) - len(shown)
    if lowered:
        out.append("Also %d finding(s) rated low because they are in test, documentation, example, translation or "
                   "third-party files (use --all to list them)." % lowered)
    if result.suppressed_inline or result.suppressed_baseline:
        out.append("Suppressed: %d by inline comments, %d by baseline."
                   % (result.suppressed_inline, result.suppressed_baseline))
    out += ["Note: " + printable(n) for n in result.notes]
    if result.incomplete:
        out.append("INCOMPLETE: %d item(s) could not be checked:" % len(result.incomplete))
        out += ["  - " + printable(i) for i in result.incomplete]
    return "\n".join(out)


def as_json(result):
    return json.dumps({
        "version": __version__, "files": result.files, "history_versions": result.versions, "complete": not result.incomplete,
        "findings": [{k: getattr(f, k) for k in ("rule", "severity", "path", "line", "commit", "title", "fix", "evidence", "context")}
                     for f in result.findings],
        "incomplete": result.incomplete, "notes": result.notes,
        "suppressed": {"inline": result.suppressed_inline, "baseline": result.suppressed_baseline},
    }, indent=2)


def sarif(result):
    level = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "hardscan", "version": __version__,
                                "rules": [{"id": r} for r in sorted({f.rule for f in result.findings})]}},
            "invocations": [{"executionSuccessful": not result.incomplete,
                             "toolExecutionNotifications": [{"level": "error", "message": {"text": printable(i)}}
                                                            for i in result.incomplete]}],
            "results": [{
                "ruleId": f.rule, "level": level[f.severity],
                "message": {"text": printable(" ".join(x for x in (
                    f.title + ".", "Found in git history, commit %s." % f.commit if f.commit else "",
                    f.evidence, f.fix) if x))},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": quote(os.fsencode(f.path))},
                    "region": {"startLine": f.line}}}],
            } for f in result.findings],
        }]}, indent=2)

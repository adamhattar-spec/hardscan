from . import code_rules, context, deps, files, history, secret_rules
from .model import Result

MAX_FINDINGS_PER_FILE = 1000


def scan(roots, exclude=(), max_bytes=25 * 1024 * 1024, inline_ignore=True, online=False, git_history=False,
         rate_all=False):
    result = Result()
    packages = []
    accepted = set()  # secrets covered by an inline comment in the current files
    python = code_rules.PythonAnalyser()
    try:
        for root in roots:
            for absolute, rel in files.walk(root, exclude, result):
                try:
                    data = files.read(absolute, max_bytes)
                except files.Unreadable as e:
                    result.incomplete.append("%s: %s" % (rel, e))
                    continue
                result.files += 1
                packages += _scan_file(rel, data, python, inline_ignore, result, accepted, rate_all)
    finally:
        python.close()
    if git_history:
        known = accepted | {(f.rule, f.identity, f.context) for f in result.findings}
        for root in roots:
            history.scan(root, exclude, max_bytes, inline_ignore, result, known, rate_all)
    if online and packages:
        result.findings += deps.lookup(packages, result)
    elif packages:
        result.notes.append("%d package(s) found but not checked for known vulnerabilities (use --online)"
                            % len(packages))
    return result


def _scan_file(rel, data, python, inline_ignore, result, accepted, rate_all):
    text, binary = files.decode(data)
    lines = files.Lines(text)

    def candidates():
        yield from secret_rules.scan(rel, text, binary, lines.number)
        if not binary:
            yield from code_rules.scan(rel, data, text, lines.number, lines.content, python, result.incomplete)
            yield from dep_findings

    packages, dep_findings = ([], []) if binary else deps.scan(rel, text, lines.number, result)
    count = 0
    for finding in candidates():
        if inline_ignore and lines.ignores(finding):
            result.suppressed_inline += 1
            accepted.add((finding.rule, finding.identity, ""))
            continue
        count += 1
        if count > MAX_FINDINGS_PER_FILE:
            result.incomplete.append("%s: more than %d findings; the rest were dropped" % (rel, MAX_FINDINGS_PER_FILE))
            break
        if not rate_all:
            context.apply(finding)
        result.findings.append(finding)
    return packages

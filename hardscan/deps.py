"""Dependency manifests: offline hygiene checks and opt-in OSV lookups."""
import json
import os
import re
import ssl
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from urllib.parse import quote

from .model import Finding

OSV = "https://api.osv.dev"
MAX_RESPONSE = 32 * 1024 * 1024
UNSUPPORTED = {"yarn.lock", "pnpm-lock.yaml", "bun.lock", "pipfile.lock", "gemfile.lock", "composer.lock",
               "pom.xml", "build.gradle", "npm-shrinkwrap.json"}


@dataclass(frozen=True)
class Package:
    ecosystem: str
    name: str
    version: str
    path: str
    line: int


def _toml_lock(path, text, ecosystem, line_of):
    # Generated files with a fixed layout; Python 3.9 has no TOML parser.
    packages, private = [], 0
    for m in re.finditer(r"(?m)^\[\[package\]\]\r?\n((?:(?!\[)[^\n]*(?:\n|\Z))*)", text):
        name = re.search(r'(?m)^name = "([^"\n]{1,200})"', m.group(1))
        version = re.search(r'(?m)^version = "([^"\n]{1,100})"', m.group(1))
        source = re.search(r"(?m)^source = ([^\n]*)", m.group(1))
        if not name or not version:
            continue
        public = (("crates.io" in source.group(1)) if source else False) if ecosystem == "crates.io" \
            else (source is None or "pypi.org" in source.group(1))
        if public:
            packages.append(Package(ecosystem, name.group(1), version.group(1), path, line_of(m.start())))
        else:
            private += 1
    return packages, private


def _npm_lock(path, text):
    # Numbers are irrelevant here, and huge integers are slow to convert.
    data = json.loads(text, parse_int=lambda s: 0, parse_float=lambda s: 0.0)
    if not isinstance(data, dict):
        raise ValueError
    packages, findings, private = [], [], 0
    entries = []
    if isinstance(data.get("packages"), dict):
        for key, info in data["packages"].items():
            if key and isinstance(info, dict) and not info.get("link") and "node_modules/" in key:
                entries.append((info.get("name") or key.rsplit("node_modules/", 1)[-1], info))
    else:
        stack = [data.get("dependencies")]
        while stack:
            deps = stack.pop()
            for name, info in (deps.items() if isinstance(deps, dict) else ()):
                if isinstance(info, dict):
                    entries.append((name, info))
                    stack.append(info.get("dependencies"))
    for name, info in entries:
        url, version = info.get("resolved"), info.get("version")
        url = url if isinstance(url, str) else ""
        if url.startswith("http://"):
            findings.append(Finding("DEP-HTTP", "high", path, 1, "%s is downloaded over plain HTTP" % name,
                                    "Regenerate the lockfile with an https registry.", identity=name))
        if url.startswith("https://registry.npmjs.org/") and not info.get("integrity"):
            findings.append(Finding("DEP-INTEGRITY", "medium", path, 1, "%s has no integrity hash" % name,
                                    "Regenerate the lockfile with a current npm.", identity=name))
        if url.startswith("https://registry.npmjs.org/") and isinstance(version, str):
            packages.append(Package("npm", name, version, path, 1))
        else:
            private += 1
    return packages, findings, private


def _requirements(path, text):
    packages, findings = [], []
    lines = text.split("\n")
    private_index = any(re.match(r"\s*(?:-i|--index-url|--extra-index-url)\b", x) for x in lines)
    skipped = 0
    for number, raw in enumerate(lines, 1):
        line = re.split(r"(?:^|\s)#", raw, maxsplit=1)[0].strip().rstrip("\\").strip()
        if re.search(r"(?:index-url|find-links|-i|-f)[ =]+http://", line) or re.search(r"@\s*http://", line):
            findings.append(Finding("DEP-HTTP", "high", path, number, "Dependency source uses plain HTTP",
                                    "Use an https source.", identity=line))
        m = re.match(r"([A-Za-z0-9][\w.\-]{0,199})(?:\[[^\]]{0,200}\])?\s*(.*)", line)
        if not m or line.startswith("-"):
            continue
        name, spec = m.group(1), m.group(2)
        pin = re.match(r"===?\s*([\w.!+\-]{1,100})(?![\w.!+*\-])", spec)
        if pin:
            if private_index:
                skipped += 1
            else:
                packages.append(Package("PyPI", name, pin.group(1), path, number))
        elif not spec.startswith("@"):
            skipped += 1
            findings.append(Finding("DEP-UNPINNED", "low", path, number, "%s is not pinned to one version" % name,
                                    "Pin with ==, ideally with hashes (pip-compile --generate-hashes).", identity=line))
        else:
            skipped += 1
    return packages, findings, skipped


def scan(path, text, line_of, result):
    """Return (packages, findings). Packages that may be private are left out."""
    name = os.path.basename(path).lower()
    packages, findings, private = [], [], 0
    try:
        if name == "package-lock.json":
            packages, findings, private = _npm_lock(path, text)
        elif re.match(r"requirements.*\.txt$", name):
            packages, findings, private = _requirements(path, text)
        elif name in ("poetry.lock", "uv.lock"):
            packages, private = _toml_lock(path, text, "PyPI", line_of)
        elif name == "cargo.lock":
            packages, private = _toml_lock(path, text, "crates.io", line_of)
        elif name in UNSUPPORTED:
            result.notes.append("%s: dependency format not supported, so its packages were not checked" % path)
    except (ValueError, RecursionError, TypeError, AttributeError):
        result.incomplete.append("%s: malformed dependency file" % path)
    if private:
        result.notes.append("%s: %d package(s) not eligible for vulnerability lookup "
                            "(unpinned, local or not from the public registry)" % (path, private))
    return packages, findings


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _request(path, body=None):
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), _NoRedirect)
    request = urllib.request.Request(OSV + path, data=json.dumps(body).encode() if body else None,
                                     headers={"Content-Type": "application/json", "User-Agent": "hardscan"})
    with opener.open(request, timeout=30) as response:
        raw = response.read(MAX_RESPONSE + 1)
    if len(raw) > MAX_RESPONSE:
        raise ValueError("response too large")
    return json.loads(raw)


def _advisory(vuln_id):
    data = _request("/v1/vulns/" + quote(vuln_id, safe=""))
    word = str((data.get("database_specific") or {}).get("severity", "")).lower()
    severity = {"low": "low", "moderate": "medium", "medium": "medium", "high": "high",
                "critical": "critical"}.get(word, "high")  # unrated advisories count as high
    return severity, str(data.get("summary") or "known vulnerability")[:200], set(data.get("aliases") or [])


def lookup(packages, result):
    """Send public package names and versions to OSV and return findings."""
    unique = sorted({(p.ecosystem, p.name, p.version) for p in packages})
    hits = {}
    try:
        for start in range(0, len(unique), 500):
            pending = [(key, None) for key in unique[start:start + 500]]
            for _ in range(20):
                queries = []
                for (ecosystem, name, version), page in pending:
                    q = {"package": {"ecosystem": ecosystem, "name": name}, "version": version}
                    if page:
                        q["page_token"] = page
                    queries.append(q)
                answers = _request("/v1/querybatch", {"queries": queries})["results"]
                if len(answers) != len(pending):
                    raise ValueError("unexpected response")
                following = []
                for (key, _page), answer in zip(pending, answers):
                    hits.setdefault(key, set()).update(v["id"] for v in answer.get("vulns") or [])
                    if answer.get("next_page_token"):
                        following.append((key, answer["next_page_token"]))
                pending = following
                if not pending:
                    break
            else:
                raise ValueError("too many result pages")
        ids = sorted(set().union(*hits.values())) if hits else []
        with ThreadPoolExecutor(8) as pool:
            details = dict(zip(ids, pool.map(_advisory, ids)))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        result.incomplete.append("vulnerability lookup failed: %s" % (str(e) or type(e).__name__))
        return []
    findings = []
    seen = set()
    for p in packages:
        if p in seen:
            continue
        seen.add(p)
        found = hits.get((p.ecosystem, p.name, p.version), set())
        reported = set()
        # GHSA entries carry severity, so prefer them over aliases of the same bug.
        for vid in sorted(found, key=lambda v: (not v.startswith("GHSA"), v)):
            severity, summary, aliases = details[vid]
            if reported & (aliases | {vid}):
                continue
            reported |= aliases | {vid}
            findings.append(Finding("DEP-VULN", severity, p.path, p.line,
                                    "%s %s: %s (%s)" % (p.name, p.version, summary, vid),
                                    "Upgrade to a fixed version: https://osv.dev/vulnerability/" + quote(vid, safe=""),
                                    identity="%s@%s:%s" % (p.name, p.version, vid)))
    return findings

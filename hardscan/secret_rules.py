"""Secret detection. Every repeat is bounded to keep matching time linear."""
import bisect
import math
import os
import re
from collections import Counter

from .model import Finding

REVOKE = "Revoke and replace this credential, then load it from a secret manager or environment variable. Deleting the line is not enough: it remains in git history."

_L = r"(?<![A-Za-z0-9_])"
_R = r"(?![A-Za-z0-9_])"


def _r(rule, title, severity, hints, pattern):
    return rule, title, severity, hints, re.compile(pattern)


# hints: cheap substrings, one of which must be present before the regex runs.
PROVIDERS = [
    _r("SEC-AWS-ID", "AWS access key ID", "high", ["AKIA", "ASIA"], _L + r"((?:AKIA|ASIA)[A-Z0-9]{16})" + _R),
    _r("SEC-GITHUB", "GitHub token", "critical", ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"],
       _L + r"(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})" + _R),
    _r("SEC-GITLAB", "GitLab access token", "critical", ["glpat-"], _L + r"(glpat-[A-Za-z0-9_\-]{20,255})"),
    _r("SEC-SLACK", "Slack token", "critical", ["xox"], _L + r"(xox[abeoprs]-[A-Za-z0-9\-]{10,250})"),
    _r("SEC-SLACK-HOOK", "Slack webhook URL", "high", ["hooks.slack.com"],
       r"(hooks\.slack\.com/services/T[A-Z0-9]{6,20}/B[A-Z0-9]{6,20}/[A-Za-z0-9]{16,40})"),
    _r("SEC-STRIPE", "Stripe live secret key", "critical", ["k_live_"], _L + r"([sr]k_live_[A-Za-z0-9]{16,250})"),
    _r("SEC-GOOGLE", "Google API key", "high", ["AIza"], _L + r"(AIza[A-Za-z0-9_\-]{35})(?![A-Za-z0-9_\-])"),
    _r("SEC-ANTHROPIC", "Anthropic API key", "critical", ["sk-ant-"], _L + r"(sk-ant-[A-Za-z0-9_\-]{20,250})"),
    _r("SEC-OPENAI", "OpenAI API key", "critical", ["sk-"],
       _L + r"(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,250}|sk-[A-Za-z0-9]{48})" + _R),
    _r("SEC-NPM", "npm access token", "critical", ["npm_"], _L + r"(npm_[A-Za-z0-9]{36})" + _R),
    _r("SEC-PYPI", "PyPI upload token", "critical", ["pypi-"], _L + r"(pypi-AgE[A-Za-z0-9_\-]{50,250})"),
    _r("SEC-SENDGRID", "SendGrid API key", "critical", ["SG."], _L + r"(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})"),
    _r("SEC-PRIVATE-KEY", "Private key", "critical", ["PRIVATE KEY"],
       r"(-----BEGIN [A-Z ]{0,20}PRIVATE KEY(?: BLOCK)?-----[\s\\nr\"'+,]{1,30}(?:Proc-Type|[A-Za-z0-9+/=]{20,64}))"),
    _r("SEC-JWT", "JSON Web Token", "medium", ["eyJ"],
       _L + r"(eyJ[A-Za-z0-9_\-]{10,2000}\.eyJ[A-Za-z0-9_\-]{10,4000}\.[A-Za-z0-9_\-]{20,1000})"),
]

URL_CREDS = re.compile(r"[a-z][a-z0-9+]{1,15}://[^\s:/@\"'<>]{0,100}:([^\s/@\"'<>]{3,200})@([A-Za-z0-9\[][A-Za-z0-9.\-]{0,250})")
# Names reserved by RFC 2606 and RFC 6761, which can never be real hosts.
RESERVED_HOST = re.compile(r"(?i)(?:^|\.)(?:example(?:\.(?:com|org|net))?|test|invalid)\.?$")
ASSIGN = re.compile(
    r"(?i)(?:passwo?r?d|passphrase|secret|token|api[_\-]?key|access[_\-]?key|private[_\-]?key|credential)"
    r"(?P<tail>[\w.\-]{0,40})[\"'\]]{0,2}[ \t]{0,20}(?:=>|:=|={1,3}|:)[ \t]{0,20}"
    r"(?:(?P<q>[\"'`])(?P<quoted>[^\s\"'`]{8,200})(?P=q)|(?P<bare>[^\s\"'`,;#]{8,200})(?=[ \t]*(?:[#;\r\n]|$)))")

CONFIG_EXT = {".env", ".ini", ".cfg", ".conf", ".yaml", ".yml", ".toml", ".properties", ".tfvars"}
PLACEHOLDER = re.compile(
    r"(?i)example|change.?me|placeholder|your[_\-]|x{4}|\*{3}|dummy|redacted|^<|^\$|\{\{|\$\{|^%|process\.env|environ|^pass(?:word|wd)?$")
# password_field_name, tokenUrl and so on describe a credential; they do not hold one.
_ABOUT = ("name field url uri path file type class header label hint message error provider prefix suffix "
          "format hasher endpoint regex pattern policy algorithm startswith endswith").split()
ABOUT = re.compile(r"(?:(?:^|[_.\-])(?i:%s)|(?:%s))$" % ("|".join(_ABOUT), "|".join(w.title() for w in _ABOUT)))
# Values built only from words like these: "myPassword", "s3-secret-access-key", "password1".
STOCK = re.compile(r"(?i)(?:my|the|user|url|pass|passwd|password|pwd|secret|access|api|key|token|id|s3|aws|[_\-]){1,12}[0-9]?")
DOTTED_NAME = re.compile(r"[A-Za-z_]+(?:\.[A-Za-z_]+)+")
TEMPLATE = re.compile(r"\{[^}]*\}|%\(?\w*\)?s?")
# The key AWS publishes in its documentation.
DOC_KEYS = {"AKIAIOSFODNN7" + "EXAMPLE"}


def entropy(s):
    return -sum(n / len(s) * math.log2(n / len(s)) for n in Counter(s).values())


def _placeholder(value):
    return PLACEHOLDER.search(value) or STOCK.fullmatch(value) or TEMPLATE.fullmatch(value)


def _looks_secret(value):
    if _placeholder(value) or DOTTED_NAME.fullmatch(value):
        return False
    classes = sum(bool(re.search(p, value)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9_.\-/:]"))
    return classes >= 2 and entropy(value) >= 2.75


def redact(secret):
    """Show a recognisable prefix only where the remainder is long."""
    shown = secret[:4] if len(secret) >= 20 else ""
    return "%s... (%d characters, redacted)" % (shown, len(secret))


def is_config(path):
    name = os.path.basename(path).lower()
    return name.startswith(".env") or os.path.splitext(name)[1] in CONFIG_EXT


def scan(path, text, binary, line_of):
    spans = []

    def add(rule, title, severity, start, end, evidence=None):
        if any(start < e and s < end for s, e in spans[-50:]):
            return None
        spans.append((start, end))
        value = text[start:end]
        return Finding(rule, severity, path, line_of(start), title, REVOKE,
                       evidence or redact(value), identity=value)

    for rule, title, severity, hints, regex in PROVIDERS:
        if not any(h in text for h in hints):
            continue
        for m in regex.finditer(text):
            if m.group(1) in DOC_KEYS:
                continue
            f = add(rule, title, severity, m.start(1), m.end(1),
                    "private key block (redacted)" if rule == "SEC-PRIVATE-KEY" else None)
            if f:
                yield f
    if binary:
        return
    # From here a match may overlap any provider match, not just a recent one.
    known = sorted(spans)
    spans[:] = []

    def overlaps(start, end):
        i = bisect.bisect_left(known, (end, 0))
        return i > 0 and known[i - 1][1] > start

    if "://" in text:
        for m in URL_CREDS.finditer(text):
            if not _placeholder(m.group(1)) and not RESERVED_HOST.search(m.group(2)) and not overlaps(*m.span(1)):
                f = add("SEC-URL", "Password embedded in URL", "high", *m.span(1))
                if f:
                    yield f
    config = is_config(path)
    for m in ASSIGN.finditer(text):
        group = "quoted" if m.group("quoted") else "bare"
        if (group == "bare" and not config) or ABOUT.search(m.group("tail")):
            continue
        if _looks_secret(m.group(group)) and not overlaps(*m.span(group)):
            f = add("SEC-GENERIC", "Possible hard-coded credential", "medium", *m.span(group))
            if f:
                yield f

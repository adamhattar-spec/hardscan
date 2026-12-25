import json
import os
import re
import subprocess
import sys
import threading

from . import web_rules
from .model import Finding
from .safe_html import SafeHtml

RULES = {
    "PY-EVAL": ("high", "eval/exec on a non-constant value", "Use ast.literal_eval, a parser, or a dispatch table."),
    "PY-SHELL": ("high", "Shell command built from a non-constant value", "Pass an argument list to subprocess.run without shell=True."),
    "PY-DESERIALIZE": ("high", "Unsafe deserialisation can execute code", "Use JSON, or authenticate the data before loading it."),
    "PY-YAML": ("high", "yaml.load without a safe loader", "Use yaml.safe_load."),
    "PY-SQL": ("high", "SQL query assembled from strings", "Use bound parameters: execute(sql, params)."),
    "PY-TEMPLATE": ("high", "Template source assembled from strings", "Keep the template fixed and pass values as template variables."),
    "PY-REDIRECT": ("medium", "Redirect to an address taken from the request", "Allow only relative paths or a fixed list of hosts."),
    "PY-TLS": ("high", "TLS certificate verification disabled", "Remove the override; trust a private CA explicitly if needed."),
    "PY-WEAK-HASH": ("low", "MD5 or SHA-1 used", "Use SHA-256, or a password hash such as argon2 for passwords. Pass usedforsecurity=False if this is not a security use."),
    "PY-MKTEMP": ("medium", "tempfile.mktemp is open to a race", "Use NamedTemporaryFile or mkstemp."),
    "PY-DEBUG": ("medium", "Web server started in debug mode", "Turn debug off outside local development."),
    "JS-EVAL": ("high", "eval or new Function on a non-literal value", "Use JSON.parse or explicit logic."),
    "JS-REDIRECT": ("medium", "Redirect to an address taken from the request", "Allow only relative paths or a fixed list of hosts."),
    "JS-SHELL": ("high", "Shell command built from a dynamic string", "Use execFile or spawn with an argument array."),
    "JS-HTML": ("medium", "Raw HTML written to the page", "Use textContent, or sanitise the HTML first."),
    "JS-SQL": ("high", "SQL query assembled from strings", "Use bound parameters: query(sql, [values])."),
    "JS-NOSQL": ("high", "Database query built from untrusted input", "Avoid $where, and convert request fields with String() before using them in a query."),
    "JS-NG-HTML": ("medium", "Angular's HTML sanitiser is bypassed", "Bind the plain value and let Angular sanitise it."),
    "TPL-UNESCAPED": ("medium", "Value written to a page without escaping", "Use the template's escaping output, or sanitise the HTML first."),
    "JS-TLS": ("high", "TLS certificate verification disabled", "Remove the override; trust a private CA explicitly if needed."),
    "SH-PIPE": ("medium", "Downloaded script piped straight into a shell", "Download it, verify a checksum, then run it."),
    "CI-INJECTION": ("high", "Untrusted event text expanded in a workflow", "Pass it through env: and quote the shell variable."),
}


def _p(rule, pattern):
    return rule, re.compile(pattern)


_LITERAL = web_rules.LITERAL
JS = [
    _p("JS-EVAL", r"(?<![\w.$])eval\([ \t]{0,20}(?![ \t)]|" + _LITERAL + r"[ \t]{0,20}\))|\bnew[ \t]{1,10}Function\("),
    _p("JS-REDIRECT", r"\bres(?:ponse)?\.redirect\([ \t]{0,20}(?:[0-9]{3}[ \t]{0,20},[ \t]{0,20})?"
                      r"req(?:uest)?\.(?:query|body|params|cookies|headers)\b"),
    _p("JS-SHELL", r"\bexec(?:Sync)?\([ \t]{0,20}(?:`[^`\n]{0,500}\$\{|[\"'][^\"'\n]{0,500}[\"'][ \t]{0,20}\+)"),
    _p("JS-HTML", r"\.(?:inner|outer)HTML[ \t]{0,20}\+?=(?!=)[ \t]{0,20}(?![ \t\"']|`[^`$]{0,2000}`(?![ \t]{0,20}[+.]))|dangerouslySetInnerHTML|\bdocument\.write\("),
    _p("JS-TLS", r"rejectUnauthorized[\"']?[ \t]{0,20}:[ \t]{0,20}false|NODE_TLS_REJECT_UNAUTHORIZED[\"'\]]{0,2}[ \t]{0,20}=[ \t]{0,20}[\"']?0"),
]
SHELL = [_p("SH-PIPE", r"\b(?:curl|wget)[ \t][^\n|]{0,500}\|[ \t]{0,20}(?:sudo[ \t]{1,20})?(?:ba|z|da)?sh\b")]
WORKFLOW = [_p("CI-INJECTION",
               r"\$\{\{[^}\n]{0,200}(?:github\.head_ref|github\.event\.[\w.\[\]*]{0,100}(?:title|body|message|head\.ref|label|email|name))\b")]
SAFE_ENV_LINE = re.compile(r"^[ \t]*(?!run:|script:|-)[\w\-]{1,100}:[ \t]*[\"']?\$\{\{")

JS_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".html"}
SH_EXT = {".sh", ".bash", ".zsh", ".yml", ".yaml"}
WORKFLOW_PATH = re.compile(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$")


class PythonAnalyser:
    """Owns the parsing process, restarting it after a crash or timeout."""

    def __init__(self, timeout=10):
        self.timeout = timeout
        self.proc = None

    def _start(self):
        worker = os.path.join(os.path.dirname(os.path.abspath(__file__)), "py_worker.py")
        # -I keeps the scanned directory and PYTHON* variables out of sys.path.
        self.proc = subprocess.Popen([sys.executable, "-I", worker], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def close(self):
        if self.proc:
            self.proc.kill()
            self.proc.wait()
            self.proc.stdout.close()
            try:
                self.proc.stdin.close()
            except OSError:
                pass
            self.proc = None

    def analyse(self, data):
        """Return (hits, error)."""
        if self.proc is None:
            self._start()
        timer = threading.Timer(self.timeout, self.proc.kill)
        timer.start()
        try:
            self.proc.stdin.write(b"%d\n" % len(data) + data)
            self.proc.stdin.flush()
            line = self.proc.stdout.readline()
        except OSError:
            line = b""
        finally:
            timer.cancel()
        if not line.endswith(b"\n"):
            self.close()
            return [], "code analysis crashed or timed out"
        reply = json.loads(line)
        return reply.get("hits", []), reply.get("error")


def scan(path, data, text, line_of, line_text, python, incomplete):
    ext = os.path.splitext(path)[1].lower()
    name = os.path.basename(path).lower()

    def make(rule, line):
        severity, title, fix = RULES[rule]
        return Finding(rule, severity, path, line, title, fix, identity=line_text(line).strip())

    if ext in (".py", ".pyw"):
        hits, error = python.analyse(data)
        if error:
            incomplete.append("%s: %s" % (path, error))
        for rule, line in hits:
            yield make(rule, line)
    patterns = [("TPL-UNESCAPED", regex) for regex in web_rules.TEMPLATES.get(ext, ())]
    if ext in JS_EXT:
        patterns += JS + web_rules.JS
        try:
            for rule, offset in web_rules.queries(text):
                line = line_of(offset)
                if line_text(line).lstrip()[:2] not in ("//", "* "):
                    yield make(rule, line)
        except web_rules.TooComplex:
            incomplete.append("%s: too complex to check its database queries" % path)
    if ext in SH_EXT or name.startswith("dockerfile") or text.startswith("#!"):
        patterns += SHELL
    if WORKFLOW_PATH.search(path):
        patterns += WORKFLOW
    safe = SafeHtml(path, text)
    for rule, regex in patterns:
        last = 0
        for m in regex.finditer(text):
            line = line_of(m.start())
            if line == last or safe.check(rule, ext, m):
                continue
            last = line
            source = line_text(line)
            if source.lstrip()[:2] in ("//", "* ") or (rule[:2] not in ("JS", "TP") and source.lstrip()[:1] == "#"):
                continue
            if rule == "CI-INJECTION" and SAFE_ENV_LINE.match(source):
                continue
            yield make(rule, line)

"""Parses untrusted Python in a separate process.

Deeply nested source can crash the interpreter inside ast.parse, so this runs
apart from the scanner. It parses only; it never compiles to bytecode, imports
or executes the source. Run with `python -I`; imports nothing but stdlib.

Protocol: "<length>\\n<bytes>" in, one JSON line out.
"""
import ast
import json
import re
import sys

DESERIALIZE = {"pickle.loads", "pickle.load", "marshal.loads", "marshal.load", "dill.loads",
               "dill.load", "cloudpickle.loads", "cloudpickle.load", "shelve.open", "pickle.Unpickler"}
SHELL = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}
SAFE_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}


def dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


QUOTERS = {"quote_name", "quote_ident", "quote_identifier"}
SERIALIZE = {"pickle.dumps", "marshal.dumps", "dill.dumps", "cloudpickle.dumps"}
WEB_APP = re.compile(r"(?i)(?:^|[._])\w*(?:app|application|server|api|uvicorn|bottle|socketio)\.run$")


def quoted(node):
    """True for a call that quotes an SQL identifier, which cannot be a bound parameter."""
    return (isinstance(node, ast.Call) and not isinstance(node.func, ast.Call)
            and dotted(node.func).split(".")[-1] in QUOTERS)


class Scope:
    """Names bound in one module, class, function or lambda."""

    def __init__(self, parent=None):
        self.parent = parent
        self.names = {}  # name -> [(line, end of enclosing block, value or None, is_augmented)]

    def bind(self, name, line, end, value=None, augmented=False):
        self.names.setdefault(name, []).append((line, end, value, augmented))

    def reaching(self, name, line):
        """Values the name may hold at a line, as (value, scope, is_augmented).

        An approximation: it walks back to the nearest plain assignment whose
        block also contains the line. A value of None is unknown.
        """
        if name in self.names:
            found = []
            for at, end, value, augmented in sorted(self.names[name], key=lambda b: b[0], reverse=True):
                if at > line:
                    continue
                found.append((value, self, augmented))
                if end >= line and not augmented:
                    break
            return found
        scope = self.parent
        while scope:
            if name in scope.names:
                return [(value, scope, augmented) for _, _, value, augmented in scope.names[name]]
            scope = scope.parent
        return []


FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
SQL_TEXT = re.compile(r"(?i)\b(?:select|insert|update|delete|replace|create|alter|drop|truncate|where|from|values)\b")
REQUEST = re.compile(r"(?:^|\.)request\.(?:args|values|form|json|cookies|headers|referrer|GET|POST|COOKIES|META|"
                     r"query_params|path_params)(?:$|\.)")
REDIRECT = re.compile(r"(?:^|\.)(?:redirect|HttpResponseRedirect|HttpResponsePermanentRedirect|RedirectResponse)$")
CHECKED = re.compile(r"(?i)safe|allowed|valid|verif|check|trusted|urlparse|urlsplit|startswith")


def index(tree):
    """Return (calls with their scope, import aliases). Iterative, so depth is not an issue."""
    alias, calls = {}, []
    stack = [(tree, Scope(), 1 << 60)]
    simple = set()  # assignment targets already bound with a value
    while stack:
        node, scope, end = stack.pop()
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.Import):
            for a in node.names:
                scope.bind(a.asname or a.name.split(".")[0], line, end)
                if a.asname:
                    alias[a.asname] = a.name
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                scope.bind(a.asname or a.name, line, end)
                if node.module and not node.level:
                    alias[a.asname or a.name] = node.module + "." + a.name
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for t in targets:
                if isinstance(t, ast.Name):
                    simple.add(id(t))
                    if node.value is not None:
                        scope.bind(t.id, line, end, node.value, isinstance(node, ast.AugAssign))
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and id(node) not in simple:
            scope.bind(node.id, line, end)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            for name in node.names:
                scope.bind(name, line, end)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            scope.bind(node.name, line, end)
        elif isinstance(node, ast.Call):
            calls.append((node, scope))
        inner = scope
        if isinstance(node, FUNCTIONS):
            inner = Scope(scope)
            args = node.args
            for a in args.posonlyargs + args.args + args.kwonlyargs + [args.vararg, args.kwarg]:
                if a:
                    inner.bind(a.arg, line, 1 << 60)
        elif isinstance(node, ast.ClassDef):
            inner = Scope(scope)
        children = []
        for field, value in ast.iter_fields(node):
            if isinstance(value, ast.AST):
                children.append((value, inner if field in ("body", "args") else scope, end))
            elif isinstance(value, list):
                value = [v for v in value if isinstance(v, ast.AST)]  # {**x} leaves None among the keys
                block = value[-1].end_lineno if value and isinstance(value[0], ast.stmt) else end
                target = scope if field in ("decorator_list", "bases", "keywords") else inner
                children += [(v, target, block) for v in value]
        stack += reversed(children)  # source order, so assignments bind before their targets are seen
    return calls, alias


def harmless(node, scope, line):
    """True if every part of an expression is fixed text, a number or a quoted identifier."""
    stack, seen = [(node, scope)], set()
    while stack:
        part, where = stack.pop()
        if part is None:
            return False
        if isinstance(part, ast.Constant) or quoted(part):
            continue
        if isinstance(part, ast.BinOp):
            stack += [(part.left, where), (part.right, where)]
        elif isinstance(part, (ast.Tuple, ast.List)):
            stack += [(e, where) for e in part.elts]
        elif isinstance(part, ast.Dict):
            stack += [(v, where) for v in part.values]
        elif isinstance(part, ast.JoinedStr):
            stack += [(v.value, where) for v in part.values if isinstance(v, ast.FormattedValue)]
        elif isinstance(part, ast.IfExp):
            stack += [(part.body, where), (part.orelse, where)]
        elif isinstance(part, ast.Name):
            if (id(where), part.id) in seen:
                continue
            seen.add((id(where), part.id))
            values = where.reaching(part.id, line)
            if not values:
                return False
            stack += [(v, s) for v, s, _ in values]
        elif isinstance(part, ast.Call) and dotted(part.func) in ("int", "len", "float"):
            continue
        elif isinstance(part, ast.Call) and isinstance(part.func, ast.Attribute) and part.func.attr in ("join", "format"):
            stack += [(a, where) for a in [part.func.value, *part.args] + [k.value for k in part.keywords]]
        else:
            return False
    return True


def builds_string(node):
    if isinstance(node, ast.BinOp):
        return isinstance(node.op, (ast.Add, ast.Mod))
    return isinstance(node, ast.JoinedStr) or (
        isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format")


def dynamic(node, scope, line):
    """True for a string assembled from parts that are not known to be harmless."""
    return builds_string(node) and not harmless(node, scope, line)


def assembled(node, scope, line, pattern=None):
    """Like dynamic(), but also follows a variable back to where it was built.

    With a pattern, some fixed text in the variable's value has to match it.
    """
    if not isinstance(node, ast.Name):
        return dynamic(node, scope, line)
    values = [v for v in scope.reaching(node.id, line) if v[0] is not None]
    if not any(dynamic(v, s, line) or (augmented and not harmless(v, s, line)) for v, s, augmented in values):
        return False
    return pattern is None or any(
        isinstance(n, ast.Constant) and isinstance(n.value, str) and pattern.search(n.value)
        for v, _, _ in values for n in ast.walk(v))


def from_request(node, scope, line, follow=True):
    """True if an expression is, or starts with, a value taken from the web request."""
    while True:
        if isinstance(node, ast.BinOp):
            node = node.left
        elif isinstance(node, ast.JoinedStr) and node.values:
            node = node.values[0]
        elif isinstance(node, ast.FormattedValue):
            node = node.value
        elif isinstance(node, ast.Call) and dotted(node.func) == "str" and node.args:
            node = node.args[0]
        else:
            break
    if isinstance(node, ast.BoolOp):
        return any(from_request(v, scope, line, follow) for v in node.values[:20])
    if isinstance(node, ast.Name):
        return follow and any(v is not None and from_request(v, s, line, False)
                              for v, s, _ in scope.reaching(node.id, line))
    while isinstance(node, (ast.Subscript, ast.Call)):
        node = node.value if isinstance(node, ast.Subscript) else node.func
    return bool(REQUEST.search(dotted(node)))


def is_const(node, value):
    return isinstance(node, ast.Constant) and node.value is value


def analyse(source):
    calls, alias = index(ast.parse(source))
    # Names handed to something that looks like a safety check, per scope.
    checked = set()
    for n, scope in calls:
        if CHECKED.search(dotted(n.func)):
            checked.update((id(scope), a.id) for a in n.args + [k.value for k in n.keywords]
                           if isinstance(a, ast.Name))
            if isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name):
                checked.add((id(scope), n.func.value.id))

    def resolve(func):
        head, _, tail = dotted(func).partition(".")
        return alias.get(head, head) + ("." + tail if tail else "")

    out = []
    for n, scope in calls:
        name = resolve(n.func)
        if name.startswith("builtins."):
            name = name[len("builtins."):]
        kw = {k.arg: k.value for k in n.keywords if k.arg}
        arg = n.args[0] if n.args else None

        def hit(rule):
            out.append([rule, n.lineno])

        if name in ("eval", "exec") and arg is not None and not isinstance(arg, ast.Constant):
            hit("PY-EVAL")
        if name in SHELL and arg is not None and not isinstance(arg, ast.Constant):
            hit("PY-SHELL")
        if name.startswith("subprocess.") and is_const(kw.get("shell"), True):
            cmd = arg if arg is not None else kw.get("args")
            if not isinstance(cmd, ast.Constant):
                hit("PY-SHELL")
        # loads(dumps(x)) copies an object that is already in memory.
        copying = isinstance(arg, ast.Call) and resolve(arg.func) in SERIALIZE
        if name in DESERIALIZE and not copying:
            hit("PY-DESERIALIZE")
        if name in ("yaml.unsafe_load", "yaml.unsafe_load_all"):
            hit("PY-YAML")
        if name in ("yaml.load", "yaml.load_all"):
            loader = kw.get("Loader") or (n.args[1] if len(n.args) > 1 else None)
            if loader is None or dotted(loader).split(".")[-1] not in SAFE_LOADERS:
                hit("PY-YAML")
        if name in ("hashlib.md5", "hashlib.sha1") and not is_const(kw.get("usedforsecurity"), False):
            hit("PY-WEAK-HASH")
        if is_const(kw.get("verify"), False) or name == "ssl._create_unverified_context":
            hit("PY-TLS")
        if name == "tempfile.mktemp":
            hit("PY-MKTEMP")
        if WEB_APP.search(name) and is_const(kw.get("debug"), True):
            hit("PY-DEBUG")
        if isinstance(n.func, ast.Attribute) and n.func.attr in ("execute", "executemany", "executescript") \
                and arg is not None:
            query = arg
            if isinstance(arg, ast.Call) and arg.args and resolve(arg.func).split(".")[-1] == "text":
                query = arg.args[0]  # sqlalchemy.text(...)
            if assembled(query, scope, n.lineno, SQL_TEXT):
                hit("PY-SQL")
        last = name.split(".")[-1]
        if last == "render_template_string" or name == "jinja2.Template" or last == "from_string":
            template = arg if arg is not None else kw.get("source")
            if template is not None and (assembled(template, scope, n.lineno)
                                         or from_request(template, scope, n.lineno)):
                hit("PY-TEMPLATE")
        if REDIRECT.search(name):
            target = arg if arg is not None else kw.get("location", kw.get("url"))
            if target is not None and not (isinstance(target, ast.Name) and (id(scope), target.id) in checked) \
                    and from_request(target, scope, n.lineno):
                hit("PY-REDIRECT")
    return out


def main():
    stdin, stdout = sys.stdin.buffer, sys.stdout
    while True:
        header = stdin.readline()
        if not header:
            return
        source = stdin.read(int(header))
        try:
            reply = {"hits": analyse(source)}
        except (SyntaxError, ValueError, LookupError):
            reply = {"error": "could not be parsed as Python %d.%d" % sys.version_info[:2]}
        except (RecursionError, MemoryError):
            reply = {"error": "too deeply nested to analyse"}
        stdout.write(json.dumps(reply) + "\n")
        stdout.flush()


if __name__ == "__main__":
    main()

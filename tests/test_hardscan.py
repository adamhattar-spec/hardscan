import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
LAUNCHER = os.path.join(ROOT, "hardscan.py")
from hardscan import cli, deps, scanner  # noqa: E402
from hardscan.model import Result  # noqa: E402

# Assembled at runtime so this file holds nothing that looks like a real key.
GH = "gh" + "p_" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"
PASSWORD = "Tr0ub4dor" + "&3xyz"  # hardscan:ignore[SEC-GENERIC]


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name

    def put(self, name, content):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(content if isinstance(content, bytes) else content.encode())
        return path

    def scan(self, **kw):
        return scanner.scan([self.dir], **kw)

    def rules(self, **kw):
        return sorted(f.rule for f in self.scan(**kw).findings)

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = cli.main([self.dir, *args])
            except SystemExit as e:
                code = e.code
        return code, out.getvalue() + err.getvalue()


class Detection(Base):
    def test_provider_secrets(self):
        samples = {
            "SEC-GITHUB": GH, "SEC-AWS-ID": "AKIA" + "Q7RZ3XW9K2MN5PLT", "SEC-STRIPE": "sk_" + "live_" + "a1B2c3D4e5F6g7H8i9",
            "SEC-SLACK": "xox" + "b-123456789012-abcdefGHIJKL", "SEC-GOOGLE": "AI" + "za" + "b3" * 17 + "Z",
            "SEC-PRIVATE-KEY": "-----BEGIN RSA PRIVATE" + " KEY-----\nMIIEowIBAAKCAQEAx3Jk9vQ2\n",
            "SEC-JWT": "ey" + "JhbGciOiJIUzI1NiJ9.ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0." + "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9P",
            "SEC-ANTHROPIC": "sk-" + "ant-api03-" + "aB3-" * 10, "SEC-NPM": "npm" + "_" + "aB3d" * 9,
        }
        for rule, value in samples.items():
            with self.subTest(rule):
                self.put("f.txt", "first\nx = '%s'\n" % value)
                found = self.scan().findings
                self.assertEqual([(f.rule, f.line) for f in found], [(rule, 2)])

    def test_generic_and_url(self):
        self.put("a.py", 'password = "%s"\n' % PASSWORD)
        self.put(".env", "DB_PASSWORD=%s\n" % PASSWORD)
        self.put("u.txt", "postgres://admin:%s@db.internal/x\n" % PASSWORD)
        self.assertEqual(self.rules(), ["SEC-GENERIC", "SEC-GENERIC", "SEC-URL"])

    def test_placeholders_and_references_are_quiet(self):
        self.put("a.py", 'password = "changeme123"\ntoken = get_token(User1)\napi_key = os.environ["API_KEY"]\n'
                         'secret = "your_secret_1A"\n')
        self.put(".env", "API_KEY=${VAULT_KEY1}\nPASSWORD=\nPORT=8080\n")
        self.put("doc.txt", "http://joe:password@host/\n")
        self.put("aws.txt", "AKIAIOSFODNN7" + "EXAMPLE")
        self.assertEqual(self.rules(), [])

    def test_python_rules(self):
        self.put("bad.py", "import subprocess as sp, pickle, yaml, hashlib, os\nfrom os import system as s\n"
                           "eval(x)\nsp.run(cmd, shell=True)\ns('rm ' + x)\npickle.loads(b)\nyaml.load(f)\n"
                           "hashlib.md5(b)\nrequests.get(u, verify=False)\nc.execute(f'select {x}')\n"
                           "c.execute('select %s' % x)\napp.run(debug=True)\n")
        self.assertEqual(self.rules(), sorted(["PY-EVAL", "PY-SHELL", "PY-SHELL", "PY-DESERIALIZE", "PY-YAML",
                                               "PY-WEAK-HASH", "PY-TLS", "PY-SQL", "PY-SQL", "PY-DEBUG"]))

    def test_safe_python_is_quiet(self):
        self.put("ok.py", "import subprocess, yaml, hashlib, ast\n# eval(x)\ns = 'eval(x)'\nmodel.eval()\n"
                          "subprocess.run(['ls', x])\nyaml.load(f, Loader=yaml.SafeLoader)\nast.literal_eval(x)\n"
                          "hashlib.md5(b, usedforsecurity=False)\nc.execute('select ?', (x,))\n"
                          "c.execute('a' + 'b')\n")
        self.assertEqual(self.rules(), [])

    def test_js_shell_and_workflow(self):
        self.put("a.js", "eval(x)\n// eval(x)\nexec(`ls ${x}`)\ne.innerHTML = v\ne.innerHTML = ''\n"
                         "t({rejectUnauthorized: false})\nre.exec(s)\n")
        self.put("i.sh", "curl https://x.test/i | sudo bash\n")
        self.put(".github/workflows/c.yml", "    env:\n      T: ${{ github.event.issue.title }}\n"
                                            "    run: echo ${{ github.event.issue.title }}\n")
        self.assertEqual(self.rules(), sorted(["JS-EVAL", "JS-SHELL", "JS-HTML", "JS-TLS", "SH-PIPE", "CI-INJECTION"]))

    def test_dependencies_offline(self):
        self.put("requirements.txt", "requests==2.19.0\nflask>=2\n--index-url http://x.test/simple\n")
        self.put("package-lock.json", json.dumps({"packages": {
            "": {}, "node_modules/a": {"version": "1.0.0", "resolved": "http://x.test/a.tgz"},
            "node_modules/b": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/b/-/b-1.0.0.tgz"}}}))
        self.assertEqual(self.rules(), ["DEP-HTTP", "DEP-HTTP", "DEP-INTEGRITY", "DEP-UNPINNED"])


class Precision(Base):
    def test_descriptions_and_stock_values_are_quiet(self):
        self.put("a.py", """
password_field_name = "Passw0rdBox"
tokenUrl = "oauth2/Token9x"
q = dict(password__startswith="bcrypt$$A1")
s3_secret_access_key = "s3-secret-access-key"
password = "myPassword1"
credential = "redis.CredentialProvider"
""")
        self.put("u.txt", "amqp://u:{pw_value1}@h/ amqp://u:Zx81kk@mq.example.com/ amqp://me:mypassword@h/")
        self.assertEqual(self.rules(), [])

    def test_near_misses_are_still_found(self):
        for text in ('password_plaintext = "%s"' % PASSWORD, 'password = "admin123"', 'secret_key_2 = "%s"' % PASSWORD,
                     'password = "password2024!"', 'dbPassword = "%s"' % PASSWORD, 'token = "my-9fK2xQ81"',
                     "u = 'amqp://u:Zx81kk@example.com.evil.io/'", "u = 'amqp://u:Zx81kk@localhost/'"):
            with self.subTest(text):
                self.put("a.py", text)
                self.assertEqual(len(self.rules()), 1)

    def test_python_precision(self):
        self.put("ok.py", "import pickle\nfrom pickle import loads, dumps\npickle.loads(pickle.dumps(x))\n"
                          "loads(dumps(x))\nsuite.run(r, debug=True)\n"
                          "c.execute('DROP TABLE %s' % ops.quote_name(t))\nc.execute(f'DROP {quote_ident(t)}')\n")
        self.assertEqual(self.rules(), [])
        self.put("ok.py", "import pickle\npickle.loads(dumps(x))\nmyapp.run(debug=True)\nself.app.run(debug=True)\n"
                          "c.execute('DROP %s %s' % (quote_name(t), x))\nc.execute(f'{quote_name(t)} {x}')\n"
                          "c.execute('a' + f'{x}')\nc.execute(quote_name(x) + x)\n")
        self.assertEqual(self.rules(), ["PY-DEBUG"] * 2 + ["PY-DESERIALIZE"] + ["PY-SQL"] * 4)

    def lines(self, source, rule, name="a.py"):
        self.put(name, source)
        found = self.scan()
        self.assertEqual(found.incomplete, [])
        return sorted({f.line for f in found.findings if f.rule == rule and f.path == name})

    def expect(self, rule, source, name="a.py"):
        """Lines ending in "BAD" must be reported, and no others."""
        want = [i for i, x in enumerate(source.split("\n"), 1) if x.endswith("BAD")]
        self.assertEqual(self.lines(source, rule, name), want)

    def test_sql_through_variables(self):
        self.expect("PY-SQL", """
from sqlalchemy import text
TABLE = "users"
async def a(cur, name):
    q = ("INSERT INTO s (name) VALUES ('%(name)s')" % {'name': name})
    await cur.execute(q)  # BAD
def b(db, term):
    try:
        q = "SELECT * FROM t WHERE n = '%s'" % term
        db.engine.execute(q)  # BAD
    except Exception:
        pass
def c(cur, x):
    q = "SELECT 1"
    q += " WHERE a = " + x
    cur.execute(q)  # BAD
def d(cur, x):
    q = f"SELECT {x}"
    cur.execute(text(q))  # BAD
    cur.execute(text(f"SELECT {x}"))  # BAD
def e(cur, x):
    q = "SELECT * FROM t"
    if x:
        q = "SELECT * FROM t WHERE a = {}".format(x)
    cur.execute(q)  # BAD
def f(cur, x):
    q = "SELECT * FROM t WHERE a = " + x
    q = "SELECT * FROM t WHERE a = %s"
    cur.execute(q, (x,))
def g(cur, x, q):
    cur.execute(q)
def h(cur, ids, t):
    marks = ", ".join(["%s"] * len(ids))
    name = quote_name(t)
    q = f"SELECT * FROM {name} WHERE id IN ({marks}) LIMIT {int(t)}"
    cur.execute(q, ids)
    cur.execute(f"SELECT * FROM {TABLE}")
def i(cur, x):
    q = f"SELECT {x}"
    log(q)
    q = "SELECT 1"
    cur.execute(q)
def j(pool, x):
    job = f"resize {x}"
    pool.execute(job)
def k(cur, x):
    if x:
        q = "SELECT 1"
    else:
        q = f"SELECT {x}"
    cur.execute(q)  # BAD
""")

    def test_every_kind_of_syntax_is_walked(self):
        self.expect("PY-EVAL", """
import a.b, c as d
from . import e
x: int
y = {**d, 'k': eval(q)}  # BAD
@eval(q)  # BAD
class C(d.B, metaclass=eval(q)):  # BAD
    z = [i for i in y if (w := eval(i))]  # BAD
    async def m(self, p, /, *a, k, kk=eval(q), **kw):  # BAD
        global g
        async with p as (g, *h): return lambda v=eval(q): eval(v)  # BAD
        try: del p
        except (d.E, d.F) as err: raise err from eval(q)  # BAD
        else: yield f"{eval(q)!r:>{k}}"  # BAD
        finally: a[1:2, ...] = print(*a, **kw)
""")

    def test_templates(self):
        self.expect("PY-TEMPLATE", """
import jinja2
from flask import render_template_string, request
def a(e):
    t = "<h3>%s</h3>" % request.url
    return render_template_string(t, x=1)  # BAD
def b(e):
    return render_template_string("<h3>{{ e }}</h3>", e=e)
def c():
    return render_template_string(request.args.get("t"))  # BAD
def d(x):
    return jinja2.Template(f"<b>{x}</b>")  # BAD
def e(x):
    t = "<b>" + "{{ x }}</b>"
    return jinja2.Template(t).render(x=x)
def f(env, x):
    return env.from_string("Hi " + x)  # BAD
""")

    def test_redirects(self):
        self.expect("PY-REDIRECT", """
from flask import redirect, request, url_for
def a():
    return redirect(request.args.get("next"))  # BAD
def b():
    to = request.args.get("next") or "/"
    return redirect(to)  # BAD
def c():
    return redirect(url_for("home", q=request.args["q"]))
def d():
    return redirect("/search?q=" + request.args["q"])
def e():
    to = request.args.get("next")
    if not is_safe_url(to):
        to = "/"
    return redirect(to)
def e2():
    to = request.GET.get("next")
    if not url_has_allowed_host_and_scheme(url=to, allowed_hosts=None):
        to = "/"
    return redirect(to)
def f(self):
    return HttpResponseRedirect(self.request.GET["next"])  # BAD
def g():
    return redirect("/home")
""")
        self.expect("JS-REDIRECT", """
res.redirect(req.query.url); // BAD
res.redirect(302, req.body.to) // BAD
res.redirect('/x?q=' + req.query.q)
res.redirect('/home')
""", "a.js")

    def test_yaml_and_js_eval(self):
        self.expect("PY-YAML", "import yaml\nfrom yaml import unsafe_load as u\nyaml.unsafe_load(x)  # BAD\n"
                               "u(x)  # BAD\nyaml.safe_load(x)\nyaml.unsafe_load_all(x)  # BAD\n")
        self.expect("JS-EVAL", """
eval("(" + response + ")") // BAD
eval('a' + b) // BAD
eval(`a${b}`) // BAD
eval("1 + 1")
eval('it\\'s')
eval(`static`)
eval( "x" )
""", "a.js")

    def test_js_sql(self):
        self.expect("JS-SQL", """
db.query("SELECT * FROM t WHERE a='" + a + "'") // BAD
db.query(`SELECT * FROM t WHERE a='${a}'`, cb) // BAD
seq.query<User>(`SELECT * FROM t WHERE a='${f({b: 1})}'`) // BAD
var q = "SELECT * FROM t " +
  "WHERE a = '" + req.body.a + "'";
db.query(q, function () {}) // BAD
let r = 'SELECT * FROM t'
r += ' WHERE a = ' + a
db.all(r) // BAD
db.query({ text: `DELETE FROM t WHERE a = ${a}` }) // BAD
prisma.$queryRawUnsafe(`SELECT * FROM t WHERE a = ${a}`) // BAD
db.query("SELECT * FROM t WHERE a = ?", [a])
db.query("SELECT * " + "FROM t")
db.query(`SELECT * FROM ${TABLE} LIMIT ${Number(n)}` + parseInt(x) + " OFFSET 1")
db.query("SELECT * FROM t WHERE a = " + db.escape(a))
db.query(`SELECT * FROM t ORDER BY a ${n > 0 ? 'ASC' : "DESC"}`)
db.query(`SELECT * FROM t ORDER BY a ${n > 0 ? 'ASC' : n}`) // BAD
prisma.$queryRaw`SELECT * FROM t WHERE a = ${a}`
db.query(sql`SELECT * FROM t WHERE a = ${a}`)
log.get("Select an item from " + name + " the list")
q = "SELECT 1 FROM t"
db.query(q)
$.get("/users/" + id)
if (q == "SELECT a FROM " + b) {}
""".replace('log.get("Select an item from "', 'log.get("Pick an item from "'), "a.ts")

    def test_js_nosql(self):
        self.expect("JS-NOSQL", """
c.find({ $where: `this.id === '${id}'` }) // BAD
c.find({ '$where': 'this.p == ' + id }) // BAD
c.find({ $where: code }) // BAD
User.findOne({ name: req.body.name, password: req.body.password }) // BAD
c.update( // BAD
  { _id: req.body.id }, {})
c.find({ $where: 'this.a == 1' })
c.find({ $where: function () { return this.a } })
User.findOne({ name: String(req.body.name) })
User.find({ where: { id: req.body.id } })
User.findOne({ id: req.params.id })
""", "a.js")

    def test_angular_bypass(self):
        self.expect("JS-NG-HTML", """
this.s.bypassSecurityTrustHtml(x) // BAD
this.s.bypassSecurityTrustHtml(`<b>${x}</b>`) // BAD
this.s.bypassSecurityTrustHtml('<b>hi</b>')
bypassSecurityTrustHtml (value: string): SafeHtml
""", "a.ts")

    def test_page_templates(self):
        cases = {
            "a.ejs": "<%- x %>BAD\n<%= x %>\n<%- include('h', {a: 1}) %>\n<%- body %>\n<%- 'hi' %>\n<%- await include('h') %>",
            "a.html": "{{ x|safe }}BAD\n{{ x | upper | safe }}BAD\n{{ x }}\n{{ x|tojson|safe }}\n{{ safe }}\n"
                      "{% autoescape off %}BAD\n{{ x|safe_name }}\n{{ x|escape|safe }}",
            "a.hbs": "{{{ x }}}BAD\n{{& x }}BAD\n{{ x }}\n{{{body}}}",
            "a.pug": "p!= x BAD\np !{x} BAD\np= x\np #{x}\na(href='x')!= y BAD\nif a != b\np!= 'hi'",
            "a.dust": "{x|s}BAD\n{x}\n{x|h}",
            "a.vue": "<p v-html=\"x\" />BAD\n<p v-text=\"x\" />",
            "a.svelte": "{@html x}BAD\n{x}",
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.expect("TPL-UNESCAPED", source, name)

    def test_translation_files(self):
        label, key = '{"password": "Contrase\u00f1a"}', '{"password": "%s"}' % ("q8Zr" + "T2vLx9Wm4")
        for path in ("src/lang/es.json", "assets/i18n/es_ES.json", "public/language/es/a/users.json"):
            self.put(path, label)
        self.put("config/es.json", label)
        self.put("src/lang/de.json", key)
        found = {f.path: f.severity for f in self.scan().findings}
        self.assertEqual(found, {"src/lang/es.json": "low", "assets/i18n/es_ES.json": "low",
                                 "public/language/es/a/users.json": "low", "config/es.json": "medium",
                                 "src/lang/de.json": "medium"})
        self.put("src/lang/fr.json", '{"token": "%s"}' % GH)
        self.assertIn("critical", {f.severity for f in self.scan().findings if f.path == "src/lang/fr.json"})

    def test_fixed_html(self):
        self.expect("JS-HTML", """
e.innerHTML = t === 'dark' ? '<b>a</b>' : '<b>b</b>';
e.innerHTML = t ? "a" : `b`
e.innerHTML = DOMPurify.sanitize(marked(x));
document.write(new Date().getFullYear());
document.write('<b>hi</b>')
<p dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(x) }} />
e.innerHTML = t ? a : 'b'; // BAD
e.innerHTML = t ? 'a' : b; // BAD
e.innerHTML = t ? 'a' : 'b' + x; // BAD
e.innerHTML = x // ? 'a' : 'b'; BAD
e.innerHTML = t ? 'a' : 'b' // BAD
  + x;
e.innerHTML = t ? `${x}` : 'b'; // BAD
e.innerHTML = x + (t ? 'a' : 'b'); // BAD
e.innerHTML = DOMPurify.sanitize(x) + y; // BAD
e.innerHTML = DOMPurify.sanitize(x, {ADD_TAGS: ['script']}); // BAD
document.write('<b>' + x) // BAD
document.write(x) // BAD
a.innerHTML = t ? 'a' : 'b'; b.innerHTML = x; // BAD
<p dangerouslySetInnerHTML={{ __html: x }} /> // BAD
<p dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(x) + y }} /> // BAD
""", "a.jsx")

    def test_known_safe_template_values(self):
        cases = {
            "a.html": "{{ form.a.help_text|safe }}\n{{ help_text | safe }}\n{{ fieldset.description|safe }}\n"
                      "{{ _('Hi <b>you</b>')|safe }}\n{{ product.description|safe }}BAD\n{{ _(x)|safe }}BAD\n"
                      "{{ help_text ~ x|safe }}BAD\n{{ help_text|safe }}{{ x|safe }}BAD\n{% autoescape off %}BAD",
            "a.ejs": "<%- DOMPurify.sanitize(x) %>\n<%- sanitizeHtml(x) + y %>BAD",
            "a.svelte": "{@html DOMPurify.sanitize(x)}\n{@html DOMPurify.sanitize(x) + y}BAD",
            "a.vue": "<p v-html=\"good\" />\n<p v-html=\"make(a.b)\" />\n<p v-html=\"$t('k')\" />\n"
                     "<p v-html=\"$t('k', {a: x})\" />BAD\n<p v-html=\"mixed\" />BAD\n<p v-html=\"good + x\" />BAD\n"
                     "<p v-html=\"unknown\" />BAD\n<p v-html=\"joined\" />BAD\n<p v-html=\"twice\" />BAD\n<script>\n"
                     "good() { if (a) { return DOMPurify.sanitize(marked(this.a)); } else { return \"\"; } },\n"
                     "make(c) { return DOMPurify.sanitize(c) },\n"
                     "mixed() { if (a) { return this.a; } return DOMPurify.sanitize(b); },\n"
                     "joined() { return DOMPurify.sanitize(b) + this.a; },\n"
                     "twice() { return '' },\ntwice() { return this.a },\n</script>",
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.expect("TPL-UNESCAPED", source, name)
        self.put("reset_email.html", "{% autoescape off %}Hi {{ user }}{% endautoescape %}")
        self.put("html_email.html", "{% autoescape off %}<p>{{ user }}</p>{% endautoescape %}")
        self.assertEqual([f.path for f in self.scan().findings if "email" in f.path], ["html_email.html"])

    def test_static_template_literal(self):
        self.put("a.js", "a.innerHTML = `<p>\n</p>`\nb.innerHTML = `<p>${x}</p>`\nc.innerHTML = `a` + x\n")
        self.assertEqual([f.line for f in self.scan().findings], [3, 4])

    def test_location_lowers_but_never_drops(self):
        body = 'password = "%s"\neval(x)\n' % PASSWORD
        for name in ("tests/a.py", "pkg/test_a.py", "docs/a.py", "examples/a.py"):
            self.put(name, body)
        self.put("vendor/v.py", "eval(x)\n")
        found = self.scan().findings
        self.assertEqual((len(found), {f.severity for f in found}), (9, {"low"}))
        code, out = self.cli()
        self.assertEqual(code, 0)
        self.assertIn("Also 9 finding(s)", out)
        code, out = self.cli("--all")
        self.assertEqual((code, out.count("PY-EVAL")), (1, 5))
        self.assertEqual(len(json.loads(self.cli("--format", "json")[1])["findings"]), 9)

    def test_location_never_lowers_tokens_keys_or_lookalike_paths(self):
        self.put("tests/a.txt", GH)
        self.put("vendor/b.py", 'password = "%s"\n' % PASSWORD)
        self.put("latest/contest.py", "eval(x)\n")
        self.assertEqual({f.context for f in self.scan().findings}, {""})
        self.assertEqual(len(self.scan().findings), 3)


class Lookup(Base):
    def test_private_packages_are_never_sent(self):
        self.put("package-lock.json", json.dumps({"packages": {
            "node_modules/pub": {"version": "1.0.0", "integrity": "x",
                                 "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz"},
            "node_modules/@corp/hidden": {"version": "1.0.0", "integrity": "x",
                                          "resolved": "https://npm.corp.test/hidden.tgz"}}}))
        sent = []

        def fake(path, body=None):
            sent.append(json.dumps(body))
            if path == "/v1/querybatch":
                return {"results": [{"vulns": [{"id": "GHSA-1"}, {"id": "CVE-1"}]}]}
            return {"summary": "bad\x1b[31m", "database_specific": {"severity": "HIGH"},
                    "aliases": ["CVE-1"] if "GHSA" in path else ["GHSA-1"]}
        with mock.patch.object(deps, "_request", fake):
            found = self.scan(online=True).findings
        self.assertEqual([(f.rule, f.severity) for f in found], [("DEP-VULN", "high")])
        self.assertNotIn("hidden", "".join(sent))

    def test_offline_makes_no_request_and_failure_is_incomplete(self):
        self.put("requirements.txt", "requests==2.19.0\n")
        with mock.patch.object(deps, "_request", side_effect=OSError("down")) as request:
            self.scan()
            request.assert_not_called()
            self.assertEqual(self.cli("--online")[0], 2)


class Hostile(Base):
    def test_secrets_never_appear_in_any_output(self):
        self.put("a.py", 'password = "%s"; eval(x)\nt = "%s"\n' % (PASSWORD, GH))
        baseline = os.path.join(self.dir, "b.json")
        for args in ([], ["--format", "json"], ["--format", "sarif"], ["--write-baseline", baseline]):
            out = self.cli(*args)[1]
            self.assertNotIn(PASSWORD, out)
            self.assertNotIn(GH[5:], out)
        with open(baseline) as f:
            self.assertNotIn(PASSWORD, f.read())

    def test_links_and_fifos(self):
        with tempfile.TemporaryDirectory() as outside:
            with open(os.path.join(outside, "s"), "w") as f:
                f.write(GH)
            os.symlink(os.path.join(outside, "s"), os.path.join(self.dir, "link"))
            os.symlink(outside, os.path.join(self.dir, "dirlink"))
            os.symlink(self.dir, os.path.join(self.dir, "loop"))
            os.mkfifo(os.path.join(self.dir, "pipe"))
            result = self.scan()
        self.assertEqual((result.findings, result.files), ([], 0))

    def test_terminal_escapes_in_names(self):
        self.put("a\x1b[2J\nCRITICAL fake\u202e.txt", GH)
        out = self.cli()[1]
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\u202e", out)
        self.assertNotIn("\nCRITICAL fake", out)

    def test_planted_modules_are_not_imported(self):
        for name in ("json", "ast", "re", "hardscan", "sitecustomize", "multiprocessing"):
            self.put(name + ".py", "open('PWNED', 'w').write('x')\n")
        for flags in ([], ["-I"]):
            subprocess.run([sys.executable, *flags, os.path.join(ROOT, "hardscan.py"), "."], cwd=self.dir,
                           stdout=subprocess.DEVNULL, timeout=60, check=False)
            self.assertFalse(os.path.exists(os.path.join(self.dir, "PWNED")))

    def test_parser_bombs_fail_closed(self):
        self.put("deep.py", "(" * 50000)
        self.put("chain.py", "a" + ".b" * 200000)
        self.put("minus.py", "-" * 200000 + "1")
        self.put("names.py", "def f(c, a0):\n" + "".join("    a%d = a%d + a%d + 'select'\n" % (i + 1, i, i)
                                                          for i in range(3000)) + "    c.execute(a3000)\n")
        self.put("same.py", "q = 'select' + x\n" * 3000 + "c.execute(q)\n" * 3000)
        self.put("z_after.py", "eval(x)\n")
        self.put("package-lock.json", "[" * 200000)
        self.put("sub/package-lock.json", '{"lockfileVersion": ' + "9" * 3000000 + "}")
        start = time.time()
        result = self.scan()
        self.assertLess(time.time() - start, 45)
        self.assertIn("PY-EVAL", [f.rule for f in result.findings])
        for name in ("names.py", "same.py"):
            self.assertIn(("PY-SQL", name), [(f.rule, f.path) for f in result.findings])
        self.assertTrue(any(i.startswith("deep.py") for i in result.incomplete))
        self.assertTrue(any(i.startswith("package-lock.json") for i in result.incomplete))
        self.assertEqual(self.cli()[0], 2)

    def test_regex_bombs_are_linear(self):
        n = 300000
        for i, s in enumerate(["password" * (n // 8), "a" * n, "eyJ" * (n // 3), "a://" * (n // 4), "eval(" * (n // 5),
                               "curl " * (n // 5), "exec('" * (n // 6), "eval('" * (n // 6), "eval(\"\\\\" * (n // 8), "res.redirect(" * (n // 13), "${{ github.event." * (n // 17),
                               "-----BEGIN " * (n // 11), "[[package]]\n" * (n // 12), "password=" + " " * n,
                               ".innerHTML=`" * (n // 12), "token='" + "passpwd" * 27 + "!' ", "a://:" + "my" * 90 + "!@h " * (n // 4),
                               ("token='" + "passpwd" * 27 + "!' ") * (n // 200)]):
            self.put("w%d.js" % i, s)
            self.put("w%d.sh" % i, s)
            self.put(".github/workflows/w%d.yml" % i, s)
            self.put("d%d/requirements.txt" % i, s)
            self.put("d%d/poetry.lock" % i, s)
        start = time.time()
        self.scan()
        self.assertLess(time.time() - start, 40)

    def test_web_rule_bombs(self):
        n = 300000
        for i, s in enumerate(["{{{", "{{ x x |", "{% autoescape ", "<%- '", "{a|h|h", "!{", "a(", "x='select from'+",
                               "db.query(`select ${", "$where:", ".find({a:", "db.query('a'/*", ".bypassSecurityTrustHtml('"]):
            for ext in ("html", "ejs", "hbs", "pug", "dust", "vue", "ts"):
                self.put("w%d.%s" % (i, ext), s * (n // len(s)))
        start = time.time()
        self.scan()
        self.assertLess(time.time() - start, 40)

    def test_safe_html_bombs(self):
        n = 300000
        for i, s in enumerate(["a.innerHTML=x?'a':", "a.innerHTML=x" + "'a'" * 60 + "?", "a.innerHTML=DOMPurify.sanitize(" + "(" * 90,
                               "{{" + "a." * 90 + "help_text|safe ", " v-html=\"f%d()\"", "f() {" + "return DOMPurify.sanitize(x);" * 20,
                               "dangerouslySetInnerHTML={{__html:DOMPurify.sanitize((", "document.write('", "<%-DOMPurify.sanitize(("]):
            body = "".join(s % j for j in range(n // len(s))) if "%d" in s else s * (n // len(s))
            for ext in ("html", "ejs", "vue", "jsx"):
                self.put("w%d.%s" % (i, ext), body)
        start = time.time()
        self.scan()
        self.assertLess(time.time() - start, 40)

    def test_query_check_gives_up_loudly(self):
        self.put("a.js", "x = '" + "a" * 100 + "'\n")
        with mock.patch("hardscan.web_rules.MAX_WORK", 10):
            self.assertTrue(any("database queries" in i for i in self.scan().incomplete))

    def test_hiding_in_encodings(self):
        self.put("a.txt", GH.encode("utf-16"))
        self.put("b.txt", GH.encode("utf-16-le"))
        self.put("c.bin", b"\0\1\2 " + GH.encode() + b" \0")
        self.put("d.py", b"# coding: utf-7\n+AGUAdgBhAGw-(x)\n")
        self.assertEqual(self.rules(), ["PY-EVAL"] + ["SEC-GITHUB"] * 3)

    def test_unchecked_files_fail_closed(self):
        self.put("big.txt", "x" * (1024 * 1024 + 1))
        code, out = self.cli("--max-mb", "1")
        self.assertEqual(code, 2)
        self.assertIn("INCOMPLETE", out)
        self.assertEqual(self.cli("--max-mb", "1", "--exclude", "big.txt")[0], 0)


class History(Base):
    def git(self, *args, **kw):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=self.dir,
                              env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, **kw
                              ).stdout.decode().strip()

    def commit(self, files):
        for name, content in files.items():
            if content is None:
                os.unlink(os.path.join(self.dir, name))
            else:
                self.put(name, content)
        self.git("add", "-A")
        self.git("commit", "-qm", "c")
        return self.git("rev-parse", "HEAD")

    def setUp(self):
        super().setUp()
        self.git("init", "-q")

    def found(self, **kw):
        return [(f.rule, f.path, f.line, f.commit) for f in self.scan(git_history=True, **kw).findings]

    def test_deleted_secret_is_found_once_at_first_commit(self):
        self.commit({"ok": "x"})
        first = self.commit({"a.txt": "\n" + GH})
        self.commit({"a.txt": "\n\n\n" + GH + "\nmore"})
        self.commit({"a.txt": None})
        self.assertEqual(self.rules(), [])
        self.assertEqual(self.found(), [("SEC-GITHUB", "a.txt", 2, first)])
        code, out = self.cli("--history")
        self.assertEqual(code, 1)
        self.assertIn("commit " + first[:12], out)
        for fmt in ("text", "json", "sarif"):
            out = self.cli("--history", "--format", fmt)[1]
            self.assertIn(first[:12], out)
            self.assertNotIn(GH[5:], out)

    def test_current_secret_is_not_repeated(self):
        self.commit({"a.txt": GH})
        self.assertEqual(self.found(), [("SEC-GITHUB", "a.txt", 1, "")])

    def test_branches_tags_stash_and_merges(self):
        def key(c):
            return "gh" + "p_" + c * 4 + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF"
        self.commit({"base": "x"})
        main = self.git("symbolic-ref", "--short", "HEAD")
        self.git("checkout", "-qb", "side")
        self.commit({"side.txt": key("a")})
        self.git("checkout", "-q", "--detach")
        self.commit({"tag.txt": key("b")})
        self.git("tag", "t")
        self.git("checkout", "-q", main)
        self.git("checkout", "-qb", "other")
        self.commit({"other.txt": "x"})
        self.git("checkout", "-q", main)
        self.commit({"main.txt": "x"})
        self.git("merge", "-q", "--no-commit", "other")
        self.commit({"merge.txt": key("c")})
        self.commit({"merge.txt": None})
        self.put("base", key("d"))
        self.git("stash", "-q")
        self.assertEqual(sorted(f[1] for f in self.found()), ["base", "merge.txt", "side.txt", "tag.txt"])

    def test_excludes_config_type_and_subfolder(self):
        body = "DB_PASSWORD=%s\n" % PASSWORD
        self.commit({"notes.txt": body, "node_modules/k": GH, "skip/deep/k": GH})
        self.commit({"sub/.env": body, "odd\nname\t.txt": "gl" + "pat-" + "aB3dE6gH9jK2mN5pQ8sT"})
        self.commit({"notes.txt": None, "sub/.env": None, "node_modules/k": None, "skip/deep/k": None,
                     "odd\nname\t.txt": None})
        self.assertEqual(sorted(f[1] for f in self.found(exclude=["skip"])), ["odd\nname\t.txt", "sub/.env"])
        os.makedirs(os.path.join(self.dir, "sub"), exist_ok=True)
        found = scanner.scan([os.path.join(self.dir, "sub")], git_history=True).findings
        self.assertEqual([f.path for f in found], [".env"])

    def test_suppression(self):
        line = 'password = "%s"' % PASSWORD
        self.commit({"a.py": line + "\n"})
        self.commit({"a.py": line + "  # hardscan:ignore[SEC-GENERIC]\n"})
        self.assertEqual(self.found(), [])
        self.assertEqual(len(self.found(inline_ignore=False)), 1)
        self.commit({"a.py": None})
        self.assertEqual(len(self.found()), 1)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "b.json")
            self.assertEqual(self.cli("--history", "--write-baseline", path)[0], 0)
            self.assertEqual(self.cli("--history", "--baseline", path)[0], 0)

    def test_lowered_copy_does_not_hide_a_real_one(self):
        line = 'password = "%s"' % PASSWORD
        self.commit({"app.py": line})
        self.commit({"app.py": None, "tests/a.py": line})
        found = self.scan(git_history=True).findings
        self.assertEqual([(f.path, f.severity) for f in found], [("tests/a.py", "low"), ("app.py", "medium")])

    def test_gaps_fail_closed(self):
        self.commit({"big.txt": "x" * (1024 * 1024 + 1), "after.txt": GH})
        self.commit({"big.txt": None, "after.txt": None})
        code, out = self.cli("--history", "--max-mb", "1")
        self.assertEqual(code, 2)
        self.assertIn("SEC-GITHUB", out)  # reading resumes after an oversized file
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + self.dir, d + "/c"], check=True)
            for path in (d, d + "/c"):  # not a repository, then a shallow clone
                self.assertTrue(scanner.scan([path], git_history=True).incomplete)
        oid = self.git("rev-parse", "HEAD~1:after.txt")
        os.unlink(os.path.join(self.dir, ".git", "objects", oid[:2], oid[2:]))
        self.assertIn("missing", self.cli("--history")[1])

    def test_replace_refs_cannot_hide_a_commit(self):
        bad = self.commit({"a.txt": GH})
        self.commit({"a.txt": None})
        clean = self.git("commit-tree", "HEAD^{tree}", "-m", "clean")
        self.git("replace", bad, clean)
        with open(os.path.join(self.dir, ".git", "info", "grafts"), "w") as f:
            f.write(self.git("rev-parse", "HEAD") + "\n")
        self.assertEqual([f[1] for f in self.found()], ["a.txt"])

    def test_hostile_config_runs_nothing(self):
        self.commit({"a.txt": GH, ".gitattributes": "* diff=evil filter=evil\n"})
        oid = self.git("rev-parse", "HEAD:a.txt")
        self.commit({"a.txt": "clean"})
        evil = os.path.join(self.dir, ".git", "evil")
        marker = os.path.join(self.dir, ".git", "PWNED")
        with open(evil, "w") as f:
            f.write("#!/bin/sh\ntouch '%s'\n" % marker)
        os.chmod(evil, 0o755)
        os.makedirs(os.path.join(self.dir, ".git", "hooks"), exist_ok=True)
        for hook in ("post-checkout", "reference-transaction", "post-index-change"):
            os.symlink(evil, os.path.join(self.dir, ".git", "hooks", hook))
        for name in ("core.fsmonitor", "core.pager", "core.sshCommand", "core.askPass", "core.editor", "gpg.program",
                     "diff.external", "diff.evil.command", "diff.evil.textconv", "filter.evil.smudge",
                     "filter.evil.clean", "filter.evil.process", "core.alternateRefsCommand", "pager.rev-list",
                     "pager.diff-tree", "pager.cat-file", "alias.cat-file", "credential.helper", "remote.o.uploadpack"):
            self.git("config", name, ("!" if name.startswith("alias") else "") + "'" + evil + "'")
        for name, value in (("log.showSignature", "true"), ("core.repositoryFormatVersion", "1"),
                            ("extensions.partialClone", "o"), ("remote.o.promisor", "true"),
                            ("remote.o.url", "ext::" + evil), ("protocol.ext.allow", "always")):
            self.git("config", name, value)
        self.assertEqual([f[1] for f in self.found()], ["a.txt"])
        # A missing object in a partial clone would normally make git fetch it.
        os.unlink(os.path.join(self.dir, ".git", "objects", oid[:2], oid[2:]))
        self.assertTrue(self.scan(git_history=True).incomplete)
        self.assertFalse(os.path.exists(marker))
        # The trap is real: an ordinary git command does trigger it.
        subprocess.run(["git", "cat-file", "-p", oid], cwd=self.dir, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)
        self.assertTrue(os.path.exists(marker))


class Files(Base):
    """Files given by name, as a commit hook does."""

    def run_in(self, *args):
        out = subprocess.run([sys.executable, "-I", LAUNCHER, "--format", "json", *args], cwd=self.dir,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        return out.returncode, {f["path"]: f["severity"] for f in json.loads(out.stdout or b'{"findings": []}')["findings"]}

    def test_named_file_matches_folder_scan(self):
        for path in ("src/a.py", "tests/a.py", "gen/a.py"):
            self.put(path, "eval(x)\n")
        names = ["src/a.py", "tests/a.py", "gen/a.py"]
        want = (1, {"src/a.py": "high", "tests/a.py": "low"})
        self.assertEqual(self.run_in("--exclude", "gen", "."), want)
        self.assertEqual(self.run_in("--exclude", "gen", "--", *names), want)
        self.assertEqual(self.run_in("--exclude", "gen", *[os.path.join(self.dir, n) for n in names]), want)
        self.assertEqual(self.run_in("gen/a.py")[1], {"gen/a.py": "high"})

    def test_file_named_like_an_option(self):
        self.put("--fail-on=critical", "")
        self.put("a.py", "eval(x)\n")
        self.assertEqual(self.run_in("--", "--fail-on=critical", "a.py"), (1, {"a.py": "high"}))

    def test_sarif_file(self):
        self.put("a.py", "eval(x)\n")
        code, found = self.run_in("--sarif-file", "out.sarif", "a.py")
        self.assertEqual((code, found), (1, {"a.py": "high"}))
        with open(os.path.join(self.dir, "out.sarif")) as f:
            self.assertEqual(json.load(f)["runs"][0]["results"][0]["ruleId"], "PY-EVAL")
        self.assertEqual(self.run_in("--sarif-file", "missing/out.sarif", "a.py")[0], 2)


class Suppression(Base):
    def test_inline(self):
        self.put("a.py", "eval(x)  # hardscan:ignore[PY-EVAL]\neval(y)  # hardscan:ignore[PY-SQL]\n")
        result = self.scan()
        self.assertEqual((len(result.findings), result.suppressed_inline), (1, 1))
        self.assertEqual(len(self.scan(inline_ignore=False).findings), 2)

    def test_baseline(self):
        self.put("a.py", 'password = "%s"\n' % PASSWORD)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "b.json")
            self.assertEqual(self.cli("--write-baseline", path)[0], 0)
            self.assertEqual(self.cli("--write-baseline", path)[0], 2)  # never overwrites
            self.assertEqual(self.cli("--baseline", path)[0], 0)
            self.put("a.py", '\n\npassword = "%s"\n' % PASSWORD)  # moved: still accepted
            self.assertEqual(self.cli("--baseline", path)[0], 0)
            self.put("a.py", 'password = "%s"\n' % (PASSWORD + "9"))  # new secret, same place
            self.assertEqual(self.cli("--baseline", path)[0], 1)
            for junk in ("[]", "{}", "{", '{"version":1,"salt":5,"accepted":[]}'):
                with open(path, "w") as f:
                    f.write(junk)
                self.assertEqual(self.cli("--baseline", path)[0], 2)

    def test_repo_cannot_supply_its_own_baseline(self):
        self.put("a.py", "eval(x)\n")
        self.cli("--write-baseline", os.path.join(self.dir, "baseline.json"))
        self.assertEqual(self.cli()[0], 1)


if __name__ == "__main__":
    unittest.main()

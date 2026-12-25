"""Page templates, Angular's sanitiser bypass and JavaScript database queries.

Pattern based: these languages are not parsed. Work is bounded per file.
"""
import os
import re

# One complete string literal with nothing joined on or interpolated.
LITERAL = r"(?:\"(?:[^\"\\\n]|\\.){0,2000}\"|'(?:[^'\\\n]|\\.){0,2000}'|`[^`$]{0,2000}`)"

_JINJA = re.compile(r"\{\{(?![^{}\n]{0,300}(?:\btojson|\bescape|\be|\bforceescape|\bjson_script)[ \t]{0,5}\|)"
                    r"[^{}\n]{0,300}\|[ \t]{0,5}(?:safe|raw)\b|\{%-?[ \t]{0,5}autoescape[ \t]{1,5}(?:off|false)\b")
_BRACES = re.compile(r"\{\{(?:\{|&)(?![ \t]{0,5}(?:body|yield|block|contentFor|>)\b)[^{}\n]{1,300}\}\}")
_FRAMEWORK = re.compile(r"\sv-html[ \t]{0,5}=|\{@html\s")
TEMPLATES = {
    ".ejs": [re.compile(r"<%-(?![ \t\r\n]{0,20}(?:(?:await[ \t]{1,5})?(?:include|partial|layout|contentFor)\b|body\b|%>|"
                        + LITERAL + r"[ \t]{0,5}%>))")],
    ".hbs": [_BRACES], ".handlebars": [_BRACES], ".mustache": [_BRACES],
    ".pug": [re.compile(r"!\{|(?m:^[ \t]{0,200}[\w.#\-]{0,100}(?:\([^)\n]{0,300}\))?!=(?![ \t]{0,5}" + LITERAL + r"[ \t]{0,5}$))")],
    ".dust": [re.compile(r"\{[\w.]{1,100}(?:\|\w{1,20}){0,5}\|s(?:\|\w{1,20}){0,5}\}")],
    ".vue": [_FRAMEWORK], ".svelte": [_FRAMEWORK],
}
TEMPLATES[".jade"] = TEMPLATES[".pug"]
for _ext in (".html", ".htm", ".j2", ".jinja", ".jinja2", ".njk", ".twig", ".tpl"):
    TEMPLATES[_ext] = [_JINJA]

JS = [
    ("JS-NG-HTML", re.compile(r"\.bypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\((?!\s{0,20}"
                              + LITERAL + r"\s{0,20}\))")),
    # A request field used as a query value may arrive as an object such as {"$ne": null}.
    ("JS-NOSQL", re.compile(
        r"\.(?:find|findOne|findOneAnd\w{1,20}|update|updateOne|updateMany|deleteOne|deleteMany|remove|count|countDocuments)"
        r"\(\s{0,50}(?://[^\n]{0,200}\n\s{0,50})?\{(?!\s{0,50}where\b)[^{}]{0,500}?:\s{0,10}req(?:uest)?\.(?:body|query)\.\w{1,60}\s{0,10}[,}]")),
]

_NAME = r"[A-Za-z_$][\w$]{0,60}"
_SINK = (r"(?:query|raw|execute|exec|all|get|run|each|prepare|unsafe|literal|"
         r"\$queryRawUnsafe|\$executeRawUnsafe)")
_EVENT = re.compile(
    r"\.(?P<sink>" + _SINK + r")(?:<[^>()\n]{0,80}>)?\(\s{0,50}(?:(?P<arg>" + _NAME + r")(?=\s{0,20}[,)])|(?=[\"'`]))"
    r"|(?<![\w$])(?P<key>sql|text|\$where)[\"']?\s{0,5}:\s{0,50}"
    r"|(?<![\w$.])(?P<name>" + _NAME + r")(?::[ \t]{0,5}string)?\s{0,20}(?P<op>\+?=)(?![=>])\s{0,50}")
_SQL = re.compile(r"(?is)^\s*(?:select|insert|update|delete|replace|create|alter|drop|truncate|with|call|exec)\b"
                  r".*?\b(?:from|into|set|table|database|where|index|view|values|procedure)\b")
# Constants, numbers and driver escaping functions cannot carry an injection.
_HARMLESS = re.compile(r"\s*(?:[A-Z][A-Z0-9_]*|[0-9]+|(?:[\w$]+\.)*(?:escape|escapeId|escapeIdentifier|escapeLiteral)"
                       r"\([^()]*\)|(?:parseInt|Number|parseFloat)\([^()]*\)|[\w$.]+\.length"
                       r"|[^?:'\"`{}\n]{1,100}\?\s*(?:'[^'\n]{0,60}'|\"[^\"\n]{0,60}\")\s*:\s*(?:'[^'\n]{0,60}'|\"[^\"\n]{0,60}\"))\s*(?=$|[+,;)}\n])")
_SPACE = re.compile(r"(?:\s|//[^\n]*\n|/\*[^*]{0,500}\*/){0,50}")
_FUNCTION = re.compile(r"(?:async\s|function\b|\([^()]{0,100}\)\s{0,5}=>|" + _NAME + r"\s{0,5}=>)")
REACH = 5000  # characters between building a query and running it
MAX_LITERAL = 4000
MAX_WORK = 5_000_000


class TooComplex(Exception):
    pass


class _Reader:
    def __init__(self, text):
        self.text = text
        self.work = 0

    def spend(self, amount):
        self.work += amount
        if self.work > MAX_WORK:
            raise TooComplex

    def literal(self, pos):
        """Read the string literal at pos: (end, fixed text, has an unsafe ${...})."""
        text, quote = self.text, self.text[pos]
        i, start, limit = pos + 1, pos + 1, min(len(self.text), pos + MAX_LITERAL)
        fixed, unsafe = [], False
        while i < limit:
            c = text[i]
            if c == "\\":
                i += 2
            elif c == quote:
                self.spend(i - pos)
                return i + 1, "".join(fixed) + text[start:i], unsafe
            elif c == "\n" and quote != "`":
                break
            elif quote == "`" and text.startswith("${", i):
                fixed.append(text[start:i])
                depth, j = 1, i + 2
                while j < limit and depth:
                    depth += (text[j] == "{") - (text[j] == "}")
                    j += 1
                inside = _HARMLESS.match(text, i + 2, j)
                unsafe = unsafe or not (inside and inside.end() >= j - 1)
                fixed.append(" ")
                i = start = j
            else:
                i += 1
        self.spend(i - pos)
        return min(i, limit), "".join(fixed) + text[start:min(i, limit)], unsafe

    def expression(self, pos):
        """Read literals joined by +, starting at a literal: (end, fixed text, dynamic)."""
        fixed, dynamic = [], False
        while True:
            pos, part, unsafe = self.literal(pos)
            fixed.append(part)
            dynamic = dynamic or unsafe
            while True:
                after = _SPACE.match(self.text, pos).end()
                self.spend(after - pos + 1)
                if self.text[after:after + 1] != "+":
                    return pos, "".join(fixed), dynamic
                pos = _SPACE.match(self.text, after + 1).end()
                if self.text[pos:pos + 1] in ("'", '"', "`"):
                    break
                safe = _HARMLESS.match(self.text, pos, pos + 300)
                if not safe:
                    return pos, "".join(fixed), True
                pos = safe.end()


def queries(text):
    """Yield (rule, offset) where a query assembled from variables is run.

    Follows a variable in file order from where the query text is built to
    where it is run, ignoring scopes, within REACH characters.
    """
    reader, built, pos = _Reader(text), {}, 0
    while True:
        m = _EVENT.search(text, pos)
        if not m:
            return
        pos = max(m.end(), pos + 1)
        quoted = text[m.end():m.end() + 1] in ("'", '"', "`")
        name = m.group("name")
        if m.group("arg"):
            at, dynamic = built.get(m.group("arg"), (0, False))
            if dynamic and m.start() - at < REACH:
                yield "JS-SQL", m.start()
        elif m.group("key") == "$where":
            if quoted:
                pos, _, dynamic = reader.expression(m.end())
            else:
                dynamic = not _FUNCTION.match(text, m.end())
            if dynamic:
                yield "JS-NOSQL", m.start()
        elif name and m.group("op") == "+=":
            if name in built:
                dynamic = not quoted
                if quoted:
                    pos, _, dynamic = reader.expression(m.end())
                built[name] = (m.start(), built[name][1] or dynamic)
        elif quoted:
            pos, fixed, dynamic = reader.expression(m.end())
            is_sql = bool(_SQL.match(fixed[:MAX_LITERAL]))
            if not name:
                if is_sql and dynamic:
                    yield "JS-SQL", m.start()
            elif is_sql:
                built[name] = (m.start(), dynamic)
            else:
                built.pop(name, None)
        elif name:
            built.pop(name, None)

"""Recognises raw HTML output that cannot carry untrusted input.

Each check must understand the whole expression; anything unusual stays reported.
"""
import re

from .web_rules import LITERAL

SHORT = r"(?:'[^'\\\n]{0,300}'|\"[^\"\\\n]{0,300}\")"
# Nothing may be joined on after the value, on this line or the next.
_END = re.compile(r"[ \t]{0,20}(?:;|\}|\Z|\r?\n(?!\s{0,200}[+.,\[(?:&|`*/%-]))")
# "/" is left out so that a comment cannot pose as part of the condition.
_CHOICE = re.compile(r"(?:[^\n;?'\"`/,]|" + SHORT + r"){1,200}\?\s{0,50}" + LITERAL + r"\s{0,50}:\s{0,50}" + LITERAL)
_FIXED_WRITE = re.compile(r"\s{0,20}(?:" + LITERAL + r"|new Date\(\)\.getFullYear\(\))\s{0,20}\)")
_REACT = re.compile(r"\s{0,20}=\s{0,20}\{\s{0,20}\{\s{0,20}__html\s{0,20}:\s{0,20}")
_SANITISER = re.compile(r"(?:(?i:dompurify)\.sanitize|sanitizeH(?:tml|TML))\(")
_STOP = re.compile(r"[(){}\"'`]")

_JINJA_SAFE = re.compile(
    r"\{\{-?\s*(?:(?:\w{1,60}\.){0,5}help_text|fieldset\.description|csrf_token|form\.as_\w{1,20}|form\.hidden_tag\(\)"
    r"|super\(\)|" + SHORT + r"|(?:_|gettext|trans)\(\s{0,5}" + SHORT + r"\s{0,5}\))\s*\|\s*safe\s*-?\}\}")
_TAG = re.compile(r"</?[A-Za-z]")
_EMAIL = re.compile(r"(?i)e?mail[^/]*$")
_VUE = re.compile(r"\sv-html\s{0,5}=\s{0,5}(?:\"([^\"]{1,400})\"|'([^']{1,400})')")
_VUE_FIXED = re.compile(r"\s*\$?t\(\s*" + SHORT + r"\s*\)\s*")
_VUE_NAME = re.compile(r"\s*(?:this\.)?([A-Za-z_$][\w$]{0,60})(?:\([^()]{0,200}\))?\s*")
_STRINGS = re.compile(SHORT)
_RETURN = re.compile(r"\breturn\b\s*")
MAX_NAMES = 40
MAX_BODY = 3000


def _sanitised(text, pos, limit=400):
    """Return the end of a sanitiser call at pos, or None. Options and strings are not accepted."""
    m = _SANITISER.match(text, pos)
    if not m:
        return None
    depth, at = 1, m.end()
    while depth:
        stop = _STOP.search(text, at, pos + limit)
        if not stop or stop.group() not in "()":
            return None
        depth += 1 if stop.group() == "(" else -1
        at = stop.end()
    return at


def _wholly_sanitised(expression):
    expression = expression.strip()
    return _sanitised(expression, 0) == len(expression)


class SafeHtml:
    """Answers for one file, remembering which component functions were checked."""

    def __init__(self, path, text):
        self.path, self.text, self.names = path, text, {}

    def check(self, rule, ext, m):
        if rule == "JS-HTML":
            return self._script(m)
        if rule != "TPL-UNESCAPED":
            return False
        text, start = self.text, m.start()
        opening = m.group().lstrip()
        if opening.startswith("{{"):
            return bool(_JINJA_SAFE.match(text, start))
        if opening.startswith("{%"):
            # Escaping is meant to be off in a plain-text e-mail.
            return bool(_EMAIL.search(self.path)) and not _TAG.search(text)
        for mark, close in (("<%-", "%>"), ("{@html", "}")):
            if opening.startswith(mark):
                begin = start + len(m.group()) - len(opening) + len(mark)
                end = text.find(close, begin, begin + 400)
                return end > 0 and _wholly_sanitised(text[begin:end])
        return opening.startswith("v-html") and self._vue(start)

    def _script(self, m):
        text, found = self.text, m.group()
        if found.startswith("document"):
            return bool(_FIXED_WRITE.match(text, m.end()))
        if found.startswith("dangerously"):
            value = _REACT.match(text, m.end())
            end = value and _sanitised(text, value.end())
            return bool(end) and bool(re.compile(r"\s{0,20},?\s{0,20}\}").match(text, end))
        choice = _CHOICE.match(text, m.end())
        end = choice.end() if choice else _sanitised(text, m.end())
        return bool(end) and bool(_END.match(text, end))

    def _vue(self, start):
        m = _VUE.match(self.text, start)
        if not m:
            return False
        value = m.group(1) or m.group(2)
        if _wholly_sanitised(value) or _VUE_FIXED.fullmatch(value):
            return True
        name = _VUE_NAME.fullmatch(value)
        if not name:
            return False
        name = name.group(1)
        if name not in self.names:
            self.names[name] = len(self.names) < MAX_NAMES and self._always_sanitises(name)
        return self.names[name]

    def _always_sanitises(self, name):
        """True if the component defines name once, as a method whose every return is sanitised or fixed."""
        text, word = self.text, r"(?<![\w$.])" + re.escape(name)
        found = list(re.finditer(word + r"\([^(){}]{0,200}\)\s{0,20}\{", text))
        if len(found) != 1 or re.search(word + r"\s{0,20}[:=]", text):
            return False
        body = _STRINGS.sub('""', text[found[0].end():found[0].end() + MAX_BODY])
        depth, end = 1, None
        for brace in re.finditer(r"[{}]", body):
            depth += 1 if brace.group() == "{" else -1
            if not depth:
                end = brace.start()
                break
        if end is None:
            return False
        body = body[:end]
        returns = list(_RETURN.finditer(body))
        # Template strings, comments and regular expressions could hide braces.
        if not returns or "`" in body or "/" in body:
            return False
        for r in returns:
            after = _sanitised(body, r.end()) or (r.end() + 2 if body.startswith('""', r.end()) else None)
            if after is None or not (_END.match(body, after) or not body[after:].strip()):
                return False
        # A returned "" stood for some fixed text, which is safe whatever it said.
        return True

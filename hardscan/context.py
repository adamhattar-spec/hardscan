"""Rates findings by where they are. This lowers severity; it never drops a finding."""
import re

SUPPORT = re.compile(
    r"(?i)(?:^|/)(?:tests?|__tests__|testing|specs?|e2e|fixtures|test[_\-]?data|docs?|docs_src|examples?|samples?)/"
    r"|(?:^|/)(?:test_[^/]*|conftest)\.py$|_test\.(?:py|go)$|[.\-](?:test|spec|tests)\.[cm]?[jt]sx?$"
    r"|\.(?:md|mdx|rst|adoc)$")
VENDORED = re.compile(r"(?i)(?:^|/)(?:vendor|vendored|_vendor|third_party|bower_components)/|[.\-]min\.js$")
TRANSLATION = re.compile(r"(?i)(?:^|/)(?:i18n|l10n|locales?|langs?|languages?|translations?)/(?:[^/]+/){0,8}[^/]+"
                         r"\.(?:json|json5|ya?ml|properties|po|js|ts)$")
# Labels such as "Passwort" do not look like this; a real key pasted into a translation file does.
RANDOM = re.compile(r"(?=[!-~]*[0-9])(?=[!-~]*[A-Za-z])[!-~]{12,}")
# Provider tokens and private keys are missing on purpose: real ones are
# often leaked through tests and documentation.
GUESSED = {"SEC-GENERIC", "SEC-URL", "SEC-JWT"}


def apply(finding):
    code = finding.rule.startswith(("PY-", "JS-", "SH-", "TPL-"))
    if (code or finding.rule in GUESSED) and SUPPORT.search(finding.path):
        finding.context = "test, documentation or example"
    elif code and VENDORED.search(finding.path):
        finding.context = "third-party"
    elif finding.rule == "SEC-GENERIC" and TRANSLATION.search(finding.path) and not RANDOM.fullmatch(finding.identity):
        finding.context = "translation"
    else:
        return
    finding.severity = "low"

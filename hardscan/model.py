from dataclasses import dataclass, field
from typing import List

SEVERITIES = ["low", "medium", "high", "critical"]


@dataclass
class Finding:
    rule: str
    severity: str
    path: str
    line: int
    title: str
    fix: str
    evidence: str = ""  # already redacted; safe to print
    # Raw matched text, used only for baseline hashing. Never print this.
    identity: str = field(default="", repr=False)
    context: str = ""  # why the location lowered the severity, if it did
    commit: str = ""  # set only for findings from git history


@dataclass
class Result:
    findings: List[Finding] = field(default_factory=list)
    incomplete: List[str] = field(default_factory=list)  # things we failed to check
    notes: List[str] = field(default_factory=list)
    files: int = 0
    versions: int = 0  # old file versions read from git history
    suppressed_inline: int = 0
    suppressed_baseline: int = 0


def printable(text: str) -> str:
    """Escape control, bidi and undecodable characters so scanned names cannot
    drive the terminal or forge output lines."""
    return "".join(
        c if c.isprintable() else c.encode("unicode_escape", "surrogatepass").decode("ascii")
        for c in text
    )

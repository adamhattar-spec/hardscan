"""Reading untrusted files without following links, blocking or over-reading."""
import bisect
import fnmatch
import os
import re
import stat

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
             ".tox", ".mypy_cache", ".pytest_cache"}


IGNORE = re.compile(r"hardscan:ignore\[([A-Z\-]{2,40})\]")


class Unreadable(Exception):
    pass


def excluded(rel, patterns):
    return any(fnmatch.fnmatchcase(rel, p) or fnmatch.fnmatchcase(rel, p.rstrip("/") + "/*")
               for p in patterns)


def skipped(rel, patterns):
    """The walk() rules applied to a whole path, parent folders included."""
    parts = rel.split("/")
    return any(p in SKIP_DIRS for p in parts[:-1]) or any(
        excluded("/".join(parts[:i]), patterns) for i in range(1, len(parts) + 1))


class Lines:
    """Line lookup for one file's text."""

    def __init__(self, text):
        self.text = text
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def number(self, offset):
        return bisect.bisect_right(self.starts, offset)

    def content(self, line):
        if not 1 <= line <= len(self.starts):
            return ""
        end = self.starts[line] if line < len(self.starts) else len(self.text)
        return self.text[self.starts[line - 1]:end]

    def ignores(self, finding):
        return finding.rule in IGNORE.findall(self.content(finding.line))


def named(path):
    """Path of a file given by name: relative to the current folder when inside it, so that
    ratings, exclusions and baselines match a scan of the whole folder."""
    try:
        rel = os.path.relpath(os.path.join(os.path.realpath(os.path.dirname(path) or "."), os.path.basename(path)),
                              os.path.realpath(".")).replace(os.sep, "/")
    except ValueError:  # another drive on Windows
        rel = ".."
    return os.path.basename(path) if rel.split("/")[0] == ".." else rel


def walk(root, patterns, result):
    """Yield (absolute, relative) for regular files. Iterative, so nesting is safe."""
    if not os.path.isdir(root):
        rel = named(root)
        parts = rel.split("/")
        if not any(excluded("/".join(parts[:i]), patterns) for i in range(1, len(parts) + 1)):
            yield root, rel
        return
    links = 0
    skipped = set()
    stack = [""]
    while stack:
        rel_dir = stack.pop()
        try:
            with os.scandir(os.path.join(root, rel_dir)) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as e:
            result.incomplete.append("%s: %s" % (rel_dir or ".", e.strerror))
            continue
        for entry in entries:
            rel = rel_dir + "/" + entry.name if rel_dir else entry.name
            if excluded(rel, patterns):
                continue
            try:
                if entry.is_symlink():
                    links += 1
                elif entry.is_dir(follow_symlinks=False):
                    if entry.name in SKIP_DIRS:
                        skipped.add(entry.name)
                    else:
                        stack.append(rel)
                elif entry.is_file(follow_symlinks=False):
                    yield os.path.join(root, rel), rel
            except OSError as e:
                result.incomplete.append("%s: %s" % (rel, e.strerror))
    if links:
        result.notes.append("%d symbolic link(s) not followed" % links)
    if skipped:
        result.notes.append("Directories not scanned: " + ", ".join(sorted(skipped)))


def read(path, limit):
    # O_NOFOLLOW/O_NONBLOCK: the entry may have been swapped for a link or FIFO
    # since it was listed.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) \
        | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as e:
        raise Unreadable(e.strerror or "cannot open")
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Unreadable("not a regular file")
        try:
            data = f.read(limit + 1)
        except OSError as e:
            raise Unreadable(e.strerror or "cannot read")
    if len(data) > limit:
        raise Unreadable("larger than the size limit (raise --max-mb or --exclude it)")
    return data


def decode(data):
    """Return (text, is_binary). Binary content is still searched for tokens;
    dropping NULs also exposes ASCII held in BOM-less UTF-16."""
    if data[:4] in (b"\xff\xfe\0\0", b"\0\0\xfe\xff"):
        return data.decode("utf-32", "replace"), False
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace"), False
    if b"\0" in data:
        return data.replace(b"\0", b"").decode("latin-1"), True
    return data.decode("utf-8-sig", "replace"), False

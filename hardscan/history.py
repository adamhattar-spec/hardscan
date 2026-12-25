"""Secret search over every file version reachable from a branch, tag or stash.

The repository, including .git/config, may be hostile. Only plumbing commands
that never run filters, diff drivers, hooks, pagers or signature programs are
used, and git is barred from fetching missing objects.
"""
import os
import shutil
import subprocess

from . import context, files, secret_rules

MAX_FINDINGS = 5000


class GitError(Exception):
    pass


def _environment():
    # Inherited GIT_* values (set inside hooks, for example) could redirect git.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0",
               GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1", GIT_GRAFT_FILE=os.devnull, LC_ALL="C")
    return env


class Git:
    def __init__(self, root):
        self.program = shutil.which("git")
        if not self.program:
            raise GitError("git is not installed")
        self.program = os.path.abspath(self.program)
        self.root = root
        self.env = _environment()

    def start(self, *args, **pipes):
        return subprocess.Popen(
            [self.program, "--no-pager", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.devnull, *args],
            cwd=self.root, env=self.env, **pipes)

    def ask(self, *args):
        with self.start(*args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
            out, err = p.communicate()
        if p.returncode:
            lines = err.decode("utf-8", "replace").splitlines()
            raise GitError(lines[0][:300] if lines else "git failed")
        return out.decode("ascii", "replace").strip()


def _tokens(stream):
    rest = b""
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        parts = (rest + chunk).split(b"\0")
        rest = parts.pop()
        yield from parts
    if rest.strip():
        yield rest


def _versions(git):
    """Yield (commit, object id, path) for each added or changed file, oldest first."""
    quiet = {"stderr": subprocess.DEVNULL}
    commits = git.start("rev-list", "--all", "--reverse", "--topo-order",
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, **quiet)
    # -m compares merges with every parent, so content added only in a merge is seen.
    changes = git.start("diff-tree", "--stdin", "-r", "-m", "--root", "--raw", "-z", "--no-renames", "--no-abbrev",
                        "--no-ext-diff", "--no-textconv", "--relative", "--format=%H",
                        stdin=commits.stdout, stdout=subprocess.PIPE, **quiet)
    commits.stdout.close()
    try:
        commit = ""
        tokens = _tokens(changes.stdout)
        for token in tokens:
            token = token.lstrip(b"\n")
            if not token.startswith(b":"):
                commit = token.decode("ascii", "replace")
                continue
            path = next(tokens, None)
            fields = token.split(b" ")
            if path is None or len(fields) != 5:
                raise GitError("unexpected output from git")
            # Regular files only: not deletions, links or submodules.
            if fields[1].startswith(b"100"):
                yield commit, fields[3].decode("ascii"), os.fsdecode(path)
        if changes.wait() or commits.wait():
            raise GitError("git could not read every commit")
    finally:
        for p in (changes, commits):
            if p.poll() is None:
                p.kill()
            p.wait()
        changes.stdout.close()


class _Blobs:
    def __init__(self, git):
        self.proc = git.start("cat-file", "--batch", stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL)

    def read(self, oid, limit):
        try:
            self.proc.stdin.write(oid.encode("ascii") + b"\n")
            self.proc.stdin.flush()
        except OSError:
            raise GitError("git stopped while reading file contents")
        header = self.proc.stdout.readline().split()
        if len(header) == 2 and header[1] == b"missing":
            raise files.Unreadable("content is missing from the repository")
        if len(header) != 3 or header[1] != b"blob":
            raise GitError("git stopped while reading file contents")
        size = int(header[2])
        if size > limit:
            left = size + 1
            while left:
                chunk = self.proc.stdout.read(min(left, 1 << 20))
                if not chunk:
                    raise GitError("git stopped while reading file contents")
                left -= len(chunk)
            raise files.Unreadable("larger than the size limit (raise --max-mb or --exclude it)")
        data = self.proc.stdout.read(size + 1)
        if len(data) != size + 1:
            raise GitError("git stopped while reading file contents")
        return data[:-1]

    def close(self):
        self.proc.kill()
        self.proc.wait()
        self.proc.stdout.close()
        try:
            self.proc.stdin.close()
        except OSError:
            pass


def scan(root, exclude, max_bytes, inline_ignore, result, known, rate_all):
    """Report each secret once, at the earliest commit holding it.

    `known` holds (rule, value, context) for secrets already reported, or accepted
    by an inline comment, in the current files. It is extended here. A copy whose
    rating was lowered must not hide the same secret in ordinary code.
    """
    try:
        if not os.path.isdir(root):
            raise GitError("needs a folder, not a file")
        git = Git(root)
        if git.ask("rev-parse", "--is-shallow-repository") != "false":
            result.incomplete.append("git history: this is a shallow clone, so older commits are absent "
                                     "(run git fetch --unshallow, or set fetch-depth: 0 in CI)")
        blobs = _Blobs(git)
        try:
            _scan(git, blobs, exclude, max_bytes, inline_ignore, result, known, rate_all)
        finally:
            blobs.close()
    except (GitError, OSError) as e:
        result.incomplete.append("git history: %s" % e)


def _scan(git, blobs, exclude, max_bytes, inline_ignore, result, known, rate_all):
    done, found = set(), 0
    for commit, oid, path in _versions(git):
        # Detection depends on the file type, so the same content may need both passes.
        key = (oid, secret_rules.is_config(path))
        if key in done or files.skipped(path, exclude):
            continue
        done.add(key)
        where = "%s (commit %s)" % (path, commit[:12])
        try:
            text, binary = files.decode(blobs.read(oid, max_bytes))
        except files.Unreadable as e:
            result.incomplete.append("%s: %s" % (where, e))
            continue
        result.versions += 1
        lines = files.Lines(text)
        for f in secret_rules.scan(path, text, binary, lines.number):
            if not rate_all:
                context.apply(f)
            if (f.rule, f.identity, "") in known or (f.rule, f.identity, f.context) in known:
                continue
            if inline_ignore and lines.ignores(f):
                result.suppressed_inline += 1
                continue
            known.add((f.rule, f.identity, f.context))
            f.commit = commit
            result.findings.append(f)
            found += 1
            if found >= MAX_FINDINGS:
                result.incomplete.append("git history: stopped after %d secrets" % MAX_FINDINGS)
                return

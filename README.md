# hardscan

Finds leaked secrets, risky code and vulnerable dependencies in a project.
Runs locally on Python 3.9+ with no third-party packages.

This is an early version, and nobody independent has reviewed its security. It is not on PyPI: the package
named `hardscan` there is an unrelated project, so do not `pip install hardscan`.

## Use

```bash
git clone https://github.com/adamhattar-spec/hardscan.git
python3 -I hardscan/hardscan.py /path/to/project
```

Or run `pip install .` inside the `hardscan` folder, then `hardscan /path/to/project`.

| Option | Effect |
| --- | --- |
| `--history` | Also search old commits for secrets, on every branch, tag and stash. Needs git. |
| `--all` | Rate and list findings in tests, docs, examples and third-party files like any other. |
| `--online` | Check dependencies against osv.dev. Sends public package names and versions, never code. |
| `--format json` / `sarif` | Machine-readable output. SARIF loads into GitHub code scanning. |
| `--sarif-file FILE` | Also write SARIF to a file, keeping the normal output. |
| `--fail-on high` | Lowest severity that fails the run (default `medium`). |
| `--exclude GLOB` | Skip matching paths. |
| `--write-baseline FILE`, `--baseline FILE` | Accept today's findings, then report only new ones. |
| `--no-inline-ignore` | Disregard ignore comments. Use this on code you do not trust. |

Labels that resemble passwords in translation files are rated `low`; random-looking values there are not.
Risky code and guessed credentials in tests, documentation and examples are rated `low`, as is risky code in
third-party folders and minified files. The text report counts them in one line, and JSON and SARIF list them
all. Provider tokens and private keys keep their full rating everywhere, because real ones often leak through
test files.

Accept a single line with a comment naming the rule: `# hardscan:ignore[PY-EVAL]`.

Exit codes: `0` clean, `1` findings, `2` usage error or incomplete scan. Anything
that could not be checked gives `2`, so a build never passes on a partial scan.

## In CI and before commits

Replace `COMMIT` with the full ID of the hardscan commit you want to use, so that later changes cannot reach you
unnoticed.

**GitHub Actions:** save this as `.github/workflows/hardscan.yml` in the project to scan.

```yaml
name: hardscan
on:
  push:
  pull_request:
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
          fetch-depth: 0
      - uses: adamhattar-spec/hardscan@COMMIT
        with:
          history: "true"
```

Other inputs: `path`, `fail-on`, `online`, `baseline`, `exclude` (one pattern per line) and `sarif-file`.
To show findings in GitHub code scanning, set `sarif-file: hardscan.sarif`, add `security-events: write` under
`permissions`, and add this step at the end. Private repositories need GitHub Code Security for it.

```yaml
      - uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        if: ${{ !cancelled() }}
        with:
          sarif_file: hardscan.sarif
```

A pull request can edit the baseline, the workflow and ignore comments, so review changes to those.

**Commit hook:** with [pre-commit](https://pre-commit.com) installed, save this as `.pre-commit-config.yaml`
and run `pre-commit install`. It checks only the files being committed, so an ignored `.env` does not block you.

```yaml
repos:
  - repo: https://github.com/adamhattar-spec/hardscan
    rev: COMMIT
    hooks:
      - id: hardscan
```

To add options, end the list with `--`: `args: ["--fail-on=high", "--"]`. A copy on your own machine works too:

```yaml
repos:
  - repo: local
    hooks:
      - id: hardscan
        name: hardscan
        entry: python3 -I /path/to/hardscan.py --
        language: system
        require_serial: true
```

A commit hook can be skipped with `git commit --no-verify`, so keep the CI check as well.

**Existing projects:** run `hardscan --write-baseline .hardscan-baseline.json .` from the top folder, commit the
file, then pass it as `baseline` in the workflow, or as `--baseline=.hardscan-baseline.json` in the hook.

## What it checks

- **Secrets:** AWS, GitHub, GitLab, Slack, Stripe, Google, Anthropic, OpenAI, npm, PyPI and SendGrid
  keys, private keys, JWTs, passwords in URLs, and likely hard-coded credentials.
- **Code:** Python by syntax tree; JavaScript/TypeScript, shell and GitHub Actions by pattern.
  Includes JavaScript SQL and MongoDB queries built from input, Angular sanitiser bypasses, and unescaped output
  in Jinja/Django, Nunjucks, EJS, Handlebars, Pug, Dust, Vue and Svelte templates.
- **Dependencies:** `requirements*.txt`, `poetry.lock`, `uv.lock`, `package-lock.json`, `Cargo.lock`.

## Git history

`--history` reports each secret once, at the earliest commit that holds it, and leaves out secrets already
reported in the current files. Treat every one as leaked: revoke it first, since rewriting history does not
recall existing clones. When given a subfolder, it searches only that folder's history.

A shallow clone gives exit code `2`, because older commits are absent. In GitHub Actions, set
`fetch-depth: 0` on the checkout step.

## What it does not do

- Search git history unless you pass `--history`. That covers secrets in file contents only: not commit
  messages, or commits no branch, tag or stash can reach.
- Look inside archives, or in `node_modules`, virtual environments and `.git`.
- Follow data between functions or files. In Python, SQL queries, template sources and redirect addresses are
  traced through variables within one function; JavaScript SQL strings are followed from
  where they are built to where they run, ignoring scopes; other JavaScript checks look at one expression at a time.
  Unescaped template output is reported even if the value was cleaned elsewhere, so those findings need a look. A few values are
  accepted as safe: fixed text, Django help text, and the result of `DOMPurify.sanitize` or `sanitizeHtml`, which
  is trusted by name. It flags
  risky patterns; it does not prove a bug.
- Replace a full code analyser. Semgrep covers many more kinds of flaw, so run it as well.
- Test keys against providers, or change your files.
- Catch every weak password. All-lowercase values, unusual variable names and values made only of stock words,
  such as `myPassword1`, are missed.

A clean result means nothing matched, not that the project is secure.

## Tests

```bash
python3 -m unittest discover -s tests
```

See [THREAT_MODEL.md](THREAT_MODEL.md) for how the scanner protects itself.

## License

[MIT](LICENSE)

# Threat model

No software is impossible to hack. This lists what hardscan defends against, how, and what remains.
It has not had an independent security review.

**Assumption:** every scanned file, file name and lockfile may be written by an attacker.
The machine, the Python installation and the person running the scan are trusted.

| Threat | Defence |
| --- | --- |
| Scanned code gets executed | Files are only read and parsed. Nothing is imported or built, and no package manager runs. Git runs only with `--history`. |
| Planted `json.py` or similar hijacks an import | Run with `python3 -I`; the parser process always uses it. There is deliberately no `python -m hardscan`, which would import from the current folder. |
| A hostile `.git/config` runs commands (`--history`) | Only low-level git commands that ignore filters, diff drivers, pagers and signature programs are used. Hooks, file monitors and fetching of missing objects are turned off. |
| Replace refs, grafts or shallow clones hide commits | Replacements and grafts are ignored; a shallow clone or missing object makes the scan exit `2`. |
| Links lead outside the project | Links are not followed, and files are opened with no-follow where the system supports it. |
| Pipes or devices hang the scan | Non-blocking open, then regular files only. |
| Parser or regex bombs | Python parsing has its own process and a 10 second limit. Pattern repeats are bounded and file size is capped. |
| Reports leak the secrets found | Values are redacted in every format and source lines are never printed. |
| File names forge output or control the terminal | Control and bidirectional characters are escaped. |
| A project hides its own problems | Baselines load only when named. Ignore comments are counted, and `--no-inline-ignore` disables them. |
| A project puts bad code in a folder named `tests`, or a weak password in one named `lang`, to lower its rating | Lowered findings are still counted, and `--all` rates every file the same. Use it on code you do not trust. |
| Something is silently skipped | Unreadable, oversized or unparseable input makes the scan exit `2`. |
| Compromised dependency | There are none at runtime. |
| Lookup leaks private package names | Off by default. With `--online`, npm and Cargo packages from other registries, and requirements files that name a custom index, are left out. |

## Remaining risks

- A bug in Python's own parser or regex engine could be exploitable. For hostile code, scan inside a container or VM.
- `--history` relies on the installed git being up to date, and a hostile `.git` can point at another repository
  on the machine. Output is still redacted. For hostile code, leave `--history` off or use a container.
- Large hostile files can still make a scan slow, and memory use has no hard limit.
- A process changing folders during a scan could redirect a read through a parent folder. Output is still redacted.
- A requirements file cannot show that a private index is set elsewhere, such as in `pip.conf`. Avoid `--online` there.
- Anyone who can edit the CI configuration can disable the scan.
- Pattern matching can be evaded on purpose, for example by splitting a key into pieces.
- `--online` trusts osv.dev and the system's certificate authorities.

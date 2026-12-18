# gh-repo-settings

## Local gates

Run via `prek` (or directly) before committing:

```bash
prek run --all-files
```

Which runs the same two checks as CI:

```bash
shellcheck gh-repo-settings
python3 -m unittest discover -s tests -v
```

## Surfaces that describe this repo

- `README.md` — usage, `.github/repo-settings.json` schema, exit codes, and limitations. Update whenever flags, schema fields, exit codes, or defaults change.
- `gh-repo-settings` header comment — printed by `--help`. Keep in sync with `README.md`.

## Manual checks

- Live `gh repo-settings` run against a real GitHub repository: cannot run inside a sandboxed session because `gh` admin calls are blocked there. Verify from a plain terminal:

```bash
gh extension install .
gh repo-settings
```

  A pass prints one status line per setting with no `UNREAD` or unexpected `DRIFT` lines.

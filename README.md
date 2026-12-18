# gh-repo-settings

A GitHub CLI (`gh`) extension that checks and applies the repository settings no file in the git tree can carry: issues, pull request merge options, secret scanning and push protection, private vulnerability reporting, Dependabot alerts and security updates, CodeQL default setup, release-tag rulesets and deployment environments, immutable releases, branch protection, and merge App secrets.

Run it from a plain terminal with a `gh` token that has admin access to the repository. I do not run it inside a sandboxed agent session, since these are admin-level settings.

## Prerequisites

- `gh` (authenticated with admin access on the target repository)
- `jq` on `PATH`
- `bash`, `git`, and standard POSIX tools (`awk`, `sed`, `grep`, `sort`, `paste`, `tr`)

## Installation

```bash
gh extension install padamson/gh-repo-settings
```

To upgrade later:

```bash
gh extension upgrade repo-settings
```

## Usage

Run from anywhere inside a git checkout; the target repository is the one `gh repo view` reports.

```bash
# Report current state and change nothing
gh repo-settings

# Apply any settings that are off
gh repo-settings --apply

# Apply settings and write (or rotate) the merge App's secrets
gh repo-settings --apply \
  --app-client-id <client-id> \
  --app-key <app>.private-key.pem

# Use an alternate config file
gh repo-settings --config path/to/repo-settings.json
```

Rerun `gh repo-settings --apply` whenever required checks change (for example, after adding, renaming, or removing a CI job, or after deleting an optional workflow or directory).

## Configuration

Each repository declares its required checks and per-repo options in `.github/repo-settings.json`.

Example for a public project with releases, an optional `skills/` directory, and a Dependabot auto-merge workflow:

```json
{
  "required_checks": {
    "main": [
      "MSRV Check",
      "Lint",
      "Test on ubuntu-latest",
      "Test on macos-latest",
      "Test on windows-latest",
      "supply-chain / License & Dependency Check",
      "supply-chain / Supply Chain Review",
      "mutation / Mutation Testing (diff)"
    ],
    "conditional": [
      {
        "if_dir": "skills",
        "checks": ["Skill version guard"]
      }
    ],
    "pr_only": [
      {
        "workflow": ".github/workflows/dependabot-auto-merge.yml",
        "checks": [
          "Hold a PR that edits this workflow",
          "Turn off auto-merge on a held PR"
        ]
      }
    ]
  },
  "pull_requests": {
    "allow_auto_merge": true,
    "delete_branch_on_merge": true
  },
  "branch_protection": {
    "required_linear_history": false
  },
  "app_secrets": {
    "store": "dependabot"
  }
}
```

Example for a private service repository with no release workflow, squash/rebase merges only, linear history, and Actions secrets:

```json
{
  "required_checks": {
    "main": [
      "MSRV Check",
      "Lint",
      "Architecture model",
      "Test on ubuntu-latest",
      "Smoke (black-box)",
      "License & Dependency Check",
      "Supply Chain Review",
      "Mutation Testing (diff)"
    ]
  },
  "pull_requests": {
    "allow_merge_commit": false,
    "allow_squash_merge": true,
    "allow_rebase_merge": true,
    "delete_branch_on_merge": true
  },
  "branch_protection": {
    "required_linear_history": true
  },
  "app_secrets": {
    "store": "actions"
  }
}
```

### Schema reference

- `required_checks.main` — list of check-run names that must report on the newest push run on `branch_protection.branch` before branch protection is applied.
- `required_checks.conditional` — optional list of `{"if_dir": "<path>", "checks": [...]}` objects. Checks are included only while `<path>` exists as a directory in the repo.
- `required_checks.pr_only` — optional list of `{"workflow": "<path>", "checks": [...]}` objects. Checks are included only while `<path>` exists, and are verified against `    name:` job lines in that workflow rather than push runs on `main`.
- `pull_requests` — optional object of boolean repository merge settings (`allow_auto_merge`, `allow_merge_commit`, `allow_squash_merge`, `allow_rebase_merge`, `delete_branch_on_merge`). Defaults to `{"allow_auto_merge": true, "delete_branch_on_merge": true}`. Only the keys present are checked and patched.
- `branch_protection.branch` — branch to protect (default `"main"`).
- `branch_protection.required_linear_history` — boolean (default `false`).
- `app_secrets.store` — `"dependabot"` (default), `"actions"`, or `"none"` to skip merge App secret checks.
- `release.enabled` — optional boolean. When omitted, release checks (tag ruleset, release environment, and immutable releases) run if `release.workflow` exists.
- `release.workflow` — workflow file to read tag patterns from (default `".github/workflows/release.yml"`).
- `release.ruleset_name` — tag ruleset name (default `"release tags"`).
- `release.environment` — deployment environment name (default `"release"`).

## Exit codes and statuses

Each setting prints one line prefixed with a status:

- `ok` — matches the configured target.
- `set` — updated by `--apply`.
- `DRIFT` — does not match (`--check` mode, or `--apply` needs input such as `--app-client-id` / `--app-key` or a first CI run on `main`).
- `FAILED` — `--apply` attempted the update and GitHub rejected it or it did not take.
- `UNREAD` — `gh` could not read the setting, or `release.yml` tag patterns could not be parsed safely.
- `n/a` — GitHub does not offer the feature on this repository's plan (for example, secret scanning, private vulnerability reporting, CodeQL default setup, or branch protection on a free private repo).
- `manual` — no API available; check on github.com.

Exit codes: `0` when nothing is `DRIFT`, `FAILED`, or `UNREAD`; `1` otherwise; `2` on a usage or config error.

## Limitations

- **Tag pattern parsing in `release.yml`.** The extension reads block-style `on.push.tags` entries (2-space YAML indentation, `      - <pattern>` lines). Flow lists or different indentation are reported as `UNREAD`. Patterns containing `+`, `?`, or a leading `!` mean different things to Actions triggers than to GitHub's fnmatch, so they are also reported as `UNREAD` to be configured by hand.
- **Manual settings.** GitHub's API does not expose whether a GitHub App is installed on a repository to a user token (printed when `app_secrets.store` is not `"none"`), nor Dependabot malware alerts. Both print as `manual`.

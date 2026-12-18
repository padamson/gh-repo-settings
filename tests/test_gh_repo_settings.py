import json
import os
import shutil
import stat
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "gh-repo-settings"

STUB_GH = r'''#!/usr/bin/env python3
import json
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

state_path = Path(os.environ["STUB_GH_STATE"])
log_path = Path(os.environ["STUB_GH_LOG"])
state = json.loads(state_path.read_text())
args = sys.argv[1:]

with log_path.open("a") as fh:
    fh.write(json.dumps(args) + "\n")


def save():
    state_path.write_text(json.dumps(state))


def jq_eval(data, expr):
    proc = subprocess.run(
        [os.environ["REAL_JQ"], "-r", expr],
        input=json.dumps(data),
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        sys.exit(proc.returncode)
    sys.stdout.write(proc.stdout)


if args[:2] == ["repo", "view"]:
    repo_data = state["repo_view"]
    if "--jq" in args:
        jq_eval(repo_data, args[args.index("--jq") + 1])
    else:
        print(json.dumps(repo_data))
    sys.exit(0)

if args[:2] == ["secret", "list"]:
    store = "dependabot" if "--app" in args and "dependabot" in args else "actions"
    items = [{"name": n} for n in sorted(state["secrets"][store].keys())]
    if "--jq" in args:
        jq_eval(items, args[args.index("--jq") + 1])
    else:
        print(json.dumps(items))
    sys.exit(0)

if args[:2] == ["secret", "set"]:
    name = args[2]
    store = "dependabot" if "--app" in args and "dependabot" in args else "actions"
    if "--body" in args:
        val = args[args.index("--body") + 1]
    else:
        val = sys.stdin.read()
    state["secrets"][store][name] = val
    save()
    sys.exit(0)

if args[0] == "api":
    method = "GET"
    jq_expr = None
    fields = {}
    raw_input = None
    endpoint = None
    i = 1
    while i < len(args):
        a = args[i]
        if a == "-X":
            method = args[i + 1]
            i += 2
        elif a == "--jq":
            jq_expr = args[i + 1]
            i += 2
        elif a in ("-f", "-F"):
            k, v = args[i + 1].split("=", 1)
            if a == "-F":
                if v == "true":
                    v = True
                elif v == "false":
                    v = False
                elif v.isdigit():
                    v = int(v)
            fields[k] = v
            i += 2
        elif a == "--input":
            src = args[i + 1]
            raw_input = sys.stdin.read() if src == "-" else Path(src).read_text()
            i += 2
        else:
            endpoint = a
            i += 1

    body = json.loads(raw_input) if raw_input else fields
    repo = state["repo_view"]["nameWithOwner"]

    def respond(data):
        if jq_expr is not None:
            jq_eval(data, jq_expr)
        else:
            print(json.dumps(data))
        sys.exit(0)

    def fail(msg):
        sys.stderr.write(msg + "\n")
        sys.exit(1)

    # Repo root
    if endpoint == f"repos/{repo}":
        if method == "GET":
            respond(state["repo"])
        elif method == "PATCH":
            if state.get("patch_repo_error"):
                fail(state["patch_repo_error"])
            if state.get("stale_get_after_patch_repo"):
                updated = dict(state["repo"])
                updated.update(body)
                respond(updated)
            if not state.get("sticky_repo"):
                state["repo"].update(body)
                save()
            respond(state["repo"])

    # Private vulnerability reporting
    if endpoint == f"repos/{repo}/private-vulnerability-reporting":
        if method == "GET":
            respond({"enabled": state["private_reporting"]})
        elif method == "PUT":
            state["private_reporting"] = True
            save()
            sys.exit(0)

    # Vulnerability alerts
    if endpoint == f"repos/{repo}/vulnerability-alerts":
        if method == "GET":
            if state["alerts"]:
                sys.exit(0)
            fail("gh: Vulnerability alerts are disabled for this repository. (HTTP 404)")
        elif method == "PUT":
            state["alerts"] = True
            save()
            sys.exit(0)

    # Automated security fixes
    if endpoint == f"repos/{repo}/automated-security-fixes":
        if method == "GET":
            if not state["alerts"]:
                fail("gh: Vulnerability alerts are disabled. (HTTP 404)")
            respond({"enabled": state["security_updates"]})
        elif method == "PUT":
            state["security_updates"] = True
            save()
            sys.exit(0)

    # CodeQL default setup
    if endpoint == f"repos/{repo}/code-scanning/default-setup":
        if state.get("codeql_error"):
            fail(state["codeql_error"])
        if method == "GET":
            respond({"state": state["codeql"]})
        elif method == "PATCH":
            if not state.get("async_delay_codeql"):
                state["codeql"] = body["state"]
                save()
            sys.exit(0)

    # Rulesets
    if endpoint.startswith(f"repos/{repo}/rulesets"):
        if state.get("rulesets_error"):
            fail(state["rulesets_error"])
        path_only = endpoint.split("?", 1)[0]
        if path_only == f"repos/{repo}/rulesets":
            if method == "GET":
                respond(state["rulesets"])
            elif method == "POST":
                new_id = max([r["id"] for r in state["rulesets"]], default=0) + 1
                entry = dict(body)
                entry["id"] = new_id
                state["rulesets"].append(entry)
                save()
                respond(entry)
        else:
            rid = int(path_only.rsplit("/", 1)[1])
            for idx, r in enumerate(state["rulesets"]):
                if r["id"] == rid:
                    if method == "GET":
                        respond(r)
                    elif method == "PUT":
                        entry = dict(body)
                        entry["id"] = rid
                        state["rulesets"][idx] = entry
                        save()
                        respond(entry)
            fail("gh: Not Found (HTTP 404)")

    # Environments
    if endpoint.startswith(f"repos/{repo}/environments/"):
        if state.get("environments_error"):
            fail(state["environments_error"])
        rest = endpoint[len(f"repos/{repo}/environments/"):]
        path_only = rest.split("?", 1)[0]
        parts = path_only.split("/")
        env_name = unquote(parts[0])
        if len(parts) == 1:
            if method == "GET":
                if env_name not in state["environments"]:
                    fail("gh: Not Found (HTTP 404)")
                respond(state["environments"][env_name])
            elif method == "PUT":
                existing = state["environments"].get(env_name, {"policies": []})
                updated = {
                    "can_admins_bypass": body.get("can_admins_bypass", True),
                    "protection_rules": [],
                    "deployment_branch_policy": body.get("deployment_branch_policy"),
                    "policies": existing.get("policies", []),
                    "_last_put": body,
                }
                state["environments"][env_name] = updated
                save()
                respond(updated)
        elif parts[1] == "deployment-branch-policies":
            env = state["environments"].get(env_name)
            if env is None:
                fail("gh: Not Found (HTTP 404)")
            if len(parts) == 2:
                if method == "GET":
                    respond({"branch_policies": env["policies"]})
                elif method == "POST":
                    new_id = max([p["id"] for p in env["policies"]], default=0) + 1
                    pol = {"id": new_id, "name": body["name"], "type": body["type"]}
                    env["policies"].append(pol)
                    save()
                    respond(pol)
            else:
                pid = int(parts[2])
                if method == "DELETE":
                    env["policies"] = [p for p in env["policies"] if p["id"] != pid]
                    save()
                    sys.exit(0)

    # Immutable releases
    if endpoint == f"repos/{repo}/immutable-releases":
        if method == "GET":
            respond({"enabled": state["immutable_releases"]})
        elif method == "PUT":
            if not state.get("async_delay_immutable"):
                state["immutable_releases"] = True
                save()
            sys.exit(0)

    # Actions runs
    if endpoint.startswith(f"repos/{repo}/actions/runs"):
        runs = [{"head_sha": state["ci_sha"]}] if state["ci_sha"] else []
        respond({"workflow_runs": runs})

    # Check runs for commit
    if endpoint.startswith(f"repos/{repo}/commits/") and "/check-runs" in endpoint:
        respond({"check_runs": [{"name": n} for n in state["ci_names"]]})

    # Branch protection
    if endpoint.startswith(f"repos/{repo}/branches/") and endpoint.endswith("/protection"):
        if state.get("protection_error") and method == "PUT":
            fail(state["protection_error"])
        if state.get("protection_get_error") and method == "GET":
            fail(state["protection_get_error"])
        if method == "GET":
            if state["protection"] is None:
                fail("gh: Branch not protected (HTTP 404)")
            respond(state["protection"])
        elif method == "PUT":
            state["protection"] = {
                "required_status_checks": body["required_status_checks"],
                "enforce_admins": {"enabled": body["enforce_admins"]},
                "allow_force_pushes": {"enabled": body["allow_force_pushes"]},
                "allow_deletions": {"enabled": body["allow_deletions"]},
                "required_conversation_resolution": {
                    "enabled": body["required_conversation_resolution"]
                },
                "required_linear_history": {"enabled": body["required_linear_history"]},
                "required_pull_request_reviews": body["required_pull_request_reviews"],
            }
            save()
            respond(state["protection"])

    fail(f"stub gh: unhandled api call {method} {endpoint}")

sys.stderr.write(f"stub gh: unhandled command {args}\n")
sys.exit(1)
'''


def default_project_config():
    return {
        "required_checks": {
            "main": [
                "MSRV Check",
                "Lint",
                "Test on ubuntu-latest",
            ],
            "conditional": [
                {"if_dir": "skills", "checks": ["Skill version guard"]},
            ],
            "pr_only": [
                {
                    "workflow": ".github/workflows/dependabot-auto-merge.yml",
                    "checks": [
                        "Hold a PR that edits this workflow",
                        "Turn off auto-merge on a held PR",
                    ],
                }
            ],
        },
        "pull_requests": {
            "allow_auto_merge": True,
            "delete_branch_on_merge": True,
        },
        "branch_protection": {
            "required_linear_history": False,
        },
        "app_secrets": {
            "store": "dependabot",
        },
    }


def default_service_config():
    return {
        "required_checks": {
            "main": [
                "MSRV Check",
                "Lint",
                "Test on ubuntu-latest",
            ],
        },
        "pull_requests": {
            "allow_merge_commit": False,
            "allow_squash_merge": True,
            "allow_rebase_merge": True,
            "delete_branch_on_merge": True,
        },
        "branch_protection": {
            "required_linear_history": True,
        },
        "app_secrets": {
            "store": "actions",
        },
    }


def healthy_public_project_state():
    checks = [
        "MSRV Check",
        "Lint",
        "Test on ubuntu-latest",
        "Skill version guard",
        "Hold a PR that edits this workflow",
        "Turn off auto-merge on a held PR",
    ]
    return {
        "repo_view": {"nameWithOwner": "padamson/example", "visibility": "PUBLIC"},
        "repo": {
            "has_issues": True,
            "allow_auto_merge": True,
            "allow_merge_commit": True,
            "allow_squash_merge": True,
            "allow_rebase_merge": True,
            "delete_branch_on_merge": True,
            "security_and_analysis": {
                "secret_scanning": {"status": "enabled"},
                "secret_scanning_push_protection": {"status": "enabled"},
            },
        },
        "private_reporting": True,
        "alerts": True,
        "security_updates": True,
        "codeql": "configured",
        "rulesets": [
            {
                "id": 10,
                "name": "release tags",
                "target": "tag",
                "enforcement": "active",
                "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
                "rules": [{"type": "creation"}, {"type": "update"}, {"type": "deletion"}],
                "bypass_actors": [
                    {
                        "actor_id": 5,
                        "actor_type": "RepositoryRole",
                        "bypass_mode": "always",
                    }
                ],
            }
        ],
        "environments": {
            "release": {
                "can_admins_bypass": True,
                "protection_rules": [],
                "deployment_branch_policy": {
                    "protected_branches": False,
                    "custom_branch_policies": True,
                },
                "policies": [{"id": 1, "type": "tag", "name": "v*"}],
            }
        },
        "immutable_releases": True,
        "ci_sha": "abcdef1234567890",
        "ci_names": [
            "MSRV Check",
            "Lint",
            "Test on ubuntu-latest",
            "Skill version guard",
        ],
        "protection": {
            "required_status_checks": {
                "strict": False,
                "checks": [{"context": c} for c in checks],
            },
            "enforce_admins": {"enabled": False},
            "allow_force_pushes": {"enabled": False},
            "allow_deletions": {"enabled": False},
            "required_conversation_resolution": {"enabled": True},
            "required_linear_history": {"enabled": False},
            "required_pull_request_reviews": None,
        },
        "secrets": {
            "dependabot": {
                "AUTOMERGE_APP_CLIENT_ID": "123",
                "AUTOMERGE_APP_PRIVATE_KEY": "key",
            },
            "actions": {},
        },
    }


def make_repo(
    tmp: Path,
    state: dict,
    config: dict | None = None,
    with_release_yml: bool = True,
    release_yml_content: str | None = None,
    with_skills_dir: bool = True,
    with_auto_merge_wf: bool = True,
    auto_merge_wf_content: str | None = None,
):
    repo_dir = tmp / "repo"
    repo_dir.mkdir()
    subprocess.run(
        ["git", "init", "-q", "-b", "main"],
        cwd=repo_dir,
        check=True,
    )
    (repo_dir / ".github" / "workflows").mkdir(parents=True)
    if config is not None:
        (repo_dir / ".github" / "repo-settings.json").write_text(
            json.dumps(config, indent=2)
        )
    if with_release_yml:
        content = release_yml_content or textwrap.dedent(
            """\
            name: Release
            on:
              push:
                tags:
                  - "v*"
            jobs: {}
            """
        )
        (repo_dir / ".github" / "workflows" / "release.yml").write_text(content)
    if with_skills_dir:
        (repo_dir / "skills").mkdir()
    if with_auto_merge_wf:
        content = auto_merge_wf_content or textwrap.dedent(
            """\
            name: Dependabot auto-merge
            on: pull_request
            jobs:
              hold:
                name: Hold a PR that edits this workflow
              turn-off:
                name: Turn off auto-merge on a held PR
            """
        )
        (repo_dir / ".github" / "workflows" / "dependabot-auto-merge.yml").write_text(
            content
        )

    bin_dir = tmp / "bin"
    bin_dir.mkdir()
    gh_path = bin_dir / "gh"
    gh_path.write_text(STUB_GH)
    gh_path.chmod(gh_path.stat().st_mode | stat.S_IXUSR)

    state_path = tmp / "state.json"
    state_path.write_text(json.dumps(state))
    log_path = tmp / "gh.log"
    log_path.write_text("")

    real_jq = shutil.which("jq")
    if real_jq is None:
        raise RuntimeError("jq not found on PATH")

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}:{env['PATH']}"
    env["STUB_GH_STATE"] = str(state_path)
    env["STUB_GH_LOG"] = str(log_path)
    env["REAL_JQ"] = real_jq

    return repo_dir, state_path, log_path, env


def run_ext(args, cwd, env):
    return subprocess.run(
        [str(SCRIPT), *args],
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True,
        timeout=15,
    )


class CliAndConfigTests(unittest.TestCase):
    def test_help_exits_zero_and_prints_usage(self):
        with tempfile.TemporaryDirectory() as d:
            repo_dir, _, _, env = make_repo(
                Path(d), healthy_public_project_state(), default_project_config()
            )
            res = run_ext(["--help"], repo_dir, env)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("gh repo-settings", res.stdout)

    def test_version_exits_zero_and_prints_version(self):
        with tempfile.TemporaryDirectory() as d:
            repo_dir, _, _, env = make_repo(
                Path(d), healthy_public_project_state(), default_project_config()
            )
            res = run_ext(["--version"], repo_dir, env)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("0.1.1", res.stdout)

    def test_unknown_flag_exits_two(self):
        with tempfile.TemporaryDirectory() as d:
            repo_dir, _, _, env = make_repo(
                Path(d), healthy_public_project_state(), default_project_config()
            )
            res = run_ext(["--bogus"], repo_dir, env)
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("--bogus", res.stderr)

    def test_app_client_id_without_key_exits_two(self):
        with tempfile.TemporaryDirectory() as d:
            repo_dir, _, _, env = make_repo(
                Path(d), healthy_public_project_state(), default_project_config()
            )
            res = run_ext(["--apply", "--app-client-id", "123"], repo_dir, env)
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("--app-client-id", res.stderr)
            self.assertIn("--app-key", res.stderr)

    def test_app_flags_without_apply_exits_two(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            key = tmp / "app.pem"
            key.write_text("SECRET")
            repo_dir, _, _, env = make_repo(
                tmp, healthy_public_project_state(), default_project_config()
            )
            res = run_ext(
                ["--app-client-id", "123", "--app-key", str(key)], repo_dir, env
            )
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("--apply", res.stderr)

    def test_unreadable_app_key_exits_two(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            missing_key = str(tmp / "nope.pem")
            repo_dir, _, _, env = make_repo(
                tmp, healthy_public_project_state(), default_project_config()
            )
            res = run_ext(
                ["--apply", "--app-client-id", "123", "--app-key", missing_key],
                repo_dir,
                env,
            )
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn(missing_key, res.stderr)

    def test_missing_config_file_exits_two(self):
        with tempfile.TemporaryDirectory() as d:
            repo_dir, _, _, env = make_repo(
                Path(d), healthy_public_project_state(), config=None
            )
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn(".github/repo-settings.json", res.stderr)

    def test_invalid_json_config_exits_two(self):
        with tempfile.TemporaryDirectory() as d:
            repo_dir, _, _, env = make_repo(
                Path(d), healthy_public_project_state(), config=None
            )
            (repo_dir / ".github" / "repo-settings.json").write_text("{not json")
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("invalid JSON config", res.stderr)

    def test_non_object_json_root_exits_two(self):
        with tempfile.TemporaryDirectory() as d:
            repo_dir, _, _, env = make_repo(
                Path(d), healthy_public_project_state(), config=None
            )
            (repo_dir / ".github" / "repo-settings.json").write_text("[]")
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("invalid JSON config", res.stderr)

    def test_invalid_app_secrets_store_exits_two(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = default_project_config()
            cfg["app_secrets"]["store"] = "bogus"
            repo_dir, _, _, env = make_repo(
                Path(d), healthy_public_project_state(), cfg
            )
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("app_secrets.store", res.stderr)
            self.assertIn("bogus", res.stderr)

    def test_invalid_pull_requests_cases_exit_two(self):
        cases = [
            ("unknown key", {"not_a_field": True}),
            ("empty object", {}),
            ("non-boolean value", {"allow_auto_merge": "yes"}),
        ]
        for label, pr_cfg in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as d:
                cfg = default_project_config()
                cfg["pull_requests"] = pr_cfg
                repo_dir, _, _, env = make_repo(
                    Path(d), healthy_public_project_state(), cfg
                )
                res = run_ext([], repo_dir, env)
                self.assertEqual(res.returncode, 2, res.stderr)
                self.assertIn("pull_requests", res.stderr)

    def test_omitted_pull_requests_uses_default(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = default_project_config()
            del cfg["pull_requests"]
            state = healthy_public_project_state()
            state["repo"]["allow_auto_merge"] = False
            repo_dir, _, _, env = make_repo(Path(d), state, cfg)
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 1, res.stdout)
            self.assertIn("allow_auto_merge=false (want true)", res.stdout)

    def test_invalid_release_enabled_exits_two(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = default_project_config()
            cfg["release"] = {"enabled": "yes"}
            repo_dir, _, _, env = make_repo(
                Path(d), healthy_public_project_state(), cfg
            )
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("release.enabled", res.stderr)
            self.assertIn("yes", res.stderr)

    def test_path_traversal_in_config_exits_two(self):
        cases = [
            ("release.workflow", lambda c: c.update({"release": {"workflow": "../outside.yml"}})),
            ("branch_protection.branch", lambda c: c["branch_protection"].update({"branch": "../evil"})),
            ("branch_protection.branch newline", lambda c: c["branch_protection"].update({"branch": "main\nspoof"})),
            ("release.environment dot", lambda c: c.update({"release": {"environment": "."}})),
            ("release.environment query", lambda c: c.update({"release": {"environment": "prod?x=1"}})),
            ("conditional if_dir", lambda c: c["required_checks"].update({"conditional": [{"if_dir": "/etc", "checks": ["X"]}]})),
        ]
        for label, mutate in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as d:
                cfg = default_project_config()
                mutate(cfg)
                repo_dir, _, _, env = make_repo(
                    Path(d), healthy_public_project_state(), cfg
                )
                res = run_ext([], repo_dir, env)
                self.assertEqual(res.returncode, 2, f"{label}: {res.stderr}")
                self.assertIn("invalid", res.stderr)

    def test_symlink_workflow_in_config_exits_two(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            outside = tmp / "outside.yml"
            outside.write_text("on:\n  push:\n    tags:\n      - 'v*'\n")
            repo_dir, _, _, env = make_repo(
                tmp, healthy_public_project_state(), default_project_config(), with_release_yml=False
            )
            (repo_dir / ".github" / "workflows" / "release.yml").symlink_to(outside)
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("symlinks", res.stderr)

    def test_missing_jq_exits_two(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            repo_dir, _, _, env = make_repo(
                tmp, healthy_public_project_state(), default_project_config()
            )
            minimal_bin = tmp / "no_jq_bin"
            minimal_bin.mkdir()
            for tool in ("bash", "git", "awk", "sed", "grep", "sort", "paste", "tr", "dirname", "basename"):
                found = shutil.which(tool)
                if found:
                    (minimal_bin / tool).symlink_to(found)
            env["PATH"] = str(minimal_bin)
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 2, res.stderr)
            self.assertIn("jq", res.stderr)


class CheckAndApplyTests(unittest.TestCase):
    def test_public_project_repo_all_ok_exits_zero(self):
        with tempfile.TemporaryDirectory() as d:
            repo_dir, _, log_path, env = make_repo(
                Path(d), healthy_public_project_state(), default_project_config()
            )
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertNotIn("DRIFT", res.stdout)
            self.assertNotIn("FAILED", res.stdout)
            self.assertNotIn("UNREAD", res.stdout)
            self.assertIn("manual  Merge App installed", res.stdout)
            calls = [json.loads(line) for line in log_path.read_text().splitlines() if line]
            mutating = [c for c in calls if "-X" in c or (c[:2] == ["secret", "set"])]
            self.assertEqual(mutating, [])

    def test_private_service_repo_marks_paid_features_na_and_skips_release_items(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["repo_view"]["visibility"] = "PRIVATE"
            state["repo"]["allow_merge_commit"] = False
            state["repo"]["allow_squash_merge"] = True
            state["repo"]["allow_rebase_merge"] = True
            state["repo"]["delete_branch_on_merge"] = True
            state["repo"]["security_and_analysis"] = None
            state["codeql_error"] = "gh: Code scanning is not enabled for this repository. (HTTP 403)"
            state["protection"] = None
            state["secrets"] = {
                "dependabot": {},
                "actions": {
                    "AUTOMERGE_APP_CLIENT_ID": "123",
                    "AUTOMERGE_APP_PRIVATE_KEY": "key",
                },
            }
            repo_dir, _, _, env = make_repo(
                Path(d),
                state,
                default_service_config(),
                with_release_yml=False,
                with_skills_dir=False,
                with_auto_merge_wf=False,
            )
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("n/a     Secret scanning and push protection", res.stdout)
            self.assertIn("n/a     Private vulnerability reporting", res.stdout)
            self.assertIn("n/a     CodeQL default setup", res.stdout)
            self.assertIn("n/a     Branch protection on main", res.stdout)
            self.assertIn("ok      Merge App secrets (actions)", res.stdout)
            self.assertNotIn("Immutable releases", res.stdout)
            self.assertNotIn("release tags", res.stdout)

    def test_private_repo_rulesets_and_environments_report_na_when_plan_refuses(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["repo_view"]["visibility"] = "PRIVATE"
            state["repo"]["security_and_analysis"] = None
            state["codeql_error"] = "gh: Code scanning is not enabled for this repository. (HTTP 403)"
            state["rulesets_error"] = "gh: Upgrade to GitHub Pro or make this repository public to enable this feature. (HTTP 403)"
            state["environments_error"] = "gh: Upgrade to GitHub Pro or make this repository public to enable this feature. (HTTP 403)"
            state["protection"] = None
            repo_dir, _, _, env = make_repo(
                Path(d), state, default_project_config(), with_release_yml=True
            )
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn('n/a     Ruleset "release tags"', res.stdout)
            self.assertIn('n/a     Environment "release"', res.stdout)

    def test_private_repo_branch_protection_apply_reports_na_when_plan_refuses(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["repo_view"]["visibility"] = "PRIVATE"
            state["repo"]["allow_merge_commit"] = False
            state["repo"]["security_and_analysis"] = None
            state["codeql_error"] = "gh: Code scanning is not enabled for this repository. (HTTP 403)"
            state["protection"] = None
            state["protection_error"] = "gh: Upgrade to GitHub Pro or make this repository public to enable this feature. (HTTP 403)"
            state["secrets"] = {
                "dependabot": {},
                "actions": {
                    "AUTOMERGE_APP_CLIENT_ID": "123",
                    "AUTOMERGE_APP_PRIVATE_KEY": "key",
                },
            }
            repo_dir, _, _, env = make_repo(
                Path(d),
                state,
                default_service_config(),
                with_release_yml=False,
                with_skills_dir=False,
                with_auto_merge_wf=False,
            )
            res = run_ext(["--apply"], repo_dir, env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("n/a     Branch protection on main", res.stdout)

    def test_check_reports_drift_and_exits_one_when_settings_are_off(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["repo"]["has_issues"] = False
            state["alerts"] = False
            state["security_updates"] = False
            repo_dir, _, _, env = make_repo(
                Path(d), state, default_project_config()
            )
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 1, res.stdout)
            self.assertIn("DRIFT   Issues on", res.stdout)
            self.assertIn("DRIFT   Dependabot alerts", res.stdout)
            self.assertIn("DRIFT   Dependabot security updates", res.stdout)

    def test_public_repo_null_security_and_analysis_reports_unread(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["repo"]["security_and_analysis"] = None
            repo_dir, _, _, env = make_repo(
                Path(d), state, default_project_config()
            )
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 1, res.stdout)
            self.assertIn("UNREAD  Secret scanning and push protection", res.stdout)

    def test_protected_branch_with_drifted_settings_reports_drift(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["protection"]["required_linear_history"]["enabled"] = True
            repo_dir, _, _, env = make_repo(
                Path(d), state, default_project_config()
            )
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 1, res.stdout)
            self.assertIn("DRIFT   Branch protection on main", res.stdout)

    def test_apply_remediates_drifted_public_project_repo(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            key_file = tmp / "merge.pem"
            key_file.write_text("PRIVATE-KEY-BYTES")

            state = healthy_public_project_state()
            state["repo"]["has_issues"] = False
            state["repo"]["allow_auto_merge"] = False
            state["repo"]["delete_branch_on_merge"] = False
            state["repo"]["security_and_analysis"] = {
                "secret_scanning": {"status": "disabled"},
                "secret_scanning_push_protection": {"status": "disabled"},
            }
            state["private_reporting"] = False
            state["alerts"] = False
            state["security_updates"] = False
            state["codeql"] = "not-configured"
            state["rulesets"] = []
            state["environments"] = {}
            state["immutable_releases"] = False
            state["protection"] = None
            state["secrets"]["dependabot"] = {}

            repo_dir, state_path, _, env = make_repo(
                tmp, state, default_project_config()
            )
            res = run_ext(
                ["--apply", "--app-client-id", "Iv1.abc", "--app-key", str(key_file)],
                repo_dir,
                env,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            final = json.loads(state_path.read_text())
            self.assertTrue(final["repo"]["has_issues"])
            self.assertTrue(final["repo"]["allow_auto_merge"])
            self.assertTrue(final["repo"]["delete_branch_on_merge"])
            self.assertEqual(
                final["repo"]["security_and_analysis"],
                {
                    "secret_scanning": {"status": "enabled"},
                    "secret_scanning_push_protection": {"status": "enabled"},
                },
            )
            self.assertTrue(final["private_reporting"])
            self.assertTrue(final["alerts"])
            self.assertTrue(final["security_updates"])
            self.assertEqual(final["codeql"], "configured")
            self.assertEqual(len(final["rulesets"]), 1)
            rs = final["rulesets"][0]
            self.assertEqual(rs["name"], "release tags")
            self.assertEqual(rs["target"], "tag")
            self.assertEqual(rs["enforcement"], "active")
            self.assertEqual(rs["conditions"]["ref_name"]["include"], ["refs/tags/v*"])
            self.assertEqual(rs["conditions"]["ref_name"]["exclude"], [])
            self.assertEqual(
                sorted(r["type"] for r in rs["rules"]),
                ["creation", "deletion", "update"],
            )
            self.assertEqual(
                rs["bypass_actors"],
                [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}],
            )
            self.assertEqual(
                final["environments"]["release"]["policies"],
                [{"id": 1, "name": "v*", "type": "tag"}],
            )
            self.assertTrue(final["immutable_releases"])
            self.assertEqual(
                sorted(c["context"] for c in final["protection"]["required_status_checks"]["checks"]),
                sorted([
                    "MSRV Check",
                    "Lint",
                    "Test on ubuntu-latest",
                    "Skill version guard",
                    "Hold a PR that edits this workflow",
                    "Turn off auto-merge on a held PR",
                ]),
            )
            self.assertFalse(final["protection"]["required_linear_history"]["enabled"])
            self.assertEqual(
                final["secrets"]["dependabot"]["AUTOMERGE_APP_CLIENT_ID"], "Iv1.abc"
            )
            self.assertEqual(
                final["secrets"]["dependabot"]["AUTOMERGE_APP_PRIVATE_KEY"],
                "PRIVATE-KEY-BYTES",
            )

    def test_apply_updates_existing_drifted_ruleset_with_put_and_catches_exclude(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["rulesets"][0]["conditions"]["ref_name"]["exclude"] = ["refs/tags/v0*"]
            repo_dir, state_path, log_path, env = make_repo(
                Path(d), state, default_project_config()
            )
            res = run_ext(["--apply"], repo_dir, env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn('set     Ruleset "release tags"', res.stdout)
            final = json.loads(state_path.read_text())
            self.assertEqual(len(final["rulesets"]), 1)
            self.assertEqual(final["rulesets"][0]["conditions"]["ref_name"]["exclude"], [])
            calls = [json.loads(line) for line in log_path.read_text().splitlines() if line]
            self.assertTrue(
                any("-X" in c and "PUT" in c and "rulesets/10" in " ".join(c) for c in calls),
                calls,
            )

    def test_apply_replaces_stale_environment_policies_without_overwriting_env(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["environments"]["release"]["policies"] = [
                {"id": 99, "type": "branch", "name": "stale-branch"}
            ]
            repo_dir, state_path, log_path, env = make_repo(
                Path(d), state, default_project_config()
            )
            res = run_ext(["--apply"], repo_dir, env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            final = json.loads(state_path.read_text())
            self.assertEqual(
                final["environments"]["release"]["policies"],
                [{"id": 1, "name": "v*", "type": "tag"}],
            )
            calls = [json.loads(line) for line in log_path.read_text().splitlines() if line]
            self.assertTrue(
                any("-X" in c and "DELETE" in c and "deployment-branch-policies/99" in " ".join(c) for c in calls),
                calls,
            )
            self.assertFalse(
                any("-X" in c and "PUT" in c and "environments/release" in " ".join(c) for c in calls),
                calls,
            )

    def test_async_settings_report_set_even_when_immediate_read_still_off(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["codeql"] = "not-configured"
            state["immutable_releases"] = False
            state["async_delay_codeql"] = True
            state["async_delay_immutable"] = True
            repo_dir, _, _, env = make_repo(
                Path(d), state, default_project_config()
            )
            res = run_ext(["--apply"], repo_dir, env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("set     CodeQL default setup", res.stdout)
            self.assertIn("set     Immutable releases", res.stdout)

    def test_apply_pr_settings_succeeds_despite_stale_read_replica(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["repo"]["allow_auto_merge"] = False
            state["repo"]["delete_branch_on_merge"] = False
            state["stale_get_after_patch_repo"] = True
            repo_dir, _, _, env = make_repo(
                Path(d), state, default_project_config()
            )
            res = run_ext(["--apply"], repo_dir, env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("set     Pull request settings", res.stdout)

    def test_apply_pr_settings_fails_when_patch_response_stays_off(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["repo"]["allow_auto_merge"] = False
            state["sticky_repo"] = True
            repo_dir, _, _, env = make_repo(
                Path(d), state, default_project_config()
            )
            res = run_ext(["--apply"], repo_dir, env)
            self.assertEqual(res.returncode, 1, res.stdout)
            self.assertIn("FAILED  Pull request settings", res.stdout)

    def test_run_item_reports_failed_on_fix_error_and_sticky_setting(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["repo"]["has_issues"] = False
            state["patch_repo_error"] = "gh: Forbidden (HTTP 403)"
            repo_dir, _, _, env = make_repo(Path(d), state, default_project_config())
            res = run_ext(["--apply"], repo_dir, env)
            self.assertEqual(res.returncode, 1, res.stdout)
            self.assertIn("FAILED  Issues on", res.stdout)

        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["repo"]["has_issues"] = False
            state["sticky_repo"] = True
            repo_dir, _, _, env = make_repo(Path(d), state, default_project_config())
            res = run_ext(["--apply"], repo_dir, env)
            self.assertEqual(res.returncode, 1, res.stdout)
            self.assertIn("FAILED  Issues on: still off after the change", res.stdout)

    def test_apply_forces_secret_rotation_when_already_present(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            key_file = tmp / "new.pem"
            key_file.write_text("ROTATED-KEY")
            state = healthy_public_project_state()
            repo_dir, state_path, _, env = make_repo(
                tmp, state, default_project_config()
            )
            res = run_ext(
                ["--apply", "--app-client-id", "NEW-ID", "--app-key", str(key_file)],
                repo_dir,
                env,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            final = json.loads(state_path.read_text())
            self.assertEqual(final["secrets"]["dependabot"]["AUTOMERGE_APP_CLIENT_ID"], "NEW-ID")
            self.assertEqual(final["secrets"]["dependabot"]["AUTOMERGE_APP_PRIVATE_KEY"], "ROTATED-KEY")

    def test_apply_remediates_service_pull_requests_linear_history_and_actions_secrets(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            key_file = tmp / "svc.pem"
            key_file.write_text("SVC-KEY")
            state = healthy_public_project_state()
            state["repo"]["allow_merge_commit"] = True
            state["repo"]["allow_squash_merge"] = False
            state["repo"]["delete_branch_on_merge"] = False
            state["protection"] = None
            state["secrets"] = {"dependabot": {}, "actions": {}}
            repo_dir, state_path, _, env = make_repo(
                tmp,
                state,
                default_service_config(),
                with_release_yml=False,
                with_skills_dir=False,
                with_auto_merge_wf=False,
            )
            res = run_ext(
                ["--apply", "--app-client-id", "SVC-ID", "--app-key", str(key_file)],
                repo_dir,
                env,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            final = json.loads(state_path.read_text())
            self.assertFalse(final["repo"]["allow_merge_commit"])
            self.assertTrue(final["repo"]["allow_squash_merge"])
            self.assertTrue(final["repo"]["allow_rebase_merge"])
            self.assertTrue(final["repo"]["delete_branch_on_merge"])
            self.assertTrue(final["protection"]["required_linear_history"]["enabled"])
            self.assertEqual(final["secrets"]["actions"]["AUTOMERGE_APP_CLIENT_ID"], "SVC-ID")
            self.assertEqual(final["secrets"]["actions"]["AUTOMERGE_APP_PRIVATE_KEY"], "SVC-KEY")
            self.assertEqual(final["secrets"]["dependabot"], {})

    def test_app_secrets_store_none_skips_secret_check_and_manual_install_line(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = default_service_config()
            cfg["app_secrets"]["store"] = "none"
            state = healthy_public_project_state()
            state["repo"]["allow_merge_commit"] = False
            state["protection"]["required_linear_history"]["enabled"] = True
            state["protection"]["required_status_checks"]["checks"] = [
                {"context": c} for c in cfg["required_checks"]["main"]
            ]
            state["secrets"] = {"dependabot": {}, "actions": {}}
            repo_dir, _, _, env = make_repo(
                Path(d),
                state,
                cfg,
                with_release_yml=False,
                with_skills_dir=False,
                with_auto_merge_wf=False,
            )
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertNotIn("Merge App secrets", res.stdout)
            self.assertNotIn("Merge App installed", res.stdout)

    def test_conditional_and_pr_only_checks_omitted_when_paths_absent(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["ci_names"] = ["MSRV Check", "Lint", "Test on ubuntu-latest"]
            state["protection"]["required_status_checks"]["checks"] = [
                {"context": c} for c in state["ci_names"]
            ]
            repo_dir, _, _, env = make_repo(
                Path(d),
                state,
                default_project_config(),
                with_skills_dir=False,
                with_auto_merge_wf=False,
            )
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_quoted_pr_only_job_name_and_duplicate_checks_handled(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = default_project_config()
            cfg["required_checks"]["main"].append("Lint")  # intentional duplicate
            cfg["required_checks"]["pr_only"][0]["checks"] = ["Hold: PR edits"]
            state = healthy_public_project_state()
            state["protection"] = None
            repo_dir, _, _, env = make_repo(
                Path(d),
                state,
                cfg,
                auto_merge_wf_content='name: Auto\njobs:\n  hold:\n    name: "Hold: PR edits"  # comment\n',
            )
            res = run_ext(["--apply"], repo_dir, env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("set     Branch protection on main", res.stdout)

    def test_pr_only_check_drifts_when_job_missing_from_workflow(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            repo_dir, _, _, env = make_repo(
                Path(d),
                state,
                default_project_config(),
                auto_merge_wf_content="name: Auto\njobs:\n  hold:\n    name: Hold a PR that edits this workflow\n",
            )
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 1, res.stdout)
            self.assertIn("Turn off auto-merge on a held PR", res.stdout)

    def test_apply_refuses_branch_protection_when_required_check_never_reported(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["ci_names"] = ["MSRV Check", "Lint"]
            state["protection"] = None
            repo_dir, state_path, _, env = make_repo(
                Path(d), state, default_project_config()
            )
            res = run_ext(["--apply"], repo_dir, env)
            self.assertEqual(res.returncode, 1, res.stdout)
            self.assertIn("DRIFT   Branch protection on main", res.stdout)
            final = json.loads(state_path.read_text())
            self.assertIsNone(final["protection"])

    def test_check_reported_drifts_when_no_push_run_on_main(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["ci_sha"] = ""
            repo_dir, _, _, env = make_repo(
                Path(d), state, default_project_config()
            )
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 1, res.stdout)
            self.assertIn("DRIFT   Required checks", res.stdout)

    def test_release_tag_patterns_rejects_untranslatable_glob_chars(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            bad_release = textwrap.dedent(
                """\
                name: Release
                on:
                  push:
                    tags:
                      - "v[0-9]+"
                """
            )
            repo_dir, _, _, env = make_repo(
                Path(d),
                state,
                default_project_config(),
                release_yml_content=bad_release,
            )
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 1, res.stdout)
            self.assertIn("UNREAD", res.stdout)
            self.assertIn("v[0-9]+", res.stdout)

    def test_release_tag_patterns_rejects_flow_style_yaml(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            flow_release = 'name: Release\non:\n  push:\n    tags: ["v*"]\n'
            repo_dir, _, _, env = make_repo(
                Path(d),
                state,
                default_project_config(),
                release_yml_content=flow_release,
            )
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 1, res.stdout)
            self.assertIn("UNREAD", res.stdout)
            self.assertIn("no tag patterns found", res.stdout)

    def test_release_tag_patterns_handles_multiple_patterns_and_comments(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["rulesets"] = []
            state["environments"] = {}
            release_yml = textwrap.dedent(
                """\
                name: Release
                on:
                  push:
                    tags:
                      # version tags
                      - "v*"   # semver
                      - 'pkg-*'
                """
            )
            repo_dir, state_path, _, env = make_repo(
                Path(d),
                state,
                default_project_config(),
                release_yml_content=release_yml,
            )
            res = run_ext(["--apply"], repo_dir, env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            final = json.loads(state_path.read_text())
            self.assertEqual(
                sorted(final["rulesets"][0]["conditions"]["ref_name"]["include"]),
                ["refs/tags/pkg-*", "refs/tags/v*"],
            )
            self.assertEqual(
                sorted(p["name"] for p in final["environments"]["release"]["policies"]),
                ["pkg-*", "v*"],
            )

    def test_ruleset_name_with_quotes_and_branch_with_slash_are_encoded(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = default_project_config()
            cfg["branch_protection"]["branch"] = "release/v1"
            cfg["release"] = {"ruleset_name": 'release "tags"', "environment": "prod env"}
            state = healthy_public_project_state()
            state["rulesets"][0]["name"] = 'release "tags"'
            state["environments"] = {"prod env": state["environments"]["release"]}
            repo_dir, _, log_path, env = make_repo(Path(d), state, cfg)
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            calls = [json.loads(line) for line in log_path.read_text().splitlines() if line]
            self.assertTrue(any("branches/release%2Fv1/protection" in " ".join(c) for c in calls), calls)
            self.assertTrue(any("environments/prod%20env" in " ".join(c) for c in calls), calls)

    def test_custom_config_path_works_from_subdirectory(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            repo_dir, _, _, env = make_repo(
                Path(d), state, config=None
            )
            sub = repo_dir / "nested"
            sub.mkdir()
            (sub / "custom.json").write_text(json.dumps(default_project_config()))
            res = run_ext(["--config", "custom.json"], sub, env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_release_enabled_false_skips_release_items_even_with_release_yml(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = default_project_config()
            cfg["release"] = {"enabled": False}
            state = healthy_public_project_state()
            state["rulesets"] = []
            state["environments"] = {}
            state["immutable_releases"] = False
            repo_dir, _, _, env = make_repo(
                Path(d), state, cfg, with_release_yml=True
            )
            res = run_ext([], repo_dir, env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertNotIn("Immutable releases", res.stdout)

    def test_apply_without_app_flags_reports_drift_when_secrets_missing(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["secrets"]["dependabot"] = {}
            repo_dir, _, _, env = make_repo(
                Path(d), state, default_project_config()
            )
            res = run_ext(["--apply"], repo_dir, env)
            self.assertEqual(res.returncode, 1, res.stdout)
            self.assertIn("DRIFT   Merge App secrets (dependabot)", res.stdout)

    def test_release_environment_apply_preserves_reviewers_and_wait_timer(self):
        with tempfile.TemporaryDirectory() as d:
            state = healthy_public_project_state()
            state["environments"]["release"] = {
                "can_admins_bypass": False,
                "protection_rules": [
                    {"type": "wait_timer", "wait_timer": 5},
                    {
                        "type": "required_reviewers",
                        "prevent_self_review": True,
                        "reviewers": [{"type": "User", "reviewer": {"id": 42}}],
                    },
                ],
                "deployment_branch_policy": None,
                "policies": [],
            }
            repo_dir, state_path, _, env = make_repo(
                Path(d), state, default_project_config()
            )
            res = run_ext(["--apply"], repo_dir, env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            final = json.loads(state_path.read_text())
            put_body = final["environments"]["release"]["_last_put"]
            self.assertEqual(put_body["wait_timer"], 5)
            self.assertTrue(put_body["prevent_self_review"])
            self.assertFalse(put_body["can_admins_bypass"])
            self.assertEqual(put_body["reviewers"], [{"type": "User", "id": 42}])


if __name__ == "__main__":
    unittest.main()

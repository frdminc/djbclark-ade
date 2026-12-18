"""Native Git fork integration. Trusted callers supply specs and policy authority.

`plan` and `apply` have no mutation grant. `patch` is the only unattended
command: a stable patch bump on the four enrolled merge forks, a pull request,
and GitHub auto-merge once a required status check exists. It does not install
or activate anything. Candidate input never supplies authority.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Protocol

from ade_forks import load_policy


class Held(ValueError):
    """Operation safely stopped; workspace diagnostics remain intact."""


@dataclass(frozen=True)
class SyncSpec:
    component: str
    fork: str
    upstream: str
    base_ref: str = "refs/heads/main"
    channel: str = "stable"
    strategy: str = "merge"
    tag_prefix: str | None = None


@dataclass(frozen=True)
class Plan:
    spec: SyncSpec
    base: str
    upstream_ref: str
    upstream_object: str
    upstream_commit: str
    branch: str


class Authority(Protocol):
    def permits(self, spec: SyncSpec, operation: str) -> bool:
        """Re-read trusted enrollment and operation policy, never candidate data."""


class DenyPolicy:
    def permits(self, spec: SyncSpec, operation: str) -> bool:
        return False


# The patch job may open a pull request only for these stable merge forks.
PATCH_COMPONENTS = frozenset({"paseo", "baton", "pr-radar", "session-recovery"})
PATCH_OPERATIONS = frozenset({"stage", "publish", "pull-request", "auto-merge", "app-token-ci"})
_VERSION = re.compile(r"v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
_SKIP_REASONS = frozenset({"not_patch_release", "already_integrated"})


def release_version(tag: str, prefix: str | None = None) -> tuple[int, int, int] | None:
    """Major.minor.patch, optional v, optional enrolled tag prefix. No prerelease."""
    if not isinstance(tag, str):
        return None
    body = tag
    if prefix:
        if not body.startswith(prefix):
            return None
        body = body[len(prefix):]
    match = _VERSION.fullmatch(body)
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def is_patch_bump(previous: tuple[int, int, int], candidate: tuple[int, int, int]) -> bool:
    """Same major and minor, and a strictly higher patch."""
    return (previous[0] == candidate[0] and previous[1] == candidate[1]
            and candidate[2] > previous[2])


class PatchCiAuthority:
    """Re-read enrollment. The App-token attestation is an environment fact, not a flag.

    GH_TOKEN must be set and must differ from GITHUB_TOKEN when that is also set,
    so the default Actions token is not treated as the fork App token.
    """

    def permits(self, spec: SyncSpec, operation: str) -> bool:
        if operation not in PATCH_OPERATIONS or not isinstance(spec, SyncSpec):
            return False
        if os.environ.get("ADE_FORK_APP_TOKEN_CI") != "1":
            return False
        token = os.environ.get("GH_TOKEN") or ""
        actions = os.environ.get("GITHUB_TOKEN") or ""
        if not token or (actions and token == actions):
            return False
        if spec.component not in PATCH_COMPONENTS or spec.channel != "stable" or spec.strategy != "merge":
            return False
        try:
            rows = load_policy()
        except (OSError, ValueError):
            return False
        row = next((item for item in rows if item.get("id") == spec.component), None)
        if row is None:
            return False
        return (row.get("strategy") == "merge" and row.get("channel") == "stable"
                and row.get("fork") == spec.fork and row.get("upstream") == spec.upstream
                and row.get("tag_prefix") == spec.tag_prefix)


class Runner:
    def __call__(self, argv: list[str], cwd: Path | None = None):
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_MERGE_AUTOEDIT="no")
        return subprocess.run(argv, cwd=cwd, env=env, capture_output=True,
                              text=True, timeout=120, shell=False, check=False)


class Sync:
    def __init__(self, runner=None, authority=None, *, use_gh_cache: bool | None = None, gh_cache_dir: Path | str | None = None):
        self.runner = runner or Runner()
        self.authority = authority or DenyPolicy()
        self._use_gh_cache = (runner is None) if use_gh_cache is None else bool(use_gh_cache)
        self._gh_cache_dir = gh_cache_dir

    def _gh_rest_get(self, path: str) -> str:
        if not self._use_gh_cache:
            return self.run(["gh", "api", path]).stdout
        bin_dir = str(Path(__file__).resolve().parent)
        if bin_dir not in sys.path:
            sys.path.insert(0, bin_dir)
        import ade_gh_cache  # noqa: PLC0415

        def _raw_runner(argv: list[str]) -> tuple[int, str, str]:
            r = self.runner(["gh", *argv], None)
            if (not isinstance(r, subprocess.CompletedProcess) or type(r.returncode) is not int
                    or not isinstance(r.stdout, str) or not isinstance(r.stderr, str)):
                raise Held("malformed_runner_output")
            return r.returncode, r.stdout, r.stderr

        try:
            res = ade_gh_cache.cached_rest_get(
                path,
                runner=_raw_runner,
                reserve_min_ratio=ade_gh_cache.DEFAULT_RESERVE_RATIO,
                cache_dir=self._gh_cache_dir,
            )
        except ade_gh_cache.RestReserveLowError as exc:
            raise Held("github_rest_reserve_low") from exc
        except ade_gh_cache.GhCacheError as exc:
            raise Held("command_failed:gh") from exc
        if res.status != 200:
            raise Held("command_failed:gh")
        return res.body

    def run(self, argv, cwd=None, allowed=(0,)):
        r = self.runner(argv, cwd)
        if (not isinstance(r, subprocess.CompletedProcess) or type(r.returncode) is not int
                or not isinstance(r.stdout, str) or not isinstance(r.stderr, str)):
            raise Held("malformed_runner_output")
        if r.returncode not in allowed:
            raise Held("command_failed:" + argv[0])
        return r

    def git(self, workspace, *args):
        return self.run(["git", *args], workspace).stdout.strip()

    def sha(self, value):
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value):
            raise Held("invalid_commit_identity")
        return value

    def validate(self, spec):
        if not isinstance(spec, SyncSpec):
            raise Held("invalid_spec")
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", spec.component):
            raise Held("invalid_component")
        for url in (spec.fork, spec.upstream):
            if not re.fullmatch(r"https://github.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", url):
                raise Held("invalid_repository_identity")
        if spec.fork.lower() == spec.upstream.lower():
            raise Held("upstream_publication_forbidden")
        self.ref(spec.base_ref)
        if not spec.base_ref.startswith("refs/heads/"):
            raise Held("invalid_base_ref")
        if spec.tag_prefix is not None:
            if (not isinstance(spec.tag_prefix, str)
                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]*", spec.tag_prefix)
                    or spec.tag_prefix.endswith("/")
                    or ".." in spec.tag_prefix
                    or "//" in spec.tag_prefix):
                raise Held("invalid_tag_prefix")

    def ref(self, ref):
        if not isinstance(ref, str) or not ref.startswith("refs/"):
            raise Held("invalid_ref")
        self.run(["git", "check-ref-format", ref])
        return ref

    def remote(self, url, ref):
        self.ref(ref)
        out = self.run(["git", "ls-remote", "--", url, ref, ref + "^{}"]).stdout
        rows = {}
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) != 2 or parts[1] in rows or parts[1] not in (ref, ref + "^{}"):
                raise Held("malformed_remote_output")
            rows[parts[1]] = self.sha(parts[0])
        if ref not in rows:
            raise Held("missing_ref")
        return rows[ref], rows.get(ref + "^{}", rows[ref])

    def discover(self, spec):
        self.validate(spec)
        if spec.strategy != "merge":
            raise Held("owner_managed_adapter_required")
        if spec.channel == "stable":
            slug = spec.upstream.split("github.com/")[1]
            if spec.tag_prefix is None:
                raw_rel = self._gh_rest_get("repos/" + slug + "/releases/latest")
                try:
                    release = json.loads(raw_rel)
                    if (not isinstance(release, dict)
                            or release.get("draft") is not False or release.get("prerelease") is not False
                            or not isinstance(release.get("tag_name"), str)):
                        raise Held("stable_release_unavailable")
                    ref = "refs/tags/" + release["tag_name"]
                except (ValueError, AttributeError) as exc:
                    raise Held("stable_release_unavailable") from exc
            else:
                raw_rels = self._gh_rest_get("repos/" + slug + "/releases?per_page=100")
                try:
                    releases = json.loads(raw_rels)
                    if not isinstance(releases, list):
                        raise Held("stable_release_unavailable")
                    tag_re = re.compile(re.escape(spec.tag_prefix) + r"v?\d+(?:[._-][A-Za-z0-9]+)*\Z")
                    matches = [
                        rel for rel in releases
                        if (isinstance(rel, dict)
                            and rel.get("draft") is False
                            and rel.get("prerelease") is False
                            and isinstance(rel.get("tag_name"), str)
                            and tag_re.fullmatch(rel["tag_name"]))
                    ]
                    if not matches:
                        raise Held("stable_release_unavailable")
                    best = max(
                        enumerate(matches),
                        key=lambda pair: (
                            str(pair[1].get("created_at") or ""),
                            str(pair[1].get("published_at") or ""),
                            -pair[0],
                        ),
                    )[1]
                    ref = "refs/tags/" + best["tag_name"]
                except (ValueError, AttributeError, TypeError) as exc:
                    raise Held("stable_release_unavailable") from exc
        elif spec.channel.startswith("branch:"):
            ref = "refs/heads/" + spec.channel.removeprefix("branch:")
        else:
            raise Held("unsupported_channel")
        base = self.remote(spec.fork, spec.base_ref)[1]
        obj, commit = self.remote(spec.upstream, ref)
        key = hashlib.sha256((base + obj + commit).encode()).hexdigest()[:24]
        return Plan(spec, base, ref, obj, commit, f"ade-sync/{spec.component}/{key}")

    def unchanged(self, plan):
        if self.remote(plan.spec.fork, plan.spec.base_ref)[1] != plan.base:
            raise Held("fork_base_changed")
        if self.remote(plan.spec.upstream, plan.upstream_ref) != (plan.upstream_object, plan.upstream_commit):
            raise Held("upstream_ref_changed")

    def prs(self, spec):
        raw = self.run(["gh", "pr", "list", "--repo", spec.fork, "--state", "open",
                        "--limit", "1000", "--json", "url,headRefName,headRefOid,baseRefName"]).stdout
        try:
            rows = json.loads(raw)
            if not isinstance(rows, list) or len(rows) >= 1000:
                raise Held("ambiguous_pr_inventory")
            for row in rows:
                if (not isinstance(row, dict) or not all(isinstance(row.get(k), str) for k in
                        ("url", "headRefName", "headRefOid", "baseRefName"))):
                    raise Held("malformed_pr_output")
                self.sha(row["headRefOid"])
            return rows
        except (ValueError, TypeError) as exc:
            raise Held("malformed_pr_output") from exc

    def apply(self, plan, workspace, publication_remote, *, unattended=False):
        """Caller exclusively owns workspace; lock serializes this API's retries.

        Trusted authority must bind the complete spec, exact operation and caller.
        No candidate file, CLI flag or receipt is accepted as authority.
        """
        self.validate(plan.spec)
        for operation in ("stage", "publish", "pull-request"):
            if self.authority.permits(plan.spec, operation) is not True:
                raise Held("policy_authority_unavailable:" + operation)
        if unattended and self.authority.permits(plan.spec, "app-token-ci") is not True:
            raise Held("github_app_token_required")
        if plan.spec.strategy != "merge":
            raise Held("owner_managed_adapter_required")
        if publication_remote != plan.spec.fork:
            raise Held("wrong_publication_remote")
        workspace = Path(workspace).resolve()
        lock = workspace.parent / (workspace.name + ".fork-sync.lock")
        # Keep one inode permanently: unlinking permits concurrent owners of
        # different inodes at the same pathname. Kernel releases flock on death.
        fd = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise Held("workspace_locked") from exc
            return self._apply(plan, workspace, unattended=unattended)
        finally:
            os.close(fd)

    def mutation_authority(self, spec, operation, unattended):
        if self.authority.permits(spec, operation) is not True:
            raise Held("policy_authority_unavailable:" + operation)
        if unattended and self.authority.permits(spec, "app-token-ci") is not True:
            raise Held("github_app_token_required")

    def _apply(self, p, w, *, unattended=False):
        s = p.spec
        if self.git(w, "status", "--porcelain", "--untracked-files=all"):
            raise Held("dirty_workspace")
        if self.git(w, "rev-parse", "--is-shallow-repository") != "false":
            raise Held("complete_ancestry_required")
        self.unchanged(p)
        self.sha(p.base); self.sha(p.upstream_commit); self.sha(p.upstream_object)
        expected = "ade-sync/" + s.component + "/" + hashlib.sha256(
            (p.base + p.upstream_object + p.upstream_commit).encode()).hexdigest()[:24]
        if p.branch != expected:
            raise Held("invalid_candidate_branch")
        rows = self.prs(s)
        # Conservative: all open PRs to this integration base are exclusive.
        active = [r for r in rows if r["baseRefName"] == s.base_ref.removeprefix("refs/heads/")]
        if any(r["headRefName"] != p.branch for r in active) or len(active) > 1:
            raise Held("unrelated_active_pr")
        existing = self.run(["git", "ls-remote", "--", s.fork, "refs/heads/" + p.branch]).stdout.strip()
        if existing:
            parts = existing.split("\t")
            if len(parts) != 2 or parts[1] != "refs/heads/" + p.branch:
                raise Held("malformed_candidate_ref")
            head = self.sha(parts[0])
            self.git(w, "fetch", "--no-tags", "--", s.fork, "refs/heads/" + p.branch)
            if self.git(w, "rev-parse", "FETCH_HEAD") != head:
                raise Held("candidate_changed")
            # Require our exact two-parent merge, never trust a branch name alone.
            parents = self.git(w, "show", "-s", "--format=%P", head).split()
            if parents != [p.base, p.upstream_commit]:
                raise Held("candidate_identity_mismatch")
        else:
            if active:
                raise Held("missing_candidate_branch")
            current = self.sha(self.git(w, "rev-parse", "HEAD"))
            branch_result = self.run(["git", "symbolic-ref", "--quiet", "--short", "HEAD"],
                                     w, allowed=(0, 1))
            local_branch = branch_result.stdout.strip()
            if branch_result.returncode == 1:
                if local_branch or branch_result.stderr.strip():
                    raise Held("unexpected_symbolic_ref_result")
                local_branch = None  # clean exact-commit CI/task checkout
            elif not local_branch:
                raise Held("unexpected_symbolic_ref_result")
            if local_branch == p.branch:
                if self.git(w, "show", "-s", "--format=%P", current).split() != [p.base, p.upstream_commit]:
                    raise Held("candidate_identity_mismatch")
                head = current
            else:
                if current != p.base:
                    raise Held("workspace_base_mismatch")
                self.git(w, "fetch", "--no-tags", "--", s.upstream, p.upstream_ref)
                if self.git(w, "rev-parse", "FETCH_HEAD^{commit}") != p.upstream_commit:
                    raise Held("upstream_ref_changed")
                self.git(w, "switch", "-c", p.branch)
                result = self.run(["git", "-c", "core.hooksPath=/dev/null", "merge", "--no-ff", "--no-edit",
                                   "-m", "Integrate exact upstream candidate", p.upstream_commit], w, allowed=(0, 1))
                if result.returncode:
                    # MERGE_HEAD, index stages, worktree and Git messages survive.
                    (w.parent / (w.name + ".fork-sync-conflict.txt")).write_text(result.stdout + result.stderr)
                    raise Held("merge_conflict_diagnostics_retained")
                head = self.sha(self.git(w, "rev-parse", "HEAD"))
                if self.git(w, "show", "-s", "--format=%P", head).split() != [p.base, p.upstream_commit]:
                    raise Held("no_new_integration")
            self.unchanged(p)
            self.mutation_authority(s, "publish", unattended)
            # Normal Git push only; no force or default-branch refspec.
            self.git(w, "push", "--no-follow-tags", "--recurse-submodules=no",
                     s.fork, head + ":refs/heads/" + p.branch)
        self.unchanged(p)
        if active:
            if active[0]["headRefOid"] != head:
                raise Held("pr_head_changed")
            url = active[0]["url"]
        else:
            self.mutation_authority(s, "pull-request", unattended)
            url = self.run(["gh", "pr", "create", "--repo", s.fork,
                "--head", p.branch, "--base", s.base_ref.removeprefix("refs/heads/"),
                "--title", "Integrate upstream for " + s.component,
                "--body", f"Base: {p.base}\nUpstream: {p.upstream_commit}\nCandidate: {head}\n"
                "Qualification pending for this exact head. Normal CI and required review must pass. "
                "No adversary verdict supplied; obtain review before merge."]).stdout.strip()
        if not re.fullmatch(re.escape(s.fork) + r"/pull/[0-9]+", url):
            raise Held("malformed_pr_url")
        return {"status": "pr_pending", "head": head, "base": p.base,
                "upstream": p.upstream_commit, "pr": url, "qualified": False}

    def _ancestor(self, workspace, commit, base):
        result = self.run(["git", "merge-base", "--is-ancestor", commit, base], workspace, allowed=(0, 1))
        if result.returncode not in (0, 1):
            raise Held("command_failed:git")
        return result.returncode == 0

    def _version_tags(self, spec, workspace):
        """Fetch upstream tags into a private namespace and return name -> commit."""
        listed = self.run(["git", "ls-remote", "--tags", "--", spec.upstream]).stdout
        remote = {}
        for line in listed.splitlines():
            parts = line.split("\t")
            if len(parts) != 2 or not parts[1].startswith("refs/tags/"):
                raise Held("malformed_remote_output")
            name = parts[1][len("refs/tags/"):]
            if name.endswith("^{}"):
                name = name[:-3]
                remote.setdefault(name, {})["peel"] = self.sha(parts[0])
            else:
                remote.setdefault(name, {})["object"] = self.sha(parts[0])
        self.git(workspace, "fetch", "--no-tags", "--", spec.upstream,
                 "refs/tags/*:refs/tags/ade-upstream/*")
        shown = self.run(["git", "for-each-ref",
                          "--format=%(refname)%00%(objectname)%00%(*objectname)",
                          "refs/tags/ade-upstream"], workspace).stdout
        local = {}
        for line in shown.splitlines():
            fields = line.split("\0")
            if len(fields) != 3 or not fields[0].startswith("refs/tags/ade-upstream/"):
                raise Held("malformed_remote_output")
            name = fields[0][len("refs/tags/ade-upstream/"):]
            local[name] = self.sha(fields[2] or fields[1])
        commits = {}
        for name, row in remote.items():
            if "object" not in row or release_version(name, spec.tag_prefix) is None:
                continue
            commit = row.get("peel", row["object"])
            if local.get(name) != commit:
                raise Held("upstream_ref_changed")
            commits[name] = commit
        return commits

    def patch_release(self, plan, workspace):
        """Open a pull request only for a patch bump, then arm auto-merge.

        A minor, major, unknown base, or already-integrated tag does not push.
        Auto-merge is armed only when the base branch has a required status check.
        """
        spec = plan.spec
        self.validate(spec)
        if spec.component not in PATCH_COMPONENTS:
            raise Held("patch_component_not_enrolled")
        for operation in ("stage", "publish", "pull-request", "app-token-ci"):
            if self.authority.permits(spec, operation) is not True:
                raise Held("policy_authority_unavailable:" + operation)
        workspace = Path(workspace)
        self.git(workspace, "fetch", "--no-tags", "--", spec.upstream, plan.upstream_ref)
        if self.git(workspace, "rev-parse", "FETCH_HEAD^{commit}") != plan.upstream_commit:
            raise Held("upstream_ref_changed")
        candidate = plan.upstream_ref.removeprefix("refs/tags/")
        candidate_version = release_version(candidate, spec.tag_prefix)
        if candidate_version is None:
            raise Held("not_patch_release")
        if self._ancestor(workspace, plan.upstream_commit, plan.base):
            raise Held("already_integrated")
        tags = self._version_tags(spec, workspace)
        best_name, best_version = None, None
        for name, commit in tags.items():
            version = release_version(name, spec.tag_prefix)
            if version is None or not self._ancestor(workspace, commit, plan.base):
                continue
            if best_version is None or version > best_version:
                best_name, best_version = name, version
        if best_version is None or not is_patch_bump(best_version, candidate_version):
            raise Held("integrated_tag_unknown" if best_version is None else "not_patch_release")
        result = self.apply(plan, workspace, spec.fork, unattended=True)
        self.arm_auto_merge(spec, result["pr"])
        return {**result, "previous_tag": best_name, "auto_merge": "armed", "qualified": False}

    def arm_auto_merge(self, spec, pr_url):
        if self.authority.permits(spec, "auto-merge") is not True:
            raise Held("policy_authority_unavailable:auto-merge")
        if not re.fullmatch(re.escape(spec.fork) + r"/pull/[0-9]+", pr_url):
            raise Held("malformed_pr_url")
        slug = spec.fork.split("github.com/")[1]
        branch = spec.base_ref.removeprefix("refs/heads/")
        response = self.run(["gh", "api", "--method", "GET",
                             f"repos/{slug}/branches/{branch}/protection"], allowed=(0, 1))
        contexts = []
        if response.returncode == 0:
            try:
                protection = json.loads(response.stdout)
            except ValueError as exc:
                raise Held("required_check_absent") from exc
            checks = protection.get("required_status_checks") if isinstance(protection, dict) else None
            raw = checks.get("contexts") if isinstance(checks, dict) else None
            if isinstance(raw, list):
                contexts = [item for item in raw if isinstance(item, str) and item]
            if not contexts and isinstance(checks, dict) and isinstance(checks.get("checks"), list):
                for item in checks["checks"]:
                    if isinstance(item, dict) and isinstance(item.get("context"), str) and item["context"]:
                        contexts.append(item["context"])
                    elif isinstance(item, str) and item:
                        contexts.append(item)
        if not contexts:
            raise Held("required_check_absent")
        self.run(["gh", "pr", "merge", pr_url, "--repo", slug, "--auto", "--merge"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "apply", "patch"))
    parser.add_argument("--id", required=True)
    parser.add_argument("--workspace", default=None)
    args = parser.parse_args(argv)
    try:
        if args.command == "patch" and os.environ.get("ADE_FORK_APP_TOKEN_CI") != "1":
            raise Held("github_app_token_required")
        rows = load_policy()  # fixed module-relative trusted path
        row = next((r for r in rows if r["id"] == args.id), None)
        if row is None:
            raise Held("component_not_enrolled")
        if args.command == "apply":
            raise Held("policy_authority_unavailable:foundation_has_no_operation_grants")
        # The registry has no base-ref authority yet; inspect GitHub's default.
        sync = Sync(authority=PatchCiAuthority()) if args.command == "patch" else Sync()
        raw = sync.run(["gh", "api", "repos/" + row["fork"].split("github.com/")[1]]).stdout
        repo = json.loads(raw)
        spec = SyncSpec(row["id"], row["fork"], row["upstream"],
                        "refs/heads/" + repo["default_branch"], row["channel"], row["strategy"],
                        tag_prefix=row.get("tag_prefix"))
        plan = sync.discover(spec)
        if args.command == "plan":
            print(json.dumps({"status": "planned", "authorized": False, "plan": asdict(plan)}))
            return 0
        if not args.workspace:
            raise Held("workspace_required")
        try:
            result = sync.patch_release(plan, args.workspace)
        except Held as exc:
            if str(exc) in _SKIP_REASONS:
                print(json.dumps({"status": "skipped", "reason": str(exc), "authorized": False}))
                return 0
            raise
        print(json.dumps({**result, "authorized": False}))
        return 0
    except (Held, ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(json.dumps({"status": "held", "reason": str(exc), "authorized": False}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

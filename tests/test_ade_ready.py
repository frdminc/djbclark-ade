"""Unit and temp-git integration tests for bin/ade_ready.py and bin/ade-ready (docs/parallel-dev.md VI)."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Optional, Sequence

ROOT = Path(__file__).resolve().parent.parent
BIN_READY = ROOT / "bin" / "ade-ready"
sys.path.insert(0, str(ROOT / "bin"))

import ade_ready  # noqa: E402


def _git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in ade_ready._GIT_LOCATION_VARS}
    env["GIT_AUTHOR_NAME"] = "Test Agent"
    env["GIT_AUTHOR_EMAIL"] = "test@example.invalid"
    env["GIT_COMMITTER_NAME"] = "Test Agent"
    env["GIT_COMMITTER_EMAIL"] = "test@example.invalid"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-c", "core.fsmonitor=", "-c", "core.fsmonitorHook=", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env=_git_env(),
    )


def _init_repo(
    repo: Path,
    *,
    origin: str = "https://github.com/frdminc/demo-repo.git",
    default_branch: str = "master",
) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", default_branch)
    if origin:
        _git(repo, "remote", "add", "origin", origin)
    (repo / "docs" / "queue.d" / "carried").mkdir(parents=True, exist_ok=True)
    (repo / "docs" / "queue.d" / "carried" / "_section.md").write_text("## Carried\n", encoding="utf-8")
    (repo / "README.md").write_text("demo\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    if origin:
        head_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
        _git(repo, "update-ref", f"refs/remotes/origin/{default_branch}", head_sha)
        _git(repo, "symbolic-ref", "refs/remotes/origin/HEAD", f"refs/remotes/origin/{default_branch}")


def _write_fragment(
    repo: Path,
    item_id: str,
    slug: str,
    title: str,
    *,
    section: str = "carried",
    status: str = "open",
    files: Optional[Sequence[str]] = None,
    shared: Optional[Sequence[str]] = None,
    deps: Optional[Sequence[str]] = None,
    kind: str = "",
    order: Optional[int] = None,
    extra_body: str = "details here.",
) -> Path:
    sdir = repo / "docs" / "queue.d" / section
    sdir.mkdir(parents=True, exist_ok=True)
    lines = ["---", f"id: {item_id}", f"status: {status}"]
    if order is not None:
        lines.append(f"order: {order}")
    if kind:
        lines.append(f"kind: {kind}")
    if files is not None:
        lines.append("files: [" + ", ".join(f'"{p}"' for p in files) + "]")
    if shared is not None:
        lines.append("shared: [" + ", ".join(f'"{p}"' for p in shared) + "]")
    if deps is not None:
        lines.append("deps: [" + ", ".join(f'"{d}"' for d in deps) + "]")
    lines.append("---")
    lines.append(f"**{title}**: {extra_body}")
    path = sdir / f"{item_id}-{slug}.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _write_claim(
    state_dir: Path,
    claim_id: str,
    *,
    path: Path,
    repo_origin: str = "https://github.com/frdminc/demo-repo.git",
    owner_agent: str = "worker-alpha",
    state: str = "active",
    expires_at: Optional[str] = "2099-01-01T00:00:00Z",
    files: Any = None,
    shared: Any = None,
    slice_name: str = "",
    manifest: str = "",
) -> Path:
    cdir = state_dir / "claims"
    cdir.mkdir(parents=True, exist_ok=True)
    rec: dict[str, Any] = {
        "v": 1,
        "id": claim_id,
        "path": str(path.resolve()) if path.exists() else str(path),
        "repo_origin": repo_origin,
        "branch": f"branch-{claim_id}",
        "base_sha": "0" * 40,
        "owner": {"record": owner_agent, "session": None, "agent": owner_agent, "model": "test"},
        "lead": None,
        "allow": [],
        "role": "worker",
        "purpose": "test",
        "created_at": "2026-12-20T00:00:00Z",
        "created_by": "test",
        "state": state,
        "released_at": None,
        "inherited_dirt_patch": None,
        "expires_at": expires_at,
    }
    if files is not None:
        rec["files"] = files
    if shared is not None:
        rec["shared"] = shared
    if slice_name:
        rec["slice"] = slice_name
    if manifest:
        rec["manifest"] = manifest
    target = cdir / f"{claim_id}.json"
    target.write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return target


def _run_cli(*args: str, env_extra: Optional[dict[str, str]] = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, str(BIN_READY), *args],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )


def _snapshot_tree(root: Path) -> dict[str, tuple[int, int]]:
    if not root.exists():
        return {}
    snap: dict[str, tuple[int, int]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            p = Path(dirpath) / name
            st = os.lstat(p)
            snap[str(p.relative_to(root))] = (st.st_size, st.st_mtime_ns)
    return snap


class AdeReadyClassificationTests(unittest.TestCase):
    def test_all_four_states_json_and_table_and_filter(self) -> None:
        with TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            state = base / "state"
            _init_repo(repo)
            _write_fragment(repo, "10", "ready-item", "Ready task", files=["bin/a.py"])
            _write_fragment(repo, "11", "claimed-item", "Claimed task", files=["bin/b.py"])
            _write_fragment(repo, "12", "blocked-item", "Blocked task", files=["bin/c.py"], deps=["carried:10"])
            _write_fragment(repo, "13", "unscoped-item", "Unscoped task")
            _write_fragment(repo, "14", "docs-only", "Docs quick fix", kind="docs")
            _write_claim(state, "c-b", path=repo, files=["bin/b.py"], slice_name="slice-b")

            res_json = _run_cli("--repo", str(repo), "--state-dir", str(state), "--json")
            self.assertEqual(res_json.returncode, 0, res_json.stderr)
            data = json.loads(res_json.stdout)
            self.assertEqual(data["counts"], {"ready": 2, "claimed": 1, "blocked": 1, "unscoped": 1, "total": 5})
            by_id = {it["id"]: it for it in data["items"]}
            self.assertEqual(by_id["10"]["state"], "ready")
            self.assertEqual(by_id["10"]["blocked_by"], [])
            self.assertEqual(by_id["10"]["pr"], None)
            self.assertEqual(by_id["14"]["state"], "ready")
            self.assertEqual(by_id["11"]["state"], "claimed")
            self.assertEqual(by_id["11"]["blocked_by"][0]["kind"], "files")
            self.assertEqual(by_id["11"]["blocked_by"][0]["claim"], "c-b")
            self.assertEqual(by_id["11"]["blocked_by"][0]["pair"], ["bin/b.py", "bin/b.py"])
            self.assertEqual(by_id["12"]["state"], "blocked")
            self.assertEqual(by_id["12"]["blocked_by"], [{"kind": "dep", "ref": "carried:10"}])
            self.assertEqual(by_id["13"]["state"], "unscoped")

            # Human table lists unscoped apart from scoped rows.
            res_tbl = _run_cli("--repo", str(repo), "--state-dir", str(state))
            self.assertEqual(res_tbl.returncode, 0, res_tbl.stderr)
            self.assertIn("2 ready, 1 claimed, 1 blocked, 1 unscoped", res_tbl.stdout)
            self.assertIn("Unscoped (1 without files:):", res_tbl.stdout)
            unscoped_pos = res_tbl.stdout.index("Unscoped (1 without files:):")
            self.assertLess(res_tbl.stdout.index("| 10 | ready |"), unscoped_pos)
            self.assertGreater(res_tbl.stdout.index("| 13 | unscoped |"), unscoped_pos)

            # State filter (--state / --filter).
            res_ready = _run_cli("--repo", str(repo), "--state-dir", str(state), "--filter", "ready", "--json")
            self.assertEqual(res_ready.returncode, 0)
            filtered = json.loads(res_ready.stdout)
            self.assertEqual({it["id"] for it in filtered["items"]}, {"10", "14"})
            self.assertEqual(filtered["counts"]["total"], 2)

    def test_kind_docs_with_deps_stays_unscoped_and_shared_overlap_marks_claimed(self) -> None:
        with TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            state = base / "state"
            _init_repo(repo)
            _write_fragment(repo, "1", "prereq", "Prereq", files=["bin/x.py"])
            _write_fragment(repo, "2", "docs-with-dep", "Docs with dep", kind="docs", deps=["carried:1"])
            _write_fragment(repo, "3", "docs-shared", "Docs shared overlap", kind="docs", shared=["docs/note.md"])
            _write_claim(state, "c-doc", path=repo, files=["docs/note.md"])

            report = ade_ready.evaluate_ready(repo, state_dir=state)
            by_id = {it["id"]: it for it in report["items"]}
            self.assertEqual(by_id["2"]["state"], "unscoped")
            self.assertEqual(by_id["2"]["blocked_by"], [{"kind": "dep", "ref": "carried:1"}])
            self.assertEqual(by_id["3"]["state"], "claimed")

    def test_both_dep_and_claim_blockers_recorded_and_state_is_blocked(self) -> None:
        with TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            state = base / "state"
            _init_repo(repo)
            _write_fragment(repo, "10", "base", "Base item", files=["bin/base.py"])
            _write_fragment(repo, "20", "child", "Child item", files=["bin/child.py"], deps=["carried:10"])
            _write_claim(state, "c-child", path=repo, files=["bin/*.py"])

            report = ade_ready.evaluate_ready(repo, state_dir=state)
            child = {it["id"]: it for it in report["items"]}["20"]
            self.assertEqual(child["state"], "blocked")
            kinds = [b["kind"] for b in child["blocked_by"]]
            self.assertEqual(kinds, ["dep", "files"])

    def test_pairwise_ready_overlaps_annotated_without_changing_state(self) -> None:
        with TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            state = base / "state"
            _init_repo(repo)
            _write_fragment(repo, "10", "first", "First", files=["bin/foo.py"])
            _write_fragment(repo, "11", "second", "Second", files=["bin/*.py"])

            report = ade_ready.evaluate_ready(repo, state_dir=state)
            by_id = {it["id"]: it for it in report["items"]}
            self.assertEqual(by_id["10"]["state"], "ready")
            self.assertEqual(by_id["11"]["state"], "ready")
            self.assertEqual(len(report["ready_overlaps"]), 1)
            self.assertEqual(set(report["ready_overlaps"][0]["items"]), {"10", "11"})

            table = ade_ready.format_table(report)
            self.assertIn("Ready-set overlaps (1; cannot run concurrently):", table)


class AdeReadyClaimsOverlapTests(unittest.TestCase):
    def test_files_shared_symlink_malformed_and_cross_repo_rules(self) -> None:
        with TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo-a"
            other_repo = base / "repo-b"
            state = base / "state"
            _init_repo(repo, origin="https://github.com/frdminc/repo-a.git")
            _init_repo(other_repo, origin="https://github.com/frdminc/repo-b.git")

            # Track CLAUDE.md -> AGENTS.md symlink in repo-a.
            (repo / "AGENTS.md").write_text("# agents\n", encoding="utf-8")
            os.symlink("AGENTS.md", repo / "CLAUDE.md")
            _git(repo, "add", "AGENTS.md", "CLAUDE.md")
            _git(repo, "commit", "-m", "add AGENTS and CLAUDE symlink")

            _write_fragment(repo, "1", "f-vs-f", "Files vs files", files=["bin/one.py"])
            _write_fragment(repo, "2", "f-vs-s", "Files vs shared", files=["changelog.d/foo.md"])
            _write_fragment(repo, "3", "s-vs-s", "Shared vs shared", files=["bin/clean.py"], shared=["changelog.d/*"])
            _write_fragment(repo, "4", "symlink", "CLAUDE symlink", files=["CLAUDE.md"])
            _write_fragment(repo, "5", "cross-repo", "Cross repo file", files=["bin/other.py"])
            _write_fragment(repo, "6", "expired-rel", "Expired and released", files=["bin/old.py"])
            _write_fragment(repo, "7", "org-move", "Org move match", files=["bin/org.py"])

            _write_claim(state, "c-f", path=repo, repo_origin="https://github.com/frdminc/repo-a.git",
                         files=["bin/one.py"], shared=["changelog.d/*"])
            _write_claim(state, "c-agents", path=repo, repo_origin="https://github.com/frdminc/repo-a.git",
                         files=["AGENTS.md"])
            # Cross-repo claim on repo-b (proven different on disk and stored repo name).
            _write_claim(state, "c-other", path=other_repo, repo_origin="https://github.com/frdminc/repo-b.git",
                         files=["bin/other.py"])
            # Expired and released claims on same repo must NOT block.
            _write_claim(state, "c-exp", path=repo, repo_origin="https://github.com/frdminc/repo-a.git",
                         files=["bin/old.py"], expires_at="2020-01-01T00:00:00Z")
            _write_claim(state, "c-rel", path=repo, repo_origin="https://github.com/frdminc/repo-a.git",
                         files=["bin/old.py"], state="released")
            # Org-move claim (missing worktree, owner changed djbclark -> frdminc, same repo name) MUST still block.
            _write_claim(state, "c-org", path=base / "gone-wt", repo_origin="https://github.com/djbclark/repo-a.git",
                         files=["bin/org.py"])

            report = ade_ready.evaluate_ready(repo, state_dir=state)
            by_id = {it["id"]: it for it in report["items"]}
            self.assertEqual(by_id["1"]["state"], "claimed")
            self.assertEqual(by_id["2"]["state"], "claimed")   # files vs claim's shared overlaps (IX #20)
            self.assertEqual(by_id["3"]["state"], "ready")     # shared vs shared does NOT overlap
            self.assertEqual(by_id["4"]["state"], "claimed")   # CLAUDE.md -> AGENTS.md
            self.assertEqual(by_id["5"]["state"], "ready")     # cross-repo claim ignored
            self.assertEqual(by_id["6"]["state"], "ready")     # expired + released claims ignored
            self.assertEqual(by_id["7"]["state"], "claimed")   # owner-only org change not proof of diff repo

    def test_malformed_stored_claim_field_fails_closed_as_claimed(self) -> None:
        with TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            state = base / "state"
            _init_repo(repo)
            _write_fragment(repo, "10", "any-item", "Any item", files=["bin/anything.py"])
            _write_claim(state, "c-bad-type", path=repo, files=3)

            report = ade_ready.evaluate_ready(repo, state_dir=state)
            item = report["items"][0]
            self.assertEqual(item["state"], "claimed")
            self.assertEqual(item["blocked_by"][0]["claim"], "c-bad-type")
            self.assertIn("invalid stored field", item["blocked_by"][0]["pair"][1])


class AdeReadyFailClosedTests(unittest.TestCase):
    def test_corrupt_claim_file_exits_2(self) -> None:
        with TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            state = base / "state"
            _init_repo(repo)
            _write_fragment(repo, "10", "ok-item", "Ok item", files=["bin/a.py"])
            cdir = state / "claims"
            cdir.mkdir(parents=True)
            (cdir / "corrupt.json").write_text("{not valid json", encoding="utf-8")

            res = _run_cli("--repo", str(repo), "--state-dir", str(state), "--json")
            self.assertEqual(res.returncode, 2)
            self.assertIn("claim registry unreadable", res.stderr)

    def test_invalid_claim_filename_and_non_object_claim_exit_2(self) -> None:
        with TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            state1 = base / "state1"
            state2 = base / "state2"
            _init_repo(repo)
            _write_fragment(repo, "10", "ok-item", "Ok item", files=["bin/a.py"])

            (state1 / "claims").mkdir(parents=True)
            (state1 / "claims" / "bad name!.json").write_text("{}", encoding="utf-8")
            self.assertEqual(_run_cli("--repo", str(repo), "--state-dir", str(state1)).returncode, 2)

            (state2 / "claims").mkdir(parents=True)
            (state2 / "claims" / "listclaim.json").write_text("[]", encoding="utf-8")
            self.assertEqual(_run_cli("--repo", str(repo), "--state-dir", str(state2)).returncode, 2)

    def test_missing_or_symlinked_queue_exits_2(self) -> None:
        with TemporaryDirectory() as td:
            base = Path(td)
            empty_repo = base / "empty"
            empty_repo.mkdir()
            state = base / "state"
            self.assertEqual(_run_cli("--repo", str(empty_repo), "--state-dir", str(state)).returncode, 2)

            repo = base / "symrepo"
            _init_repo(repo)
            target = base / "outside.md"
            target.write_text("---\nid: 1\nstatus: open\n---\n**Outside**: body\n", encoding="utf-8")
            os.symlink(target, repo / "docs" / "queue.d" / "carried" / "1-outside.md")
            res = _run_cli("--repo", str(repo), "--state-dir", str(state))
            self.assertEqual(res.returncode, 2)
            self.assertIn("symlink", res.stderr.lower())

    def test_invalid_glob_patterns_fail_closed_exit_2(self) -> None:
        bad_patterns = [
            "bin/{a,b}.py",
            "-leading-dash.py",
            "../escape.py",
            "/etc/passwd",
            "!negated.py",
            "src/**.py",
            r"win\path.py",
            "docs",  # existing directory without trailing '/'
        ]
        for idx, pat in enumerate(bad_patterns, start=1):
            with self.subTest(pattern=pat), TemporaryDirectory() as td:
                base = Path(td)
                repo = base / "repo"
                state = base / "state"
                _init_repo(repo)
                _write_fragment(repo, str(idx), "bad-glob", "Bad glob", files=[pat])
                res = _run_cli("--repo", str(repo), "--state-dir", str(state), "--json")
                self.assertEqual(res.returncode, 2, f"expected exit 2 for pattern {pat!r}, stdout={res.stdout}")
                self.assertIn("invalid files pattern", res.stderr)

    def _init_full_queue_repo(self, repo: Path) -> None:
        _init_repo(repo)
        qd = repo / "docs" / "queue.d"
        (qd / "_header.md").write_text("# Queue\n\nIntro.\n", encoding="utf-8")
        headings = {
            "stale": "## Stale\n",
            "carried": "## Carried\n",
            "closed": "## Closed\n",
            "done": "## Done\n",
        }
        for sec, heading in headings.items():
            sdir = qd / sec
            sdir.mkdir(parents=True, exist_ok=True)
            (sdir / "_section.md").write_text(heading, encoding="utf-8")

    def test_kind_docs_and_shared_fragment_passes_both_ade_queue_and_ade_ready(self) -> None:
        import ade_queue

        bin_queue = ROOT / "bin" / "ade-queue"
        with TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            state = base / "state"
            self._init_full_queue_repo(repo)
            _write_fragment(
                repo,
                "14",
                "docs-with-shared",
                "Docs update",
                kind="docs",
                shared=["changelog.d/*"],
            )

            self.assertEqual(ade_ready.ALLOWED_KEYS, ade_queue.KEYS)
            _, _, loaded = ade_queue.load(repo)
            self.assertEqual(len(loaded["carried"]), 1)
            self.assertEqual(loaded["carried"][0].kind, "docs")
            self.assertEqual(loaded["carried"][0].shared, ["changelog.d/*"])

            build = subprocess.run(
                [sys.executable, str(bin_queue), "--repo", str(repo), "build"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            check = subprocess.run(
                [sys.executable, str(bin_queue), "--repo", str(repo), "build", "--check"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(check.returncode, 0, check.stderr)

            res = _run_cli("--repo", str(repo), "--state-dir", str(state), "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            self.assertEqual(data["counts"]["ready"], 1)
            self.assertEqual(data["items"][0]["id"], "14")
            self.assertEqual(data["items"][0]["state"], "ready")

    def test_invalid_kind_and_shared_rejected_consistently_by_both_tools(self) -> None:
        bin_queue = ROOT / "bin" / "ade-queue"
        bad_cases = [
            ("empty-kind", "kind:\n"),
            ("uppercase-kind", "kind: Docs\n"),
            ("digit-kind", "kind: 123\n"),
            ("slash-kind", "kind: docs/extra\n"),
            ("non-list-shared", "shared: changelog.d/*\n"),
            ("abs-shared", "shared: [/etc/passwd]\n"),
            ("dotdot-shared", "shared: [a/../b]\n"),
        ]
        for label, extra_line in bad_cases:
            with self.subTest(case=label), TemporaryDirectory() as td:
                base = Path(td)
                repo = base / "repo"
                state = base / "state"
                self._init_full_queue_repo(repo)
                frag = repo / "docs" / "queue.d" / "carried" / "5-bad.md"
                frag.write_text(
                    f"---\nid: 5\nstatus: open\n{extra_line}---\n**Bad {label}**: body.\n",
                    encoding="utf-8",
                )
                q_res = subprocess.run(
                    [sys.executable, str(bin_queue), "--repo", str(repo), "validate"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(q_res.returncode, 1, f"ade-queue should reject {label}: {q_res.stdout}")
                r_res = _run_cli("--repo", str(repo), "--state-dir", str(state), "--json")
                self.assertEqual(r_res.returncode, 2, f"ade-ready should reject {label}: {r_res.stdout}")


class AdeReadyDependencyAndGitLogTests(unittest.TestCase):
    def test_dep_open_vs_landed_in_git_log_vs_typo_warning(self) -> None:
        with TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            state = base / "state"
            _init_repo(repo)

            # Commit carried:100 then delete it in a subsequent commit to simulate landing.
            f100 = _write_fragment(repo, "100", "landed-prereq", "Landed prereq", files=["bin/old.py"])
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "add carried 100")
            f100.unlink()
            _git(repo, "add", "-u")
            _git(repo, "commit", "-m", "complete and delete carried 100")

            # Add open carried:101, dependent 102 (blocked on 101), 103 (landed 100 -> ready, no warning),
            # and 104 (typo 999 -> ready WITH dep_typo warning).
            _write_fragment(repo, "101", "open-prereq", "Open prereq", files=["bin/p101.py"])
            _write_fragment(repo, "102", "blocked-dep", "Blocked on 101", files=["bin/p102.py"], deps=["carried:101"])
            _write_fragment(repo, "103", "landed-dep", "Depends on landed 100", files=["bin/p103.py"], deps=["carried:100"])
            _write_fragment(repo, "104", "typo-dep", "Depends on typo 999", files=["bin/p104.py"], deps=["carried:999"])
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "add test fragments")

            # Also inject bogus GIT_DIR/GIT_WORK_TREE to confirm env leakage is neutralized.
            bogus_env = {"GIT_DIR": str(base / "nonexistent.git"), "GIT_WORK_TREE": str(base / "nonexistent")}
            res = _run_cli("--repo", str(repo), "--state-dir", str(state), "--json", env_extra=bogus_env)
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            by_id = {it["id"]: it for it in data["items"]}

            self.assertEqual(by_id["101"]["state"], "ready")
            self.assertEqual(by_id["102"]["state"], "blocked")
            self.assertEqual(by_id["102"]["blocked_by"], [{"kind": "dep", "ref": "carried:101"}])

            self.assertEqual(by_id["103"]["state"], "ready")
            self.assertEqual(by_id["103"]["warnings"], [])

            self.assertEqual(by_id["104"]["state"], "ready")
            self.assertEqual(len(by_id["104"]["warnings"]), 1)
            self.assertEqual(by_id["104"]["warnings"][0]["code"], "dep_typo")
            self.assertEqual(by_id["104"]["warnings"][0]["ref"], "carried:999")
            self.assertEqual(len(data["warnings"]), 1)
            self.assertEqual(data["warnings"][0]["code"], "dep_typo")

            # Confirm warning also appears in human table output.
            res_tbl = _run_cli("--repo", str(repo), "--state-dir", str(state), env_extra=bogus_env)
            self.assertEqual(res_tbl.returncode, 0)
            self.assertIn("Warnings (1):", res_tbl.stdout)
            self.assertIn("[dep_typo]", res_tbl.stdout)
            self.assertIn("carried:999", res_tbl.stdout)


class AdeReadySliceAndPrTests(unittest.TestCase):
    def _make_fake_gh(self, directory: Path, responses: dict[str, Any]) -> Path:
        script = directory / "fake-gh"
        payload = json.dumps(responses)
        script.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            f"DATA = json.loads({payload!r})\n"
            "args = sys.argv[1:]\n"
            "if args[:2] == ['pr', 'list']:\n"
            "    print(json.dumps(DATA.get('list', [])))\n"
            "    sys.exit(0)\n"
            "if args[:2] == ['pr', 'view']:\n"
            "    num = args[2]\n"
            "    if num in DATA.get('view', {}):\n"
            "        print(json.dumps(DATA['view'][num]))\n"
            "        sys.exit(0)\n"
            "    sys.exit(1)\n"
            "sys.exit(1)\n",
            encoding="utf-8",
        )
        script.chmod(0o755)
        return script

    def test_slice_deps_unrecorded_override_and_opt_in_prs(self) -> None:
        with TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            state = base / "state"
            reports = base / "reports"
            _init_repo(repo, origin="https://github.com/frdminc/demo-repo.git", default_branch="master")

            lead_dir = reports / "lead-1"
            lead_dir.mkdir(parents=True)
            (lead_dir / "slices.json").write_text(
                json.dumps(
                    {
                        "v": 1,
                        "repo": "demo-repo",
                        "manifest": "m1",
                        "slices": [
                            {"name": "unrec", "branch": "feat/unrec"},
                            {"name": "manual", "status": "done"},
                            {"name": "merged-ok", "pr": 42},
                            {"name": "open-pr", "pr": 43},
                            {"name": "wrong-base", "pr": 44},
                            {"name": "fork-pr", "pr": 45},
                        ],
                    }
                ),
                encoding="utf-8",
            )

            _write_fragment(repo, "1", "s-unrec", "Unrecorded", files=["bin/s1.py"], deps=["slice:m1/unrec"])
            _write_fragment(repo, "2", "s-manual", "Manual done", files=["bin/s2.py"], deps=["slice:m1/manual"])
            _write_fragment(repo, "3", "s-merged", "Merged PR", files=["bin/s3.py"], deps=["slice:m1/merged-ok"])
            _write_fragment(repo, "4", "s-open", "Open PR", files=["bin/s4.py"], deps=["slice:m1/open-pr"])
            _write_fragment(repo, "5", "s-base", "Wrong base", files=["bin/s5.py"], deps=["slice:m1/wrong-base"])
            _write_fragment(repo, "6", "s-fork", "Fork head", files=["bin/s6.py"], deps=["slice:m1/fork-pr"])

            # Offline default: manual done is ready; pr-backed slices fail closed as pr_unchecked.
            offline = ade_ready.evaluate_ready(repo, state_dir=state, reports_dir=reports)
            by_off = {it["id"]: it for it in offline["items"]}
            self.assertEqual(by_off["1"]["state"], "blocked")
            self.assertEqual(by_off["1"]["blocked_by"][0]["reason"], "unrecorded")
            self.assertEqual(by_off["1"]["blocked_by"][0]["branch"], "feat/unrec")
            self.assertEqual(by_off["2"]["state"], "ready")
            self.assertEqual(by_off["3"]["state"], "blocked")
            self.assertEqual(by_off["3"]["blocked_by"][0]["reason"], "pr_unchecked")
            self.assertIsNone(by_off["2"]["pr"])

            # Opt-in --prs with explicit --gh-bin fake (no PATH manipulation).
            fake_gh = self._make_fake_gh(
                base,
                {
                    "list": [{"number": 1267, "title": "Work on carried:2", "headRefName": "feat/2", "body": ""}],
                    "view": {
                        "42": {
                            "state": "MERGED",
                            "baseRefName": "master",
                            "headRepository": {"name": "demo-repo"},
                            "headRepositoryOwner": {"login": "frdminc"},
                        },
                        "43": {
                            "state": "OPEN",
                            "baseRefName": "master",
                            "headRepository": {"name": "demo-repo"},
                            "headRepositoryOwner": {"login": "frdminc"},
                        },
                        "44": {
                            "state": "MERGED",
                            "baseRefName": "stacked-parent",
                            "headRepository": {"name": "demo-repo"},
                            "headRepositoryOwner": {"login": "frdminc"},
                        },
                        "45": {
                            "state": "MERGED",
                            "baseRefName": "master",
                            "headRepository": {"name": "demo-repo"},
                            "headRepositoryOwner": {"login": "external-fork"},
                        },
                    },
                },
            )
            res = _run_cli(
                "--repo", str(repo),
                "--state-dir", str(state),
                "--reports-dir", str(reports),
                "--prs",
                "--gh-bin", str(fake_gh),
                "--json",
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            online = json.loads(res.stdout)
            by_on = {it["id"]: it for it in online["items"]}
            self.assertEqual(by_on["2"]["pr"], 1267)
            self.assertEqual(by_on["3"]["state"], "ready")
            self.assertEqual(by_on["4"]["state"], "blocked")
            self.assertEqual(by_on["4"]["blocked_by"][0]["reason"], "pr_not_merged")
            self.assertEqual(by_on["5"]["state"], "blocked")
            self.assertEqual(by_on["5"]["blocked_by"][0]["reason"], "pr_non_default_base")
            self.assertEqual(by_on["6"]["state"], "blocked")
            self.assertEqual(by_on["6"]["blocked_by"][0]["reason"], "pr_fork_head")

    def test_manifest_conflict_and_missing_pr_head_owner_fail_closed(self) -> None:
        with TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            state = base / "state"
            reports = base / "reports"
            _init_repo(repo, origin="https://github.com/frdminc/demo-repo.git", default_branch="master")

            for idx, pr_num in ((1, 50), (2, 51)):
                ldir = reports / f"lead-{idx}"
                ldir.mkdir(parents=True)
                (ldir / "slices.json").write_text(
                    json.dumps(
                        {
                            "v": 1,
                            "repo": "demo-repo",
                            "manifest": "m2",
                            "slices": [
                                {"name": "conflict-slice", "pr": pr_num},
                                {"name": "no-owner-pr", "pr": 60},
                            ],
                        }
                    ),
                    encoding="utf-8",
                )

            _write_fragment(repo, "1", "conflict", "Conflict slice", files=["bin/c1.py"], deps=["slice:m2/conflict-slice"])
            _write_fragment(repo, "2", "no-owner", "No owner PR", files=["bin/c2.py"], deps=["slice:m2/no-owner-pr"])

            fake_gh = self._make_fake_gh(
                base,
                {
                    "list": [],
                    "view": {
                        "60": {
                            "state": "MERGED",
                            "baseRefName": "master",
                            "headRepository": {"name": "demo-repo"},
                        }
                    },
                },
            )
            res = _run_cli(
                "--repo", str(repo),
                "--state-dir", str(state),
                "--reports-dir", str(reports),
                "--prs",
                "--gh-bin", str(fake_gh),
                "--json",
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            by_id = {it["id"]: it for it in data["items"]}
            self.assertEqual(by_id["1"]["state"], "blocked")
            self.assertEqual(by_id["1"]["blocked_by"][0]["reason"], "manifest_conflict")
            self.assertEqual(by_id["1"]["warnings"][0]["code"], "manifest_conflict")
            self.assertEqual(by_id["2"]["state"], "blocked")
            self.assertEqual(by_id["2"]["blocked_by"][0]["reason"], "pr_fork_head")


class AdeReadySmokeAndReadOnlyTests(unittest.TestCase):
    def test_live_repo_smoke_parses_cleanly(self) -> None:
        with TemporaryDirectory() as td:
            state = Path(td) / "empty-state"
            res = _run_cli("--repo", str(ROOT), "--state-dir", str(state), "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            self.assertGreater(data["counts"]["total"], 0)
            self.assertEqual(len(data["items"]), data["counts"]["total"])
            self.assertFalse(state.exists(), "ade-ready must not create missing state dir")

    def test_non_git_dir_warns_git_history_unavailable_and_cli_rejects_bad_flags(self) -> None:
        with TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "plain-dir"
            state = base / "state"
            _write_fragment(repo, "5", "plain-dep", "Plain dep", files=["bin/a.py"], deps=["carried:1"])
            res = _run_cli("--repo", str(repo), "--state-dir", str(state), "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            data = json.loads(res.stdout)
            self.assertEqual(data["items"][0]["state"], "ready")
            self.assertEqual(data["warnings"][0]["code"], "git_history_unavailable")

            self.assertEqual(_run_cli("--repo", str(repo), "--state-dir", "").returncode, 2)
            self.assertEqual(_run_cli("--repo", str(repo), "--gh-bin", "-bad").returncode, 2)

    def test_strictly_read_only_on_repo_and_state_dir(self) -> None:
        with TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            state = base / "state"
            _init_repo(repo)
            _write_fragment(repo, "10", "item-a", "Item A", files=["bin/a.py"])
            _write_claim(state, "c1", path=repo, files=["bin/other.py"])

            before_repo = _snapshot_tree(repo)
            before_state = _snapshot_tree(state)

            res_tbl = _run_cli("--repo", str(repo), "--state-dir", str(state))
            res_json = _run_cli("--repo", str(repo), "--state-dir", str(state), "--json")
            self.assertEqual(res_tbl.returncode, 0, res_tbl.stderr)
            self.assertEqual(res_json.returncode, 0, res_json.stderr)

            self.assertEqual(_snapshot_tree(repo), before_repo)
            self.assertEqual(_snapshot_tree(state), before_state)

    def test_bin_modes_executable_wrapper_and_non_shebang_library(self) -> None:
        self.assertTrue(os.access(BIN_READY, os.X_OK))
        self.assertTrue(BIN_READY.read_bytes().startswith(b"#!/usr/bin/env python3\n"))
        lib = ROOT / "bin" / "ade_ready.py"
        self.assertFalse(lib.read_bytes().startswith(b"#!"))
        self.assertEqual(stat.S_IMODE(lib.stat().st_mode) & 0o111, 0)


if __name__ == "__main__":
    unittest.main()

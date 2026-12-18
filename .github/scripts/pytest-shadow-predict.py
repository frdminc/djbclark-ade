"""Offline #1268 predictor. It only writes a shadow plan; never runs pytest."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import selectors
import subprocess
import time
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
POLICY = SCRIPTS / "pytest-shadow-policy.json"
SPEC = importlib.util.spec_from_file_location("shadow_evidence", SCRIPTS / "pytest-shadow-evidence.py")
evidence = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evidence)
MAX_DIFF = 128 * 1024
MAX_BLOB = 128 * 1024
MAX_CHANGES = 64
MAX_EDITED_LINES = 12
RAW = re.compile(rb":([0-7]{6}) ([0-7]{6}) ([0-9a-f]{40}) ([0-9a-f]{40}) ([A-Z][0-9]{0,3})")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
BETWEEN_WORDS = re.compile(r"(?<=[A-Za-z]) {2,}(?=[A-Za-z])")
SAFE_SKILL = re.compile(r"skills/[a-z0-9-]+/SKILL\.md")
SAFE_TEST = re.compile(r"tests/test_[a-z0-9_]+\.py")
TOOL_ERRORS = (OSError, ValueError, RecursionError, subprocess.SubprocessError)


def need(ok, reason):
    evidence.require(ok, reason)


def git(root, args, limit, deadline=None):
    # A capped live pipe avoids loading an unbounded diff/blob. No external
    # diff commands, git replacement objects, stderr, or shell interpolation.
    own_deadline = time.monotonic() + 4
    deadline = own_deadline if deadline is None else min(deadline, own_deadline)
    need(deadline > time.monotonic(), "git-timeout")
    with subprocess.Popen(
        ["git", "--no-replace-objects", *args], cwd=root, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, env=os.environ | {"GIT_OPTIONAL_LOCKS": "0"},
    ) as proc:
        try:
            data = bytearray()
            with selectors.DefaultSelector() as watcher:
                watcher.register(proc.stdout, selectors.EVENT_READ)
                while True:
                    left = deadline - time.monotonic()
                    need(left > 0 and watcher.select(left), "git-timeout")
                    chunk = os.read(proc.stdout.fileno(), min(8192, limit + 1 - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
                    need(len(data) <= limit, "git-output-limit")
            need(proc.wait(timeout=max(0.01, deadline - time.monotonic())) == 0, "git-failed")
            return bytes(data)
        finally:
            if proc.poll() is None:
                proc.kill()


def source_version():
    h = hashlib.sha256(b"ade-shadow-predictor-v1\0")
    for path in (Path(__file__), POLICY, SCRIPTS / "pytest-shadow-evidence.py"):
        data = path.read_bytes()
        h.update(len(data).to_bytes(8, "big") + data)
    return "sha256-" + h.hexdigest()


def load_policy():
    obj = evidence.read_input(POLICY)
    evidence.shape(obj, {"schema", "family", "skill_paths", "test_files"})
    need(evidence.integer(obj["schema"], 1, 1) and obj["family"] == "vm-container-skill-spacing",
         "invalid-policy")
    for key, pattern in (("skill_paths", SAFE_SKILL), ("test_files", SAFE_TEST)):
        entries = obj[key]
        need(isinstance(entries, list) and 0 < len(entries) <= MAX_CHANGES, "invalid-policy")
        need(all(isinstance(s, str) and pattern.fullmatch(s) for s in entries), "invalid-policy")
        need(len(set(entries)) == len(entries), "invalid-policy")
    return obj


def diff_paths(data):
    if not data:
        return []
    need(data.endswith(b"\0"), "truncated-diff")
    fields = data[:-1].split(b"\0")
    result = []
    i = 0
    while i < len(fields):
        header = RAW.fullmatch(fields[i])
        need(bool(header) and len(result) < MAX_CHANGES, "malformed-diff")
        mode_a, mode_b, blob_a, blob_b, status = (part.decode("ascii") for part in header.groups())
        renamed = status.startswith(("R", "C"))
        count = 2 if renamed else 1
        need(i + count < len(fields), "truncated-diff")
        paths = [field.decode("utf-8") for field in fields[i + 1:i + 1 + count]]
        need(all(path and len(path) <= 512 and path.isprintable() and not path.startswith("/")
                 and all(p not in {"", ".", ".."} for p in path.split("/")) for path in paths),
             "invalid-diff-path")
        result.append((status, paths, mode_a, mode_b, blob_a, blob_b))
        i += 1 + count
    return result


def prose(lines):
    """Preserve frontmatter, fenced/indented blocks, and Markdown line structure."""
    need(lines[0:1] == ["---"] and "---" in lines[1:], "unknown-markdown")
    header_end = lines.index("---", 1)
    eligible = set()
    fence = None
    for index, line in enumerate(lines[header_end + 1:], start=header_end + 1):
        marker = FENCE.fullmatch(line)
        if fence is not None:
            if (marker and marker[1][0] == fence[0] and len(marker[1]) >= len(fence)
                    and not marker[2].strip()):
                fence = None
            continue
        if marker:
            fence = marker[1]
            continue
        if (re.match(r"^[A-Za-z]", line) and line == line.rstrip()
                and line.isprintable() and "``" not in line and line.count("`") % 2 == 0):
            eligible.add(index)
    need(fence is None, "unknown-markdown")
    return eligible


def prose_tokens(line):
    pieces = line.split("`")
    # Inline commands stay byte-identical. No edits to bracket markup, raw
    # HTML or escaped syntax, even if they look like whitespace changes.
    need(all(not re.search(r"[\[\]<>\\]", text) for text in pieces[::2]), "unsafe-markdown-edit")
    return tuple(BETWEEN_WORDS.sub(" ", text) if i % 2 == 0 else text
                 for i, text in enumerate(pieces))


def spacing_only(before, after):
    need(before.endswith("\n") and after.endswith("\n") and "\r" not in before + after,
         "unknown-markdown")
    old, new = before.split("\n"), after.split("\n")
    need(len(old) == len(new), "non-spacing-edit")
    changes = [i for i, (a, b) in enumerate(zip(old, new, strict=True)) if a != b]
    need(0 < len(changes) <= MAX_EDITED_LINES, "non-spacing-edit")
    need(set(changes) <= (prose(old) & prose(new)), "non-prose-edit")
    need(all(prose_tokens(old[i]) == prose_tokens(new[i]) for i in changes), "non-spacing-edit")


def tracked_clean(root, deadline=None):
    need(not git(root, ["-c", "core.fsmonitor=false", "status", "--porcelain",
                        "--untracked-files=no", "--ignore-submodules=none", "-z"], 1024, deadline),
         "dirty-checkout")


def verified_diff(root, identity, deadline=None):
    tested = identity["tested_sha"]
    need(git(root, ["rev-parse", "--verify", "HEAD"], 128, deadline).decode("ascii").strip() == tested,
         "wrong-checkout")
    need(identity["event"] == "pull_request", "pr-only")
    tracked_clean(root, deadline)
    base, submitted = identity["pr_base_sha"], identity["pr_head_sha"]
    parents = git(root, ["rev-list", "--parents", "--max-count=1", tested], 256, deadline).decode("ascii").split()
    need(parents == [tested, base, submitted], "unverified-merge-parents")
    for parent in (base, submitted):
        need(git(root, ["rev-parse", "--verify", parent + "^{commit}"], 128, deadline).decode("ascii").strip() == parent,
             "missing-parent")
    return git(root, ["diff", "--no-ext-diff", "--no-textconv", "--no-relative", "--ignore-submodules=none",
                     "--raw", "--abbrev=40",
                     "--find-renames", "-z", base, tested, "--"], MAX_DIFF, deadline)


def select(catalog, identity, files):
    evidence.shape(catalog, {"schema", "identity", "complete", "node_ids"})
    need(evidence.integer(catalog["schema"], 1, 1) and catalog["identity"] == identity
         and catalog["complete"] is True, "catalog-provenance")
    nodes = catalog["node_ids"]
    need(isinstance(nodes, list) and 0 < len(nodes) <= evidence.MAX_COLLECTED, "catalog-size")
    need(all(evidence.valid_node(node) for node in nodes) and len(set(nodes)) == len(nodes),
         "catalog-malformed-ids")
    selected, modules = [], set()
    for node in nodes:
        module, separator, invocation = node.partition("::")
        if module in files:
            need(bool(separator and invocation), "catalog-malformed-ids")
            selected.append(node)
            modules.add(module)
    need(modules == set(files) and 0 < len(selected) <= evidence.MAX_SELECTED
         and len(selected) < len(nodes), "catalog-mapping-incomplete")
    return sorted(selected), len(nodes) - len(selected)


def plan(root, identity, catalog):
    try:
        evidence.validate_identity(identity)
    except evidence.EvidenceError as exc:
        return {"plan": "unknown", "reason": str(exc)}, None
    prediction = {"schema": 1, "identity": identity, "plan": "full", "selected": [], "exclusions": {}}
    try:
        need(identity["selector_version"] == source_version(), "selector-version-mismatch")
        policy = load_policy()
        deadline = time.monotonic() + 4
        diff = verified_diff(root, identity, deadline)
        items = diff_paths(diff)
        need(bool(items), "empty-diff")
        seen_paths = set()
        for status, paths, mode_a, mode_b, blob_a, blob_b in items:
            need(status == "M" and len(paths) == 1 and mode_a == mode_b == "100644",
                 "non-regular-modification")
            need(paths[0] in policy["skill_paths"] and paths[0] not in seen_paths, "unmapped-path")
            seen_paths.add(paths[0])
            before = git(root, ["cat-file", "blob", blob_a], MAX_BLOB, deadline).decode("utf-8")
            after = git(root, ["cat-file", "blob", blob_b], MAX_BLOB, deadline).decode("utf-8")
            spacing_only(before, after)
        need(git(root, ["rev-parse", "--verify", "HEAD"], 128, deadline).decode("ascii").strip()
             == identity["tested_sha"], "checkout-changed")
        tracked_clean(root, deadline)
        selected, omitted = select(catalog, identity, policy["test_files"])
        prediction.update(plan="select", selected=selected, exclusions={"outside-family": omitted})
        return {
            "plan": "select", "scope": policy["family"], "selected_count": len(selected),
            "omitted_count": omitted, "identity": identity,
            "diff_sha256": hashlib.sha256(diff).hexdigest(),
        }, prediction
    except evidence.EvidenceError as exc:
        return {"plan": "full", "reason": str(exc), "identity": identity}, prediction
    except TOOL_ERRORS:
        return {"plan": "full", "reason": "unreadable-input-or-git", "identity": identity}, prediction


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="store_true")
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--identity", type=Path)
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--private-prediction", type=Path)
    args = parser.parse_args()
    if args.version:
        try:
            print(source_version())
        except TOOL_ERRORS:
            print(json.dumps({"plan": "unknown", "reason": "unreadable-version-input"}))
        return
    try:
        need(args.identity is not None, "missing-identity")
        identity = evidence.read_input(args.identity)
        catalog = evidence.read_input(args.catalog) if args.catalog else None
        public, prediction = plan(args.repo, identity, catalog)
        if prediction is not None and args.private_prediction:
            fd = os.open(args.private_prediction, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as out:
                json.dump(prediction, out, sort_keys=True)
    except evidence.EvidenceError as exc:
        public = {"plan": "unknown", "reason": str(exc)}
    except TOOL_ERRORS:
        public = {"plan": "unknown", "reason": "unreadable-input-or-git"}
    print(json.dumps(public, sort_keys=True))


if __name__ == "__main__":
    main()

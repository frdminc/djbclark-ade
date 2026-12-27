#!/usr/bin/env python3
"""Tests for agents/ Claude and Codex modify_ merge helpers (2026-11-10).

Fixture-only: never touches ~/.claude or ~/.codex.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LIB = REPO / "agents" / "modify_merge_lib.py"
CLAUDE = REPO / "agents" / "claude" / "modify_merge.py"
CODEX = REPO / "agents" / "codex" / "modify_merge.py"


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


lib = _load(LIB, "agents_modify_merge_lib")
claude_cli = _load(CLAUDE, "claude_modify_merge")
codex_cli = _load(CODEX, "codex_modify_merge")


def opaque_collection_cases():
    """Independent expected values for whole-entry preservation, not a merge oracle."""
    c = {"type": "command", "command": "local-check"}
    other = {"type": "command", "command": "other-check"}
    single = {"matcher": "*", "hooks": [c]}
    double = {"matcher": "*", "hooks": [c, c]}
    forward = {"matcher": "*", "hooks": [c, other]}
    reverse = {"matcher": "*", "hooks": [other, c]}
    events = [
        ("empty-keeps-inner-duplicates", [double], [], [double]),
        ("multiplicity-distinguishes-groups", [double], [single], [single, double]),
        ("outer-equality-only", [double, single, double], [double, double], [double, single]),
        ("nested-order-distinguishes-groups", [reverse], [forward], [forward, reverse]),
        ("opaque-nested-list-entries", [["a", "a"], ["a"]],
         [["a"], ["a"]], [["a"], ["a", "a"]]),
    ]
    cases = []
    for name, live_event, desired_event, expected_event in events:
        cases.append((name, {"hooks": {"PreToolUse": live_event}},
                      {"hooks": {"PreToolUse": desired_event}},
                      {"hooks": {"PreToolUse": expected_event}}))
    for name, live in [("missing-dict", {}), ("scalar-to-dict", {"hooks": "old"}),
                       ("missing-event", {"hooks": {}}),
                       ("scalar-to-list", {"hooks": {"PreToolUse": "old"}}),
                       ("dict-to-list", {"hooks": {"PreToolUse": {"old": True}}})]:
        cases.append((name, live, {"hooks": {"PreToolUse": [double, double]}},
                      {"hooks": {"PreToolUse": [double]}}))
    cases.append(("live-only-dict-key", {"local": {"event": [double, double]}}, {},
                  {"local": {"event": [double, double]}}))
    return copy.deepcopy(cases)


class MergeOwnedTest(unittest.TestCase):
    def test_keeps_unowned_top_level_and_applies_owned(self):
        live = {"model": "old", "tuiPluginWrote": True, "env": {"A": "1", "KEEP": "x"}}
        desired = {"model": "sonnet", "env": {"A": "2", "B": "3"}}
        got = lib.merge_owned(live, desired)
        self.assertEqual(got["model"], "sonnet")
        self.assertIs(got["tuiPluginWrote"], True)
        self.assertEqual(got["env"], {"A": "2", "KEEP": "x", "B": "3"})

    def test_lists_desired_first_preserve_live_and_deduplicate(self):
        live = {"allow": ["b", "a", "b", "local"], "deniedMcpServers": ["siyuan"]}
        desired = {"allow": ["c", "a", "c"], "deniedMcpServers": ["remote"]}
        self.assertEqual(lib.merge_owned(live, desired), {
            "allow": ["c", "a", "b", "local"],
            "deniedMcpServers": ["remote", "siyuan"],
        })
        self.assertEqual(lib.merge_owned(["local", "local"], []), ["local"])
        self.assertEqual(lib.merge_owned([], ["new", "new"]), ["new"])
        self.assertEqual(lib.merge_owned({}, {"new": ["x", "x"]}), {"new": ["x"]})

    def test_lists_hook_dicts_preserve_live_groups_and_copy_inputs(self):
        def group(command):
            return {"matcher": "*", "hooks": [{"type": "command", "command": command}]}
        owned = group("ade-check")
        local = [group("paseo hooks claude PreToolUse"), group("graft pre-bash || exit 0"),
                 group("collie beacon")]
        live = {"hooks": {"PreToolUse": [local[0], owned, *local[1:], local[0]],
                          "Stop": [group("local-stop")]}, "other": [{"nested": [1, 2]}]}
        desired = {"hooks": {"PreToolUse": [owned, owned, group("graft pre-bash")]},
                   "other": [{"nested": [2, 1]}, {"nested": [2, 1]}]}
        got = lib.merge_owned(live, desired)
        self.assertEqual(got["hooks"]["PreToolUse"], [owned, group("graft pre-bash"), *local])
        self.assertEqual(got["hooks"]["Stop"], [group("local-stop")])
        self.assertEqual(got["other"], [{"nested": [2, 1]}, {"nested": [1, 2]}])
        self.assertEqual(lib.merge_owned(got, desired), got)
        got["hooks"]["PreToolUse"][0]["hooks"][0]["command"] = "changed"
        got["other"][1]["nested"].append(3)
        self.assertEqual(owned, group("ade-check"))
        self.assertEqual(live["other"], [{"nested": [1, 2]}])

    def test_lists_type_mismatch_and_scalars_use_desired(self):
        for live, desired in [(["live"], "desired"), ("live", ["desired"]),
                              ({"key": "live"}, []), (["live"], {"key": "desired"}),
                              ("live", "desired")]:
            with self.subTest(live=live, desired=desired):
                self.assertEqual(lib.merge_owned(live, desired), desired)

    def test_lists_first_merge_normalizes_new_and_type_changing_subtrees(self):
        # Recurse dictionary fields, but dedup only outer entries at a list boundary.
        # Repeated inner hooks belong to an opaque entry and must remain repeated.
        for live in [{}, {"new": "old"}, {"new": {}}, {"new": {"event": "old"}}]:
            for desired in [{"new": ["x", "x"]},
                            {"new": [{"hooks": ["x", "x"]}] * 2},
                            {"new": {"event": [{"hooks": ["x", "x"]}] * 2}}]:
                with self.subTest(live=live, desired=desired):
                    before = copy.deepcopy((live, desired))
                    first = lib.merge_owned(live, desired)
                    self.assertEqual(first, lib.merge_owned(first, desired))
                    expected = (["x"] if desired["new"] == ["x", "x"] else
                                [{"hooks": ["x", "x"]}] if isinstance(desired["new"], list) else
                                {"event": [{"hooks": ["x", "x"]}]})
                    self.assertEqual(first["new"], expected)
                    self.assertEqual((live, desired), before)
                    first["new"].clear()
                    self.assertEqual((live, desired), before)

    def test_opaque_entries_preserve_original_whole_values(self):
        for name, live, desired, expected in opaque_collection_cases():
            with self.subTest(case=name):
                originals = copy.deepcopy((live, desired, expected))
                first = lib.merge_owned(live, desired)
                self.assertEqual(first, expected)
                self.assertEqual(lib.merge_owned(first, desired), first)
                # Mutate every mutable level of the output to detect nested aliases.
                def mutate(value):
                    if isinstance(value, dict):
                        for child in list(value.values()):
                            mutate(child)
                        value["mutated"] = True
                    elif isinstance(value, list):
                        for child in value:
                            mutate(child)
                        value.append("mutated")
                mutate(first)
                self.assertEqual((live, desired, expected), originals)

    def test_empty_live_is_desired(self):
        desired = {"model": "sonnet", "env": {"X": "1"}}
        self.assertEqual(lib.merge_owned({}, desired), desired)

    def test_codex_preserves_hooks_trust_and_tmp_projects_and_last_revision(self):
        live = {
            "model": "old",
            "hooks": {"trust": {"/tmp/hook.sh": "abc"}},
            "projects": {
                "/private/tmp/sess-1": {"trust_level": "trusted"},
                "/home/alex/src/ai": {"trust_level": "trusted"},
            },
            "marketplaces": {
                "composio": {
                    "source": "https://example.invalid/old.git",
                    "last_revision": "deadbeef",
                }
            },
        }
        desired = {
            "model": "gpt-6.1-sol",
            "projects": {
                "/home/alex/src/ai": {"trust_level": "trusted"},
                "/home/alex/src/new": {"trust_level": "trusted"},
            },
            "marketplaces": {
                "composio": {
                    "source_type": "git",
                    "source": "https://github.com/ComposioHQ/composio-plugin-openai.git",
                }
            },
        }
        got = lib.merge_owned(live, desired)
        self.assertEqual(got["model"], "gpt-6.1-sol")
        self.assertEqual(got["hooks"]["trust"]["/tmp/hook.sh"], "abc")
        self.assertIn("/private/tmp/sess-1", got["projects"])
        self.assertIn("/home/alex/src/new", got["projects"])
        self.assertEqual(
            got["marketplaces"]["composio"]["source"],
            "https://github.com/ComposioHQ/composio-plugin-openai.git",
        )
        self.assertEqual(got["marketplaces"]["composio"]["last_revision"], "deadbeef")


class WrapperCollectionsTest(unittest.TestCase):
    def test_claude_wrapper_opaque_entries(self):
        for name, live, desired, expected in opaque_collection_cases():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                originals = copy.deepcopy((live, desired))
                target = Path(tmp) / "desired.json"
                target.write_text(json.dumps(desired))
                def run(value, target=target):
                    proc = subprocess.run([sys.executable, str(CLAUDE), "--desired", str(target)],
                                          input=json.dumps(value), text=True, capture_output=True)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    return json.loads(proc.stdout)
                first = run(live)
                self.assertEqual(first, expected)
                self.assertEqual(run(first), first)
                first.clear()
                self.assertEqual((live, desired), originals)

    def test_wrappers_collection_preservation_and_atomic_notify(self):
        for wrapper, suffix in [(CLAUDE, "json"), (CODEX, "toml")]:
            for old_notify in [["/old", "x"], ["/old", "different"], None]:
                for live_collection in [None, "old", ["local", "local"]]:
                    with self.subTest(wrapper=wrapper, notify=old_notify, collection=live_collection):
                        live = {}
                        if live_collection is not None:
                            live["deniedMcpServers"] = live_collection
                        if old_notify is not None:
                            live["notify"] = old_notify
                        desired = {"deniedMcpServers": ["remote", "remote"]}
                        if suffix == "json":
                            desired["hooks"] = {"PreToolUse": [{"hooks": [{"command": "ade"}]}] * 2}
                            live["hooks"] = {"PreToolUse": [{"hooks": [{"command": "collie"}]}]}
                        else:
                            desired["notify"] = ["/new", "x", "x"]
                        encode = json.dumps if suffix == "json" else lib.dump_toml
                        decode = json.loads if suffix == "json" else tomllib.loads
                        with tempfile.TemporaryDirectory() as tmp:
                            target = Path(tmp) / ("desired." + suffix)
                            target.write_text(encode(desired))
                            def run(value, wrapper=wrapper, target=target, encode=encode, decode=decode):
                                proc = subprocess.run([sys.executable, str(wrapper), "--desired", str(target)],
                                                      input=encode(value), text=True, capture_output=True)
                                self.assertEqual(proc.returncode, 0, proc.stderr)
                                return decode(proc.stdout)
                            first = run(live)
                            self.assertEqual(first, run(first))
                            self.assertEqual(first["deniedMcpServers"],
                                             ["remote", "local"] if isinstance(live_collection, list) else ["remote"])
                            if suffix == "toml":
                                self.assertEqual(first["notify"], ["/new", "x", "x"])
                                del desired["notify"]
                                target.write_text(encode(desired))
                                unowned = {"notify": ["/local", "x", "x"]}
                                kept = run(unowned)
                                self.assertEqual(kept["notify"], unowned["notify"])
                                self.assertEqual(kept, run(kept))
                            else:
                                self.assertEqual(first["hooks"]["PreToolUse"],
                                                 [desired["hooks"]["PreToolUse"][0], live["hooks"]["PreToolUse"][0]])

    def test_mcp_args_are_replaced_whole_not_merged(self):
        """args is a positional argv, like notify: repeated flags survive, desired [] clears live args,
        unowned live args stay intact with duplicates, copies are independent, and both wrappers agree."""
        live = {
            "mcp_servers": {
                "node_repl": {"command": "node", "args": ["--include", "old", "--weird"]},
                "local_only": {"command": "tool", "args": ["-v", "-v", "target"]},
            }
        }
        desired = {"mcp_servers": {"node_repl": {"command": "node", "args": ["--include", "a", "--include", "b"]}}}
        got = lib.merge_owned(live, desired)
        self.assertEqual(got["mcp_servers"]["node_repl"]["args"], ["--include", "a", "--include", "b"])
        self.assertEqual(got["mcp_servers"]["local_only"]["args"], ["-v", "-v", "target"])
        # Deep-copy independence: mutating merged output never mutates inputs
        got["mcp_servers"]["node_repl"]["args"].append("--mutated")
        got["mcp_servers"]["local_only"]["args"].append("--mutated")
        self.assertEqual(desired["mcp_servers"]["node_repl"]["args"], ["--include", "a", "--include", "b"])
        self.assertEqual(live["mcp_servers"]["local_only"]["args"], ["-v", "-v", "target"])

        cleared = lib.merge_owned(live, {"mcp_servers": {"node_repl": {"args": []}}})
        self.assertEqual(cleared["mcp_servers"]["node_repl"]["args"], [])

        # End-to-end wrapper subprocess check (Claude JSON + Codex TOML)
        for wrapper, suffix in ((CLAUDE, "json"), (CODEX, "toml")):
            encode = json.dumps if suffix == "json" else lib.dump_toml
            decode = json.loads if suffix == "json" else tomllib.loads
            with tempfile.TemporaryDirectory() as tmp:
                desired_path = Path(tmp) / f"desired.{suffix}"
                desired_path.write_text(encode(desired), encoding="utf-8")
                proc = subprocess.run(
                    [sys.executable, str(wrapper), "--desired", str(desired_path)],
                    input=encode(live),
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                merged = decode(proc.stdout)
                self.assertEqual(merged["mcp_servers"]["node_repl"]["args"], ["--include", "a", "--include", "b"])
                self.assertEqual(merged["mcp_servers"]["local_only"]["args"], ["-v", "-v", "target"])
                desired_path.write_text(encode({"mcp_servers": {"node_repl": {"args": []}}}), encoding="utf-8")
                proc2 = subprocess.run(
                    [sys.executable, str(wrapper), "--desired", str(desired_path)],
                    input=encode(live),
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(proc2.returncode, 0, proc2.stderr)
                self.assertEqual(decode(proc2.stdout)["mcp_servers"]["node_repl"]["args"], [])



class RefuseLiveHomeTest(unittest.TestCase):
    def test_refuses_claude_and_codex_under_home(self):
        home = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(home))
        (home / ".claude").mkdir()
        (home / ".codex").mkdir()
        claude = home / ".claude" / "settings.json"
        codex = home / ".codex" / "config.toml"
        claude.write_text("{}")
        codex.write_text("")
        self.assertIsNotNone(lib.refuse_live_home(claude, home=home))
        self.assertIsNotNone(lib.refuse_live_home(codex, home=home))
        other = home / "fixture.json"
        self.assertIsNone(lib.refuse_live_home(other, home=home))


class TomlRoundtripTest(unittest.TestCase):
    def test_dump_load_preserves_merge_shape(self):
        data = {
            "model": "gpt-6.1-sol",
            "notify": ["/home/alex/bin/x", "turn-ended"],
            "marketplaces": {
                "composio": {
                    "source_type": "git",
                    "source": "https://github.com/ComposioHQ/composio-plugin-openai.git",
                    "last_revision": "abc123",
                }
            },
            "plugins": {'documents@openai-primary-runtime': {"enabled": True}},
            "shell_environment_policy": {
                "inherit": "all",
                "ignore_default_excludes": False,
                "set": {"FOO": "bar"},
            },
        }
        text = lib.dump_toml(data)
        back = tomllib.loads(text)
        self.assertEqual(back["model"], "gpt-6.1-sol")
        self.assertEqual(back["notify"], ["/home/alex/bin/x", "turn-ended"])
        self.assertEqual(back["marketplaces"]["composio"]["last_revision"], "abc123")
        self.assertTrue(back["plugins"]["documents@openai-primary-runtime"]["enabled"])
        self.assertEqual(back["shell_environment_policy"]["set"]["FOO"], "bar")


class ClaudeCliTest(unittest.TestCase):
    def test_write_merges_and_refuses_live_home(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root))
        desired = root / "desired.json"
        live = root / "live.json"
        out = root / "out.json"
        desired.write_text(json.dumps({"model": "sonnet", "env": {"A": "2"}}))
        live.write_text(json.dumps({"model": "old", "pluginOnly": 1, "env": {"A": "1", "Z": "z"}}))
        rc = claude_cli.main(["--desired", str(desired), "--live", str(live), "--write", str(out)])
        self.assertEqual(rc, 0)
        got = json.loads(out.read_text())
        self.assertEqual(got["model"], "sonnet")
        self.assertEqual(got["pluginOnly"], 1)
        self.assertEqual(got["env"]["Z"], "z")
        self.assertEqual(got["env"]["A"], "2")

        home = root / "home"
        (home / ".claude").mkdir(parents=True)
        banned = home / ".claude" / "settings.json"
        banned.write_text("{}")
        self.assertIsNotNone(lib.refuse_live_home(banned, home=home))
        env_home = dict(os.environ)
        env_home["HOME"] = str(home)
        # Re-exec through subprocess so Path.home() sees HOME.
        proc = subprocess.run(
            [sys.executable, str(CLAUDE), "--desired", str(desired), "--live", str(live),
             "--write", str(banned)],
            capture_output=True,
            text=True,
            env=env_home,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("refusing to write live", proc.stderr)
        self.assertEqual(banned.read_text(), "{}")


class CodexCliTest(unittest.TestCase):
    def test_stdin_stdout_keeps_unowned(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root))
        desired = root / "desired.toml"
        desired.write_text(
            'model = "gpt-6.1-sol"\n\n[marketplaces.composio]\n'
            'source_type = "git"\n'
            'source = "https://github.com/ComposioHQ/composio-plugin-openai.git"\n'
        )
        live = (
            'model = "old"\n\n[hooks.trust."/tmp/h"]\n'
            'hash = "abc"\n\n[marketplaces.composio]\n'
            'source = "https://example.invalid/old.git"\n'
            'last_revision = "deadbeef"\n'
        )
        proc = subprocess.run(
            [sys.executable, str(CODEX), "--desired", str(desired)],
            input=live,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        got = tomllib.loads(proc.stdout)
        self.assertEqual(got["model"], "gpt-6.1-sol")
        self.assertEqual(got["hooks"]["trust"]["/tmp/h"]["hash"], "abc")
        self.assertEqual(got["marketplaces"]["composio"]["last_revision"], "deadbeef")
        self.assertIn("github.com/ComposioHQ", got["marketplaces"]["composio"]["source"])

    def test_codex_template_does_not_hardcode_local_hermes_mcp(self):
        tmpl = (REPO / "agents" / "codex" / "config.toml.tmpl").read_text(encoding="utf-8")
        rendered = __import__("re").sub(r"\{\{.*?\}\}", "x", tmpl)
        data = tomllib.loads(rendered)
        self.assertNotIn("hermes", data.get("mcp_servers", {}))
        self.assertNotIn("http://127.0.0.1:18790/mcp", tmpl)

    def test_hermes_mcp_host_conditional_loopback_funnel_and_omit(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root))
        desired = root / "desired.toml"
        desired.write_text('model = "gpt-6.1-sol"\n', encoding="utf-8")
        live_with_loopback = (
            'model = "old"\n\n[mcp_servers.hermes]\n'
            'url = "http://127.0.0.1:18790/mcp"\n\n'
            '[mcp_servers.other]\nurl = "http://127.0.0.1:18796/mcp"\n'
        )

        # 1. On the Hermes host (short or .local FQDN): loopback URL, no bearer helper.
        proc = subprocess.run(
            [sys.executable, str(CODEX), "--desired", str(desired),
             "--host", "BigMac.local", "--hermes-host", "bigmac"],
            input="",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        got = tomllib.loads(proc.stdout)
        self.assertEqual(got["mcp_servers"]["hermes"], {"url": "http://127.0.0.1:18790/mcp"})

        # 2. On a non-Hermes host with a Funnel HTTPS URL: remote URL + sudo-secretspec helper for HERMES_MCP_TOKEN.
        proc = subprocess.run(
            [sys.executable, str(CODEX), "--desired", str(desired),
             "--host", "mac", "--hermes-host", "bigmac",
             "--hermes-mcp-url", "https://bigmac.tailnet.ts.net/hermes/mcp"],
            input=live_with_loopback,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        got = tomllib.loads(proc.stdout)
        hermes = got["mcp_servers"]["hermes"]
        self.assertEqual(hermes["url"], "https://bigmac.tailnet.ts.net/hermes/mcp")
        self.assertIn("sudo-secretspec", hermes["http_headers_helper"])
        self.assertIn("HERMES_MCP_TOKEN", hermes["http_headers_helper"])
        self.assertNotIn("http_headers", hermes)
        self.assertEqual(got["mcp_servers"]["other"]["url"], "http://127.0.0.1:18796/mcp")

        # 3. On a non-Hermes host with no Funnel URL: omitted and stale loopback dropped from live with loud stderr notice.
        proc = subprocess.run(
            [sys.executable, str(CODEX), "--desired", str(desired),
             "--host", "mac", "--hermes-host", "bigmac"],
            input=live_with_loopback,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        got = tomllib.loads(proc.stdout)
        self.assertNotIn("hermes", got.get("mcp_servers", {}))
        self.assertEqual(got["mcp_servers"]["other"]["url"], "http://127.0.0.1:18796/mcp")
        self.assertIn("--host", proc.stderr)
        self.assertIn("--hermes-host", proc.stderr)
        self.assertIn("mac", proc.stderr)
        self.assertIn("bigmac", proc.stderr)

        # 4. Unsafe remote URLs (non-HTTPS, loopback including 127.* and ::1, query/userinfo) are rejected.
        for bad_url in (
            "http://bigmac.tailnet.ts.net/mcp",
            "https://127.0.0.1:18790/mcp",
            "https://127.0.0.2:18790/mcp",
            "https://[::1]:18790/mcp",
            "https://user:pass@bigmac.tailnet.ts.net/mcp",
            "https://bigmac.tailnet.ts.net/mcp?token=abc",
        ):
            with self.subTest(bad_url=bad_url):
                proc = subprocess.run(
                    [sys.executable, str(CODEX), "--desired", str(desired),
                     "--host", "mac", "--hermes-host", "bigmac",
                     "--hermes-mcp-url", bad_url],
                    input="",
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2, (proc.stdout, proc.stderr))

    def test_hermes_mcp_funnel_switch_keeps_non_transport_settings(self):
        # A Mac whose live Codex config still has the old loopback route plus operator settings moves to the
        # vps-hub Funnel route: transport keys are replaced, non-transport settings survive the merge.
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root))
        desired = root / "desired.toml"
        desired.write_text('model = "gpt-6.1-sol"\n', encoding="utf-8")
        live = (
            '[mcp_servers.hermes]\n'
            'url = "http://127.0.0.1:18790/mcp"\n'
            'bearer_token_env_var = "OLD_TOKEN"\n'
            'http_headers = { "X-Old" = "1" }\n'
            'default_tools_approval_mode = "approve"\n'
            'enabled = true\n'
            'tool_timeout_sec = 120\n'
            'disabled_tools = ["dangerous"]\n'
        )
        url = "https://vps-hub.example.net:8443/hermes-mcp/mcp"
        proc = subprocess.run(
            [sys.executable, str(CODEX), "--desired", str(desired),
             "--host", "bigmac", "--hermes-host", "vps-hub", "--hermes-mcp-url", url],
            input=live,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        hermes = tomllib.loads(proc.stdout)["mcp_servers"]["hermes"]
        self.assertEqual(hermes["url"], url)
        self.assertIn("HERMES_MCP_TOKEN", hermes["http_headers_helper"])
        self.assertEqual(hermes["default_tools_approval_mode"], "approve")
        self.assertIs(hermes["enabled"], True)
        self.assertEqual(hermes["tool_timeout_sec"], 120)
        self.assertEqual(hermes["disabled_tools"], ["dangerous"])
        self.assertNotIn("bearer_token_env_var", hermes)
        self.assertNotIn("http_headers", hermes)

        # A live entry with only transport keys is replaced whole (no empty table left behind).
        proc = subprocess.run(
            [sys.executable, str(CODEX), "--desired", str(desired),
             "--host", "bigmac", "--hermes-host", "vps-hub", "--hermes-mcp-url", url],
            input='[mcp_servers.hermes]\nurl = "http://127.0.0.1:18790/mcp"\n',
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        hermes = tomllib.loads(proc.stdout)["mcp_servers"]["hermes"]
        self.assertEqual(set(hermes), {"url", "http_headers_helper"})

    def test_hermes_mcp_rewire_drops_stale_auth_and_unknown_keys_on_both_branches(self):
        # Default-deny: stale auth/oauth (client_secret included), scopes, helper env vars, environment_id and an
        # unknown future key never survive into the rewired entry, whether it becomes the Funnel route (non-Hermes
        # host) or the loopback bridge (the Hermes host). Only tool-policy keys are kept.
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root))
        desired = root / "desired.toml"
        desired.write_text('model = "gpt-6.1-sol"\n', encoding="utf-8")
        live = (
            '[mcp_servers.hermes]\n'
            'url = "https://old.example.net/mcp"\n'
            'http_headers_helper = "old-helper"\n'
            'http_headers_helper_env_vars = []\n'
            'auth = "oauth"\n'
            'oauth_resource = "https://old.example.net"\n'
            'scopes = ["old"]\n'
            'environment_id = "old-env"\n'
            'future_transport_key = "x"\n'
            'default_tools_approval_mode = "approve"\n'
            'startup_timeout_sec = 30\n'
            '[mcp_servers.hermes.oauth]\n'
            'client_id = "old-client"\n'
            'client_secret = "STALE-SECRET"\n'
            'callback_port = 1234\n'
        )
        url = "https://vps-hub.example.net:8443/hermes-mcp/mcp"
        dropped = {
            "http_headers_helper_env_vars", "auth", "oauth_resource", "scopes", "environment_id",
            "future_transport_key", "oauth",
        }
        cases = {
            "funnel": (["--host", "bigmac", "--hermes-host", "vps-hub", "--hermes-mcp-url", url],
                       {"url": url}),
            "hermes-host": (["--host", "vps-hub", "--hermes-host", "vps-hub"],
                            {"url": "http://127.0.0.1:18790/mcp"}),
        }
        for name, (args, want) in cases.items():
            with self.subTest(branch=name):
                proc = subprocess.run(
                    [sys.executable, str(CODEX), "--desired", str(desired), *args],
                    input=live,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertNotIn("STALE-SECRET", proc.stdout)
                hermes = tomllib.loads(proc.stdout)["mcp_servers"]["hermes"]
                for key, value in want.items():
                    self.assertEqual(hermes[key], value)
                for key in dropped:
                    self.assertNotIn(key, hermes)
                self.assertEqual(hermes["default_tools_approval_mode"], "approve")
                self.assertEqual(hermes["startup_timeout_sec"], 30)
                if name == "funnel":
                    self.assertIn("HERMES_MCP_TOKEN", hermes["http_headers_helper"])
                else:
                    self.assertNotIn("http_headers_helper", hermes)

    def test_hermes_mcp_requires_explicit_hermes_host_and_warns_loudly_on_near_miss_and_loopback_variants(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root))
        desired = root / "desired.toml"
        desired.write_text('model = "gpt-6.1-sol"\n', encoding="utf-8")

        # --host without --hermes-host must fail closed (no hidden 'bigmac' default).
        proc = subprocess.run(
            [sys.executable, str(CODEX), "--desired", str(desired), "--host", "bigmac-2"],
            input='[mcp_servers.hermes]\nurl = "http://127.0.0.1:18790/mcp"\n',
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2, (proc.stdout, proc.stderr))
        self.assertIn("--hermes-host", proc.stderr)

        # --hermes-host without --host must also fail with exit 2.
        proc_no_host = subprocess.run(
            [sys.executable, str(CODEX), "--desired", str(desired), "--hermes-host", "bigmac"],
            input="",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_no_host.returncode, 2, (proc_no_host.stdout, proc_no_host.stderr))
        self.assertIn("--host", proc_no_host.stderr)

        # Near-miss hostnames (bigmac-2, Bigs-Mac-Studio.local) never silently delete a live loopback entry.
        live_loopback = '[mcp_servers.hermes]\nurl = "http://127.0.0.1:18790/mcp"\n'
        for near_host, expect_bonjour in (("bigmac-2", True), ("Bigs-Mac-Studio.local", False)):
            with self.subTest(near_host=near_host):
                proc_nm = subprocess.run(
                    [sys.executable, str(CODEX), "--desired", str(desired),
                     "--host", near_host, "--hermes-host", "bigmac"],
                    input=live_loopback,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc_nm.returncode, 0, proc_nm.stderr)
                self.assertNotIn("hermes", tomllib.loads(proc_nm.stdout).get("mcp_servers", {}))
                self.assertIn("--host", proc_nm.stderr)
                self.assertIn("--hermes-host", proc_nm.stderr)
                self.assertIn("bigmac", proc_nm.stderr)
                if expect_bonjour:
                    self.assertIn("Bonjour", proc_nm.stderr)

        # 127.0.0.2 loopback variant is also cleaned up loudly on a non-Hermes host.
        live_loopback_2 = '[mcp_servers.hermes]\nurl = "http://127.0.0.2:18790/mcp"\n'
        proc_l2 = subprocess.run(
            [sys.executable, str(CODEX), "--desired", str(desired),
             "--host", "mac", "--hermes-host", "bigmac"],
            input=live_loopback_2,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_l2.returncode, 0, proc_l2.stderr)
        self.assertNotIn("hermes", tomllib.loads(proc_l2.stdout).get("mcp_servers", {}))
        self.assertIn("--host", proc_l2.stderr)
        self.assertIn("--hermes-host", proc_l2.stderr)

        # Switching from remote Funnel back to Hermes host drops stale http_headers_helper.
        live_remote = (
            '[mcp_servers.hermes]\n'
            'url = "https://bigmac.tailnet.ts.net/hermes/mcp"\n'
            'http_headers_helper = "sudo-secretspec run -- /bin/sh -c true"\n'
            'tool_timeout_sec = 60\n'
        )
        proc_back = subprocess.run(
            [sys.executable, str(CODEX), "--desired", str(desired),
             "--host", "bigmac", "--hermes-host", "bigmac"],
            input=live_remote,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_back.returncode, 0, proc_back.stderr)
        hermes_back = tomllib.loads(proc_back.stdout)["mcp_servers"]["hermes"]
        self.assertEqual(hermes_back["url"], "http://127.0.0.1:18790/mcp")
        self.assertNotIn("http_headers_helper", hermes_back)
        self.assertEqual(hermes_back["tool_timeout_sec"], 60)


if __name__ == "__main__":
    unittest.main()


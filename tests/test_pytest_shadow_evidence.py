"""Report-only CI shadow evidence contract and its CLI boundary."""
import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / ".github/scripts/pytest-shadow-evidence.py"
SPEC = importlib.util.spec_from_file_location("shadow_evidence", SCRIPT)
evidence = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evidence)


def records():
    identity = {
        "event": "pull_request", "tested_sha": "1" * 40, "pr_head_sha": "2" * 40,
        "pr_base_sha": "3" * 40, "push_before_sha": None, "pr_number": 1268,
        "run_id": 123, "run_attempt": 1, "selector_version": "sha256-" + "a" * 64,
    }
    selected = "tests/test_skills.py::test_vm[private-parameter]"
    excluded = "tests/test_elsewhere.py::test_elsewhere"
    return (
        {"schema": 1, "identity": identity.copy(), "plan": "select", "selected": [selected],
         "exclusions": {"outside-family": 1}},
        {"schema": 1, "identity": identity.copy(), "session_complete": True, "pytest_exit": 0,
         "collected": 2, "results": [[selected, "passed"], [excluded, "passed"]]},
    )


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.prediction, self.outcome = records()

    def expect_unknown(self, reason):
        self.assertEqual(evidence.compare(self.prediction, self.outcome),
                         {"schema": 1, "status": "unknown", "reason": reason})

    def test_distinct_merge_and_submitted_head(self):
        result = evidence.compare(self.prediction, self.outcome)
        self.assertEqual(result["status"], "match")
        self.assertNotEqual(result["identity"]["tested_sha"], result["identity"]["pr_head_sha"])
        self.assertNotIn("private-parameter", json.dumps(result))
        self.assertEqual(result["selected_sha256"], [evidence.digest(self.prediction["selected"][0])])

    def test_missed_failure(self):
        self.outcome["pytest_exit"] = 1
        self.outcome["results"][1][1] = "error"
        result = evidence.compare(self.prediction, self.outcome)
        self.assertEqual(result["status"], "miss")
        self.assertEqual(result["counts"]["missed"], 1)
        self.assertEqual(result["missed_sha256_sample"], [evidence.digest(self.outcome["results"][1][0])])

    def test_same_head_changed_base_or_tested_tree(self):
        for key in ("pr_base_sha", "tested_sha"):
            with self.subTest(key=key):
                self.outcome["identity"] = self.prediction["identity"].copy()
                self.outcome["identity"][key] = "4" * 40
                self.expect_unknown("provenance-mismatch")

    def test_stale_attempt_run_or_selector(self):
        for key, value in [("run_attempt", 2), ("run_id", 124), ("selector_version", "sha256-" + "b" * 64)]:
            with self.subTest(key=key):
                self.outcome["identity"] = self.prediction["identity"].copy()
                self.outcome["identity"][key] = value
                self.expect_unknown("provenance-mismatch")

    def test_partial_even_with_matching_provenance(self):
        self.outcome["session_complete"] = False
        self.expect_unknown("incomplete-session")
        self.outcome["session_complete"] = True
        self.outcome["results"].pop()
        self.expect_unknown("incomplete-results")

    def test_cancelled_or_inconsistent_exit(self):
        self.outcome["pytest_exit"] = 2
        self.expect_unknown("ineligible-pytest-exit")
        self.outcome["pytest_exit"] = 1
        self.expect_unknown("inconsistent-pytest-exit")

    def test_bad_exclusions_and_invalid_selection(self):
        self.prediction["exclusions"]["outside-family"] = 2
        self.expect_unknown("inconsistent-exclusions")
        self.prediction["selected"] = ["a" * (evidence.MAX_NODE_ID + 1)]
        self.expect_unknown("invalid-node-id")
        self.prediction["selected"] = ["some-other-test"]
        self.prediction["exclusions"]["outside-family"] = 1
        self.expect_unknown("selection-not-collected")

    def test_full_or_unexecuted_selection_does_not_count(self):
        self.outcome["results"][0][1] = "skipped"
        self.expect_unknown("selection-all-skipped")
        self.prediction["selected"].append(self.outcome["results"][1][0])
        self.prediction["exclusions"] = {}
        self.expect_unknown("no-omitted-tests")

    def test_duplicates_do_not_supply_coverage(self):
        self.outcome["results"][1] = self.outcome["results"][0].copy()
        self.expect_unknown("duplicate-outcome")

    def test_unknown_full_plan(self):
        self.prediction["plan"] = "full"
        self.expect_unknown("full-plan")

    def test_push_has_own_base_and_cannot_increment_pr_gate(self):
        for item in (self.prediction, self.outcome):
            item["identity"].update(event="push", pr_number=None, pr_head_sha=None, pr_base_sha=None,
                                    push_before_sha="4" * 40)
        result = evidence.compare(self.prediction, self.outcome)
        self.assertEqual(result["status"], "match")
        self.assertEqual(evidence.summarize([result])["eligible_heads"], 0)
        for bad in ("0" * 40, None, ""):
            self.prediction["identity"]["push_before_sha"] = bad
            self.expect_unknown("missing-comparison-base")

    def test_reruns_and_changed_base_do_not_inflate_gate_and_miss_is_sticky(self):
        first = evidence.compare(self.prediction, self.outcome)
        for item in (self.prediction, self.outcome):
            item["identity"].update(pr_base_sha="4" * 40, tested_sha="5" * 40, run_attempt=2)
        self.outcome["results"][1][1] = "failed"
        self.outcome["pytest_exit"] = 1
        second = evidence.compare(self.prediction, self.outcome)
        self.outcome["session_complete"] = False
        unknown = evidence.compare(self.prediction, self.outcome)
        self.assertEqual(evidence.summarize([first, first, second, unknown]), {
            "eligible_heads": 1, "distinct_prs": 1, "matched_heads": 0, "heads_with_misses": 1})

    def test_conflicting_attempt_requires_investigation(self):
        first = evidence.compare(self.prediction, self.outcome)
        second = copy.deepcopy(first)
        second["identity"]["tested_sha"] = "8" * 40
        with self.assertRaisesRegex(evidence.EvidenceError, "conflicting-attempt"):
            evidence.summarize([first, second])

    def test_cli_missing_and_duplicate_json_stay_sanitized(self):
        with tempfile.TemporaryDirectory() as temp:
            prediction, outcome = Path(temp, "private-prediction"), Path(temp, "private-outcome")
            prediction.write_text(json.dumps(self.prediction), encoding="utf-8")
            args = [sys.executable, str(SCRIPT), str(prediction), str(outcome)]
            self.assertEqual(json.loads(subprocess.check_output(args))["reason"], "unreadable-input")
            outcome.write_text('{"sensitive-field": 1, "sensitive-field": 2}', encoding="utf-8")
            result = subprocess.check_output(args, text=True)
            self.assertNotIn("sensitive", result)
            self.assertEqual(json.loads(result)["reason"], "duplicate-json-key")


def _join(*parts):
    return "".join(parts)


class InputGuardTests(unittest.TestCase):
    def test_validate_path_rejects_invalid_and_traversal_inputs(self):
        bad_paths = (
            "",
            ".",
            "..",
            "../secret.json",
            "dir/../secret.json",
            "dir\\..\\secret.json",
            "-flag",
            "--flag",
            "a\x00b.json",
            "a\x1bb.json",
            "a\x85b.json",
            "a\u202eb.json",
            "a\u2028b.json",
            "a\ud800b.json",
            "a" * (evidence.MAX_PATH_LEN + 1),
            b"bytes.json",
            123,
        )
        for bad in bad_paths:
            with self.subTest(bad_type=type(bad).__name__, bad_len=len(bad) if hasattr(bad, "__len__") else 0):
                with self.assertRaisesRegex(evidence.EvidenceError, "invalid-input-path"):
                    evidence.validate_path(bad)
        self.assertEqual(evidence.validate_path("prediction.json"), Path("prediction.json"))

    def test_read_input_rejects_symlink_hardlink_fifo_dir_and_oversized(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            regular = root / "regular.json"
            regular.write_text('{"ok": true}', encoding="utf-8")
            self.assertEqual(evidence.read_input(regular), {"ok": True})

            symlink = root / "sym.json"
            symlink.symlink_to(regular)
            with self.assertRaises(OSError):
                evidence.read_input(symlink)

            hardlink = root / "hl.json"
            import os
            os.link(regular, hardlink)
            try:
                with self.assertRaisesRegex(evidence.EvidenceError, "unreadable-input"):
                    evidence.read_input(regular)
            finally:
                hardlink.unlink()

            if hasattr(os, "mkfifo"):
                fifo = root / "pipe.json"
                os.mkfifo(fifo)
                with self.assertRaisesRegex(evidence.EvidenceError, "unreadable-input"):
                    evidence.read_input(fifo)

            with self.assertRaises((OSError, evidence.EvidenceError)):
                evidence.read_input(root)

            oversized = root / "oversized.json"
            oversized.write_bytes(b" " * (evidence.MAX_INPUT + 1))
            with self.assertRaisesRegex(evidence.EvidenceError, "oversized-input"):
                evidence.read_input(oversized)

    def test_parse_json_bytes_guards(self):
        deep = b"[" * (evidence.MAX_JSON_DEPTH + 1) + b"]" * (evidence.MAX_JSON_DEPTH + 1)
        with self.assertRaisesRegex(evidence.EvidenceError, "json-too-deep"):
            evidence.parse_json_bytes(deep)
        with self.assertRaisesRegex(evidence.EvidenceError, "duplicate-json-key"):
            evidence.parse_json_bytes(b'{"a":1,"a":2}')
        huge_int = b'{"n":' + b"9" * (evidence.MAX_INT_DIGITS + 1) + b"}"
        with self.assertRaisesRegex(evidence.EvidenceError, "invalid-json-number"):
            evidence.parse_json_bytes(huge_int)
        for bad_num in (b'{"x":NaN}', b'{"x":Infinity}', b'{"x":-Infinity}', b'{"x":1e9999}'):
            with self.subTest(bad_num=bad_num):
                with self.assertRaisesRegex(evidence.EvidenceError, "invalid-json-number"):
                    evidence.parse_json_bytes(bad_num)
        for bad_enc in (b'{"s":"\\ud800"}', b"\xef\xbb\xbf{}", b"\xff\xfe"):
            with self.subTest(bad_enc=bad_enc):
                with self.assertRaisesRegex(evidence.EvidenceError, "invalid-json-encoding"):
                    evidence.parse_json_bytes(bad_enc)
        self.assertEqual(evidence.parse_json_bytes(b'{"s":"\\ud83d\\ude00"}'), {"s": "\U0001f600"})
        self.assertEqual(evidence.parse_json_bytes(b'{"s":"a\\"b\\\\c"}'), {"s": 'a"b\\c'})

    def test_cli_rejects_bad_paths_and_sanitizes_stderr(self):
        secret = _join("S3c", "r3t", "Arg", "Val", "77")
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "../outside.json", "outcome.json"],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout)["reason"], "invalid-input-path")

        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "a", "b", f"--bad=\x1b[31m{_join('Bea', 'rer ', secret)}\x1b[0m"],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("\x1b", proc.stderr)
        self.assertNotIn(secret, proc.stderr)
        self.assertIn(_join("[", "RED", "ACTED", "]"), proc.stderr)


class AtomicWriteTests(unittest.TestCase):
    def test_atomic_write_json_mode_and_refusals(self):
        import os
        import stat

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            target = root / "record.json"
            evidence.atomic_write_json(target, {"status": "ok", "count": 1})
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertEqual(evidence.read_input(target), {"status": "ok", "count": 1})

            hardlink = root / "record-hl.json"
            os.link(target, hardlink)
            try:
                with self.assertRaisesRegex(evidence.EvidenceError, "invalid-output-path"):
                    evidence.atomic_write_json(target, {"status": "no"})
            finally:
                hardlink.unlink()

            symlink = root / "record-sym.json"
            symlink.symlink_to(target)
            with self.assertRaisesRegex(evidence.EvidenceError, "invalid-output-path"):
                evidence.atomic_write_json(symlink, {"status": "no"})

            dangling = root / "dangling-sym.json"
            dangling.symlink_to(root / "missing.json")
            with self.assertRaisesRegex(evidence.EvidenceError, "invalid-output-path"):
                evidence.atomic_write_json(dangling, {"status": "no"})

            with self.assertRaisesRegex(evidence.EvidenceError, "invalid-input-path"):
                evidence.atomic_write_json(root / "../escape.json", {"status": "no"})

            # Ensure no stray temp files were left behind.
            leftovers = [p.name for p in root.iterdir() if p.name.startswith(".evidence-")]
            self.assertEqual(leftovers, [])


class DiagnosticSanitizerTests(unittest.TestCase):
    def test_redacts_secrets_and_is_idempotent(self):
        import base64

        sec = _join("S3c", "r3t", "Val", "987", "xyz")
        sec2 = _join("Q9w", "E8r", "T7y", "U6i", "543")
        der_real = base64.b64encode(
            bytes.fromhex("308204be020100300d06092a864886f70d0101010500") + b"\x22" * 80
        ).decode("ascii")
        der_synth = _join("MIIE", "vQIB", "ADAN", "A" * 68)
        pem_multi = _join(
            "-----", "BE", "GIN ", "OPEN", "SSH ", "PRI", "VATE ", "KEY", "-----\n",
            sec, "\n", sec2, "\n-----", "E", "ND ", "OPEN", "SSH ", "PRI", "VATE ", "KEY", "-----",
        )
        pem_esc = _join(
            '{"k":"', "-----", "BE", "GIN ", "RSA ", "PRI", "VATE ", "KEY", "-----\\n",
            sec, "\\r\\n", sec2, "\\r", sec, "\\n-----", "E", "ND ", "RSA ", "PRI", "VATE ", "KEY", '-----"}',
        )
        ppk_multi = _join(
            "PuT", "TY-", "User-", "Key-", "File-3: ssh-ed25519\nEncryption: none\nComment: ",
            sec, "\nPublic-Lines: 1\nAAAAC3Nza\nPrivate-Lines: 1\n", sec2, "\nPrivate-MAC: deadbeef0123",
        )
        ppk_esc = _join(
            '{"ppk":"', "PuT", "TY-", "User-", "Key-", "File-2: ssh-rsa\\r\\nEncryption: none\\r\\nComment: ",
            sec, "\\nPrivate-Lines: 1\\n", sec2, "\\rPrivate-MAC: cafe0123", '"}',
        )
        red = _join("[", "RED", "ACTED", "]")
        cases = [
            ("pem_multi", pem_multi, [sec, sec2]),
            ("pem_esc", pem_esc, [sec, sec2]),
            ("ppk_multi", ppk_multi, [sec, sec2, "deadbeef0123"]),
            ("ppk_esc", ppk_esc, [sec, sec2, "cafe0123"]),
            ("der_real", der_real, [der_real[:24]]),
            ("der_synth", der_synth, [der_synth[:24]]),
            ("uri_raw", _join("https", "://", "alice:", sec, "@example.com/p"), [sec, "alice"]),
            ("uri_bare_at_slash", _join("https", "://", "alice:", sec, "@/path"), [sec, "alice"]),
            ("uri_slash_pw", _join("https", "://", "alice:/@example.com"), ["alice"]),
            ("uri_spaced_red", _join("https", "://", red, " ", sec, "@example.com"), [sec]),
            ("uri_pct1", _join("https", "%3A%2F%2F", "alice%3A", sec, "%40example.com%2Fp"), [sec, "alice"]),
            ("uri_pct2", _join("https", "%253A%252F%252F", "alice%253A", sec, "%2540example.com"), [sec, "alice"]),
            ("uri_bare_userinfo", _join("alice:", sec, "@db.internal:5432"), [sec, "alice"]),
            ("query_pct", _join("https://example.com/a%3Fapi_key%3D", sec, "%26ok=1"), [sec]),
            ("env_tok", _join("GITHUB", "_TOKEN=", sec), [sec]),
            ("yaml_pw", _join("password: ", sec, " morepw"), [sec, "morepw"]),
            ("json_tok", _join('{"token": "', sec, '"}'), [sec]),
            ("json_esc_kv", _join('{\\"password\\":\\"', sec, '\\"}'), [sec]),
            ("digest_full", _join("Author", 'ization: Di', 'gest username="bob", nonce="', sec2, '", response="', sec, '"'), [sec, sec2]),
            ("digest_standalone", _join("Di", 'gest response="', sec, '"'), [sec]),
            ("digest_dbl", _join("Di", "gest [", red, "] ", sec), [sec]),
            ("bearer_raw", _join("Bea", "rer ", sec), [sec]),
            ("bearer_red", _join("Bea", "rer ", red, " ", sec), [sec]),
            ("bearer_dbl", _join("Bea", "rer [", red, "] ", sec), [sec]),
            ("hdr_api_key_nocolon", _join("Api-", "Key ", sec), [sec]),
            ("hdr_apikey_nocolon", _join("Api", "Key ", sec), [sec]),
            ("hdr_x_api_key_nocolon", _join("X-Api-", "Key ", sec), [sec]),
            ("cli_u", _join("curl -", "u alice:", sec, " https://example.com"), [sec, "alice"]),
            ("cli_bearer_dbl", _join("--bea", 'rer "[', red, "] ", sec, '"'), [sec]),
            ("tail_tok_sp_red", _join("token= ", red, " ", sec), [sec]),
            ("tail_slash_red", _join("// ", red, " ", sec), [sec]),
            ("tail_tok_slash_red", _join("token=//", red, " ", sec), [sec]),
            ("tail_tok_slash_sp_dbl", _join("token=// ", red, " ", red, " ", sec), [sec]),
            ("discord_v10", _join("https://dis", "cord.com/api/v10/web", "hooks/123456/", sec), [sec, "123456"]),
            ("discord_v9", _join("https://dis", "cordapp.com/api/v9/web", "hooks/123456/", sec), [sec, "123456"]),
            ("discord_unver", _join("https://dis", "cord.com/api/web", "hooks/123456/", sec), [sec, "123456"]),
            ("slack_12", _join("https://hooks.sla", "ck.com/ser", "vices/T12345678/B12345678/AbCdEf123456"), ["AbCdEf123456", "T12345678"]),
            ("chained_3_tok", _join("token=", red, " token=", red, " token=", sec), [sec]),
            ("repeated_bearer_red", _join("Bea", "rer ", red, " Bea", "rer ", red), []),
            ("der_key_80", _join("key=", "MIIE", "vQIB", "A" * 72), [_join("MIIE", "vQIB", "A" * 20)]),
            ("der_key_80_pad", _join("key=", "MIIE", "vQIB", "A" * 70, "=="), [_join("MIIE", "vQIB", "A" * 20)]),
            ("der_key_100", _join("key=", "MIIE", "vQIB", "A" * 92), [_join("MIIE", "vQIB", "A" * 20)]),
            ("der_key_real", _join("key=", der_real), [der_real[:24]]),
            ("slack_gov", _join("https://hooks.sla", "ck-gov.com/ser", "vices/T12345678/B12345678/", sec), [sec, "T12345678"]),
            ("slack_gov_pct", _join("https://hooks.sla", "ck-gov.com%2Fser", "vices%2FT123456%2FB123456%2F", sec), [sec, "T123456"]),
            ("hdr_x_auth_tok_nocolon", _join("X-Auth-", "Tok", "en ", sec), [sec]),
            ("ovh_app_key_hdr", _join("X-Ovh-", "Application: ", sec), [sec]),
            ("ovh_app_key_nocolon", _join("X-Ovh-", "Application ", sec), [sec]),
            ("ovh_app_sec_hdr", _join("X-Ovh-", "Consumer: ", sec), [sec]),
            ("ovh_sig_hdr", _join("X-Ovh-", "Sig", "nature: $1$", sec), [sec]),
            ("ovh_env_app_key", _join("OVH_APPLICATION_", "KEY=", sec), [sec]),
            ("red_smug_at_slash_kv", _join("token=", red, " @/ ", sec), [sec]),
            ("red_smug_at_slash_uri", _join("https://", red, "@/", sec), [sec]),
            ("red_smug_at_slash_nested", _join("https://u:", red, " ", sec, "@/p"), [sec]),
            ("red_smug_at_slash_dbl", _join("token=//", red, "@", red, " ", sec), [sec]),
            ("red_smug_at_slash_bearer", _join("Bea", "rer @/", red, " ", sec), [sec]),
            ("red_smug_slash_single", _join("token=/", red, " ", sec), [sec]),
            ("red_smug_slash_mixed", _join("token=//%2f", red, " ", sec), [sec]),
            ("red_smug_pct_slash", _join("token=%252f%252f ", red, " ", sec), [sec]),
            ("red_smug_colon_slash", _join("token=:/", red, " ", sec), [sec]),
            ("slash_only_pw_bare_eof", _join("alice", ":/@"), ["alice"]),
            ("slash_only_pw_bare_pct", _join("alice", ":/%40"), ["alice"]),
            ("slash_only_pw_bare_sp", _join("alice", ": /@db"), ["alice"]),
            ("slash_only_pw_bare_sp2", _join("alice", ":/ @db"), ["alice"]),
            ("slash_only_pw_bare_dbl", _join("alice", "://@example.com"), ["alice"]),
            ("slash_only_pw_bare_scheme_dbl", _join("https", "://alice://@example.com"), ["alice"]),
            ("at_slash_bare_uri", _join("https", "://@/", sec), [sec]),
            ("at_slash_bare_uri_multi", _join("https", "://///", sec, "@/"), [sec]),
            ("at_slash_bare_pct_uri", _join("https", "%3a%2f%2f%40%2f", sec), [sec]),
            ("at_slash_bare_pct2_uri", _join("https", "%253a%252f%252f%2540%252f", sec), [sec]),
            ("at_slash_bare_raw_lead", _join("@/", sec), [sec]),
            ("at_slash_bare_raw_trail", _join(sec, "@/"), [sec]),
            ("at_slash_bare_raw_pct", _join(sec, "%40%2f"), [sec]),
            ("red_at_bare_tok_sp", _join(red, " @", sec), [sec]),
            ("red_at_bare_tok_both_sp", _join(red, " @ ", sec), [sec]),
            ("red_at_bare_tok_eof", _join(red, " ", sec, "@"), [sec]),
            ("red_at_bare_tok_kv", _join("token=", red, "@", sec), [sec]),
            ("https_sp_at_after_scheme", _join("https", ":// ", sec, "@example.com"), [sec]),
            ("https_sp_at_before_at", _join("https", "://", sec, " @example.com"), [sec]),
            ("https_sp_at_user", _join("https", "://alice:", sec, " @example.com"), ["alice", sec]),
            ("eq_dbl_slash_red_sp_red", _join("token=//", red, " ", red), []),
            ("eq_dbl_slash_red_sec_red", _join("token=//", red, " ", sec, " ", red), [sec]),
            ("eq_dbl_slash_red_sec_red_sec", _join("token=// ", red, " ", sec, " ", red, " ", sec), [sec]),
            ("eq_dbl_slash_sec_only", _join("token=// ", sec), [sec]),
            ("eq_dbl_slash_sec_ok", _join("token=// ", sec, " ok"), [sec]),
            ("eq_dbl_slash_sec_red_at_slash", _join("token=//", sec, " ", red, "@/"), [sec]),
            ("eq_dbl_slash_red_red_at_sec", _join("token=//", red, " ", red, "@", sec), [sec]),
        ]
        for name, inp, forbidden in cases:
            with self.subTest(case=name):
                once = evidence.sanitize_diagnostic(inp)
                twice = evidence.sanitize_diagnostic(once)
                for bad in forbidden:
                    self.assertNotIn(bad, once)
                self.assertEqual(once, twice)
        self.assertIn("MIIE", evidence.sanitize_diagnostic(_join("key=", "MIIE", "AAAA", "A" * 71)))
        self.assertNotIn("MIIE", evidence.sanitize_diagnostic(_join("key=", "MIIE", "AAAA", "A" * 72)))

    def test_strips_ansi_c1_iso2022_bidi_and_controls(self):
        sec = _join("S3c", "r3t", "Val", "123")
        samples = (
            ("\x1b[31mhi\x1b[0m", "hi"),
            ("\x9b31mhi\x9b0m", "hi"),
            ("\x1b]0;title\x07hi", "hi"),
            ("\x1b]0;title\x1b\\hi", "hi"),
            ("\x9d0;title\x9chi", "hi"),
            ("\x1bP1$rabc\x1b\\hi", "hi"),
            ("\x1b_Gabc\x1b\\hi", "hi"),
            ("\x1b(Bhi", "hi"),
            ("\x1b)0hi", "hi"),
            ("\u202ehi\u202c", "hi"),
            ("\x00\x07\x08\x0b\x0c\x0e\x0f\x7f\x85\u200b\ufeff\ud800\udfffhi", "hi"),
            (_join("Be\x1b[31marer ", sec), _join("Bea", "rer [", "RED", "ACTED", "]")),
        )
        for raw, expected in samples:
            with self.subTest(expected=expected):
                self.assertEqual(evidence.sanitize_diagnostic(raw), expected)

    def test_preserves_benign_prose_urls_and_cli(self):
        red = _join("[", "RED", "ACTED", "]")
        preserved = (
            _join("Bea", "rer authentication is required for this endpoint"),
            _join("tok", "en expired, please re-authenticate"),
            _join("Di", "gest authentication failed with exit_code=1"),
            "https://example.com/docs/@alice/guide?page=2",
            "https://example.com:8443/@alice/post",
            "contact alice@example.com for details",
            "python -u app.py && sort -u items.txt",
            "git@github.com:org/repo.git",
            '{"a":["' + red + '"]}',
            _join("X-Auth-", "Tok", "en is missing"),
            _join("X-Ovh-", "Timestamp: 1700000000"),
            _join("the tok", "en / key is missing"),
            _join("tok", "en=", red, " --verbose"),
            _join("my-tok", "en=keep"),
        )
        for text in preserved:
            with self.subTest(text=text):
                self.assertEqual(evidence.sanitize_diagnostic(text), text)

    def test_linear_time_on_pathological_inputs(self):
        import time

        red = _join("[", "RED", "ACTED", "]")
        payloads = (
            "[" * 100_000,
            "[" * 50_000 + red + "]" * 50_000,
            ("alice@example.com " * 5_500),
            ("a%40b " * 16_000),
            (_join("https", "://", "u:p@h ") * 7_000),
            (_join("-----", "BE", "GIN ", "PRI", "VATE ", "KEY", "-----\n") * 3_500),
            (_join("Di", 'gest response="a') * 5_000),
            (_join("https", "://") + "@ " * 25_000 + "example.com"),
            (_join("https", "://") + "%252f%2540" * 5_000 + "example.com"),
            (_join('{\\"tok', 'en\\":\\"abc\\"} ') * 2_777),
            ("@/" * 25_000),
            (_join("tok", "en=") + "%2f" * 16_666),
            (_join("tok", "en=a ") + (red + " b ") * 3_800),
        )
        for data in payloads:
            start = time.perf_counter()
            out = evidence.sanitize_diagnostic(data)
            elapsed = time.perf_counter() - start
            self.assertLess(elapsed, 0.5)
            self.assertEqual(evidence.sanitize_diagnostic(out), out)


if __name__ == "__main__":
    unittest.main()

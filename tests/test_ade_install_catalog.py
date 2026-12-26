"""Unit and hardening tests for pure bin/ade_install_catalog.py."""
from __future__ import annotations

import json
import sys
import time
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "bin"))
import ade_install_catalog as cat


def _join(*parts: str) -> str:
    return "".join(parts)


class _SubStr(str):
    pass


class _SubInt(int):
    pass


class _SubFloat(float):
    pass


class _SubDict(dict):
    pass


class _SubList(list):
    pass


def _valid_component(**overrides: object) -> dict[str, object]:
    row: dict[str, object] = {"id": "tool-a", "class": "hard"}
    row.update(overrides)
    return row


def _valid_job(**overrides: object) -> dict[str, object]:
    row: dict[str, object] = {
        "name": "job-a",
        "kind": "ade-sched",
        "owner": "djbclark-ade",
        "class": "hard",
    }
    row.update(overrides)
    return row


def test_real_fixture_and_effective_schema_round_trip() -> None:
    legacy_schema = json.loads((REPO / "config/install.schema.json").read_text(encoding="utf-8"))
    parts = cat.effective_schema_parts(legacy_schema)
    assert set(parts) == {"install", "keys"}
    raw = tomllib.loads((REPO / "tests/fixtures/config/legacy/config/install.toml").read_text(encoding="utf-8"))
    projected = cat.project_catalog(raw)
    adapted = cat.catalog_from_effective(projected)
    cat.validate_effective_catalog(projected, path=Path("config/ade.toml"))
    cat.validate_catalog_semantics(adapted, path=Path("install.toml"))
    assert adapted["component"] == raw["component"]
    assert adapted["key"] == raw["key"]


@pytest.mark.parametrize("bad_schema", [
    "not-a-dict",
    _SubDict(),
    {},
    {"properties": []},
    {"properties": {"install": {}, "component": {}, "login": {}, "key": {}}},
    {"properties": {"install": {"properties": {}}, "component": {}, "login": {}, "key": {"items": {"properties": {}}}}},
    {"properties": {"install": {"properties": {}}, "component": {}, "login": {}, "key": {"items": {"properties": {"name": {}}, "required": [1]}}}},
])
def test_effective_schema_parts_rejects_malformed_schema(bad_schema: object) -> None:
    with pytest.raises(cat.CatalogValidationError):
        cat.effective_schema_parts(bad_schema)


def test_exact_types_reject_subclasses_and_falsy_wrong_types() -> None:
    with pytest.raises(cat.CatalogValidationError):
        cat.validate_catalog_semantics(_SubDict(component=[_valid_component()]), path=Path("x.toml"))
    with pytest.raises(cat.CatalogValidationError):
        cat.validate_catalog_semantics({"component": _SubList([_valid_component()])}, path=Path("x.toml"))
    with pytest.raises(cat.CatalogValidationError):
        cat.validate_catalog_semantics({"component": [_SubDict(_valid_component())]}, path=Path("x.toml"))
    with pytest.raises(cat.CatalogValidationError):
        cat.validate_catalog_semantics({"component": [_valid_component(id=_SubStr("tool-a"))]}, path=Path("x.toml"))
    with pytest.raises(cat.CatalogValidationError):
        cat.validate_catalog_semantics({"component": [_valid_component(**{"class": _SubStr("hard")})]}, path=Path("x.toml"))
    with pytest.raises(cat.CatalogValidationError):
        cat.validate_catalog_semantics({"component": [_valid_component(platforms=_SubList(["linux"]))]}, path=Path("x.toml"))
    with pytest.raises(cat.CatalogValidationError):
        cat.validate_catalog_semantics({"component": [_valid_component(platforms=[_SubStr("linux")])]}, path=Path("x.toml"))
    with pytest.raises(cat.CatalogValidationError):
        cat.validate_catalog_semantics({"component": [_valid_component(install_argv=_SubList(["true"]))]}, path=Path("x.toml"))
    with pytest.raises(cat.CatalogValidationError):
        cat.validate_catalog_semantics({"component": [_valid_component(install_argv=[_SubStr("true")])]}, path=Path("x.toml"))
    with pytest.raises(cat.CatalogValidationError):
        cat.validate_catalog_semantics(
            {"component": [_valid_component(probe_argv=["true"], probe_summary_re=_SubStr("ok"))]},
            path=Path("x.toml"),
        )
    with pytest.raises(cat.CatalogValidationError):
        cat.validate_catalog_semantics(
            {"component": [_valid_component(probe_argv=["true"], probe_summary_re="ok", probe_warn_exit=[_SubInt(1)])]},
            path=Path("x.toml"),
        )
    with pytest.raises(cat.CatalogValidationError):
        cat.validate_catalog_semantics(
            {"component": [_valid_component(probe_argv=["true"], probe_timeout_s=_SubInt(10))]},
            path=Path("x.toml"),
        )
    with pytest.raises(cat.CatalogValidationError):
        cat.validate_catalog_semantics(
            {"component": [_valid_component(probe_argv=["true"], probe_timeout_s=_SubFloat(10.5))]},
            path=Path("x.toml"),
        )
    with pytest.raises(cat.CatalogValidationError):
        cat.validate_catalog_semantics(
            {"component": [_valid_component(install=_SubStr("echo ok"))]},
            path=Path("x.toml"),
        )
    with pytest.raises(cat.CatalogValidationError):
        cat.validate_catalog_semantics(
            {"component": [_valid_component(paseo_plugin=_SubStr("plug"))]},
            path=Path("x.toml"),
        )
    for bad_data in (
        {"component": False},
        {"component": {}},
        {"component": [_valid_component()], "key": False},
        {"component": [_valid_component()], "login": 0},
        {"component": [_valid_component()], "install": False},
        {"component": [_valid_component()], "install": {"jobs": False}},
        {"component": [_valid_component()], "install": {"retired_jobs": ""}},
    ):
        with pytest.raises(cat.CatalogValidationError):
            cat.validate_catalog_semantics(bad_data, path=Path("x.toml"))


@pytest.mark.parametrize("bad_chosen", ["yes", "false", 1, 0, None, []])
def test_chosen_must_be_exact_bool(bad_chosen: object) -> None:
    with pytest.raises(cat.CatalogValidationError, match="chosen"):
        cat.validate_catalog_semantics(
            {"component": [_valid_component(**{"class": "offered", "chosen": bad_chosen})]},
            path=Path("x.toml"),
        )
    with pytest.raises(cat.CatalogValidationError, match="chosen"):
        cat.validate_catalog_semantics(
            {"component": [_valid_component(chosen=bad_chosen)]},
            path=Path("x.toml"),
        )
    with pytest.raises(cat.CatalogValidationError, match="chosen"):
        cat.validate_catalog_semantics(
            {"component": [_valid_component()], "install": {"jobs": [_valid_job(**{"class": "optional", "chosen": bad_chosen})]}},
            path=Path("x.toml"),
        )


@pytest.mark.parametrize("ctrl", [
    "\x00", "\t", "\n", "\r", "\x07", "\x1b", "\x7f", "\x85", "\x9b",
    "\u200b", "\u202e", "\ud800", "\u2028", "\u2029",
])
def test_disallowed_controls_rejected_everywhere(ctrl: str) -> None:
    bad = f"a{ctrl}b"
    cases = [
        {"component": [_valid_component(id=bad)]},
        {"component": [_valid_component(install_argv=["cmd", bad])]},
        {"component": [_valid_component(install=bad)]},
        {"component": [_valid_component(notes=bad)]},
        {"component": [_valid_component(paseo_plugin=bad)]},
        {"component": [_valid_component(probe_argv=["true"], probe_summary_re=bad)]},
        {"component": [_valid_component()], "key": [{"name": bad}]},
        {"component": [_valid_component()], "key": [{"name": "K", "components": [bad]}]},
        {"component": [_valid_component()], "login": [{"id": bad}]},
        {"component": [_valid_component()], "install": {"jobs": [_valid_job(owner=bad)]}},
        {"component": [_valid_component()], "install": {"jobs": [_valid_job(label=bad)]}},
        {"component": [_valid_component()], "install": {"jobs": [_valid_job(plist=f"launchd/{bad}.plist")]}},
        {"component": [_valid_component()], "install": {"jobs": [_valid_job(set=[f"K={bad}"])]}},
        {
            "component": [_valid_component()],
            "install": {"jobs": [_valid_job(kind="paseo", mode="auto", label="lbl", prompt=bad)]},
        },
        {
            "component": [_valid_component()],
            "install": {"retired_jobs": [{"name": "old", "kind": "ade-sched", "owner": "o", "label": bad}]},
        },
        {"component": [_valid_component()], bad: "v"},
    ]
    for payload in cases:
        with pytest.raises(cat.CatalogValidationError):
            cat.validate_catalog_semantics(payload, path=Path("x.toml"))
    with pytest.raises(cat.CatalogValidationError):
        cat.catalog_from_effective({"keys": {bad: {}}})


@pytest.mark.parametrize("bad_plist", [
    "", "   ", " a.plist", "a.plist ", "/etc/passwd", "\\windows\\a.plist",
    "~/a.plist", "C:a.plist", "..", "../a.plist", "dir/../a.plist", r"dir\..\a.plist",
    123, ["a.plist"],
])
def test_plist_traversal_and_type_guards(bad_plist: object) -> None:
    with pytest.raises(cat.CatalogValidationError, match="plist"):
        cat.validate_catalog_semantics(
            {"component": [_valid_component()], "install": {"jobs": [_valid_job(plist=bad_plist)]}},
            path=Path("x.toml"),
        )


def test_plist_and_cwd_allow_double_dot_inside_segment_and_block_parent_segments() -> None:
    cat.validate_catalog_semantics(
        {
            "component": [_valid_component()],
            "install": {
                "jobs": [
                    _valid_job(name="j1", plist="config/launchd/a..b.plist"),
                    _valid_job(name="j2", kind="paseo", mode="auto", label="lbl", cwd="/tmp/a..b"),
                ],
            },
        },
        path=Path("x.toml"),
    )
    for bad_cwd in ("__ADE__/../x", "/tmp/../etc", r"a\..\b"):
        with pytest.raises(cat.CatalogValidationError, match="cwd"):
            cat.validate_catalog_semantics(
                {
                    "component": [_valid_component()],
                    "install": {"jobs": [_valid_job(kind="paseo", mode="auto", label="lbl", cwd=bad_cwd)]},
                },
                path=Path("x.toml"),
            )


def test_set_label_owner_probe_timeout_and_regex_bounds() -> None:
    for bad_set in ([], ["noeq"], ["=val"], ["  =val"], [123], "A=B"):
        with pytest.raises(cat.CatalogValidationError, match="set"):
            cat.validate_catalog_semantics(
                {"component": [_valid_component()], "install": {"jobs": [_valid_job(set=bad_set)]}},
                path=Path("x.toml"),
            )
    for bad_label in (123, True, [], "   "):
        with pytest.raises(cat.CatalogValidationError, match="label"):
            cat.validate_catalog_semantics(
                {
                    "component": [_valid_component()],
                    "install": {"jobs": [_valid_job(kind="paseo", mode="auto", label=bad_label)]},
                },
                path=Path("x.toml"),
            )
        with pytest.raises(cat.CatalogValidationError, match="label"):
            cat.validate_catalog_semantics(
                {
                    "component": [_valid_component()],
                    "install": {"retired_jobs": [{"name": "r", "kind": "ade-sched", "owner": "o", "label": bad_label}]},
                },
                path=Path("x.toml"),
            )
    with pytest.raises(cat.CatalogValidationError, match="owner"):
        cat.validate_catalog_semantics(
            {"component": [_valid_component()], "install": {"jobs": [_valid_job(owner="   ")]}},
            path=Path("x.toml"),
        )
    for bad_timeout in (True, False, 0, -0.0, -1, 3601, float("nan"), float("inf"), float("-inf"), 10**400, 10**5000):
        with pytest.raises(cat.CatalogValidationError, match="probe_timeout_s"):
            cat.validate_catalog_semantics(
                {"component": [_valid_component(probe_argv=["true"], probe_timeout_s=bad_timeout)]},
                path=Path("x.toml"),
            )
    for good_timeout in (1, 45.5, 3600):
        cat.validate_catalog_semantics(
            {"component": [_valid_component(probe_argv=["true"], probe_timeout_s=good_timeout)]},
            path=Path("x.toml"),
        )
    with pytest.raises(cat.CatalogValidationError, match="maximum length"):
        cat.validate_catalog_semantics(
            {"component": [_valid_component(probe_argv=["true"], probe_summary_re="a" * 4097)]},
            path=Path("x.toml"),
        )
    for bad_code in (True, False, 0, 256, -1, 1.0):
        with pytest.raises(cat.CatalogValidationError, match="probe_warn_exit"):
            cat.validate_catalog_semantics(
                {"component": [_valid_component(probe_argv=["true"], probe_summary_re="ok", probe_warn_exit=[bad_code])]},
                path=Path("x.toml"),
            )


def test_container_bounds_reject_cycles_depth_and_non_str_keys() -> None:
    deep: dict[str, object] = {"x": 1}
    for _ in range(40):
        deep = {"n": deep}
    with pytest.raises(cat.CatalogValidationError, match="depth"):
        cat.validate_catalog_semantics({"component": [_valid_component(notes=deep)]}, path=Path("x.toml"))

    cyc: dict[str, object] = {"component": [_valid_component()]}
    cyc["self"] = cyc
    with pytest.raises(cat.CatalogValidationError, match="cyclic"):
        cat.validate_catalog_semantics(cyc, path=Path("x.toml"))

    with pytest.raises(cat.CatalogValidationError, match="table keys must be strings"):
        cat.validate_catalog_semantics({"component": [_valid_component()], 1: "x"}, path=Path("x.toml"))


def test_catalog_from_effective_rejects_bad_identities_and_override() -> None:
    for bad_name in ("", " KEY", "KEY ", _SubStr("KEY")):
        with pytest.raises(cat.CatalogValidationError):
            cat.catalog_from_effective({"keys": {bad_name: {}}})
    with pytest.raises(cat.CatalogValidationError, match="override"):
        cat.catalog_from_effective({"keys": {"K": {"name": "OTHER"}}})
    with pytest.raises(cat.CatalogValidationError):
        cat.catalog_from_effective({"install": []})
    with pytest.raises(cat.CatalogValidationError):
        cat.catalog_from_effective({"keys": []})


def test_diagnostic_sanitizer_redacts_secrets_and_is_idempotent() -> None:
    s = cat._sanitize_diagnostic
    secret_tok = _join("gh", "p_", "Z" * 36)
    vectors = [
        ("ok\x1b[31mred\x1b[0m", ("red",), ("\x1b",)),
        ("ok\x9b31mred\x9b0m", ("red",), ("\x9b",)),
        ("ok\x1b]0;title\x07end", ("end",), ("\x1b", "\x07")),
        ("a\x00b\u202ec\u200bd\u2028e\u2029f\x7fg", ("abcdefg",), ("\x00", "\u202e", "\u200b")),
        (_join("-----BEGIN ", "RSA PRIVATE KEY", "-----\nMIIB", "A" * 60, "\n-----END ", "RSA PRIVATE KEY", "-----"), ("[REDACTED]",), ("MIIB",)),
        (_join("MIIE", "owIBAAKCAQEA", "A" * 50), ("[REDACTED]",), ("MIIE",)),
        (_join("3082", "0122" * 16), ("[REDACTED]",), ("3082",)),
        (_join("Authorization: ", "Bear", "er ", "sec", "ret123\nAccept: json"), ("[REDACTED]", "Accept: json"), ("secret123",)),
        (_join("Authorization: Bear\x1b[31mer ", "sec", "ret123\nHost: ok"), ("[REDACTED]", "Host: ok"), ("secret123", "\x1b")),
        (_join("Authorization: ", "Bear", "er ", "abc\n\tdef\n  ghi\nHost: ok"), ("[REDACTED]", "Host: ok"), ("def", "ghi")),
        (_join("API  Key: ", "abc", "123\r\nHost: ok"), ("[REDACTED]", "Host: ok"), ("abc123",)),
        (_join("X-Goog-Api-Key: ", "AI", "za", "B" * 35), ("[REDACTED]",), ("BBBBBB",)),
        (_join("x-goog-signature: ", "sig", "value"), ("[REDACTED]",), ("sigvalue",)),
        (_join("x-amz-signature: ", "dead", "beef"), ("[REDACTED]",), ("deadbeef",)),
        (_join("private-token: ", "gl", "pat-", "x" * 24), ("[REDACTED]",), ("xxxxxx",)),
        (_join("Cookie: sid=", "abc", "; theme=dark\nHost: ok"), ("[REDACTED]", "Host: ok"), ("sid=", "theme=")),
        (_join(r'{\"Authorization\": \"', "Bear", "er ", "xyz", r'\", \"Host\": \"ok\"}'), ("[REDACTED]", "Host"), ("xyz",)),
        (_join("X-Api-Key: ", "sec", "ret", r"\r\nHost: ok"), ("[REDACTED]", "Host: ok"), ("secret",)),
        (_join("sent ", "Bear", "er ", "tok", "en123"), ("Bearer [REDACTED]",), ("token123",)),
        (_join("sent ", "Bas", "ic ", "dXNlcj", "pwYXNz"), ("Basic [REDACTED]",), ("dXNlcj",)),
        (_join("Dig", "est ", 'username="alice", ', 'response="abcd1234"; ok'), ("Digest [REDACTED]", "; ok"), ("abcd1234",)),
        (_join("Ha", "wk ", 'id="k1", ', 'mac="abcd"; ok'), ("Hawk [REDACTED]", "; ok"), ("abcd",)),
        (_join("AWS4-HMAC-", "SHA256 ", "Credential=AK", "IA0000000000000000/us, SignedHeaders=host, Signature=abc"), ("[REDACTED]",), (_join("AK", "IA0000000000000000"),)),
        (_join("secret: |\n  line", "1\n  line", "2\npublic: ok"), ("[REDACTED]", "public: ok"), ("line1", "line2")),
        (_join("token: |-\n  line", "1\n\n  line", "2\npublic: ok"), ("[REDACTED]", "public: ok"), ("line1", "line2")),
        (_join("password: |+\n  p", "w1\npublic: ok"), ("[REDACTED]", "public: ok"), ("pw1",)),
        (_join("secret: >\n  w", "1\n  w", "2\npublic: ok"), ("[REDACTED]", "public: ok"), ("w1", "w2")),
        (_join("secret: >-\n  w", "1\npublic: ok"), ("[REDACTED]", "public: ok"), ("w1",)),
        (_join("secret: >+\n  w", "1\npublic: ok"), ("[REDACTED]", "public: ok"), ("w1",)),
        (_join("https://example.com/cb?code=abc&otp=123456&totp=654321&auth_code=xyz&hmac=hhh&x_goog_sig=sss&next=https://evil.com/x&ok=1"), ("ok=1", "[REDACTED]"), ("123456", "654321", "evil.com")),
        (_join("https://example.com/a;code=xyz;token=abc"), ("[REDACTED]",), ("xyz", "abc")),
        (_join("https://example.com/#access_token=abc&code=xyz"), ("[REDACTED]",), ("abc", "xyz")),
        (_join("eq_dbl_slash_1=//", "alice", ":", "pw123", "@example.com/cb"), ("[REDACTED]@example.com/cb",), ("pw123",)),
        (_join(r"url=\/\/", "alice", ":", "pw123", r"@example.com\/cb"), ("[REDACTED]@example.com",), ("pw123",)),
        (_join("url=https%3A%2F%2F", "alice", "%3A", "pw123", "%40example.com%2Fcb"), ("[REDACTED]%40example.com",), ("pw123",)),
        (_join("url=https%253A%252F%252F", "alice", "%253A", "pw123", "%2540example.com%252Fcb"), ("[REDACTED]%2540example.com",), ("pw123",)),
        (_join("connect ", "alice", ":", "pw123", "@db.internal"), ("[REDACTED]@db.internal",), ("pw123",)),
        (_join("https://[REDACTED]:", "realpw", "@example.com"), ("https://[REDACTED]@example.com",), ("realpw",)),
        (_join("Authorization: ", "Bear", "er [REDACTED] ", "real_secret"), ("Authorization: [REDACTED]",), ("real_secret",)),
        (_join("token=[[REDACTED]]", "real_secret"), ("token=[REDACTED]",), ("real_secret",)),
        (_join("token: // [REDACTED] ", "real_secret"), ("token: [REDACTED]",), ("real_secret",)),
        (_join("tool --token ", "mysec", "ret"), ("--token [REDACTED]",), ("mysecret",)),
        (_join("tool --api-key=", "mykey"), ("--api-key=[REDACTED]",), ("mykey",)),
        (_join('tool --password "my ', 'pw"'), ('--password "[REDACTED]"',), ("my pw",)),
        (_join("curl -u ", "alice", ":", "pw123 https://example.com"), ("-u [REDACTED]",), ("pw123",)),
        (_join("curl -u", "alice", ":", "pw123 https://example.com"), ("-u[REDACTED]",), ("pw123",)),
        (_join("curl --proxy-user ", "bob", ":", "pw123 https://example.com"), ("--proxy-user [REDACTED]",), ("pw123",)),
        (_join("psql -U ", "admin", ":", "pw123"), ("-U [REDACTED]",), ("pw123",)),
        (_join("M", "A" * 23, ".", "B" * 6, ".", "C" * 30), ("[REDACTED]",), ("AAAAAA",)),
        (_join("mfa", ".", "A" * 60), ("[REDACTED]",), ("AAAAAA",)),
        (_join("https://hooks.slack.com/", "services/", "T00000/B00000/", "XXXXXXXXXXXXXXXX"), ("[REDACTED]",), ("XXXXXXXXXXXXXXXX",)),
        (_join("https://discord.com/", "api/webhooks/", "123456/", "A" * 24), ("[REDACTED]",), ("AAAAAA",)),
        (_join("api.telegram.org/", "bot", "123456789:", "A" * 35, "/getMe"), ("[REDACTED]", "/getMe"), ("AAAAAA",)),
        (_join("eyJ", "hbGciOiJIUzI1NiJ9", ".eyJ", "zdWIiOiIxMjM0NTY3ODkwIn0", ".sig", "nature12345"), ("[REDACTED]",), ("hbGci",)),
        (secret_tok, ("[REDACTED]",), ("ZZZZZZ",)),
        (_join("İ" * 10, "https://", "u", ":", "p", "@host/path"), ("[REDACTED]@host/path",), (":p@",)),
        (_join("İ" * 10, "https%3A%2F%2F", "u", "%3A", "p", "%40host"), ("[REDACTED]%40host",), ("%3Ap%40",)),
        (_join("[", "Bear", "er ", "tok", "en123]"), ("[Bearer [REDACTED]]",), ("token123",)),
        (_join("token: [REDACTED] ", "sk-", "proj-", "A" * 40), ("token: [REDACTED]",), ("AAAAAA",)),
        # Wave 2 regression vectors (all synthetic values split via _join)
        (_join("error using ", "Bear", "er [REDACTED] for call"), ("error using Bearer [REDACTED] for call",), ()),
        (_join("got ", "Bas", "ic [REDACTED] failure"), ("got Basic [REDACTED] failure",), ()),
        (_join("error using ", "Bear", "er [REDACTED] ", "s3cr3t", "Z9xQ7mK2p for call"), ("error using Bearer [REDACTED] for call",), (_join("s3cr3t", "Z9xQ7mK2p"),)),
        (_join("https://example.com/app;jsessionid=", "JSESS", "99Z9xQ/home"), (";jsessionid=[REDACTED]",), (_join("JSESS", "99Z9xQ"),)),
        (_join("api_token: ", "tok", "9876AbCd"), ("api_token: [REDACTED]",), (_join("tok", "9876AbCd"),)),
        (_join("service-token: ", "tok", "9876AbCd"), ("service-token: [REDACTED]",), (_join("tok", "9876AbCd"),)),
        (_join("curl --oauth2-bearer ", "tok", "9876AbCd https://example.com"), ("--oauth2-bearer [REDACTED] https://example.com",), (_join("tok", "9876AbCd"),)),
        (_join('curl -H "X-API-Key: ', "tok", '9876AbCd" https://example.com'), ('-H "X-API-Key: [REDACTED]" https://example.com',), (_join("tok", "9876AbCd"),)),
        (_join("curl -H 'X-API-Key: ", "tok", "9876AbCd' https://example.com"), ("-H 'X-API-Key: [REDACTED]' https://example.com",), (_join("tok", "9876AbCd"),)),
        (_join('curl --header="X-API-Key: ', "tok", '9876AbCd"'), ('--header="X-API-Key: [REDACTED]"',), (_join("tok", "9876AbCd"),)),
        (_join('curl -H "X-Goog-Api-Key: ', "tok", '9876AbCd" https://example.com'), ('-H "X-Goog-Api-Key: [REDACTED]" https://example.com',), (_join("tok", "9876AbCd"),)),
        (_join("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\n", "AAAA" * 10, "\nPrivate-MAC: ", "b" * 64, "\nnext: ok"), ("[REDACTED] next: ok",), ("AAAA" * 3, "b" * 10)),
        (_join("PuTTY-User-Key-File-2: ssh-rsa\nPrivate-Lines: 1\n", "CCCC" * 10, "\n\npublic: ok"), ("[REDACTED]  public: ok",), ("CCCC" * 3,)),
        (_join("https://[REDACTED]/", "smug", "99Z9@example.com/p"), ("https://[REDACTED]@example.com/p",), (_join("smug", "99Z9"),)),
        (_join("https://[REDACTED]@/", "smug", "99Z9@example.com/p"), ("https://[REDACTED]@example.com/p",), (_join("smug", "99Z9"),)),
        (_join("https://[REDACTED]:", "p1/@example.com/p"), ("https://[REDACTED]@example.com/p",), ("p1/",)),
        (_join("https://[REDACTED]/", "@example.com/p"), ("https://[REDACTED]@example.com/p",), ("/@",)),
        (_join("[REDACTED]", "smug", "99Z9@/path"), ("[REDACTED]@/path",), (_join("smug", "99Z9"),)),
        (_join("token=[REDACTED] ", "s3cr3t", "Z9xQ7mK2p"), ("token=[REDACTED]",), (_join("s3cr3t", "Z9xQ7mK2p"),)),
        (_join("token=[REDACTED] ", "s3cr3t", "Z9xQ7mK2p ok=1"), ("token=[REDACTED] ok=1",), (_join("s3cr3t", "Z9xQ7mK2p"),)),
        (_join("token=[REDACTED] ", "s3cr3t", "Z9xQ7mK2p&ok=1"), ("token=[REDACTED]&ok=1",), (_join("s3cr3t", "Z9xQ7mK2p"),)),
        (_join("token=//[REDACTED] ", "s3cr3t", "Z9xQ7mK2p"), ("token=[REDACTED]",), (_join("s3cr3t", "Z9xQ7mK2p"),)),
        (_join("https://[REDACTED] ", "smug", "sp@example.com/p"), ("https://[REDACTED]@example.com/p",), (_join("smug", "sp"),)),
        (_join("https://[REDACTED] ", "smug", "ns"), ("https://[REDACTED]",), (_join("smug", "ns"),)),
        (_join("url=//[REDACTED] ", "smug", "sp@example.com/p"), ("url=//[REDACTED]@example.com/p",), (_join("smug", "sp"),)),
        (_join("url=//[REDACTED] ", "smug", "ns"), ("url=//[REDACTED]",), (_join("smug", "ns"),)),
        (_join("next=%2F%2F[REDACTED]%20", "smug", "ns"), ("next=[REDACTED]",), (_join("smug", "ns"),)),
        (_join("https://alice:/", "pw", "99Z9@example.com/p"), ("https://[REDACTED]@example.com/p",), (_join("pw", "99Z9"),)),
        (_join("alice:", "pw", "99Z9@/path"), ("[REDACTED]@/path",), (_join("pw", "99Z9"),)),
        # Wave 3 regression vectors (all synthetic values split via multi-arg _join)
        (_join("https://", "alice", "@/", "s3cr3t", "Z9xQ7mK2p", "@example.com/a"), ("https://[REDACTED]@example.com/a",), (_join("s3cr3t", "Z9xQ7mK2p"), "alice")),
        (_join("alice", "@/", "s3cr3t", "Z9xQ7mK2p", "@example.com"), ("[REDACTED]@example.com",), (_join("s3cr3t", "Z9xQ7mK2p"), "alice")),
        (_join("alice", "@/", "s3cr3t", "Z9xQ7mK2p", "@example.com/a"), ("[REDACTED]@example.com/a",), (_join("s3cr3t", "Z9xQ7mK2p"), "alice")),
        (_join("https://", "alice", "@/", "s3cr3t", "Z9xQ", "@/", "s3cr3t", "M2pK", "@example.com/a"), ("https://[REDACTED]@example.com/a",), (_join("s3cr3t", "Z9xQ"), _join("s3cr3t", "M2pK"))),
        (_join("https%3A%2F%2F", "alice", "%40%2F", "s3cr3t", "Z9xQ7mK2p", "%40example.com%2Fa"), ("https%3A%2F%2F[REDACTED]%40example.com%2Fa",), (_join("s3cr3t", "Z9xQ7mK2p"),)),
        (_join("mailto:", "alice", "@/", "s3cr3t", "Z9xQ7mK2p", "@example.com"), ("mailto:[REDACTED]@example.com",), (_join("s3cr3t", "Z9xQ7mK2p"),)),
        (_join("https:///", "s3cr3t", "Z9xQ7mK2p", "@example.com/a"), ("https://[REDACTED]@example.com/a",), (_join("s3cr3t", "Z9xQ7mK2p"),)),
        (_join("///", "s3cr3t", "Z9xQ7mK2p", "@example.com/a"), ("//[REDACTED]@example.com/a",), (_join("s3cr3t", "Z9xQ7mK2p"),)),
        (_join("https%3A%2F%2F%2F", "s3cr3t", "Z9xQ7mK2p", "%40example.com%2Fa"), ("https%3A%2F%2F[REDACTED]%40example.com%2Fa",), (_join("s3cr3t", "Z9xQ7mK2p"),)),
        (_join("alice", ":/", "s3cr3t", "Z9xQ7mK2p", "@example.com"), ("[REDACTED]@example.com",), (_join("s3cr3t", "Z9xQ7mK2p"), "alice")),
        (_join("https://", "s3cr3t", "Z9xQ7mK2p", ":/@example.com/a"), ("https://[REDACTED]@example.com/a",), (_join("s3cr3t", "Z9xQ7mK2p"),)),
        (_join("s3cr3t", "Z9xQ7mK2p", ":/@example.com"), ("[REDACTED]@example.com",), (_join("s3cr3t", "Z9xQ7mK2p"),)),
        (_join("[REDACTED]/", "s3cr3t", "Z9xQ7mK2p", "@example.com"), ("[REDACTED]@example.com",), (_join("s3cr3t", "Z9xQ7mK2p"),)),
        (_join("[REDACTED]@/", "s3cr3t", "Z9xQ7mK2p", "@example.com"), ("[REDACTED]@example.com",), (_join("s3cr3t", "Z9xQ7mK2p"),)),
        (_join("[REDACTED]:/", "s3cr3t", "Z9xQ7mK2p", "@example.com"), ("[REDACTED]@example.com",), (_join("s3cr3t", "Z9xQ7mK2p"),)),
        (_join("https://", "alice", "@example.com/@bob/post"), ("https://[REDACTED]@example.com/@bob/post",), ("alice",)),
        (_join("M", "A" * 18, ".", "B" * 6, ".", "C" * 32), ("[REDACTED]",), ("AAAAAA",)),
        (_join("O", "A" * 17, ".", "B" * 6, ".", "C" * 27), ("[REDACTED]",), ("AAAAAA",)),
        ("ok\x9d0;title\x9cend", ("okend",), ("title", "\x9d", "\x9c")),
        ("ok\x9d0;title\x07end", ("okend",), ("title", "\x9d", "\x07")),
        ("ok\x9d0;title\x1b\\end", ("okend",), ("title", "\x9d", "\x1b")),
        ("ok\x90payload\x9cend", ("okend",), ("payload", "\x90", "\x9c")),
        ("ok\x98payload\x9cend", ("okend",), ("payload", "\x98", "\x9c")),
        ("ok\x9epayload\x9cend", ("okend",), ("payload", "\x9e", "\x9c")),
        ("ok\x9fpayload\x9cend", ("okend",), ("payload", "\x9f", "\x9c")),
        ("ok\x1b]0;title\x9cend", ("okend",), ("title", "\x1b", "\x9c")),
        ("ok\x1bPpayload\x1b\\end", ("okend",), ("payload", "\x1b")),
        ("ok\x1bXpayload\x1b\\end", ("okend",), ("payload", "\x1b")),
        ("ok\x1b^payload\x1b\\end", ("okend",), ("payload", "\x1b")),
        ("ok\x1b_payload\x1b\\end", ("okend",), ("payload", "\x1b")),
        ("ok\x1b(Bhi", ("okhi",), ("\x1b", "(B")),
    ]
    for raw, must_have, must_not in vectors:
        out = s(raw)
        assert out == s(out), f"non-idempotent: {raw!r} -> {out!r} -> {s(out)!r}"
        for needle in must_have:
            assert needle in out, f"missing {needle!r} in {out!r} (from {raw!r})"
        for needle in must_not:
            assert needle not in out, f"leaked {needle!r} in {out!r} (from {raw!r})"


def test_diagnostic_sanitizer_double_bracket_smuggling_exact_and_idempotent() -> None:
    s = cat._sanitize_diagnostic
    secret = _join("s3cr3t", "Z9xQ7mK2p")
    cases = [
        (_join("Bear", "er ", "[[REDACTED]] ", secret), "Bearer [REDACTED]"),
        (_join("Bas", "ic ", "[[REDACTED]] ", secret), "Basic [REDACTED]"),
        (_join("tok", "en=", "[[REDACTED]] ", secret), "token=[REDACTED]"),
        (_join("Bear", "er ", "[[REDACTED]] ", secret, " for call"), "Bearer [REDACTED] for call"),
        (_join("Bas", "ic ", "[[REDACTED]] ", secret, " failure"), "Basic [REDACTED] failure"),
        (_join("tok", "en=", "[[REDACTED]] ", secret, " ok=1"), "token=[REDACTED] ok=1"),
        (_join("tok", "en=", "[[REDACTED]] ", secret, "&ok=1"), "token=[REDACTED]&ok=1"),
        (_join("Bear", "er ", "[redacted] ", secret), "Bearer [REDACTED]"),
        (_join("Bas", "ic ", "[redacted] ", secret), "Basic [REDACTED]"),
        (_join("Bear", "er ", "[[REDACTED] ", secret), "Bearer [REDACTED]"),
        (_join("Bas", "ic ", "[[REDACTED] ", secret), "Basic [REDACTED]"),
        (_join("Bear", "er ", "[REDACTED] [REDACTED] ", secret), "Bearer [REDACTED]"),
        (_join("Bas", "ic ", "[REDACTED] [REDACTED] ", secret), "Basic [REDACTED]"),
        (_join("tok", "en=", "[REDACTED] [REDACTED] ", secret), "token=[REDACTED]"),
        (_join("[", "Bear", "er ", "[[REDACTED]] ", secret, "]"), "[Bearer [REDACTED]]"),
        (_join("Bear", "er ", "[[REDACTED]]", " for call"), "Bearer [REDACTED] for call"),
        (_join("Bas", "ic ", "[[REDACTED]]", " failure"), "Basic [REDACTED] failure"),
        (_join('["', "[REDACTED]", '"]'), '["[REDACTED]"]'),
        (_join("[", "Bear", "er ", "[REDACTED]]"), "[Bearer [REDACTED]]"),
    ]
    for raw, expected in cases:
        out = s(raw)
        assert out == expected, f"unexpected output: {raw!r} -> {out!r} (expected {expected!r})"
        assert s(out) == out, f"non-idempotent: {raw!r} -> {out!r} -> {s(out)!r}"
        assert secret not in out


def test_diagnostic_sanitizer_wave5_chained_cli_discord_digest_nocolon() -> None:
    s = cat._sanitize_diagnostic
    secret = _join("s3cr3t", "Z9xQ7mK2p")
    wh_tok = _join("X" * 12, "Y" * 12)
    cases = [
        # Chained eq_dbl_slash_red_red_sp / eq_dbl_slash_red_sp_red (pass-1 collapse, idem=0)
        (_join("tok", "en=// [REDACTED] [REDACTED] ", secret), "token=[REDACTED]"),
        (_join("tok", "en=//[REDACTED] [REDACTED] ", secret), "token=[REDACTED]"),
        (_join("tok", "en=// [REDACTED] [REDACTED] [REDACTED] ", secret), "token=[REDACTED]"),
        (_join("tok", "en=// [REDACTED] ", secret, " [REDACTED]"), "token=[REDACTED]"),
        (_join("tok", "en=//[REDACTED] ", secret, " [REDACTED]"), "token=[REDACTED]"),
        (_join("tok", "en=// [REDACTED] [REDACTED] ", secret, " [REDACTED]"), "token=[REDACTED]"),
        (_join("tok", "en=// ", secret), "token=[REDACTED]"),
        (_join("tok", "en=/// [REDACTED] [REDACTED] ", secret), "token=[REDACTED]"),
        (_join("tok", "en=\\/\\/ [REDACTED] [REDACTED] ", secret), "token=[REDACTED]"),
        (_join("tok", "en=%2F%2F%20[REDACTED]%20[REDACTED]%20", secret), "token=[REDACTED]"),
        (_join("tok", "en%3D%2F%2F%20[REDACTED]%20[REDACTED]%20", secret), "token%3D[REDACTED]"),
        (_join("//tok", "en=[REDACTED] ", secret), "//token=[REDACTED]"),
        (_join("https://[REDACTED] [REDACTED] ", secret), "https://[REDACTED]"),
        (_join("https://[REDACTED] [REDACTED] ", secret, "@example.com/a"), "https://[REDACTED]@example.com/a"),
        (_join("// [REDACTED] [REDACTED] ", secret), "//[REDACTED]"),
        # Preserve URLs, flags, key=val, headers, query params, and prose after // and chained markers
        (_join("tok", "en=// [REDACTED] [REDACTED] ", secret, " ok=1"), "token=[REDACTED] ok=1"),
        (_join("tok", "en=// [REDACTED] [REDACTED] ", secret, "&ok=1"), "token=[REDACTED]&ok=1"),
        (_join("tok", "en=// [REDACTED] [REDACTED] ", secret, " for call"), "token=[REDACTED] for call"),
        (_join("tok", "en=// [REDACTED] [REDACTED] ", secret, " https://example.com/a"), "token=[REDACTED] https://example.com/a"),
        (_join("tok", "en=// [REDACTED] [REDACTED] ", secret, " --verbose"), "token=[REDACTED] --verbose"),
        (_join("tok", "en=// [REDACTED] [REDACTED] ", secret, " Host: example.com"), "token=[REDACTED] Host: example.com"),
        (_join("tok", "en=// ok=1"), "token=[REDACTED] ok=1"),
        (_join("tok", "en=// for call"), "token=[REDACTED] for call"),
        (_join("tok", "en=// https://example.com/a"), "token=[REDACTED] https://example.com/a"),
        (_join("tok", "en=// --verbose"), "token=[REDACTED] --verbose"),
        (_join("tok", "en=// Host: example.com"), "token=[REDACTED] Host: example.com"),
        (_join("tok", "en=// [REDACTED] for call"), "token=[REDACTED] for call"),
        (_join("tok", "en=// [REDACTED] https://example.com/a"), "token=[REDACTED] https://example.com/a"),
        (_join("tok", "en=// [REDACTED] --verbose"), "token=[REDACTED] --verbose"),
        (_join("tok", "en=// [REDACTED] ok=1"), "token=[REDACTED] ok=1"),
        (_join("tok", "en=// [REDACTED] Host: example.com"), "token=[REDACTED] Host: example.com"),
        # cli_bearer_dbl_* variants (preserving curl -u / -U / --oauth2-bearer URLs)
        (_join("curl --bear", "er [[REDACTED]] ", secret), "curl --bearer [REDACTED]"),
        (_join("curl --bear", "er=[[REDACTED]] ", secret), "curl --bearer=[REDACTED]"),
        (_join("curl --bear", "er //[REDACTED] ", secret), "curl --bearer [REDACTED]"),
        (_join("curl --bear", "er // [REDACTED] ", secret), "curl --bearer [REDACTED]"),
        (_join("curl --bear", "er // [REDACTED] [REDACTED] ", secret), "curl --bearer [REDACTED]"),
        (_join("curl --bear", "er=// [REDACTED] [REDACTED] ", secret), "curl --bearer=[REDACTED]"),
        (_join("curl --bear", "er [[REDACTED]] ", secret, " https://example.com/a"), "curl --bearer [REDACTED] https://example.com/a"),
        (_join("curl --bear", "er [[REDACTED]] ", secret, " --silent https://example.com/a"), "curl --bearer [REDACTED] --silent https://example.com/a"),
        (_join("curl --bear", "er [[REDACTED]] ", secret, " && echo ok"), "curl --bearer [REDACTED] && echo ok"),
        (_join("curl --oauth2-bear", "er [[REDACTED]] ", secret, " https://example.com/a"), "curl --oauth2-bearer [REDACTED] https://example.com/a"),
        (_join("curl --oauth2-bear", "er // [REDACTED] [REDACTED] ", secret, " https://example.com/a"), "curl --oauth2-bearer [REDACTED] https://example.com/a"),
        (_join("curl --oauth2-bear", "er [REDACTED] https://example.com/a"), "curl --oauth2-bearer [REDACTED] https://example.com/a"),
        (_join("curl --oauth2-bear", "er [REDACTED] failed"), "curl --oauth2-bearer [REDACTED] failed"),
        (_join("curl -u [REDACTED] ", secret, " https://example.com/a"), "curl -u [REDACTED] https://example.com/a"),
        (_join("curl -u // [REDACTED] [REDACTED] ", secret, " https://example.com/a"), "curl -u [REDACTED] https://example.com/a"),
        ("curl -u alice https://example.com/a", "curl -u alice https://example.com/a"),
        ("curl -U alice https://example.com/a", "curl -U alice https://example.com/a"),
        ("curl -u [REDACTED] https://example.com/a", "curl -u [REDACTED] https://example.com/a"),
        ("curl -U [REDACTED] https://example.com/a", "curl -U [REDACTED] https://example.com/a"),
        # Versioned and unversioned Discord webhooks
        (_join("https://discord.com/", "api/webhooks/", "123456/", wh_tok), "[REDACTED]"),
        (_join("https://discordapp.com/", "api/v10/webhooks/", "123456/", wh_tok), "[REDACTED]"),
        (_join("https://canary.discord.com/", "api/v10/webhooks/", "123456/", wh_tok), "[REDACTED]"),
        (_join("https://ptb.discord.com/", "api/v9/webhooks/", "123456/", wh_tok), "[REDACTED]"),
        # dbl_bracket_digest
        (_join("Dig", "est [[REDACTED]] ", secret), "Digest [REDACTED]"),
        (_join("Dig", "est [[[REDACTED]]] ", secret), "Digest [REDACTED]"),
        (_join("Dig", "est [REDACTED] ", secret), "Digest [REDACTED]"),
        (_join("Dig", "est [REDACTED] [REDACTED] ", secret), "Digest [REDACTED]"),
        (_join("Dig", "est [[REDACTED]] for call"), "Digest [REDACTED] for call"),
        ("Digest summary here", "Digest summary here"),
        # hdr_*_nocolon
        (_join("Api", "-Key ", secret), "Api-Key [REDACTED]"),
        (_join("Api", "Key ", secret), "ApiKey [REDACTED]"),
        (_join("X-Api", "-Key ", secret), "X-Api-Key [REDACTED]"),
        (_join("Api", "-Key [[REDACTED]] ", secret), "Api-Key [REDACTED]"),
        (_join("Api", "Key [[REDACTED]] ", secret), "ApiKey [REDACTED]"),
        (_join("X-Api", "-Key [[REDACTED]] ", secret), "X-Api-Key [REDACTED]"),
        (_join('curl -H "X-API', "-Key ", secret, '" https://example.com/a'), 'curl -H "X-API-Key [REDACTED]" https://example.com/a'),
        (_join("Api", "-Key ", secret, " failed"), "Api-Key [REDACTED] failed"),
        (_join("Api", "-Key ", "A" * 16), "Api-Key [REDACTED]"),
        (_join("Api", "-Key [REDACTED] for call"), "Api-Key [REDACTED] for call"),
        ("API key management docs", "API key management docs"),
        ("api-key is required", "api-key is required"),
        ("x-api-key header missing", "x-api-key header missing"),
        ("ApiKey rotation guide", "ApiKey rotation guide"),
        ("https://example.com/code=123", "https://example.com/code=123"),
        ("https://example.com/key=public", "https://example.com/key=public"),
    ]
    for raw, expected in cases:
        out = s(raw)
        assert out == expected, f"unexpected output: {raw!r} -> {out!r} (expected {expected!r})"
        assert s(out) == out, f"non-idempotent: {raw!r} -> {out!r} -> {s(out)!r}"
        assert secret not in out
        assert wh_tok not in out


def test_diagnostic_sanitizer_wave6_crlf_colon_slash_ansi_prose() -> None:
    s = cat._sanitize_diagnostic
    secret = _join("s3cr3t", "Z9xQ7mK2p")
    cases = [
        # crlf_hdr idempotency without weakening header smuggling or obs-fold/cookie redaction
        (_join("ok\r\nAuthorization: ", "Bear", "er ", secret, "\r\nend"), "ok Authorization: [REDACTED] end", (secret,)),
        (_join("ok\r\nAuthorization: ", "Bear", "er ", secret, "\r\nend\r\nmore"), "ok Authorization: [REDACTED] end more", (secret,)),
        (_join("ok\r\nAuthorization: ", "Bear", "er ", secret, "\r\nHost: ok"), "ok Authorization: [REDACTED] Host: ok", (secret,)),
        (_join("ok\r\nX-Api-Key: ", secret, "\r\nend"), "ok X-Api-Key: [REDACTED] end", (secret,)),
        (_join("Authorization: [REDACTED] ", secret), "Authorization: [REDACTED]", (secret,)),
        (_join("Authorization: [REDACTED] ", secret, " end"), "Authorization: [REDACTED] end", (secret,)),
        (_join("Authorization: [REDACTED] foo=", secret), "Authorization: [REDACTED]", (secret,)),
        (_join("Authorization: [REDACTED] ", "Bear", "er ", secret), "Authorization: [REDACTED]", (secret,)),
        (_join("Authorization: [REDACTED]\n  ", secret), "Authorization: [REDACTED]", (secret,)),
        (_join("Authorization: [REDACTED] ok\n  ", secret), "Authorization: [REDACTED]", (secret,)),
        (_join("Cookie: [REDACTED] sid=", secret), "Cookie: [REDACTED]", (secret,)),
        (_join("Cookie: [REDACTED] theme=", "dark"), "Cookie: [REDACTED]", ("theme=dark",)),
        # red_smug_colon_slash and inline redacted-slash variants (URI, encoded, bare)
        (_join("https://user:[REDACTED]/", secret, "@example.com/a"), "https://[REDACTED]@example.com/a", (secret,)),
        (_join("https%3A%2F%2Fuser%3A[REDACTED]%2F", secret, "%40example.com%2Fa"), "https%3A%2F%2F[REDACTED]%40example.com%2Fa", (secret,)),
        (_join("user:[REDACTED]/", secret, "@example.com/a"), "[REDACTED]@example.com/a", (secret,)),
        (_join("https://user@[REDACTED]/", secret, "@example.com/a"), "https://[REDACTED]@example.com/a", (secret,)),
        (_join("user@[REDACTED]/", secret, "@example.com/a"), "[REDACTED]@example.com/a", (secret,)),
        (_join("mailto:[REDACTED]/", secret, "@example.com"), "mailto:[REDACTED]@example.com", (secret,)),
        ("https://[REDACTED]@example.com/@alice/post", "https://[REDACTED]@example.com/@alice/post", ()),
        # esc_charset_alt (ECMA-48 nF final byte range 0x30..0x7e)
        ("ok\x1b)0hi", "okhi", ("\x1b", ")0")),
        ("ok\x1b(0hi", "okhi", ("\x1b", "(0")),
        ("ok\x1b#8hi", "okhi", ("\x1b", "#8")),
        # prose_bearer preservation without weakening header, capitalized, URL-encoded, or token denials
        ("the bearer of good news arrived", "the bearer of good news arrived", ()),
        ("the bearer is ready", "the bearer is ready", ()),
        (_join("Bear", "er ", "of"), "Bearer [REDACTED]", ("of",)),
        (_join("Authorization: ", "bear", "er ", "of"), "Authorization: [REDACTED]", ("of",)),
        (_join("bear", "er ", "ab"), "bearer [REDACTED]", ("ab",)),
        (_join("bear", "er%20", "of"), "bearer%20[REDACTED]", ("%20of",)),
        (_join("bear", "er+", "of"), "bearer+[REDACTED]", ("+of",)),
        (_join("bear", "er ", secret), "bearer [REDACTED]", (secret,)),
        (_join("Bear", "er ", secret), "Bearer [REDACTED]", (secret,)),
        # colon_dbl_open correctness and idempotency
        (_join("tok", "en:") + "[[" * 20, "token:[REDACTED]", ("[[",)),
    ]
    for raw, expected, forbidden in cases:
        out = s(raw)
        assert out == expected, f"unexpected output: {raw!r} -> {out!r} (expected {expected!r})"
        assert s(out) == out, f"non-idempotent: {raw!r} -> {out!r} -> {s(out)!r}"
        for needle in forbidden:
            assert needle not in out, f"leaked {needle!r} in {out!r} (from {raw!r})"


def test_diagnostic_sanitizer_preserves_benign_strings() -> None:
    benign = [
        "ssh://git@github.com/org/repo.git",
        "git@github.com:org/repo.git",
        "git@github.com:/@org/repo.git",
        "https://example.com/v1/status?ok=1",
        "https://example.com/@alice",
        "https://example.com/@alice/post",
        "https://example.com:8080/@alice/post",
        "mailto:alice@example.com",
        "Digest: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "exit code=0 status=ok",
        "python -u script.py",
        "adb --user 0",
        "value is [REDACTED]",
        '["[REDACTED]"]',
        "[Bearer [REDACTED]]",
        "@scope/pkg@1.0.0",
    ]
    for text in benign:
        assert cat._sanitize_diagnostic(text) == text


def test_diagnostic_sanitizer_linear_timing_probes() -> None:
    probes = [
        "a" * 50_000,
        "a" * 100_000,
        "M" * 100_000,
        "eyJ" + "a" * 100_000,
        _join("sk-", "a" * 100_000),
        _join("Bear", "er ") + "a" * 100_000,
        "Authorization: " + "a" * 100_000,
        "?token=" + "a" * 100_000,
        "?code=" + "a" * 100_000,
        "\x1b[" * 50_000,
        "\x9d" * 50_000 + "\x1bx",
        "\x90" * 50_000 + "\x1bx",
        "[" * 50_000 + "REDACTED" + "]" * 50_000,
        _join("Bear", "er ") + "[" * 25_000 + "REDACTED" + "]" * 25_000 + " " + _join("s3cr3t", "Z9xQ7mK2p"),
        _join("Bear", "er ") + "[[REDACTED]] " * 3_800 + _join("s3cr3t", "Z9xQ7mK2p"),
        _join("Bear", "er ") + "[REDACTED] " + "a1 " * 16_000,
        _join("tok", "en=") + "[" * 50_000,
        _join("tok", "en:") + "[[" * 50_000,
        _join("tok", "en:") + "[[" * 100_000,
        _join("tok", "en:") + "[[" * 25_000 + " [REDACTED]",
        _join("tok", "en=// ") + "[REDACTED] " * 4_500 + _join("s3cr3t", "Z9xQ7mK2p"),
        _join("https://[REDACTED] ") + "[REDACTED] " * 4_500 + _join("s3cr3t", "Z9xQ7mK2p"),
        _join("curl --bear", "er ") + "[" * 50_000,
        _join("Bear", "er ") + "[[" * 25_000,
        _join("Bas", "ic ") + "[[" * 25_000,
        _join("Dig", "est [REDACTED]") + "[[" * 25_000,
        _join("Api", "-Key [REDACTED]") + "[[" * 25_000,
        _join("Bear", "er [REDACTED] ") + "[[" * 25_000,
        "[" * 50_000 + "u:p@host",
        _join("curl --bear", "er [REDACTED] ") + "a1 " * 16_000,
        _join("api", "-key ") * 6_250,
        _join("//tok", "en=") * 6_250,
        _join("/web", "hooks/") * 5_000,
        "-----BEGIN " * 5_000,
        "-----BEGIN KEY-----" * 5_000,
        "https://" + "u:p@" * 4_000 + "host/path",
        "https://" + "u:p@" * 8_000 + "host/path",
        "http://" + "u:p@" * 4_000 + "host/path",
        "http://" + "u:p@" * 8_000 + "host/path",
        "https://" * 4_000 + "u:p@host/path",
        "https://" + "a@/" * 4_000 + "host/path",
        "https:///" * 4_000,
        "u:p@" * 10_000 + "host",
        "a:/" * 10_000 + "@host",
        "a@/" * 10_000 + "host",
        "https%3A%2F%2F" + "u%3Ap%40" * 4_000 + "host%2Fpath",
        "https%253A%252F%252F" + "u%253Ap%2540" * 4_000 + "host%252Fpath",
        "https%3A%2F%2F" * 4_000 + "u%3Ap%40h",
        "Authorization: a\n " + "b" * 50_000,
        "secret: |\n" + "  line\n" * 10_000 + "public: ok",
        'token: "' + '\\"' * 50_000,
        "api" + " " * 50_000 + "key: x",
        "https://" + "a@ " * 16_666 + "host",
        "https://" + "%252f%2540" * 5_000 + "example.com",
        "?" + "a=1&" * 12_500,
        "?" + "tok" + "en=a&" * 6_250,
        r'{\"tok' + r'en\":\"' * 4_166,
        _join("Private", "-MAC: ") * 4_000,
        _join("Private", "-Lines: 1\\n") + "A" * 50_000,
        "A" * 50_000 + _join("\\r", "Private", "-MAC: ") + "f" * 64,
    ]
    for payload in probes:
        t0 = time.perf_counter()
        out = cat._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.25, f"probe len={len(payload)} took {elapsed:.3f}s"
        assert isinstance(out, str)


def test_diagnostic_sanitizer_wave7_env_webhooks_ovh_ppk_uri_cli() -> None:
    s = cat._sanitize_diagnostic
    sec = _join("s3cr3t", "Z9xQ7mK2p")
    sec2 = _join("pW", "88KmQv2z")
    cases = [
        # Environment and quoted assignments
        (_join("DB_", "PASSWORD=", sec), "DB_PASSWORD=[REDACTED]", (sec,)),
        (_join("export ", "DB_", "PASSWORD=", sec), "export DB_PASSWORD=[REDACTED]", (sec,)),
        (_join("export ", "DB_", 'PASSWORD="', sec, '"'), 'export DB_PASSWORD="[REDACTED]"', (sec,)),
        (_join("export ", "DB_", "PASSWORD='", sec, "'"), "export DB_PASSWORD='[REDACTED]'", (sec,)),
        (_join("export ", "API_", "TOKEN=", sec), "export API_TOKEN=[REDACTED]", (sec,)),
        (_join("export ", "API_", 'TOKEN="', sec, '"'), 'export API_TOKEN="[REDACTED]"', (sec,)),
        (_join("DB_", 'PASSWORD="', sec, '"'), 'DB_PASSWORD="[REDACTED]"', (sec,)),
        (_join("DB_", "PASSWORD='", sec, "'"), "DB_PASSWORD='[REDACTED]'", (sec,)),
        (_join("export ", "AWS_SECRET_", "ACCESS_KEY=", sec), "export AWS_SECRET_ACCESS_KEY=[REDACTED]", (sec,)),
        (_join("PG", "PASSWORD=", sec), "PGPASSWORD=[REDACTED]", (sec,)),
        (_join("export ", "DB_", 'PASSWORD="', sec, ' extra"'), 'export DB_PASSWORD="[REDACTED]"', (sec,)),
        (_join('{"e":"export ', "DB_", 'PASSWORD=\\"', sec, '\\""}'), '{"e":"export DB_PASSWORD=\\"[REDACTED]\\""}', (sec,)),
        ("export PATH=/usr/bin:/bin", "export PATH=/usr/bin:/bin", ()),
        ("export FOO=bar", "export FOO=bar", ()),
        ("CODE=123", "CODE=123", ()),
        ("token_ttl=3600", "token_ttl=3600", ()),
        ('DB_PASSWORD=""', 'DB_PASSWORD=""', ()),
        # Age secret keys (41, 59, 74 chars, lowercase)
        (_join("AGE-SECRET-", "KEY-1", "A" * 25), "[REDACTED]", ("A" * 16,)),
        (_join("AGE-SECRET-", "KEY-1", "B" * 43), "[REDACTED]", ("B" * 16,)),
        (_join("AGE-SECRET-", "KEY-1", "C" * 58), "[REDACTED]", ("C" * 16,)),
        (_join("age-secret-", "key-1", "d" * 43), "[REDACTED]", ("d" * 16,)),
        # Slack gov/short and Discord short/relative webhooks
        (_join("https://hooks.", "slack-gov.com/", "services/T000/B000/", "Z" * 24), "[REDACTED]", ("Z" * 16,)),
        (_join("https://hooks.", "slack-gov.com/", "services/T0/B0/", "a1B2c3"), "[REDACTED]", ("a1B2c3",)),
        (_join("https://hooks.", "slack.com/", "services/T0/B0/", "a1B2c3"), "[REDACTED]", ("a1B2c3",)),
        ("https://hooks.slack.com/services/help", "https://hooks.slack.com/services/help", ()),
        (_join("https://discord.com/", "api/", "webhooks/123/", "Z" * 24), "[REDACTED]", ("Z" * 16,)),
        (_join("/api/", "webhooks/123456/", "Z" * 24), "[REDACTED]", ("Z" * 16,)),
        (_join("/api/v9/", "webhooks/123/", "Z" * 16), "[REDACTED]", ("Z" * 12,)),
        (_join("/api/v10/", "webhooks/123/", "a1B2c3"), "[REDACTED]", ("a1B2c3",)),
        ("/api/webhooks/docs", "/api/webhooks/docs", ()),
        # OVH headers, nocolon headers, KV, and env assignments
        (_join("X-Ovh-", "Application: ", sec), "X-Ovh-Application: [REDACTED]", (sec,)),
        (_join("X-Ovh-", "Consumer: ", sec), "X-Ovh-Consumer: [REDACTED]", (sec,)),
        (_join("X-Ovh-", "Signature: ", "$1$", sec), "X-Ovh-Signature: [REDACTED]", (sec,)),
        (_join("X-Ovh-", "Application ", sec), "X-Ovh-Application [REDACTED]", (sec,)),
        (_join("X-Ovh-", "Consumer ", sec), "X-Ovh-Consumer [REDACTED]", (sec,)),
        (_join("X-Ovh-", "Signature ", "$1$", sec), "X-Ovh-Signature [REDACTED]", (sec,)),
        (_join("ovh_", "application_key: ", sec), "ovh_application_key: [REDACTED]", (sec,)),
        (_join("ovh_", "consumer_key: ", sec), "ovh_consumer_key: [REDACTED]", (sec,)),
        (_join("OVH_", "APPLICATION_KEY=", sec), "OVH_APPLICATION_KEY=[REDACTED]", (sec,)),
        (_join("OVH_", "CONSUMER_KEY=", sec), "OVH_CONSUMER_KEY=[REDACTED]", (sec,)),
        # Expanded nocolon headers
        (_join("X-Auth-", "Token ", sec), "X-Auth-Token [REDACTED]", (sec,)),
        (_join("X-Auth-", "Token [[REDACTED]] ", sec), "X-Auth-Token [REDACTED]", (sec,)),
        # Headered escaped CR/LF and headerless PPK fragments
        (_join("PuTTY-User-Key-File-", "3: ssh-ed25519\\r\\n", "Private-Lines: 1\\r\\n", "AAAA", sec, "\\r\\n", "Private-MAC: ", "f" * 64, "\\r\\nnext: ok"), "[REDACTED]\\r\\nnext: ok", (sec, "f" * 16)),
        (_join("PuTTY-User-Key-File-", "3: ssh-ed25519\\n", "Private-Lines: 1\\n", "AAAA", sec, "\\n", "Private-MAC: ", "f" * 64, "\\nnext: ok"), "[REDACTED]\\nnext: ok", (sec, "f" * 16)),
        (_join("PuTTY-User-Key-File-", "3: ssh-ed25519\\r", "Private-Lines: 1\\r", "AAAA", sec, "\\r", "Private-MAC: ", "f" * 64, "\\rnext: ok"), "[REDACTED]\\rnext: ok", (sec, "f" * 16)),
        (_join("Private-", "Lines: 1\\n", "AAAA", sec, "\\n", "Private-MAC: ", "f" * 64), "[REDACTED]", (sec, "f" * 16)),
        (_join("Public-", "Lines: 1\\n", "AAAA", sec), "[REDACTED]", (sec,)),
        (_join("Public-", "Lines: 1\\nAAAApub\\n", "Private-Lines: 2\\n", "AAAA", sec, "\\nBBBB", sec2, "\\nnext: ok"), "[REDACTED]\\nnext: ok", (sec, sec2)),
        (_join("Private-", "Lines: 1\\r", "AAAA", sec, "\\r", "Private-MAC: ", "f" * 64), "[REDACTED]", (sec, "f" * 16)),
        (_join("AAAA", sec, "\\r", "Private-MAC: ", "f" * 64), "[REDACTED]", (sec, "f" * 16)),
        (_join("AAAA", sec, "\r", "Private-MAC: ", "f" * 64), "[REDACTED]", (sec, "f" * 16)),
        (_join('{"k":"', "AAAA", sec, "\\r", "Private-MAC: ", "f" * 64, '"}'), '{"k":"[REDACTED]"}', (sec, "f" * 16)),
        ("Private-Lines: count is documented", "Private-Lines: count is documented", ()),
        # Standalone and redacted-prefix RFC 7616 Digest
        (_join("Dig", "est ", 'username="a", ', 'response="', sec, '"'), "Digest [REDACTED]", (sec,)),
        (_join("Dig", "est ", '[REDACTED]"a", ', 'response="', sec, '"'), "Digest [REDACTED]", (sec,)),
        (_join("Dig", "est ", '[REDACTED] username="a", ', 'response="', sec, '"'), "Digest [REDACTED]", (sec,)),
        (_join("Dig", "est ", "algorithm=SHA-256, ", 'username="a", response="', sec, '"'), "Digest [REDACTED]", (sec,)),
        (_join("Dig", "est ", "username=a, ", "response=", sec), "Digest [REDACTED]", (sec,)),
        # URI, bare, slash-only, space, and redacted-marker smuggling edge cases
        (_join("https://", "[REDACTED]%2f", sec, "%40example.com/p"), "https://[REDACTED]%40example.com/p", (sec,)),
        (_join("https://", "[REDACTED]//", sec, "@example.com/p"), "https://[REDACTED]@example.com/p", (sec,)),
        (_join("https://", " ", sec, "@example.com/p"), "https://[REDACTED]@example.com/p", (sec,)),
        (_join("https://", " alice:", sec, "@example.com/p"), "https://[REDACTED]@example.com/p", (sec,)),
        (_join("https://", "alice: ", sec, "@example.com/p"), "https://[REDACTED]@example.com/p", (sec,)),
        (_join("https://", "alice @", sec, "@example.com/p"), "https://[REDACTED]@example.com/p", (sec,)),
        (_join("https://", "alice ", sec, "@example.com/p"), "https://[REDACTED]@example.com/p", (sec,)),
        (_join("https://", "%20", sec, "%40example.com/p"), "https://[REDACTED]%40example.com/p", (sec,)),
        (_join("https://", "alice@/", sec, "/p"), "https://[REDACTED]/p", (sec,)),
        (_join("https://", "[REDACTED]@/", sec), "https://[REDACTED]", (sec,)),
        (_join("https://", "[REDACTED]@ ", sec), "https://[REDACTED]", (sec,)),
        (_join("alice", "@/", sec, "/p"), "[REDACTED]/p", (sec,)),
        (_join("alice", "@/", sec), "[REDACTED]", (sec,)),
        (_join("/", sec, "@example.com/p"), "/[REDACTED]@example.com/p", (sec,)),
        (_join("user:p1/", sec, "@example.com/p"), "[REDACTED]@example.com/p", (sec,)),
        (_join("x=/", sec, "@example.com"), "x=/[REDACTED]@example.com", (sec,)),
        (_join("[REDACTED] ", sec, "@example.com/p"), "[REDACTED]@example.com/p", (sec,)),
        (_join("[REDACTED]/ ", sec, "@example.com"), "[REDACTED]@example.com", (sec,)),
        (_join("[REDACTED]: ", sec, "@example.com"), "[REDACTED]@example.com", (sec,)),
        (_join("[REDACTED]@ ", sec, "@example.com"), "[REDACTED]@example.com", (sec,)),
        (_join("[REDACTED]%20", sec, "%40example.com"), "[REDACTED]%40example.com", (sec,)),
        (_join("[REDACTED]", sec, "@"), "[REDACTED]@", (sec,)),
        (_join("tok", "en: [[", sec), "token: [REDACTED]", (sec,)),
        (_join("https://[REDACTED]@example.com/v1/status"), "https://[REDACTED]@example.com/v1/status", ()),
        (_join("https://[REDACTED]@localhost/v1/status"), "https://[REDACTED]@localhost/v1/status", ()),
        (_join("https://[REDACTED]/v1/status"), "https://[REDACTED]/v1/status", ()),
        (_join("https://example.com @bob"), "https://example.com @bob", ()),
        (_join("example.com:8080/@alice/post"), "example.com:8080/@alice/post", ()),
        # Spaced CLI -u forms and trailing bracket idempotence
        (_join("cu", "rl -u ", "alice : ", sec, " https://example.com"), "curl -u [REDACTED] https://example.com", (sec,)),
        (_join("cu", "rl -u ", "[REDACTED] : ", sec, " https://example.com"), "curl -u [REDACTED] https://example.com", (sec,)),
        (_join("cu", "rl -u ", "alice: ", sec, " https://example.com"), "curl -u [REDACTED] https://example.com", (sec,)),
        (_join("cu", "rl -u ", "[REDACTED]: ", sec, " https://example.com"), "curl -u [REDACTED] https://example.com", (sec,)),
        (_join("cu", "rl -u ", sec, " : ", sec2, " https://example.com"), "curl -u [REDACTED] https://example.com", (sec, sec2)),
        (_join("cu", "rl -u ", '"alice" : "', sec, '" https://example.com'), "curl -u [REDACTED] https://example.com", (sec,)),
        (_join("cu", "rl -u ", "alice https://example.com/a"), "curl -u alice https://example.com/a", ()),
        (_join("[cu", "rl -u ", "alice:", sec, "]"), "[curl -u [REDACTED]]", (sec,)),
        ("the token limit is 42 items", "the token limit is 42 items", ()),
        ("the token [REDACTED] is 42 items", "the token [REDACTED] is 42 items", ()),
        ("git push -u origin main", "git push -u origin main", ()),
    ]
    for raw, expected, forbidden in cases:
        out = s(raw)
        assert out == expected, f"unexpected output: {raw!r} -> {out!r} (expected {expected!r})"
        assert s(out) == out, f"non-idempotent: {raw!r} -> {out!r} -> {s(out)!r}"
        for needle in forbidden:
            assert needle not in out, f"leaked {needle!r} in {out!r} (from {raw!r})"


def test_validation_error_messages_sanitize_hostile_values() -> None:
    tok = _join("gh", "p_", "Q" * 36)
    with pytest.raises(cat.CatalogValidationError) as exc1:
        cat.validate_catalog_semantics(
            {"component": [_valid_component(id=tok), _valid_component(id=tok)]},
            path=Path(f"\x1b[31m{tok}.toml"),
        )
    msg1 = str(exc1.value)
    assert tok not in msg1 and "\x1b" not in msg1 and "[REDACTED]" in msg1

    with pytest.raises(cat.CatalogValidationError) as exc2:
        cat.validate_catalog_semantics(
            {"component": [_valid_component(**{"class": tok})]},
            path=Path("a.toml"),
        )
    assert tok not in str(exc2.value) and "[REDACTED]" in str(exc2.value)

    with pytest.raises(cat.CatalogValidationError) as exc3:
        cat.validate_catalog_semantics(
            {"component": [_valid_component(probe_argv=["true"], probe_timeout_s=10**5000)]},
            path=Path("a.toml"),
        )
    assert "probe_timeout_s" in str(exc3.value) and "int " in str(exc3.value)

    with pytest.raises(cat.CatalogValidationError) as exc4:
        cat.validate_catalog_semantics(
            {"component": [_valid_component(probe_argv=["true"], probe_summary_re=f"(?P<{tok}>")]},
            path=Path("a.toml"),
        )
    assert tok not in str(exc4.value)


def test_component_summary_allows_controls_but_enforces_exact_str() -> None:
    cat.validate_catalog_semantics(
        {"component": [_valid_component(summary="Tool \x1b]52;c;eA==\x07A")]},
        path=Path("x.toml"),
    )
    cat.validate_catalog_semantics(
        {"component": [_valid_component(summary='fixture\n[[key]]\nname="FAKE"\n')]},
        path=Path("x.toml"),
    )
    for bad_summary in (123, True, [], _SubStr("Tool A")):
        with pytest.raises(cat.CatalogValidationError, match="summary must be a string"):
            cat.validate_catalog_semantics(
                {"component": [_valid_component(summary=bad_summary)]},
                path=Path("x.toml"),
            )

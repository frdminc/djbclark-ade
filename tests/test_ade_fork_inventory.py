"""Coverage and privacy failures must preserve known inventory, not certify it."""
import copy
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
import ade_fork_inventory as inv


def node(name="demo", owner="djbclark", private=False, archived=False):
    return {"nameWithOwner": f"{owner}/{name}", "url": f"https://github.com/{owner}/{name}",
            "isPrivate": private, "isArchived": archived,
            "parent": {"nameWithOwner": f"upstream/{name}",
                       "url": f"https://github.com/upstream/{name}", "isPrivate": private}}


def page(nodes, more=False, cursor=None):
    return {"data": {"rateLimit": {"remaining": 1000}, "repositoryOwner": {
        "login": "djbclark", "repositories": {"nodes": nodes,
            "pageInfo": {"hasNextPage": more, "endCursor": cursor}}}}}


def transport(*pages):
    responses = iter([{"data": {"rateLimit": {"remaining": 1000}}}, *pages])
    calls = []
    def query(args):
        calls.append(args)
        return next(responses)
    return query, calls


def test_private_paginated_and_archived_forks_are_preserved():
    query, calls = transport(page([node(private=True)], True, "next"),
                             page([node("retired", archived=True)]))
    rows = inv.discover("djbclark", query=query)
    assert rows[0]["private"] is True and rows[0]["watch_releases"] is True
    assert rows[1]["watch_releases"] is False
    assert "cursor=next" in calls[2]
    assert all("ownerAffiliations:[OWNER]" in x for x in [inv.QUERY])


@pytest.mark.parametrize("pages", [
    [page([node()], True, None)],
    [page([node()], True, "x"), page([node("second")], True, "x")],
    [page([node()], True, "x"), page([node()])],
    [page([{**node(), "parent": None}])],
    [page([{**node(), "isPrivate": 1}])],
    [{"data": {"rateLimit": {"remaining": 99}, "repositoryOwner": None}}],
    [{"data": {"rateLimit": {"remaining": 1000}, "repositoryOwner": None}}],
])
def test_incomplete_discovery_never_returns_partial_rows(pages):
    query, _ = transport(*pages)
    with pytest.raises(inv.InventoryError):
        inv.discover("djbclark", query=query)


def test_preflight_and_page_cap_stop_before_unbounded_queries():
    calls = []
    def exhausted(args):
        calls.append(args)
        return {"data": {"rateLimit": {"remaining": 10}}}
    with pytest.raises(inv.InventoryError):
        inv.discover("djbclark", query=exhausted)
    assert len(calls) == 1
    query, calls = transport(page([], True, "x"))
    with pytest.raises(inv.InventoryError):
        inv.discover("djbclark", query=query, max_pages=1)
    assert len(calls) == 2


def curated():
    return [{"id": "demo", "fork": "https://github.com/djbclark/demo",
             "upstream": "https://github.com/upstream/demo", "catalog_ids": ["demo"]}]


def discovery(owner):
    return [inv.discovered_row(node(owner=owner, private=True), owner)]


def test_curated_merge_preserves_private_status_and_suppresses_self_release_watch():
    policy = curated() + [{"id": "ade-plugins", "fork": "https://github.com/djbclark/ade",
                           "upstream": "https://github.com/djbclark/ade", "catalog_ids": []}]
    snapshot = inv.project(policy, discover_owner=discovery)
    rows = {r["id"]: r for r in snapshot["components"]}
    assert rows["demo"]["private"] is True
    assert rows["demo"]["catalog_ids"] == ["demo"]
    assert rows["ade-plugins"]["watch_releases"] is False
    assert all(o["complete"] for o in snapshot["owners"].values())


def test_failed_owner_retains_every_previous_row_without_claiming_completeness():
    previous = inv.project(curated(), discover_owner=discovery)
    def failing(owner):
        if owner == "djbclark":
            raise inv.InventoryError("owner inaccessible")
        return []
    current = inv.project(curated(), previous, discover_owner=failing)
    assert current["owners"]["djbclark"]["complete"] is False
    assert current["owners"]["frdminc"]["complete"] is True
    assert current["components"] == [r for r in previous["components"]
                                     if r["fork_repo"].startswith("djbclark/")]


def test_curated_source_can_follow_sibling_fork_without_rewriting_github_lineage():
    policy = curated()
    policy[0]["upstream"] = "https://github.com/other/demo"
    snapshot = inv.project(policy, discover_owner=discovery)
    row = next(r for r in snapshot["components"] if r["id"] == "demo")
    assert row["upstream_repo"] == "other/demo"
    assert row["github_parent_repo"] == "upstream/demo"
    assert row["upstream_source"] == "curated"


def test_foreign_discovery_is_incomplete_not_complete():
    snapshot = inv.project([], discover_owner=lambda owner: discovery("djbclark"))
    assert snapshot["owners"]["djbclark"]["complete"] is True
    assert snapshot["owners"]["frdminc"]["complete"] is False


@pytest.mark.parametrize("mutation", [
    lambda s: s.update(schema_version=True),
    lambda s: s["owners"].pop("frdminc"),
    lambda s: s["owners"]["frdminc"].update(complete=1),
    lambda s: s["components"].append(copy.deepcopy(s["components"][0])),
    lambda s: s["components"][0].update(watch_releases="true"),
    lambda s: s["components"][0].update(fork_repo="../x"),
    lambda s: s["components"][0].update(fork="https://github.com.evil/djbclark/demo"),
])
def test_malformed_previous_snapshot_is_never_a_baseline(mutation):
    snapshot = inv.project(curated(), discover_owner=discovery)
    mutation(snapshot)
    with pytest.raises(inv.InventoryError):
        inv.project(curated(), snapshot, discover_owner=discovery)


def test_atomic_private_projection_and_no_private_names_in_cli_output(tmp_path, capsys, monkeypatch):
    directory = tmp_path / "private"
    path = directory / "registry.json"
    snapshot = inv.refresh(path, curated(), discover_owner=discovery)
    assert path.stat().st_mode & 0o777 == 0o600
    assert directory.stat().st_mode & 0o777 == 0o700
    assert json.loads(path.read_text()) == snapshot
    monkeypatch.setattr(inv, "load_policy", lambda: curated())
    monkeypatch.setattr(inv, "refresh", lambda *a: snapshot)
    assert inv.main(["--output", str(path)]) == 0
    output = capsys.readouterr().out
    assert "djbclark/demo" not in output and '"promotion_authority": false' in output


def test_invalid_previous_and_symlink_targets_do_not_get_overwritten(tmp_path):
    directory = tmp_path / "private"
    directory.mkdir(mode=0o700)
    path = directory / "registry.json"
    path.write_text("broken")
    path.chmod(0o600)
    with pytest.raises(inv.InventoryError):
        inv.refresh(path, curated(), discover_owner=discovery)
    assert path.read_text() == "broken"
    path.unlink()
    target = directory / "target"
    target.write_text("keep")
    path.symlink_to(target)
    with pytest.raises(inv.InventoryError):
        inv.refresh(path, curated(), discover_owner=discovery)
    assert target.read_text() == "keep"


def test_failed_final_write_preserves_previous_snapshot(tmp_path, monkeypatch):
    path = tmp_path / "private" / "registry.json"
    inv.refresh(path, curated(), discover_owner=discovery)
    before = path.read_bytes()
    monkeypatch.setattr(inv.os, "replace", lambda *a, **kw: (_ for _ in ()).throw(OSError("full")))
    with pytest.raises(inv.InventoryError):
        inv.refresh(path, curated(), discover_owner=lambda owner: [])
    assert path.read_bytes() == before
    assert not list(path.parent.glob(".registry-*"))


def test_fifo_registry_is_rejected_without_waiting_for_a_writer(tmp_path):
    # Execute in a bounded child: the old O_RDONLY open hung before fstat.
    import subprocess
    directory = tmp_path / "private"
    directory.mkdir(mode=0o700)
    path = directory / "registry.json"
    os.mkfifo(path, 0o600)
    code = """import sys
sys.path.insert(0, sys.argv[1])
import ade_fork_inventory as inventory
from pathlib import Path
try:
    inventory.read_snapshot(Path(sys.argv[2]))
except inventory.InventoryError:
    raise SystemExit(0)
raise SystemExit(1)
"""
    result = subprocess.run([sys.executable, "-B", "-c", code,
                             str(Path(inv.__file__).parent), str(path)], timeout=3)
    assert result.returncode == 0


def _mk_url(scheme, authority, path="", query=""):
    return scheme + "://" + authority + path + query


def _mk_cred(user, pw):
    return user + ":" + pw


def test_sanitizer_benchmarks_are_linear_time():
    import time

    scheme = "https" + "://"
    cases = [
        "a" * 50_000,
        "a" * 66_000,
        "\x1b " * 50_000,
        "\x1b" + " " * 50_000,
        scheme + "/" * 30_000 + "@" + "a" * 10_000,
        scheme + "@" * 30_000 + "a" * 10_000,
        "\x1b]\x07" * 20_000 + "\x1b\\",
        (scheme + "a.test/?next=") * 500,
        "-----BEGIN " * 5_950,
        "Authorization: " + "a" * 50_000,
        "Authorization: " + "a " * 25_000,
        "#=" * 25_000,
        (scheme + "a.test/") * 2_000 + "@b.test",
        scheme + "a.test/://" * 2_000 + "@b.test",
    ]
    for payload in cases:
        start = time.perf_counter()
        result = inv._sanitize_text(payload)
        elapsed = time.perf_counter() - start
        assert elapsed < 0.1, f"sanitizer took {elapsed:.4f}s for len={len(payload)}"
        assert len(result) <= inv.MAX_ERROR_CHARS


def test_truncate_at_url_boundary_before_scanning():
    pw = "s3cr3t" + "Value"
    prefix = "ok "
    payload = prefix + _mk_url("https", _mk_cred("alice", pw) + "@example.com", "/" + "a" * 70_000)
    truncated = inv._truncate_at_url_boundary(payload)
    assert truncated == prefix
    assert pw not in inv._sanitize_text(payload)
    assert inv._truncate_at_url_boundary("https" + "://" + "a" * 70_000) == ""
    split_scheme = "a" * 65_534 + "https" + "://" + _mk_cred("bob", pw) + "@example.test"
    assert pw not in inv._truncate_at_url_boundary(split_scheme)
    assert inv._truncate_at_url_boundary("a" * 65_535 + " x") == "a" * 65_535 + " "


def test_url_scrubbing_redacts_secrets_and_preserves_valid_at_paths():
    pw = "top" + "secret"
    tok = "tok" + "12345"
    sec1 = "SE" + "C1"
    sec2 = "SE" + "C2"
    # Basic auth, token-only, empty user/pass, '@' in password.
    for auth in (
        _mk_cred("alice", pw),
        tok,
        ":" + pw,
        "alice:",
        _mk_cred("alice", "p@ss"),
    ):
        raw = _mk_url("https", auth + "@example.com", "/org/repo")
        scrubbed = inv._sanitize_text(raw)
        assert pw not in scrubbed and tok not in scrubbed and "p@ss" not in scrubbed
        assert "<redacted>@example.com/org/repo" in scrubbed

    # Comma and semicolon delimiters: two URLs, secret containing ',' or ';', trailing email.
    for delim in (",", ";"):
        two = (
            _mk_url("https", _mk_cred("u1", pw) + "@example.com", "/a")
            + delim
            + _mk_url("https", _mk_cred("u2", tok) + "@example.test", "/b")
        )
        scrubbed_two = inv._sanitize_text(two)
        assert pw not in scrubbed_two and tok not in scrubbed_two
        assert (
            "<redacted>@example.com/a" + delim + "<redacted>@example.test/b"
            in scrubbed_two.replace("https://", "")
        )

        pw_with_delim = "p" + delim + "q"
        in_pw = _mk_url("https", _mk_cred("alice", pw_with_delim) + "@example.com", "/r")
        out_in_pw = inv._sanitize_text(in_pw)
        assert pw_with_delim not in out_in_pw
        assert out_in_pw == _mk_url("https", "<redacted>@example.com", "/r")

        trailing_email = _mk_url("https", "example.com") + delim + "alice@example.test"
        assert inv._sanitize_text(trailing_email) == trailing_email

        path_email = _mk_url("https", "example.com", "/path") + delim + "alice@example.test"
        assert inv._sanitize_text(path_email) == path_email

    # @ + / passwords, slash-only passwords, dotted/leading-zero/out-of-range/zero ports.
    for bad_auth, host in (
        (_mk_cred("alice", pw) + "/", "example.test"),
        (_mk_cred("alice", "//"), "example.test"),
        (_mk_cred("alice", "/"), "example.test"),
        (_mk_cred("alice", "p/q"), "example.test"),
        (_mk_cred("u", "p@s/w"), "evil.test"),
        (_mk_cred("u", "p@s.com/w"), "example.com"),
        (_mk_cred("u", "p@s/w/z"), "evil.test"),
        ("alice/" + sec1, "evil.test"),
        ("alice.smith/" + sec1, "evil.test"),
        ("alice/p/w", "evil.test"),
        ("alice/" + sec1 + "/", "evil.test"),
        ("alice/p@s/w", "evil.test"),
        (_mk_cred("alice", "08080") + "/", "example.test"),
        (_mk_cred("alice", "080") + "/", "example.test"),
        (_mk_cred("alice", "80.1") + "/", "example.test"),
        (_mk_cred("example.com", "80.1") + "/", "example.test"),
        (_mk_cred("alice", "99999") + "/", "example.test"),
        (_mk_cred("alice", "0") + "/", "example.test"),
    ):
        raw = _mk_url("https", bad_auth + "@" + host, "/repo")
        out = inv._sanitize_text(raw)
        for leak in (pw, sec1, "p/q", "p@s", "s/w", "s.com/w", "p/w", "08080", "080", "80.1"):
            assert leak not in out
        assert out == _mk_url("https", "<redacted>@" + host, "/repo")

    combo_at_slash = (
        _mk_url("https", _mk_cred("u", "p@s.com/w") + "@example.com", "/x")
        + ","
        + _mk_url("https", _mk_cred("u2", sec2) + "@example.test", "/y")
    )
    combo_out = inv._sanitize_text(combo_at_slash)
    assert "s.com/w" not in combo_out and sec2 not in combo_out
    assert combo_out == _mk_url("https", "<redacted>@example.com", "/x") + "," + _mk_url(
        "https", "<redacted>@example.test", "/y"
    )

    # Nested URLs in path, go_ prefix, query, and percent-encoded query.
    nested_path = _mk_url("https", "example.com", "/p/" + _mk_url("https", _mk_cred("u", pw) + "@example.test", "/r"))
    assert pw not in inv._sanitize_text(nested_path)
    go_clean = _mk_url("https", "example.com", "/go_" + _mk_url("https", _mk_cred("u", sec1) + "@example.test", "/r"))
    assert sec1 not in inv._sanitize_text(go_clean) and "<redacted>@example.test/r" in inv._sanitize_text(go_clean)
    go_both = _mk_url(
        "https",
        _mk_cred("u", sec1) + "@example.com",
        "/go_" + _mk_url("https", _mk_cred("u2", sec2) + "@example.test", "/r"),
    )
    go_both_out = inv._sanitize_text(go_both)
    assert sec1 not in go_both_out and sec2 not in go_both_out
    go_query = _mk_url(
        "https", "example.com", "/r", "?next=go_" + _mk_url("https", _mk_cred("u", sec1) + "@example.test", "/r")
    )
    assert sec1 not in inv._sanitize_text(go_query)
    nested_query = _mk_url("https", "example.com", "/p", "?next=" + _mk_url("https", _mk_cred("u", pw) + "@example.test", "/r"))
    assert pw not in inv._sanitize_text(nested_query)
    encoded_nested = _mk_url("https", "example.com", "/p", "?next=https%3A%2F%2Fu%3A" + pw + "%40example.test%2Fr")
    assert pw not in inv._sanitize_text(encoded_nested)
    assert "next=<redacted>" in inv._sanitize_text(encoded_nested)
    encoded_at_slash = _mk_url("https", "example.com", "/p", "?next=https%3A%2F%2Fu%3Ap%40s%2Fw%40evil.test%2Fx")
    assert "s%2Fw" not in inv._sanitize_text(encoded_at_slash)
    assert "next=<redacted>" in inv._sanitize_text(encoded_at_slash)
    key_url = _mk_url("https", "example.com", "/p", "?" + _mk_url("https", _mk_cred("u", pw) + "@example.test") + "=1")
    assert pw not in inv._sanitize_text(key_url)

    # Query and fragment redaction including percent-encoded key names and comma continuation.
    for query in (
        "?access_token=" + tok + "&ok=1",
        "?token=" + tok,
        "?access%5Ftoken=" + tok,
        "?access%255Ftoken=" + tok,
        "#id_token=" + tok,
        "#access_token=" + tok,
        "#access%5Ftoken=" + tok,
        "#access%255Ftoken=" + tok,
        "?token=abc,def",
        "?token=" + tok + ";ok=1",
        "?token=" + tok + "," + _mk_url("https", "example.test", "/b", "?access_token=" + pw),
    ):
        out = inv._sanitize_text(_mk_url("https", "example.com", "/r", query))
        assert tok not in out and pw not in out and "abc,def" not in out and "def" not in out
        assert "<redacted><redacted>" not in out
        assert inv._sanitize_text(out) == out
    assert "ok=1" in inv._sanitize_text(_mk_url("https", "example.com", "/r", "?token=" + tok + ";ok=1"))

    # Bare fragment secret redaction independently of '://'.
    for frag in (
        "#" + "id_token" + "=" + sec1,
        "#" + "access_token" + "=" + sec1,
        "#" + "access%5Ftoken" + "=" + sec1,
        "#" + "access%255Ftoken" + "=" + sec1,
        "note #" + "id_token" + "=" + sec1 + "&ok=1",
        _mk_url("https", "example.com", "/ok") + " #" + "id_token" + "=" + sec1,
        "#a=1#" + "id_token" + "=" + sec1,
    ):
        out = inv._sanitize_text(frag)
        assert sec1 not in out and "<redacted>" in out
    assert "ok=1" in inv._sanitize_text("note #" + "id_token" + "=" + sec1 + "&ok=1")

    # Deeply nested query fails closed.
    deep = (_mk_url("https", "a.test", "/", "?next=")) * 10 + _mk_url("https", _mk_cred("u", pw) + "@example.com")
    assert pw not in inv._sanitize_text(deep)

    # Valid host:port, IPv6 literal with /@alice/repo, bare @alice/repo, clean query, and #section-2 preserved.
    for valid_text in (
        _mk_url("http", "[::1]:8080", "/@alice/repo"),
        _mk_url("http", "intranet:8080", "/@alice/repo"),
        _mk_url("https", "example.com", "/@alice/repo"),
        _mk_url("https", "example.com", "/pkg/@scope/name"),
        _mk_url("https", "example.com", "/users/alice@example.test"),
        "@alice/repo",
        _mk_url("https", "example.com", "/r", "#section-2"),
        _mk_url("https", "example.com", "/r", "?page=2&sort=asc"),
        "#section-2",
        "#foo=bar",
    ):
        assert inv._sanitize_text(valid_text) == valid_text


def test_authorization_header_redaction():
    hdr = "Author" + "ization"
    proxy_hdr = "Proxy-" + hdr
    single = "single_" + "secret"
    bearer = "bearer_" + "secret_" + "123456"
    custom = "cse" + "cret123"
    short = "a" + "bc"
    digest_sig = "dig_" + "resp_999"
    aws_sig = "aws_" + "sig_888"

    cases = [
        (hdr + ": " + single, hdr + ": <redacted>", (single,)),
        (hdr + ": " + short, hdr + ": <redacted>", (short,)),
        (hdr + ": Bearer " + bearer, hdr + ": Bearer <redacted>", (bearer,)),
        (hdr + ": CustomScheme " + custom, hdr + ": <redacted>", (custom,)),
        (hdr.lower() + ":\tBasic\t" + bearer, hdr.lower() + ": Basic <redacted>", (bearer,)),
        (hdr + ': Digest username="u", response="' + digest_sig + '"', hdr + ": Digest <redacted>", (digest_sig,)),
        (hdr + ": AWS4-HMAC-SHA256 Credential=x, Signature=" + aws_sig, hdr + ": AWS4-HMAC-SHA256 <redacted>", (aws_sig,)),
        (proxy_hdr + ": Bearer " + bearer, proxy_hdr + ": Bearer <redacted>", (bearer,)),
        (proxy_hdr + ": " + short, proxy_hdr + ": <redacted>", (short,)),
        (hdr + ': "Bearer ' + bearer + '"', hdr + ': "Bearer <redacted>"', (bearer,)),
        (hdr + ': "' + single + '"', hdr + ': "<redacted>"', (single,)),
        (hdr + ': "CustomScheme ' + custom + '"', hdr + ': "<redacted>"', (custom,)),
    ]
    for raw, expected, secrets_list in cases:
        out = inv._sanitize_text(raw)
        assert out == expected
        for secret in secrets_list:
            assert secret not in out
        # Idempotent on already-redacted output.
        assert inv._sanitize_text(out) == expected


def test_ansi_stripper_handles_ecma48_and_multiline_sequences():
    assert inv._strip_ansi("\x1b7ok") == "ok"
    assert inv._strip_ansi("\x1b !bok") == "ok"
    assert inv._strip_ansi("\x1b[123") == ""
    assert inv._strip_ansi("\x9b123") == ""
    assert inv._strip_ansi("\x1b[31 \x1b]0;title\x07ok") == "ok"
    assert inv._strip_ansi("\x1b/def") == "/def"
    assert inv._strip_ansi("a\x1b]0;line1\nline2\x07b") == "ab"
    assert inv._strip_ansi("a\x1b]0;line1\nline2\x1b\\b") == "ab"
    assert inv._strip_ansi("a\x1b]0;line1\nline2\x9cb") == "ab"
    assert inv._strip_ansi("a\x9d0;line1\nline2\x07b") == "ab"
    assert inv._strip_ansi("a\x1bPline1\nline2\x1b\\b") == "ab"
    assert inv._strip_ansi("a\x90line1\nline2\x9cb") == "ab"
    assert inv._strip_ansi("a\x1bXline1\nline2\x1b\\b") == "ab"
    assert inv._strip_ansi("a\x98line1\nline2\x9cb") == "ab"
    assert inv._strip_ansi("a\x1b^line1\nline2\x1b\\b") == "ab"
    assert inv._strip_ansi("a\x9eline1\nline2\x9cb") == "ab"
    assert inv._strip_ansi("a\x1b_line1\nline2\x1b\\b") == "ab"
    assert inv._strip_ansi("a\x9fline1\nline2\x9cb") == "ab"
    assert inv._strip_ansi("a\x1bPline1\nline2") == "a"
    assert inv._sanitize_text("ok\u202e\u200b\ud800!") == "ok!"


def test_project_scrubs_owner_error_messages():
    pw = "err" + "secret"
    bad_url = _mk_url("https", _mk_cred("u", pw) + "@example.com", "/r")

    def failing(owner):
        if owner == "djbclark":
            raise inv.InventoryError("\x1b[31mfailed " + bad_url + "\x1b[0m")
        return []

    snapshot = inv.project(curated(), discover_owner=failing)
    err = snapshot["owners"]["djbclark"]["error"]
    assert pw not in err and "\x1b" not in err and "<redacted>@example.com/r" in err


def test_precheck_json_rejects_bombs_duplicates_nonfinite_and_surrogates(monkeypatch):
    calls = []
    real_loads = inv.json.loads

    def spy_loads(*a, **kw):
        calls.append(1)
        return real_loads(*a, **kw)

    monkeypatch.setattr(inv.json, "loads", spy_loads)
    for bad in (
        "[" + "[]," * 100_005 + "[]]",
        "[" * 33 + "]" * 33,
        '{"a": ' + "1" * 4_301 + "}",
        '{"a": "\ud800"}',
        r'{"a": "\uD800"}',
        r'{"a": "\uDC00"}',
        r'{"a": "\uD800\u0041"}',
    ):
        with pytest.raises(inv.InventoryError):
            inv._loads_json_strict(bad)
    assert calls == []

    # Post-precheck strict parsing rejections.
    for bad in (
        '{"a": 1, "a": 2}',
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '{"a": 1e309}',
    ):
        with pytest.raises(inv.InventoryError):
            inv._loads_json_strict(bad)

    # Valid UTF-16 surrogate pair and escaped backslash before literal uD800 pass.
    assert inv._loads_json_strict(r'{"emoji": "\uD83D\uDE00", "lit": "\\uD800"}') == {
        "emoji": "\U0001f600",
        "lit": "\\uD800",
    }


def test_exact_types_anchors_dotdot_and_numeric_bounds():
    class SubStr(str):
        pass

    class SubInt(int):
        pass

    with pytest.raises(inv.InventoryError):
        inv.slug(SubStr("djbclark/demo"))
    for bad_slug in ("djbclark/demo\n", "djbclark/a..b", "../demo", "djbclark/."):
        with pytest.raises(inv.InventoryError):
            inv.slug(bad_slug)

    for bad_url in (
        "https://github.com/djbclark/demo\n",
        "https://github.com/djbclark/a..b",
        "https://github.com//djbclark/demo",
        "https://github.com/djbclark/demo%2fextra",
        SubStr("https://github.com/djbclark/demo"),
    ):
        with pytest.raises(inv.InventoryError):
            inv.repo_url(bad_url)

    for bad_timeout in (10**400, True, False, float("inf"), float("nan"), 0, -1, "45"):
        with pytest.raises(inv.InventoryError):
            inv._validate_timeout(bad_timeout)

    for bad_pages in (True, 0, -1, 101, 10**400, 1.0):
        with pytest.raises(inv.InventoryError):
            inv.discover("djbclark", query=lambda a: {}, max_pages=bad_pages)

    query, _ = transport(page([node("a"), node("b")]))
    with pytest.raises(inv.InventoryError):
        inv.discover("djbclark", query=query, max_nodes=1)

    with pytest.raises(inv.InventoryError):
        inv.discover("djbclark", query=lambda a: {"data": {"rateLimit": {"remaining": 10**400}}})

    snap = inv.project(curated(), discover_owner=discovery)
    snap["schema_version"] = SubInt(1)
    with pytest.raises(inv.InventoryError):
        inv.validate_snapshot(snap)
    snap["schema_version"] = 1
    snap["generated_at"] = snap["generated_at"] + "\n"
    with pytest.raises(inv.InventoryError):
        inv.validate_snapshot(snap)


def test_raw_dotdot_and_hardlink_lock_and_mode_guards(tmp_path):
    directory = tmp_path / "private"
    directory.mkdir(mode=0o700)
    with pytest.raises(inv.InventoryError):
        inv.private_directory(Path(str(directory) + "/../other"))
    with pytest.raises(inv.InventoryError):
        inv.read_snapshot(Path(str(directory) + "/../registry.json"))

    # Hardlinked previous registry rejected.
    path = directory / "registry.json"
    inv.refresh(path, curated(), discover_owner=discovery)
    alias = directory / "alias.json"
    os.link(path, alias)
    with pytest.raises(inv.InventoryError):
        inv.read_snapshot(path)
    alias.unlink()

    # Duplicate-key previous registry rejected.
    path.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
    path.chmod(0o600)
    with pytest.raises(inv.InventoryError):
        inv.read_snapshot(path)
    path.unlink()

    # Lockfile hardening: wrong mode, hardlink, symlink, FIFO, active flock.
    lock_path = directory / "registry.lock"
    for bad_mode in (0o644, 0o700):
        lock_path.write_text("", encoding="utf-8")
        lock_path.chmod(bad_mode)
        with pytest.raises(inv.InventoryError):
            inv.refresh(path, curated(), discover_owner=discovery)
        lock_path.unlink()

    real_lock = directory / "real.lock"
    real_lock.write_text("", encoding="utf-8")
    real_lock.chmod(0o600)
    os.link(real_lock, lock_path)
    with pytest.raises(inv.InventoryError):
        inv.refresh(path, curated(), discover_owner=discovery)
    lock_path.unlink()

    lock_path.symlink_to(real_lock)
    with pytest.raises(inv.InventoryError):
        inv.refresh(path, curated(), discover_owner=discovery)
    lock_path.unlink()
    real_lock.unlink()

    import subprocess

    os.mkfifo(lock_path, 0o600)
    code = """import sys
sys.path.insert(0, sys.argv[1])
import ade_fork_inventory as inventory
from pathlib import Path
try:
    inventory.refresh(Path(sys.argv[2]), [], discover_owner=lambda o: [])
except inventory.InventoryError:
    raise SystemExit(0)
raise SystemExit(1)
"""
    res = subprocess.run([sys.executable, "-B", "-c", code, str(Path(inv.__file__).parent), str(path)], timeout=3)
    assert res.returncode == 0
    lock_path.unlink()

    import fcntl

    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.chmod(lock_path, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(inv.InventoryError):
            inv.refresh(path, curated(), discover_owner=discovery)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def test_short_write_loop_and_base_exception_cleanup(tmp_path, monkeypatch):
    path = tmp_path / "private" / "registry.json"
    real_write = os.write
    real_close = os.close
    real_flock = inv.fcntl.flock
    write_calls = []

    def short_write(fd, data):
        write_calls.append(len(data))
        return real_write(fd, bytes(data[:7]))

    monkeypatch.setattr(inv.os, "write", short_write)
    snapshot = inv.refresh(path, curated(), discover_owner=discovery)
    assert len(write_calls) > 1
    assert json.loads(path.read_text(encoding="utf-8")) == snapshot

    closed_fds = []
    unlocked = []

    def track_close(fd):
        closed_fds.append(fd)
        return real_close(fd)

    def track_flock(fd, op):
        if op == inv.fcntl.LOCK_UN:
            unlocked.append(fd)
        return real_flock(fd, op)

    def abort_write(fd, data):
        raise KeyboardInterrupt("stop")

    monkeypatch.setattr(inv.os, "write", abort_write)
    monkeypatch.setattr(inv.os, "close", track_close)
    monkeypatch.setattr(inv.fcntl, "flock", track_flock)
    with pytest.raises(KeyboardInterrupt):
        inv.refresh(path, curated(), discover_owner=discovery)
    assert unlocked
    assert unlocked[0] in closed_fds
    assert not list(path.parent.glob(".registry-*"))


def test_macos_system_symlink_validation(monkeypatch):
    import errno
    import stat as st
    from types import SimpleNamespace

    link_part = "v" + "ar"
    root_path = "/" + link_part + "/state"

    def make_stat(mode, uid):
        return SimpleNamespace(st_mode=mode, st_uid=uid, st_nlink=1, st_dev=1, st_ino=2)

    def run_case(*, platform, target, sym_uid, priv_uid, target_uid, at_index=0):
        state = {"opened": [], "closed": []}
        fd_map = {1000: "root", 1001: "private", 1002: "var", 1003: "state"}

        def fake_open(p, flags, mode=0o777, dir_fd=None):
            if p == "/" and dir_fd is None:
                state["opened"].append(1000)
                return 1000
            if dir_fd == 1000 and p == link_part and at_index == 0:
                raise OSError(errno.ELOOP, "symlink")
            if dir_fd == 1000 and p == "private":
                state["opened"].append(1001)
                return 1001
            if dir_fd == 1001 and p == link_part:
                state["opened"].append(1002)
                return 1002
            if dir_fd == 1002 and p == "state":
                state["opened"].append(1003)
                return 1003
            if dir_fd == 1000 and p == "a" and at_index == 1:
                state["opened"].append(1002)
                return 1002
            if dir_fd == 1002 and p == link_part and at_index == 1:
                raise OSError(errno.ELOOP, "symlink")
            raise AssertionError((p, dir_fd))

        def fake_lstat(p, dir_fd=None):
            return make_stat(st.S_IFLNK | 0o777, sym_uid)

        def fake_readlink(p, dir_fd=None):
            return target

        def fake_fstat(fd):
            role = fd_map[fd]
            if role == "root":
                return make_stat(st.S_IFDIR | 0o755, 0)
            if role == "private":
                return make_stat(st.S_IFDIR | 0o755, priv_uid)
            if role == "var":
                return make_stat(st.S_IFDIR | 0o755, target_uid)
            return make_stat(st.S_IFDIR | 0o700, 501)

        test_path = root_path if at_index == 0 else "/a/" + link_part + "/state"
        with monkeypatch.context() as mp:
            mp.setattr(inv.sys, "platform", platform)
            mp.setattr(inv.os, "getuid", lambda: 501)
            mp.setattr(inv.os, "open", fake_open)
            mp.setattr(inv.os, "lstat", fake_lstat)
            mp.setattr(inv.os, "readlink", fake_readlink)
            mp.setattr(inv.os, "fstat", fake_fstat)
            mp.setattr(inv.os, "close", lambda fd: state["closed"].append(fd))
            return inv.private_directory(test_path), state

    _, ok_state = run_case(platform="darwin", target="private/" + link_part, sym_uid=0, priv_uid=0, target_uid=0)
    assert set(ok_state["opened"]) == set(ok_state["closed"])
    _, ok_abs = run_case(platform="darwin", target="/private/" + link_part, sym_uid=0, priv_uid=0, target_uid=0)
    assert set(ok_abs["opened"]) == set(ok_abs["closed"])

    for kwargs in (
        {"platform": "linux", "target": "private/" + link_part, "sym_uid": 0, "priv_uid": 0, "target_uid": 0},
        {"platform": "darwin", "target": "private/" + link_part, "sym_uid": 501, "priv_uid": 0, "target_uid": 0},
        {"platform": "darwin", "target": "private/" + link_part, "sym_uid": 0, "priv_uid": 501, "target_uid": 0},
        {"platform": "darwin", "target": "private/" + link_part, "sym_uid": 0, "priv_uid": 0, "target_uid": 501},
        {"platform": "darwin", "target": "other/" + link_part, "sym_uid": 0, "priv_uid": 0, "target_uid": 0},
        {"platform": "darwin", "target": "private/" + link_part, "sym_uid": 0, "priv_uid": 0, "target_uid": 0, "at_index": 1},
    ):
        with pytest.raises(inv.InventoryError):
            run_case(**kwargs)


def test_home_validation_and_cli_arg_guards(monkeypatch, tmp_path):
    valid_home = str(tmp_path / "home")
    monkeypatch.setattr(inv.Path, "home", classmethod(lambda cls: Path(valid_home)))
    assert inv._resolve_home({}) == Path(valid_home)

    for bad_home in (
        "",
        None,
        "   ",
        " " + valid_home,
        valid_home + " ",
        "relative/path",
        "~",
        "~/sub",
        valid_home + "/../escape",
        valid_home + "/\x00bad",
        valid_home + "/\u202ebad",
        valid_home + "/\u200bbad",
        valid_home + "/\ud800bad",
        valid_home + "/\u2028bad",
        valid_home + "/\u2029bad",
    ):
        with pytest.raises(inv.InventoryError):
            inv._resolve_home({"HOME": bad_home})

    monkeypatch.setenv("HOME", "")
    assert inv.main([]) == 2
    assert inv.main(["--output", "../escape/registry.json"]) == 2
    assert inv.main(["--output", ""]) == 2
    assert inv.main(["--output=-bad/registry.json"]) == 2
    assert inv.main(["--output", " " + str(tmp_path / "registry.json")]) == 2
    assert inv.main(["--output", str(tmp_path / "bad\x00registry.json")]) == 2


def test_gh_json_subprocess_safety_and_arg_validation(monkeypatch):
    captured = {}
    pw = "gh" + "secret"
    stderr_payload = "\x1b[31m" + _mk_url("https", _mk_cred("u", pw) + "@example.com", "/r")

    class FakeProc:
        def __init__(self, returncode, stdout, stderr=""):
            self.returncode = returncode
            self.stdout = stdout
            self.stderr = stderr

    def fake_run(cmd, **kw):
        captured["cmd"] = cmd
        captured["kw"] = kw
        return FakeProc(0, '{"data": {"rateLimit": {"remaining": 500}}}')

    monkeypatch.setattr(inv.subprocess, "run", fake_run)
    data = inv.gh_json(["graphql", "-f", "query=query {rateLimit{remaining}}"])
    assert data["data"]["rateLimit"]["remaining"] == 500
    assert captured["kw"]["stdin"] is inv.subprocess.DEVNULL
    assert captured["kw"]["close_fds"] is True
    assert captured["kw"]["encoding"] == "utf-8"
    assert captured["kw"]["errors"] == "replace"
    assert captured["kw"]["check"] is False
    assert captured["kw"]["timeout"] == inv.DEFAULT_GH_TIMEOUT

    monkeypatch.setattr(inv.subprocess, "run", lambda *a, **kw: FakeProc(False, '{"data":{}}'))
    with pytest.raises(inv.InventoryError):
        inv.gh_json(["graphql", "-f", "query=query {rateLimit{remaining}}"])

    monkeypatch.setattr(inv.subprocess, "run", lambda *a, **kw: FakeProc(1, "", stderr_payload))
    with pytest.raises(inv.InventoryError) as exc_info:
        inv.gh_json(["graphql", "-f", "query=query {rateLimit{remaining}}"])
    assert pw not in str(exc_info.value)

    for bad_args in (
        ["--hostname", "example.com"],
        ["repos/djbclark/demo"],
        ["graphql", "-X", "DELETE"],
        ["graphql", "-F", "query=foo"],
        ["graphql", "-f", "other=val"],
        ["graphql", "-f", "owner=not-an-owner"],
        ["graphql", "-f", "cursor=bad\ncursor"],
    ):
        with pytest.raises(inv.InventoryError):
            inv.gh_json(bad_args)

    with pytest.raises(inv.InventoryError):
        inv.gh_json(["graphql", "-f", "query=query {rateLimit{remaining}}"], timeout=10**400)


def test_open_dir_chain_fsyncs_after_mkdir(monkeypatch, tmp_path):
    import errno

    target = tmp_path / "newparent" / "newchild"
    events = []
    real_mkdir = os.mkdir
    real_fsync = os.fsync

    def track_mkdir(path, mode=0o777, *, dir_fd=None):
        events.append(("mkdir", path, dir_fd))
        return real_mkdir(path, mode, dir_fd=dir_fd)

    def track_fsync(fd):
        events.append(("fsync", fd))
        return real_fsync(fd)

    monkeypatch.setattr(inv.os, "mkdir", track_mkdir)
    monkeypatch.setattr(inv.os, "fsync", track_fsync)
    inv.private_directory(target)
    mkdir_events = [e for e in events if e[0] == "mkdir"]
    assert len(mkdir_events) == 2
    for idx, (_, _, parent_fd) in enumerate(events[0::2]):
        assert events[idx * 2 + 1] == ("fsync", parent_fd)

    # Tolerate EINVAL, EROFS, and ENOTSUP; reject EIO; skip fsync when FileExistsError races.
    for tolerated in (errno.EINVAL, errno.EROFS, errno.ENOTSUP):
        sub = tmp_path / f"tol_{tolerated}"
        monkeypatch.setattr(
            inv.os,
            "fsync",
            lambda fd, code=tolerated: (_ for _ in ()).throw(OSError(code, "unsupported")),
        )
        inv.private_directory(sub)
        assert sub.is_dir()

    fail_sub = tmp_path / "fail_eio"
    monkeypatch.setattr(
        inv.os,
        "fsync",
        lambda fd: (_ for _ in ()).throw(OSError(errno.EIO, "io error")),
    )
    with pytest.raises(inv.InventoryError):
        inv.private_directory(fail_sub)

    race_sub = tmp_path / "race_exists"
    fsync_calls = []

    def racing_mkdir(path, mode=0o777, *, dir_fd=None):
        real_mkdir(path, mode, dir_fd=dir_fd)
        raise FileExistsError(errno.EEXIST, "exists")

    monkeypatch.setattr(inv.os, "mkdir", racing_mkdir)
    monkeypatch.setattr(inv.os, "fsync", lambda fd: fsync_calls.append(fd))
    inv.private_directory(race_sub)
    assert fsync_calls == []

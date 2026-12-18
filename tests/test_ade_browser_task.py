"""ade-browser-task: list / render / dry-run relay / secret + widen refusal."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
BIN = REPO / "bin"
sys.path.insert(0, str(BIN))
import ade_browser_task as abt  # noqa: E402


def _run(*args: str, root: Path | None = None) -> subprocess.CompletedProcess:
    argv = [sys.executable, "-I", "-B", str(BIN / "ade-browser-task"), *args]
    if root is not None:
        argv[4:4] = ["--root", str(root)]
    return subprocess.run(
        argv, capture_output=True, text=True, cwd=str(REPO), check=False
    )


def _fixture_root(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "prompts" / "browser").mkdir(parents=True)
    (root / "config").mkdir(parents=True)
    (root / "config" / "github.toml").write_text(
        "schema_version = 1\n\n"
        "[github]\n"
        'owner = "djbclark"\n'
        'repository = "djbclark-ade"\n'
        'app_name = "ade-merge-gate"\n'
        'manifest = ".github/app-manifest.json"\n'
    )
    for name, body in (
        (
            "issue-access.md",
            "---\n"
            "title: Restrict issue creation\n"
            "url: https://github.com/{{owner}}/{{repo}}/settings/general\n"
            "widens_access: false\n"
            "---\n"
            "Open https://github.com/{{owner}}/{{repo}}/settings/general\n"
            "Set Issues creation to Collaborators only on {{owner_repo}}.\n"
            "Change nothing else; report before and after; ask on surprise.\n",
        ),
        (
            "github-app-create.md",
            "---\n"
            "title: Create App\n"
            "url: https://github.com/settings/apps/new\n"
            "widens_access: false\n"
            "---\n"
            "Create {{app_name}} from {{manifest}} for {{owner_repo}}.\n"
            "Change nothing else; report before and after; ask on surprise.\n",
        ),
    ):
        (root / "prompts" / "browser" / name).write_text(body)
    return root


def test_repo_templates_list_and_render_clean():
    proc = _run("list", "--json", root=REPO)
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
    ids = {t["id"] for t in payload["tasks"]}
    assert {"github-app-create", "pr-access", "issue-access"} <= ids

    # Master tip has no config/github.toml (that lives with S8 github-setup); pass flags.
    proc_r = _run(
        "render", "issue-access", "--json",
        "--owner", "djbclark", "--repo", "djbclark-ade",
        root=REPO,
    )
    assert proc_r.returncode == 0, proc_r.stderr
    rendered = json.loads(proc_r.stdout)
    assert rendered["ok"] is True
    assert "djbclark/djbclark-ade" in rendered["prompt"]
    assert rendered["url"] == (
        "https://github.com/djbclark/djbclark-ade/settings/general"
    )
    assert "Change nothing else" in rendered["prompt"] or "change nothing else" in (
        rendered["prompt"].lower()
    )


def test_list_render_relay_dry_run_fixture(tmp_path):
    root = _fixture_root(tmp_path)
    proc = _run("list", "--json", root=root)
    assert proc.returncode == 0, proc.stderr
    ids = {t["id"] for t in json.loads(proc.stdout)["tasks"]}
    assert ids == {"github-app-create", "issue-access"}

    proc_r = _run(
        "render",
        "issue-access",
        "--owner",
        "acme",
        "--repo",
        "widgets",
        "--json",
        root=root,
    )
    assert proc_r.returncode == 0, proc_r.stderr
    body = json.loads(proc_r.stdout)
    assert "acme/widgets" in body["prompt"]
    assert body["url"].endswith("/acme/widgets/settings/general")

    proc_d = _run("relay", "github-app-create", "--dry-run", "--json", root=root)
    assert proc_d.returncode == 0, proc_d.stderr
    dry = json.loads(proc_d.stdout)
    assert dry["status"] == "dry-run"
    assert dry["prompt"] and "ade-merge-gate" in dry["prompt"]


def test_relay_send_unsent_without_coding_bot(tmp_path):
    root = _fixture_root(tmp_path)
    rendered = abt.render_task(root, "issue-access")
    result = abt.relay_task(rendered, dry_run=False, coding_bot=None)
    assert result.status == "unsent"
    assert result.prompt and "Collaborators only" in result.prompt
    assert "never claim sent" in result.detail

    # CLI --send with coding-bot absent from PATH → unsent, exit 0.
    empty = tmp_path / "empty-bin"
    empty.mkdir()
    env = {**os.environ, "PATH": str(empty)}
    argv = [
        sys.executable,
        "-I",
        "-B",
        str(BIN / "ade-browser-task"),
        "--root",
        str(root),
        "relay",
        "issue-access",
        "--send",
        "--json",
    ]
    proc = subprocess.run(
        argv, capture_output=True, text=True, cwd=str(REPO), check=False, env=env
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["status"] == "unsent"
    assert payload.get("prompt")


def test_relay_send_with_fake_coding_bot(tmp_path):
    root = _fixture_root(tmp_path)
    rendered = abt.render_task(root, "github-app-create")
    calls: list[tuple[list[str], str | None]] = []

    def fake_runner(argv: list[str], *, input_text: str | None = None):
        calls.append((list(argv), input_text))
        return subprocess.CompletedProcess(argv, 0, stdout="ok\n", stderr="")

    result = abt.relay_task(
        rendered,
        dry_run=False,
        coding_bot="/fake/coding-bot",
        runner=fake_runner,
    )
    assert result.status == "sent"
    assert calls and calls[0][0] == ["/fake/coding-bot", "ask", "-"]
    assert calls[0][1] and "ade-merge-gate" in calls[0][1]
    assert "neither completion" in result.detail


def test_refuse_widen_frontmatter_and_task_id(tmp_path):
    root = _fixture_root(tmp_path)
    bad = root / "prompts" / "browser" / "sneaky.md"
    bad.write_text(
        "---\nurl: https://github.com/settings\nwidens_access: true\n---\n"
        "Add a collaborator.\n"
    )
    with pytest.raises(abt.BrowserTaskError, match="widens_access"):
        abt.load_template(bad, task_id="sneaky")

    with pytest.raises(abt.BrowserTaskError, match="widens access"):
        abt.validate_task_id("add-collaborator")


def test_refuse_non_github_url_and_bad_owner(tmp_path):
    root = _fixture_root(tmp_path)
    evil = root / "prompts" / "browser" / "evil-host.md"
    evil.write_text(
        "---\nurl: https://evil.example/{{owner}}\nwidens_access: false\n---\n"
        "Go to {{owner}}.\n"
    )
    with pytest.raises(abt.BrowserTaskError, match="https://github.com/"):
        abt.render_task(root, "evil-host", owner="djbclark", repo="x")

    with pytest.raises(abt.BrowserTaskError, match="owner must match"):
        abt.render_task(root, "issue-access", owner="../etc", repo="x")


def test_refuse_secret_argv_pem_and_flags():
    with pytest.raises(abt.BrowserTaskError, match="secret material"):
        abt.refuse_secret_argv(
            ["relay", "issue-access", "-----BEGIN RSA PRIVATE KEY-----\nMII"]
        )
    with pytest.raises(abt.BrowserTaskError, match="secret flag"):
        abt.refuse_secret_argv(["relay", "--token", "abc"])
    proc = _run("list", "--private-key", "/tmp/x.pem")
    assert proc.returncode == 2
    assert "refuse" in proc.stderr.lower()
    # Equals-form: message names the flag only (never the value).
    proc2 = _run("list", "--token=super-secret-value")
    assert proc2.returncode == 2
    assert "super-secret-value" not in proc2.stderr
    assert "--token" in proc2.stderr


def test_missing_task_exits_1(tmp_path):
    root = _fixture_root(tmp_path)
    proc = _run("render", "no-such-task", "--json", root=root)
    assert proc.returncode == 1
    payload = json.loads(proc.stdout)
    assert payload["ok"] is False


def test_root_after_subcommand_matches_just_recipes(tmp_path):
    """Just recipes put --root after the subcommand; that order must parse."""
    root = _fixture_root(tmp_path)
    argv = [
        sys.executable,
        "-I",
        "-B",
        str(BIN / "ade-browser-task"),
        "list",
        "--root",
        str(root),
        "--json",
    ]
    proc = subprocess.run(
        argv, capture_output=True, text=True, cwd=str(REPO), check=False
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["ok"] is True

    argv_r = [
        sys.executable,
        "-I",
        "-B",
        str(BIN / "ade-browser-task"),
        "relay",
        "github-app-create",
        "--dry-run",
        "--root",
        str(root),
        "--json",
    ]
    proc_r = subprocess.run(
        argv_r, capture_output=True, text=True, cwd=str(REPO), check=False
    )
    assert proc_r.returncode == 0, proc_r.stderr
    assert json.loads(proc_r.stdout)["status"] == "dry-run"


def test_send_and_dry_run_are_mutually_exclusive(tmp_path):
    root = _fixture_root(tmp_path)
    # Fake coding-bot on PATH so a silent --send win would actually send.
    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir()
    fake_bot = fake_bin / "coding-bot"
    fake_bot.write_text("#!/bin/sh\nexit 0\n")
    fake_bot.chmod(0o755)
    env = {**os.environ, "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}"}
    argv = [
        sys.executable,
        "-I",
        "-B",
        str(BIN / "ade-browser-task"),
        "relay",
        "issue-access",
        "--send",
        "--dry-run",
        "--root",
        str(root),
        "--json",
    ]
    proc = subprocess.run(
        argv, capture_output=True, text=True, cwd=str(REPO), check=False, env=env
    )
    assert proc.returncode == 2
    assert "not allowed with" in proc.stderr or "mutually exclusive" in proc.stderr.lower()
    assert "sent" not in (proc.stdout or "").lower()


def test_relay_peer_link_dry_run_send_and_fail_closed(tmp_path):
    root = _fixture_root(tmp_path)
    rendered = abt.render_task(root, "github-app-create")
    comm = tmp_path / "comm"
    comm.mkdir()

    # Dry-run with peer-link configured: no subprocess invoked.
    dry = abt.relay_task(
        rendered,
        dry_run=True,
        via="peer-link",
        peer_link="/fake/peer-link",
        peer_link_comm=str(comm),
        runner=lambda *a, **kw: (_ for _ in ()).throw(AssertionError("must not run")),
    )
    assert dry.status == "dry-run"
    assert dry.transport == "peer-link"
    assert dry.prompt and "ade-merge-gate" in dry.prompt

    # Live send via peer-link: writes prompt to private 0600 file, cleans up temp dir afterward.
    seen: list[tuple[list[str], str, int]] = []

    def fake_runner(argv: list[str], *, input_text: str | None = None):
        file_idx = argv.index("--file") + 1
        body_path = Path(argv[file_idx])
        mode = body_path.stat().st_mode & 0o777
        seen.append((list(argv), body_path.read_text(encoding="utf-8"), mode))
        return subprocess.CompletedProcess(argv, 0, stdout="sent\n", stderr="")

    sent = abt.relay_task(
        rendered,
        dry_run=False,
        via="peer-link",
        peer_link="/fake/peer-link",
        peer_link_comm=str(comm),
        peer_link_from="claude",
        peer_link_to="coding",
        publish=True,
        runner=fake_runner,
    )
    assert sent.status == "sent"
    assert sent.transport == "peer-link"
    assert "neither completion" in sent.detail
    assert len(seen) == 1
    argv, body_text, mode = seen[0]
    assert argv[:9] == [
        "/fake/peer-link", "--comm", str(comm), "--from", "claude",
        "send", "--to", "coding", "--subject",
    ]
    assert "--publish" in argv
    assert "ade-merge-gate" in body_text
    assert mode == 0o600
    assert not Path(argv[argv.index("--file") + 1]).exists()  # temp file cleaned up

    # Missing comm dir with via="peer-link": fails closed to unsent, never falls back to coding-bot.
    unsent = abt.relay_task(
        rendered,
        dry_run=False,
        via="peer-link",
        peer_link="/fake/peer-link",
        peer_link_comm="",
        coding_bot="/fake/coding-bot",
        runner=lambda *a, **kw: (_ for _ in ()).throw(AssertionError("must not run")),
    )
    assert unsent.status == "unsent"
    assert unsent.transport == "peer-link"
    assert unsent.prompt

    # Bad role name and NATS seeds (all 6 upstream prefixes) in argv refused.
    with pytest.raises(abt.BrowserTaskError, match="role"):
        abt.relay_task(rendered, dry_run=True, peer_link_to="../evil")
    for prefix in ("SU", "SA", "SO", "SN", "SC", "SX"):
        with pytest.raises(abt.BrowserTaskError, match="secret material"):
            abt.refuse_secret_argv(["relay", "issue-access", prefix + "A" * 56])

    # peer-link exit 0 captures exact delivery receipt message_id (<label>-<12 hex>).
    sent_receipt = abt.relay_task(
        rendered,
        dry_run=False,
        via="peer-link",
        peer_link="/fake/peer-link",
        peer_link_comm=str(comm),
        runner=lambda argv, **kw: subprocess.CompletedProcess(
            argv,
            0,
            stdout="delivered to coding's mailbox: claude-0123456789ab.md (id claude-0123456789ab)\n",
            stderr="",
        ),
    )
    assert sent_receipt.status == "sent"
    assert sent_receipt.message_id == "claude-0123456789ab"

    # peer-link exit 1 (durable mail stored, publish/wake failed): stored-unnotified, retains exact message_id, no paste prompt.
    stored = abt.relay_task(
        rendered,
        dry_run=False,
        via="peer-link",
        peer_link="/fake/peer-link",
        peer_link_comm=str(comm),
        publish=True,
        runner=lambda argv, **kw: subprocess.CompletedProcess(
            argv,
            1,
            stdout="delivered to coding's mailbox: claude-abcdef012345.md (id claude-abcdef012345)\n",
            stderr="git push failed",
        ),
    )
    assert stored.status == "stored-unnotified"
    assert stored.message_id == "claude-abcdef012345"
    assert stored.prompt is None

    # peer-link exit 2 AFTER delivery receipt (e.g. --publish lock OSError): stored-unnotified, no manual paste.
    stored_e2 = abt.relay_task(
        rendered,
        dry_run=False,
        via="peer-link",
        peer_link="/fake/peer-link",
        peer_link_comm=str(comm),
        publish=True,
        runner=lambda argv, **kw: subprocess.CompletedProcess(
            argv,
            2,
            stdout="delivered to coding's mailbox: claude-fedcba987654.md (id claude-fedcba987654)\n",
            stderr="peer_mail: Permission denied",
        ),
    )
    assert stored_e2.status == "stored-unnotified"
    assert stored_e2.message_id == "claude-fedcba987654"
    assert stored_e2.prompt is None

    # peer-link exit 2 WITHOUT receipt and ambiguous OSError (not confirmed pre-delivery): unknown, no manual paste.
    ambig_e2 = abt.relay_task(
        rendered,
        dry_run=False,
        via="peer-link",
        peer_link="/fake/peer-link",
        peer_link_comm=str(comm),
        publish=True,
        runner=lambda argv, **kw: subprocess.CompletedProcess(
            argv, 2, stdout="", stderr="peer_mail: Permission denied"
        ),
    )
    assert ambig_e2.status == "unknown"
    assert ambig_e2.prompt is None

    # peer-link timeout: unknown delivery state, no paste prompt.
    def timeout_runner(argv: list[str], **kw):
        raise subprocess.TimeoutExpired(argv, 120)

    timed = abt.relay_task(
        rendered,
        dry_run=False,
        via="peer-link",
        peer_link="/fake/peer-link",
        peer_link_comm=str(comm),
        runner=timeout_runner,
    )
    assert timed.status == "unknown"
    assert timed.prompt is None

    # peer-link exit 2 with confirmed pre-delivery refusal: unsent with prompt.
    refused = abt.relay_task(
        rendered,
        dry_run=False,
        via="peer-link",
        peer_link="/fake/peer-link",
        peer_link_comm=str(comm),
        runner=lambda argv, **kw: subprocess.CompletedProcess(
            argv, 2, stdout="", stderr="peer_mail: message is over 1048576 bytes; not sent"
        ),
    )
    assert refused.status == "unsent"
    assert refused.prompt

    # Credential-bearing rendered bodies (NATS seed AND bare Google OAuth ya29. token) refused before any transport write.
    for leak in ("SN" + "A" * 56, "ya29." + "A" * 32):
        secret_rendered = abt.Rendered(
            task_id="issue-access",
            path=rendered.path,
            text=f"Please configure {leak}\n",
            url=rendered.url,
            vars_used=rendered.vars_used,
        )
        with pytest.raises(abt.BrowserTaskError, match="secret material"):
            abt.relay_task(
                secret_rendered,
                dry_run=False,
                via="peer-link",
                peer_link="/fake/peer-link",
                peer_link_comm=str(comm),
                publish=True,
                runner=lambda *a, **kw: (_ for _ in ()).throw(AssertionError("must not run")),
            )


def test_peer_link_signed_relay_roundtrip_and_refusals(tmp_path: Path) -> None:
    import ade_sign  # noqa: PLC0415

    try:
        ade_sign.resolve_trusted_node()
    except ade_sign.SignError:
        pytest.skip("trusted node >= 22 not found")

    rendered = abt.render_task(REPO, "issue-access", owner="djbclark", repo="demo")
    comm = tmp_path / "comm"
    comm.mkdir()

    kp = ade_sign.generate_keypair()
    static_keys = tmp_path / "keys.toml"
    priv_file = tmp_path / "bt.pem"
    priv_file.write_text(kp["private_key_pem"], encoding="utf-8")
    os.chmod(priv_file, 0o600)
    ade_sign.add_key(
        key_id="bt-sender-k1",
        owner_type="agent",
        owner_id="claude-lead",
        provenance="mac-local",
        public_key=kp["public_key_pem"],
        expires="2099-01-01T00:00:00Z",
        store="static",
        static_path=static_keys,
    )

    # Signing options without --signed or with --via coding-bot fail closed.
    with pytest.raises(abt.BrowserTaskError, match="--signed"):
        abt.relay_task(rendered, dry_run=True, sign_key_id="bt-sender-k1")
    with pytest.raises(abt.BrowserTaskError, match="peer-link"):
        abt.relay_task(
            rendered, dry_run=True, via="coding-bot", signed=True,
            sign_key_id="bt-sender-k1", sign_key_file=priv_file, sign_static_keys=static_keys,
        )

    # Signed peer-link send embeds a verifiable item-24 envelope without leaking the private key.
    captured: list[str] = []

    def fake_runner(argv: list[str], *, input_text: str | None = None):
        body = Path(argv[argv.index("--file") + 1]).read_text(encoding="utf-8")
        captured.append(body)
        return subprocess.CompletedProcess(
            argv, 0, stdout="delivered to coding's mailbox: claude-112233445566.md (id claude-112233445566)\n", stderr=""
        )

    res = abt.relay_task(
        rendered,
        dry_run=False,
        via="peer-link",
        peer_link="/fake/peer-link",
        peer_link_comm=str(comm),
        signed=True,
        sign_key_id="bt-sender-k1",
        sign_key_file=priv_file,
        sign_static_keys=static_keys,
        runner=fake_runner,
    )
    assert res.status == "sent"
    assert res.signed is True
    assert res.sign_key_id == "bt-sender-k1"
    assert res.sign_nonce
    assert len(captured) == 1
    assert "BEGIN PRIVATE KEY" not in captured[0]
    assert "```ade-signed-message-v1\n" in captured[0]

    # Verify the embedded envelope directly via ade_sign.verify_message.
    raw_env = captured[0].split("```ade-signed-message-v1\n", 1)[1].split("\n```", 1)[0].strip()
    ok, verified = ade_sign.verify_message(
        raw_env,
        expected_to="peer-link:coding",
        static_path=static_keys,
        replay_db=tmp_path / "bt-replay.db",
        audit_log=tmp_path / "bt-audit.jsonl",
        include_payload=True,
    )
    assert ok is True, verified
    assert verified["payload"]["task_id"] == "issue-access"
    assert verified["payload"]["target_role"] == "coding"

    # Secret-shaped token in URL-only metadata/variable MUST be refused before signing/delivery.
    fake_tok = "ghp_" + "A" * 36
    url_secret_rendered = abt.Rendered(
        task_id="issue-access",
        path=rendered.path,
        text="Safe prompt text with no secret.\n",
        url=f"https://github.com/djbclark/demo?token={fake_tok}",
        vars_used={"owner": "djbclark", "repo": "demo", "token": fake_tok},
    )
    with pytest.raises(abt.BrowserTaskError, match="secret material"):
        abt.relay_task(
            url_secret_rendered,
            dry_run=True,
            via="peer-link",
            peer_link="/fake/peer-link",
            peer_link_comm=str(comm),
            signed=True,
            sign_key_id="bt-sender-k1",
            sign_key_file=priv_file,
            sign_static_keys=static_keys,
        )

    # Unclosed Markdown code fence in rendered prompt MUST be refused before appending signed envelope.
    unclosed_rendered = abt.Rendered(
        task_id="issue-access",
        path=rendered.path,
        text="Check config:\n```yaml\nkey: val\n",
        url=rendered.url,
        vars_used=dict(rendered.vars_used),
    )
    with pytest.raises(abt.BrowserTaskError, match="unclosed"):
        abt.relay_task(
            unclosed_rendered,
            dry_run=True,
            via="peer-link",
            peer_link="/fake/peer-link",
            peer_link_comm=str(comm),
            signed=True,
            sign_key_id="bt-sender-k1",
            sign_key_file=priv_file,
            sign_static_keys=static_keys,
        )

    # Real child peer-link subprocess MUST NOT inherit ADE_SIGN_PRIVATE_KEY_PEM (default) or custom --sign-key-env.
    # Capture ONLY presence booleans for the synthetic test vars (never serialize full os.environ!).
    env_dump = tmp_path / "peer-link-env.json"
    fake_pl = tmp_path / "fake-peer-link"
    fake_pl.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os\n"
        "keys = ('ADE_SIGN_PRIVATE_KEY_PEM', 'ADE_SIGN_PRIVATE_KEY', 'BT_CUSTOM_SIGN_KEY')\n"
        f"open({str(env_dump)!r}, 'w').write(json.dumps({{k: (k in os.environ) for k in keys}}))\n"
        "print('sent')\n",
        encoding="utf-8",
    )
    fake_pl.chmod(0o755)
    old_pem = os.environ.get("ADE_SIGN_PRIVATE_KEY_PEM")
    old_custom = os.environ.get("BT_CUSTOM_SIGN_KEY")
    os.environ["ADE_SIGN_PRIVATE_KEY_PEM"] = kp["private_key_pem"]
    os.environ.pop("BT_CUSTOM_SIGN_KEY", None)
    try:
        # 1) Default ADE_SIGN_PRIVATE_KEY_PEM signing (no sign_key_env)
        res_def = abt.relay_task(
            rendered,
            dry_run=False,
            via="peer-link",
            peer_link=str(fake_pl),
            peer_link_comm=str(comm),
            signed=True,
            sign_key_id="bt-sender-k1",
            sign_static_keys=static_keys,
        )
        assert res_def.status == "sent"
        assert json.loads(env_dump.read_text(encoding="utf-8")) == {
            "ADE_SIGN_PRIVATE_KEY_PEM": False,
            "ADE_SIGN_PRIVATE_KEY": False,
            "BT_CUSTOM_SIGN_KEY": False,
        }
        # 2) Custom sign_key_env signing
        os.environ["BT_CUSTOM_SIGN_KEY"] = kp["private_key_pem"]
        res_env = abt.relay_task(
            rendered,
            dry_run=False,
            via="peer-link",
            peer_link=str(fake_pl),
            peer_link_comm=str(comm),
            signed=True,
            sign_key_id="bt-sender-k1",
            sign_key_env="BT_CUSTOM_SIGN_KEY",
            sign_static_keys=static_keys,
        )
        assert res_env.status == "sent"
        assert json.loads(env_dump.read_text(encoding="utf-8")) == {
            "ADE_SIGN_PRIVATE_KEY_PEM": False,
            "ADE_SIGN_PRIVATE_KEY": False,
            "BT_CUSTOM_SIGN_KEY": False,
        }
    finally:
        if old_pem is None:
            os.environ.pop("ADE_SIGN_PRIVATE_KEY_PEM", None)
        else:
            os.environ["ADE_SIGN_PRIVATE_KEY_PEM"] = old_pem
        if old_custom is None:
            os.environ.pop("BT_CUSTOM_SIGN_KEY", None)
        else:
            os.environ["BT_CUSTOM_SIGN_KEY"] = old_custom


def test_browser_task_framing_tracks_nested_details_and_closed_html_comments():
    # Nested <details> where outer remains unclosed MUST be detected as unclosed HTML.
    assert abt._has_unclosed_html_block("<details>\n<details>\nSafe task\n</details>\n") is True
    # Balanced nested <details> is allowed.
    assert abt._has_unclosed_html_block("<details>\n<details>\nSafe\n</details>\n</details>\n") is False
    # A lone fence-looking line inside a closed HTML comment is ignored consistently by both checks (top-level & inside <details>).
    comment_with_fence = "<!--\n```\n-->\nSafe task\n"
    assert abt._has_unclosed_code_fence(comment_with_fence) is False
    assert abt._has_unclosed_html_block(comment_with_fence) is False
    nested_comment_with_fence = "<details><summary>info</summary>\n<!--\n```\n-->\n</details>\n"
    assert abt._has_unclosed_code_fence(nested_comment_with_fence) is False
    assert abt._has_unclosed_html_block(nested_comment_with_fence) is False
    # An unclosed Markdown fence after a blank line inside <details> MUST be refused (GFM resumes Markdown inside <details>).
    unclosed_in_details = (
        "<details><summary>notes</summary>\n\n"
        "```\n"
        "unclosed code\n"
        "</details>\n"
    )
    assert abt._has_unclosed_code_fence(unclosed_in_details) is True
    assert abt._has_unclosed_html_block(unclosed_in_details) is True
    with pytest.raises(abt.BrowserTaskError, match="unclosed"):
        abt._extract_unique_signed_envelope(
            unclosed_in_details + "\n```ade-signed-message-v1\n{\"sig\":\"x\"}\n```\n"
        )
    # A balanced Markdown fence inside <details> (even containing literal </details>) does not break framing.
    balanced_in_details = (
        "<details><summary>outer</summary>\n"
        "<details><summary>inner</summary>\n\n"
        "```html\n"
        "</details>\n"
        "```\n\n"
        "</details>\n"
        "</details>\n"
    )
    assert abt._has_unclosed_code_fence(balanced_in_details) is False
    assert abt._has_unclosed_html_block(balanced_in_details) is False
    extracted = abt._extract_unique_signed_envelope(
        balanced_in_details + "\n```ade-signed-message-v1\n{\"sig\":\"ok\"}\n```\n"
    )
    assert extracted == '{"sig":"ok"}'

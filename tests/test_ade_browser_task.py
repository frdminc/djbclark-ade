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


def test_symlink_and_traversal_refusals(tmp_path: Path) -> None:
    root = _fixture_root(tmp_path)
    real_tmpl = root / "prompts" / "browser" / "issue-access.md"

    # Symlinked template file refused by load_template, list_templates, and render_task.
    sym_tmpl = root / "prompts" / "browser" / "sym-task.md"
    sym_tmpl.symlink_to(real_tmpl)
    with pytest.raises(abt.BrowserTaskError, match="symlink"):
        abt.load_template(sym_tmpl, task_id="sym-task")
    with pytest.raises(abt.BrowserTaskError, match="symlink"):
        abt.list_templates(root / "prompts" / "browser")
    with pytest.raises(abt.BrowserTaskError, match="symlink"):
        abt.render_task(root, "sym-task", owner="acme", repo="widgets")

    # Dangling symlink template is refused rather than silently reported as unknown.
    sym_tmpl.unlink()
    dangling = root / "prompts" / "browser" / "missing-target.md"
    sym_tmpl.symlink_to(dangling)
    with pytest.raises(abt.BrowserTaskError, match="symlink"):
        abt.render_task(root, "sym-task", owner="acme", repo="widgets")
    sym_tmpl.unlink()

    # Symlinked ancestor directory refused.
    sym_dir = tmp_path / "sym-prompts"
    sym_dir.symlink_to(root / "prompts" / "browser")
    with pytest.raises(abt.BrowserTaskError, match="symlink"):
        abt.list_templates(sym_dir)
    with pytest.raises(abt.BrowserTaskError, match="symlink"):
        abt.load_template(sym_dir / "issue-access.md", task_id="issue-access")

    # Traversal segments '..' rejected on template/root/prompts paths.
    with pytest.raises(abt.BrowserTaskError, match=r"\.\."):
        abt.load_template(root / "prompts" / "browser" / ".." / "browser" / "issue-access.md", task_id="issue-access")
    with pytest.raises(abt.BrowserTaskError, match=r"\.\."):
        abt.render_task(root / ".." / root.name, "issue-access", owner="acme", repo="widgets")

    # Oversized template and invalid UTF-8 rejected.
    big = root / "prompts" / "browser" / "big-task.md"
    big.write_bytes(b"x" * (abt.MAX_TEMPLATE_BYTES + 1))
    with pytest.raises(abt.BrowserTaskError, match="maximum size"):
        abt.load_template(big, task_id="big-task")
    bad_utf8 = root / "prompts" / "browser" / "bad-utf8.md"
    bad_utf8.write_bytes(b"\xff\xfe\xfd")
    with pytest.raises(abt.BrowserTaskError, match="UTF-8"):
        abt.load_template(bad_utf8, task_id="bad-utf8")

    # Non-regular file (FIFO) refused without blocking.
    if hasattr(os, "mkfifo"):
        fifo = root / "prompts" / "browser" / "fifo-task.md"
        os.mkfifo(fifo)
        with pytest.raises(abt.BrowserTaskError, match="non-regular"):
            abt.load_template(fifo, task_id="fifo-task")
        fifo.unlink()

    # load_github_defaults: missing config returns {}, symlinked config/dir fails closed, unsafe manifest ignored.
    bare_root = tmp_path / "bare"
    bare_root.mkdir()
    assert abt.load_github_defaults(bare_root) == {}

    cfg_sym_root = tmp_path / "cfg-sym"
    (cfg_sym_root / "config").mkdir(parents=True)
    (cfg_sym_root / "config" / "github.toml").symlink_to(root / "config" / "github.toml")
    with pytest.raises(abt.BrowserTaskError, match="symlink"):
        abt.load_github_defaults(cfg_sym_root)

    cfg_dir_sym_root = tmp_path / "cfg-dir-sym"
    cfg_dir_sym_root.mkdir()
    (cfg_dir_sym_root / "config").symlink_to(root / "config")
    with pytest.raises(abt.BrowserTaskError, match="symlink"):
        abt.load_github_defaults(cfg_dir_sym_root)

    unsafe_cfg_root = tmp_path / "unsafe-cfg"
    (unsafe_cfg_root / "config").mkdir(parents=True)
    (unsafe_cfg_root / "config" / "github.toml").write_text(
        '[github]\nowner = "acme"\nrepository = "demo"\nmanifest = "../secret.json"\n',
        encoding="utf-8",
    )
    defaults = abt.load_github_defaults(unsafe_cfg_root)
    assert defaults["owner"] == "acme"
    assert "manifest" not in defaults

    oversize_cfg_root = tmp_path / "oversize-cfg"
    (oversize_cfg_root / "config").mkdir(parents=True)
    (oversize_cfg_root / "config" / "github.toml").write_bytes(b"a" * (abt.MAX_CONFIG_BYTES + 1))
    with pytest.raises(abt.BrowserTaskError, match="maximum size"):
        abt.load_github_defaults(oversize_cfg_root)


def test_open_nofollow_dir_darwin_root_symlinks(monkeypatch: pytest.MonkeyPatch) -> None:
    import errno
    import stat as stat_mod
    from types import SimpleNamespace

    monkeypatch.setattr(sys, "platform", "darwin")
    closed: list[int] = []

    def _run_case(
        path_str: str,
        *,
        open_errno: int = errno.ELOOP,
        link_uid: int = 0,
        link_target: str = "private/var",
        priv_mode: int = stat_mod.S_IFDIR | 0o755,
        priv_uid: int = 0,
        target_mode: int = stat_mod.S_IFDIR | 0o755,
        target_uid: int = 0,
    ) -> int:
        closed.clear()
        fds: dict[int, tuple[int, int]] = {10: (stat_mod.S_IFDIR | 0o755, 0)}
        next_fd = 11

        def fake_open(p: str, flags: int, dir_fd: int | None = None) -> int:
            nonlocal next_fd
            if p == "/":
                return 10
            if dir_fd == 10 and p in ("var", "tmp", "etc"):
                raise OSError(open_errno, "symlink")
            if dir_fd == 10 and p == "private":
                fd = next_fd
                next_fd += 1
                fds[fd] = (priv_mode, priv_uid)
                return fd
            if dir_fd in fds and p in ("var", "tmp", "etc"):
                fd = next_fd
                next_fd += 1
                fds[fd] = (target_mode, target_uid)
                return fd
            if dir_fd in fds and p == "sub":
                if path_str.endswith("/var/sub"):
                    raise OSError(errno.ELOOP, "non-root symlink")
                fd = next_fd
                next_fd += 1
                fds[fd] = (stat_mod.S_IFDIR | 0o755, 0)
                return fd
            raise AssertionError(f"unexpected open({p!r}, dir_fd={dir_fd!r})")

        def fake_lstat(p: str, dir_fd: int | None = None):
            return SimpleNamespace(st_mode=stat_mod.S_IFLNK | 0o777, st_uid=link_uid)

        def fake_readlink(p: str, dir_fd: int | None = None) -> str:
            return link_target

        def fake_fstat(fd: int):
            mode, uid = fds[fd]
            return SimpleNamespace(st_mode=mode, st_uid=uid)

        def fake_close(fd: int) -> None:
            closed.append(fd)

        with monkeypatch.context() as mp:
            mp.setattr(os, "open", fake_open)
            mp.setattr(os, "lstat", fake_lstat)
            mp.setattr(os, "readlink", fake_readlink)
            mp.setattr(os, "fstat", fake_fstat)
            mp.setattr(os, "close", fake_close)
            return abt._open_nofollow_dir(Path(path_str), kind="test")

    for part in ("var", "tmp", "etc"):
        fd = _run_case(f"/{part}", open_errno=errno.ELOOP, link_target=f"private/{part}")
        assert fd >= 11
        assert 10 in closed
        fd_abs = _run_case(f"/{part}", open_errno=errno.ELOOP, link_target=f"/private/{part}")
        assert fd_abs >= 11
        assert 10 in closed

    # Also allow macOS ENOTDIR error when opening root symlink with O_DIRECTORY | O_NOFOLLOW.
    fd_enotdir = _run_case("/var", open_errno=errno.ENOTDIR, link_target="private/var")
    assert fd_enotdir >= 11

    # Non-root symlink, unexpected target, non-dir/non-root /private, non-dir/non-root target, and idx != 0 fail closed.
    with pytest.raises(abt.BrowserTaskError, match="non-root"):
        _run_case("/var", link_uid=501)
    with pytest.raises(abt.BrowserTaskError, match="unexpected symlink target"):
        _run_case("/var", link_target="other/var")
    with pytest.raises(abt.BrowserTaskError, match="untrusted /private directory"):
        _run_case("/var", priv_uid=501)
    with pytest.raises(abt.BrowserTaskError, match="untrusted /private directory"):
        _run_case("/var", priv_mode=stat_mod.S_IFREG | 0o644)
    with pytest.raises(abt.BrowserTaskError, match="untrusted /private/var directory"):
        _run_case("/var", target_uid=501)
    with pytest.raises(abt.BrowserTaskError, match="untrusted /private/var directory"):
        _run_case("/var", target_mode=stat_mod.S_IFREG | 0o644)
    with pytest.raises(abt.BrowserTaskError, match="symlink"):
        _run_case("/var/sub", link_target="private/var")

    # On non-darwin platforms, /var -> private/var is refused.
    monkeypatch.setattr(sys, "platform", "linux")
    with pytest.raises(abt.BrowserTaskError, match="symlink"):
        _run_case("/var", link_target="private/var")


def test_atomic_private_write_and_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dfd = abt._open_nofollow_dir(tmp_path, kind="tmp")
    try:
        events: list[tuple[str, int | None]] = []
        orig_replace = os.replace
        orig_fsync = os.fsync

        def trace_replace(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
            events.append(("replace", dst_dir_fd))
            return orig_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

        def trace_fsync(fd: int) -> None:
            events.append(("fsync", fd))
            return orig_fsync(fd)

        with monkeypatch.context() as mp:
            mp.setattr(os, "replace", trace_replace)
            mp.setattr(os, "fsync", trace_fsync)
            abt._write_atomic_private(dfd, "prompt.md", "hello\n", mode=0o600)
        assert ("replace", dfd) in events
        assert events[-1] == ("fsync", dfd)
        p = tmp_path / "prompt.md"
        assert p.read_text(encoding="utf-8") == "hello\n"
        assert (p.stat().st_mode & 0o777) == 0o600
        with pytest.raises(abt.BrowserTaskError, match="surrogate"):
            abt._write_atomic_private(dfd, "bad.md", "a\ud800b")
        with pytest.raises(abt.BrowserTaskError, match="maximum size"):
            abt._write_atomic_private(dfd, "big.md", "x" * (abt.MAX_PROMPT_BYTES + 1))

        # Verify temp file is cleaned up on write error.
        def fail_write(fd: int, data: bytes) -> int:
            raise OSError("disk full")

        with monkeypatch.context() as mp:
            mp.setattr(os, "write", fail_write)
            with pytest.raises(OSError, match="disk full"):
                abt._write_atomic_private(dfd, "fail.md", "data")
        assert not (tmp_path / "fail.md").exists()
        assert [x.name for x in tmp_path.iterdir()] == ["prompt.md"]
    finally:
        abt._safe_close(dfd)

    # Temp directory is cleaned up when peer-link runner raises OSError.
    root = _fixture_root(tmp_path / "repo-wrap")
    rendered = abt.render_task(root, "github-app-create")
    comm = tmp_path / "comm"
    comm.mkdir()
    staged_paths: list[Path] = []

    def boom_runner(argv: list[str], *, input_text: str | None = None):
        staged_paths.append(Path(argv[argv.index("--file") + 1]))
        raise OSError("exec failed")

    res = abt.relay_task(
        rendered,
        dry_run=False,
        via="peer-link",
        peer_link="/fake/peer-link",
        peer_link_comm=str(comm),
        runner=boom_runner,
    )
    assert res.status == "unsent"
    assert res.prompt == rendered.text
    assert staged_paths and not staged_paths[0].parent.exists()


def test_home_resolution_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    called = False

    def fake_home() -> Path:
        nonlocal called
        called = True
        return Path("/synthetic/fallback-home")

    monkeypatch.setattr(Path, "home", staticmethod(fake_home))

    # Absent HOME falls back to validated Path.home().
    assert abt._resolve_home({}) == Path("/synthetic/fallback-home")
    assert called is True

    # Present-but-invalid HOME fails closed and never falls back.
    invalid_values: list[object] = [
        "",
        None,
        "   ",
        " /synthetic/home",
        "/synthetic/home ",
        "relative/home",
        "~",
        "~/sub",
        "/synthetic/\x00home",
        "/synthetic/\nhome",
        "/synthetic/\x1bhome",
        "/synthetic/\u202ehome",
        "/synthetic/\ud800home",
        "/synthetic/\u2028home",
        "/synthetic/\u2029home",
        "/synthetic/../home",
    ]
    for bad in invalid_values:
        called = False
        with pytest.raises(abt.BrowserTaskError, match="HOME"):
            abt._resolve_home({"HOME": bad})
        assert called is False, f"unexpected fallback for HOME={bad!r}"
        with pytest.raises(abt.BrowserTaskError, match="HOME"):
            abt._sanitized_child_env(env={"HOME": bad})

    # Valid absolute HOME succeeds without fallback.
    called = False
    assert abt._resolve_home({"HOME": "/synthetic/valid-home"}) == Path("/synthetic/valid-home")
    assert called is False


def test_json_and_input_validation_guards(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Bounded JSON parser guards (including pre-parse node/depth/digit caps and duplicate keys).
    assert abt._parse_json_bounded('{"ok": true, "n": 42}') == {"ok": True, "n": 42}
    with pytest.raises(abt.BrowserTaskError, match="maximum size"):
        abt._parse_json_bounded('"' + ("a" * 300) + '"', max_bytes=100)
    with pytest.raises(abt.BrowserTaskError, match="nesting depth"):
        abt._parse_json_bounded("[" * 40 + "]" * 40, max_depth=32)
    with pytest.raises(abt.BrowserTaskError, match="node count"):
        abt._parse_json_bounded("[" + ",".join("1" for _ in range(50)) + "]", max_nodes=20)
    with pytest.raises(abt.BrowserTaskError, match="duplicate object key"):
        abt._parse_json_bounded('{"a": 1, "a": 2}')
    with pytest.raises(abt.BrowserTaskError, match="duplicate object key"):
        abt._parse_json_bounded('{"a": 1, "\\u0061": 2}')
    with monkeypatch.context() as mp:
        mp.setattr(json, "loads", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("json.loads must not run")))
        with pytest.raises(abt.BrowserTaskError, match="node count"):
            abt._parse_json_bounded("[" + ("[],") * 100_005 + "[]]", max_bytes=1_000_000)
        with pytest.raises(abt.BrowserTaskError, match="nesting depth"):
            abt._parse_json_bounded("[" * 40 + "]" * 40, max_depth=32)
        with pytest.raises(abt.BrowserTaskError, match="4300 digits"):
            abt._parse_json_bounded('{"x": ' + ("9" * 4301) + "}")
    for bad_const in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(abt.BrowserTaskError, match="constant"):
            abt._parse_json_bounded(f'{{"x": {bad_const}}}')
    with pytest.raises(abt.BrowserTaskError, match="surrogate"):
        abt._parse_json_bounded('{"x": "a\ud800b"}')
    with pytest.raises(abt.BrowserTaskError, match="surrogate"):
        abt._parse_json_bounded('{"x": "\\ud800"}')
    with pytest.raises(abt.BrowserTaskError, match="4300 digits"):
        abt._parse_json_bounded('{"x": ' + ("9" * 4301) + "}")
    with pytest.raises(abt.BrowserTaskError, match="unsupported value type"):
        class _SubInt(int):
            pass
        abt._validate_json_value({"x": _SubInt(1)})
    with pytest.raises(abt.BrowserTaskError, match="non-finite"):
        abt._validate_json_value({"x": float("inf")})
    with pytest.raises(abt.BrowserTaskError, match="4300 digits"):
        abt._validate_json_value({"x": 10**4300})

    # Pre-parse TOML bounds block excess depth, nodes, and numeric tokens before tomllib.loads().
    deep_toml_root = tmp_path / "deep-toml"
    (deep_toml_root / "config").mkdir(parents=True)
    (deep_toml_root / "config" / "github.toml").write_text(
        "[github]\nowner = \"acme\"\nnested = " + ("[" * 40) + ("]" * 40) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="depth"):
        abt._prescan_toml_bounds((deep_toml_root / "config" / "github.toml").read_text(encoding="utf-8"))
    with pytest.raises(ValueError, match="node limit"):
        abt._prescan_toml_bounds("[github]\na = [" + ",".join("1" for _ in range(2500)) + "]\n")
    with pytest.raises(ValueError, match="numeric token"):
        abt._prescan_toml_bounds("x = " + ("9" * 5000) + "\n")
    assert abt.load_github_defaults(deep_toml_root) == {}

    # Shared secret patterns loaded cleanly without SourceFileLoader TOCTOU.
    assert len(abt._SHARED_SECRET_PATTERNS) > 0

    # Signed envelope extractor validates JSON bounds.
    deep_env = "```ade-signed-message-v1\n" + ("[" * 40 + "]" * 40) + "\n```\n"
    with pytest.raises(abt.BrowserTaskError, match="nesting depth"):
        abt._extract_unique_signed_envelope(deep_env)

    # Exact type / traversal / length checks on identifiers.
    for bad_id in (None, 123, True, ".", "..", "a..b", "a" * 101, "acme\n"):
        with pytest.raises(abt.BrowserTaskError):
            abt.validate_owner_repo(bad_id, kind="owner")
    for bad_tid in (None, 123, True, "Bad-ID", "task\n"):
        with pytest.raises(abt.BrowserTaskError):
            abt.validate_task_id(bad_tid)

    # Frontmatter CRLF, BOM, duplicate key, and ambiguous widens_access checks.
    with pytest.raises(abt.BrowserTaskError, match="BOM"):
        abt._parse_frontmatter("\ufeff---\nwidens_access: false\n---\nbody\n")
    meta_crlf, _ = abt._parse_frontmatter("---\r\nwidens_access: true\r\n---\r\nbody\r\n")
    assert meta_crlf.widens_access is True
    with pytest.raises(abt.BrowserTaskError, match="duplicate frontmatter key"):
        abt._parse_frontmatter("---\nwidens_access: true\nwidens_access: false\n---\nbody\n")
    with pytest.raises(abt.BrowserTaskError, match="invalid widens_access"):
        abt._parse_frontmatter("---\nwidens_access: maybe\n---\nbody\n")

    # GitHub URL validation rejects userinfo, port, query, fragment, traversal (including encoded), backslash.
    user_info_url = "https://" + "github.com" + "@example.com/org/repo"
    for bad_url in (
        user_info_url,
        "https://github.com:443/org/repo",
        "https://github.com/org/../repo",
        "https://github.com/org/%2e%2e/repo",
        "https://github.com/org/%252e%252e/repo",
        "https://github.com/org/r?a=1",
        "https://github.com/org/r?",
        "https://github.com/org/r#frag",
        "https://github.com/org%2f..%2frepo",
        "https://github.com/org\\repo",
        "https://github.com/org/repo\x1b[31m",
    ):
        with pytest.raises(abt.BrowserTaskError, match="https://github.com/"):
            abt._validate_github_url(bad_url, task_id="issue-access")
    with pytest.raises(abt.BrowserTaskError) as exc_info:
        abt._validate_github_url("https://" + "u" + ":" + "p" + "@example.com/x?k=secretval", task_id="issue-access")
    assert "secretval" not in str(exc_info.value)

    # relay_task rejects invalid types, bool sign_exp_seconds, huge ints, and traversal paths.
    root = _fixture_root(tmp_path)
    rendered = abt.render_task(root, "github-app-create")
    comm = tmp_path / "comm"
    comm.mkdir()
    with pytest.raises(abt.BrowserTaskError, match="bool"):
        abt.relay_task(rendered, dry_run="yes")
    with pytest.raises(abt.BrowserTaskError, match="peer_link_comm"):
        abt.relay_task(rendered, dry_run=True, peer_link_comm=123)
    with pytest.raises(abt.BrowserTaskError, match=r"\.\."):
        abt.relay_task(rendered, dry_run=True, via="peer-link", peer_link="/fake/pl", peer_link_comm=str(comm / ".."))
    for bad_exp in (True, False, 0, -5, 86401, 10**4400, "60"):
        with pytest.raises(abt.BrowserTaskError, match="sign-exp-seconds"):
            abt.relay_task(
                rendered,
                dry_run=True,
                via="peer-link",
                peer_link="/fake/pl",
                peer_link_comm=str(comm),
                signed=True,
                sign_key_id="k1",
                sign_exp_seconds=bad_exp,
            )


def test_subprocess_safety_and_error_sanitization(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen_kwargs: list[dict[str, object]] = []

    def fake_run(cmd, **kwargs):
        seen_kwargs.append({"cmd": cmd, **kwargs})
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    abt._default_runner(["/bin/echo", "hi"])
    assert seen_kwargs[-1]["stdin"] is subprocess.DEVNULL
    assert seen_kwargs[-1]["close_fds"] is True
    assert seen_kwargs[-1]["check"] is False
    assert seen_kwargs[-1]["timeout"] == abt.DEFAULT_SUBPROCESS_TIMEOUT_SECONDS
    assert seen_kwargs[-1]["encoding"] == "utf-8"
    assert seen_kwargs[-1]["errors"] == "replace"

    abt._default_runner(["/bin/cat"], input_text="hello")
    assert "stdin" not in seen_kwargs[-1]
    assert seen_kwargs[-1]["input"] == "hello"
    assert seen_kwargs[-1]["close_fds"] is True

    with pytest.raises(abt.BrowserTaskError, match="argv"):
        abt._default_runner([])
    with pytest.raises(abt.BrowserTaskError, match="argv"):
        abt._default_runner(["/bin/echo", "a\x00b"])

    # coding-bot timeout -> unknown (no paste prompt); OSError -> unsent; stderr scrubbed & capped.
    root = _fixture_root(tmp_path)
    rendered = abt.render_task(root, "github-app-create")
    timed = abt.relay_task(
        rendered,
        dry_run=False,
        coding_bot="/fake/coding-bot",
        runner=lambda argv, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(argv, 120)),
    )
    assert timed.status == "unknown"
    assert timed.prompt is None

    launch_err = abt.relay_task(
        rendered,
        dry_run=False,
        coding_bot="/fake/coding-bot",
        runner=lambda argv, **kw: (_ for _ in ()).throw(OSError("not found")),
    )
    assert launch_err.status == "unsent"
    assert launch_err.prompt == rendered.text

    # Non-int returncode (bool / float) must never be treated as exit 0/1/2.
    comm = tmp_path / "comm-rc"
    comm.mkdir()
    for bad_rc in (False, 0.0, True, 1.0, 2.0):
        res_pl = abt.relay_task(
            rendered,
            dry_run=False,
            via="peer-link",
            peer_link="/fake/peer-link",
            peer_link_comm=str(comm),
            runner=lambda argv, _rc=bad_rc, **kw: subprocess.CompletedProcess(
                argv, _rc, stdout="", stderr="refusing to run"
            ),
        )
        assert res_pl.status == "unknown"
    for bad_rc in (False, 0.0):
        res_cb = abt.relay_task(
            rendered,
            dry_run=False,
            coding_bot="/fake/coding-bot",
            runner=lambda argv, _rc=bad_rc, **kw: subprocess.CompletedProcess(argv, _rc, stdout="ok", stderr=""),
        )
        assert res_cb.status == "unsent"

    basic_url = "https://" + "u" + ":" + "p" + "@example.com/path?tok=topsecret"
    dirty_err = f"\x1b]0;title\nline2\x07\x1bP1$r0m\x1b\\\x1b[31mfail\x1b[0m {basic_url} " + ("z" * 400)
    failed = abt.relay_task(
        rendered,
        dry_run=False,
        coding_bot="/fake/coding-bot",
        runner=lambda argv, **kw: subprocess.CompletedProcess(argv, 1, stdout="", stderr=dirty_err),
    )
    assert failed.status == "unsent"
    assert "\x1b" not in failed.detail
    assert "title" not in failed.detail
    assert "topsecret" not in failed.detail
    assert "<redacted>@example.com/path?<redacted>" in failed.detail
    assert len(failed.detail) < 400


def test_sanitizer_and_secret_scrubbing_linear_time(monkeypatch: pytest.MonkeyPatch) -> None:
    import time

    # Dynamic RFC 2606 URLs only (avoid literal credential-shaped URLs in source).
    basic_url = "https://" + "u" + ":" + "p" + "@example.com/api/v1?access_token=abc123#id_token=fragval"
    cleaned = abt._sanitize_diagnostic(
        "\x1b]0;multi\nline\x07\x9d8;x\x9c\x1bP1$r\x1b\\\x90dcs\x9c\x1b[31;1mboom\x1b[0m "
        + basic_url
        + " token=mysecretval -----BEGIN PRIVATE KEY-----\nSENSITIVE"
    )
    assert "\x1b" not in cleaned
    assert "\x9d" not in cleaned
    assert "\x90" not in cleaned
    assert "multi" not in cleaned
    assert "abc123" not in cleaned
    assert "fragval" not in cleaned
    assert "mysecretval" not in cleaned
    assert "SENSITIVE" not in cleaned
    assert "https://<redacted>@example.com/api/v1?<redacted>#id_token=<redacted>" in cleaned

    # Bypass probes: comma/semicolon, @+/ passwords, dotted/leading-zero ports, slash-only pw, nested URLs, bare fragment.
    scheme = "https://"
    probes: list[tuple[str, tuple[str, ...]]] = [
        (scheme + "u1" + ":" + "SEC1@a.test," + scheme + "u2" + ":" + "SEC2@b.test", ("SEC1", "SEC2")),
        (scheme + "u1" + ":" + "SEC1@a.test;" + scheme + "u2" + ":" + "SEC2@b.test", ("SEC1", "SEC2")),
        (scheme + "clean.test," + scheme + "u2" + ":" + "SEC2@b.test", ("SEC2",)),
        (scheme + "u" + ":" + "s/w@example.test/p", ("s/w",)),
        (scheme + "u" + ":" + "s.com/w@example.test/p", ("s.com",)),
        (scheme + "alice.smith" + ":" + "1234/@example.test/p", ("alice.smith", "1234")),
        (scheme + "alice" + ":" + "080/@example.test/p", ("alice", "080")),
        (scheme + "alice/SEC1@example.test/p", ("SEC1",)),
        (scheme + "proxy.example/" + scheme + "u" + ":" + "SEC1/w@example.net/p", ("SEC1",)),
        (scheme + "outer" + ":" + "SEC1@a.test/go_" + scheme + "inner" + ":" + "SEC2@b.test/p", ("SEC1", "SEC2")),
        (scheme + "example.test/p?access_token=SEC1", ("SEC1",)),
        (scheme + "example.test/p?token=SEC1", ("SEC1",)),
        (scheme + "example.test/p?access%5Ftoken=SEC1", ("SEC1",)),
        (scheme + "example.test/p?access%255Ftoken=SEC1", ("SEC1",)),
        (scheme + "example.test/p#id_token=SEC1", ("SEC1",)),
        (scheme + "example.test/p#access%5Ftoken=SEC1", ("SEC1",)),
        (scheme + "example.test/p#access%255Ftoken=SEC1", ("SEC1",)),
    ]
    for probe, secrets in probes:
        scrubbed = abt._sanitize_diagnostic(probe)
        for sec in secrets:
            assert sec not in scrubbed, f"leaked {sec!r} in {scrubbed!r} from {probe!r}"

    # Preservation probes: clean URLs, fragments, non-alpha pseudo-schemes, IPv6/intranet/@handle paths.
    for keep in (
        "see https://example.test/org/repo",
        "https://example.test/doc#section-2",
        "https://[::1]:8080/@alice/repo",
        "https://intranet:8080/@alice/repo",
        "@alice/repo",
        "123://a:b@example.test",
    ):
        assert abt._sanitize_diagnostic(keep) == keep
    for no_cred in (
        "https://[::1]:8080/@alice/repo",
        "https://intranet:8080/@alice/repo",
        "@alice/repo",
        "123://a:b@example.test",
    ):
        assert abt._has_url_userinfo(no_cred) is False

    # Floor patterns redact single-token Authorization header even without shared patterns.
    with monkeypatch.context() as mp:
        mp.setattr(abt, "_SHARED_SECRET_PATTERNS", ())
        assert "single_secret" not in abt._sanitize_diagnostic("Authorization: single_secret")
        assert "single_secret" not in abt._sanitize_diagnostic("Proxy-Authorization: single_secret")
        with pytest.raises(abt.BrowserTaskError, match="secret material"):
            abt.refuse_secret_body("Authorization: single_secret")

    # ANSI probes including ESC / -> '/def'.
    assert abt._strip_ansi_and_controls("\x1b7") == ""
    assert abt._strip_ansi_and_controls("\x1b !b") == ""
    assert abt._strip_ansi_and_controls("\x1b[123") == ""
    assert abt._strip_ansi_and_controls("\x9b123") == ""
    assert abt._strip_ansi_and_controls("\x1b[31 \x1b]0;title\x07ok") == "ok"
    assert abt._strip_ansi_and_controls("\x1b/def") == "/def"

    # refuse_secret_argv and refuse_secret_body catch RFC 2606 Basic-Auth URLs including long userinfo and slash pw.
    long_auth_url = "https://" + ("u" * 300) + ":" + ("p" * 300) + "@a.test/path"
    with pytest.raises(abt.BrowserTaskError, match="URL userinfo"):
        abt.refuse_secret_argv(["list", long_auth_url])
    with pytest.raises(abt.BrowserTaskError, match="secret material"):
        abt.refuse_secret_body(long_auth_url)
    with pytest.raises(abt.BrowserTaskError, match="secret material"):
        abt.refuse_secret_body(scheme + "alice/SEC1@example.test/p")

    # Long padded key name still detected and redacted.
    padded_key = ("a" * 160) + "_token=supersecret"
    with pytest.raises(abt.BrowserTaskError, match="secret material"):
        abt.refuse_secret_body(padded_key)
    assert "supersecret" not in abt._sanitize_diagnostic(padded_key)

    # Input cap enforced at MAX_SANITIZE_INPUT_CHARS.
    tail_secret = ("x" * abt.MAX_SANITIZE_INPUT_CHARS) + " " + basic_url
    assert "example.com" not in abt._sanitize_diagnostic(tail_secret, max_len=1000)

    # Strict O(N) runtime benchmark (< 0.1s each) on adversarial inputs.
    for payload in (
        "a" * 50_000,
        "a" * 66_000,
        "\x1b " * 25_000,
        "\x1b" + (" " * 49_999),
        "foo_" * 12_500,
        "https://" + ("/" * 30_000) + "@" + ("a" * 10_000),
        "https://a/" + ("@" * 20_000),
        "https://a.test/" + (":http://" * 5_000),
    ):
        t0 = time.perf_counter()
        abt._sanitize_diagnostic(payload)
        assert time.perf_counter() - t0 < 0.1
        t0 = time.perf_counter()
        abt._has_url_userinfo(payload)
        assert time.perf_counter() - t0 < 0.1

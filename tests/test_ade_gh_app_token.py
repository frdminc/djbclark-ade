"""Offline unit and end-to-end loopback tests for the read-only frdminc GitHub App toolchain."""
from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import pytest

REPO = Path(__file__).resolve().parent.parent
BIN = REPO / "bin"
MANIFEST = REPO / ".github" / "fleet-ro-app-manifest.json"
TOKEN_CLI = BIN / "ade-gh-ro-token"
SETUP_CLI = BIN / "ade-gh-ro-app-setup"

if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

import ade_gh_app_token as app_tok  # noqa: E402


def _load_setup_module():
    spec = importlib.util.spec_from_loader(
        "ade_gh_ro_app_setup_mod",
        importlib.machinery.SourceFileLoader("ade_gh_ro_app_setup_mod", str(SETUP_CLI)),
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def rsa_keypair(tmp_path_factory: pytest.TempPathFactory) -> tuple[bytes, Path]:
    d = tmp_path_factory.mktemp("rsa")
    priv = d / "priv.pem"
    pub = d / "pub.pem"
    openssl = app_tok.resolve_openssl_bin()
    subprocess.run(
        [openssl, "genrsa", "-out", str(priv), "2048"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [openssl, "rsa", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    pem_bytes = priv.read_bytes()
    priv.unlink()
    return pem_bytes, pub


def _verify_jwt_rs256(jwt_str: str, pubkey_path: Path, tmp_path: Path) -> dict:
    parts = jwt_str.split(".")
    assert len(parts) == 3
    sig_b64 = parts[2] + "=" * (-len(parts[2]) % 4)
    sig_bytes = base64.urlsafe_b64decode(sig_b64.encode("ascii"))
    sig_file = tmp_path / "sig.bin"
    sig_file.write_bytes(sig_bytes)
    p = subprocess.run(
        [app_tok.resolve_openssl_bin(), "dgst", "-sha256", "-verify", str(pubkey_path), "-signature", str(sig_file)],
        input=f"{parts[0]}.{parts[1]}".encode("ascii"),
        capture_output=True,
        check=False,
    )
    assert p.returncode == 0, p.stderr.decode("utf-8", "replace")
    payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(payload_b64.encode("ascii")).decode("utf-8"))


def _make_fake_secretspec(tmp_path: Path, *, declared: list[str], store_path: Path, log_path: Path) -> Path:
    script = tmp_path / "fake-sudo-secretspec"
    decl_lines = ["[profiles.default]"] + [f'{n} = {{ description = "test", required = false }}' for n in declared]
    decl_toml = "\n".join(decl_lines) + "\n"
    script.write_text(
        f"""#!{sys.executable}
import json, pathlib, sys
store_p = pathlib.Path({str(store_path)!r})
log_p = pathlib.Path({str(log_path)!r})
argv = sys.argv[1:]
with log_p.open("a", encoding="utf-8") as lf:
    lf.write(json.dumps(argv) + "\\n")
store = json.loads(store_p.read_text("utf-8")) if store_p.exists() else {{}}
if not argv:
    sys.exit(2)
cmd = argv[0]
if cmd == "export-declarations":
    sys.stdout.write({decl_toml!r})
    sys.exit(0)
if cmd == "set":
    name = argv[1]
    val = sys.stdin.buffer.read().decode("utf-8").strip()
    if not val:
        sys.exit(1)
    store[name] = val
    store_p.write_text(json.dumps(store), encoding="utf-8")
    sys.exit(0)
if cmd == "get":
    name = argv[1]
    if name not in store:
        sys.stdout.buffer.write(b"M")
        sys.exit(0)
    sys.stdout.buffer.write(b"V" + store[name].encode("utf-8"))
    sys.exit(0)
sys.exit(2)
""",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return script


class _FakeGitHubAPI:
    def __init__(
        self,
        pem_bytes: bytes,
        *,
        core_limit: int = 5000,
        gql_limit: int = 5000,
        bad_perm: bool = False,
        non_str_perm: bool = False,
        app_write_perm: bool = False,
        redirect_rate_limit: bool = False,
        transient_install_500s: int = 0,
    ):
        self.pem_text = pem_bytes.decode("utf-8")
        self.core_limit = core_limit
        self.gql_limit = gql_limit
        self.bad_perm = bad_perm
        self.non_str_perm = non_str_perm
        self.app_write_perm = app_write_perm
        self.redirect_rate_limit = redirect_rate_limit
        self.transient_install_500s = transient_install_500s
        self.mint_count = 0
        self.installed = True
        self.redirect_target_hit = False
        self.token_value = "test-ro-installation-token-fixture-01"
        self.last_access_token_body: dict | None = None
        api = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _reply(self, status: int, obj: object) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length else b""
                if self.path == "/app-manifests/testcode12345/conversions":
                    app_perms = dict(app_tok.READ_ONLY_PERMISSIONS)
                    if api.app_write_perm:
                        app_perms["contents"] = "write"
                    self._reply(
                        201,
                        {
                            "id": 424242,
                            "slug": "frdminc-fleet-ro",
                            "pem": api.pem_text,
                            "permissions": app_perms,
                            "events": [],
                        },
                    )
                    return
                if self.path == "/app/installations/987654/access_tokens":
                    auth = self.headers.get("Authorization") or ""
                    if not auth.startswith("Bearer ") or len(auth.split(".")) != 3:
                        self._reply(401, {"message": "bad jwt"})
                        return
                    api.mint_count += 1
                    api.last_access_token_body = json.loads(raw.decode("utf-8")) if raw else {}
                    perms: dict[str, object] = dict(app_tok.READ_ONLY_PERMISSIONS)
                    if api.bad_perm:
                        perms["contents"] = "write"
                    if api.non_str_perm:
                        perms["checks"] = 123
                    self._reply(
                        201,
                        {
                            "token": api.token_value,
                            "expires_at": "2099-01-01T00:00:00Z",
                            "permissions": perms,
                        },
                    )
                    return
                self._reply(404, {"message": "not found"})

            def do_GET(self):
                auth = self.headers.get("Authorization") or ""
                if self.path == "/redirect-sink":
                    api.redirect_target_hit = True
                    self._reply(200, {"leaked": True})
                    return
                if self.path == "/app":
                    if not auth.startswith("Bearer ") or len(auth.split(".")) != 3:
                        self._reply(401, {"message": "bad jwt"})
                        return
                    app_perms = dict(app_tok.READ_ONLY_PERMISSIONS)
                    if api.app_write_perm:
                        app_perms["issues"] = "write"
                    self._reply(200, {"id": 424242, "slug": "frdminc-fleet-ro", "permissions": app_perms, "events": []})
                    return
                if self.path.startswith("/app/installations"):
                    if not auth.startswith("Bearer ") or len(auth.split(".")) != 3:
                        self._reply(401, {"message": "bad jwt"})
                        return
                    if api.transient_install_500s > 0:
                        api.transient_install_500s -= 1
                        self._reply(502, {"message": "transient upstream error"})
                        return
                    items = [{"id": 987654, "account": {"login": "frdminc"}}] if api.installed else []
                    self._reply(200, items)
                    return
                if self.path == "/rate_limit":
                    if api.redirect_rate_limit:
                        self.send_response(302)
                        self.send_header("Location", f"{api.base_url}/redirect-sink")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    if auth != f"Bearer {api.token_value}":
                        self._reply(401, {"message": "bad token"})
                        return
                    self._reply(
                        200,
                        {
                            "resources": {
                                "core": {"limit": api.core_limit, "remaining": api.core_limit - 1, "used": 1, "reset": 1999999999},
                                "graphql": {"limit": api.gql_limit, "remaining": api.gql_limit, "used": 0, "reset": 1999999999},
                            }
                        },
                    )
                    return
                self._reply(404, {"message": "not found"})

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)


def test_checked_in_manifest_is_org_private_and_strictly_read_only() -> None:
    setup_mod = _load_setup_module()
    doc = setup_mod.load_and_validate_manifest(MANIFEST)
    assert doc["name"] == "frdminc-fleet-ro"
    assert doc["public"] is False
    assert doc["default_events"] == []
    assert doc["hook_attributes"]["active"] is False
    assert all(v == "read" for v in doc["default_permissions"].values())


def test_manifest_validation_rejects_write_permission_and_bad_hook(tmp_path: Path) -> None:
    setup_mod = _load_setup_module()
    bad = tmp_path / "bad.json"
    bad.write_text(
        json.dumps(
            {
                "name": "bad",
                "default_events": [],
                "hook_attributes": {"active": False},
                "default_permissions": {"contents": "write"},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(setup_mod.SetupError) as exc:
        setup_mod.load_and_validate_manifest(bad)
    assert exc.value.exit_code == 3

    bad_hook = tmp_path / "bad-hook.json"
    bad_hook.write_text(
        json.dumps(
            {
                "name": "bad",
                "default_events": [],
                "hook_attributes": "invalid",
                "default_permissions": {"contents": "read"},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(setup_mod.SetupError) as exc2:
        setup_mod.load_and_validate_manifest(bad_hook)
    assert exc2.value.exit_code == 3


def test_url_validators_reject_userinfo_fragment_path_and_bad_port() -> None:
    setup_mod = _load_setup_module()
    for bad in (
        "https://evil.example.com",
        "https://user:pass@api.github.com",
        "https://api.github.com:8443",
        "https://api.github.com/v3",
        "http://127.0.0.1:8080#frag",
        "http://127.0.0.1:8080/sub",
    ):
        with pytest.raises(app_tok.GhAppTokenError):
            app_tok.validate_api_base(bad)
    for bad_gh in (
        "https://evil.example.com",
        "https://user@github.com",
        "https://github.com:8443",
        "https://github.com/org",
        "http://127.0.0.1:8080#frag",
    ):
        with pytest.raises(setup_mod.SetupError):
            setup_mod.validate_github_base(bad_gh)


def test_parse_declared_secret_names_default_profile_only_and_fail_closed() -> None:
    setup_mod = _load_setup_module()
    toml_doc = """
[profiles.default]
FRDMINC_FLEET_RO_GH_APP_ID = { required = false }

[profiles.other]
FRDMINC_FLEET_RO_GH_APP_PRIVATE_KEY = { required = false }
"""
    names = setup_mod.parse_declared_secret_names(toml_doc)
    assert names == {"FRDMINC_FLEET_RO_GH_APP_ID"}

    with pytest.raises(setup_mod.SetupError) as exc:
        setup_mod.parse_declared_secret_names("[profiles.default\nBROKEN = = =")
    assert exc.value.exit_code == 3


def test_sign_app_jwt_zero_disk_and_trimmed_pem(rsa_keypair: tuple[bytes, Path], tmp_path: Path) -> None:
    pem_bytes, pub = rsa_keypair
    trimmed = pem_bytes.strip()
    jwt_str = app_tok.sign_app_jwt("424242", trimmed, now=1700000000)
    claims = _verify_jwt_rs256(jwt_str, pub, tmp_path)
    assert claims == {"iat": 1699999940, "exp": 1700000540, "iss": "424242"}

    with pytest.raises(app_tok.GhAppTokenError):
        app_tok.sign_app_jwt("not-numeric", pem_bytes)
    with pytest.raises(app_tok.GhAppTokenError):
        app_tok.sign_app_jwt("424242", b"not a pem")
    with pytest.raises(app_tok.GhAppTokenError):
        app_tok.sign_app_jwt("424242", b"PRIVATE KEY" + b"x" * 20000)


def test_ss_get_secret_bytes_machine_framing(tmp_path: Path) -> None:
    store = tmp_path / "store.json"
    log = tmp_path / "log.jsonl"
    store.write_text(json.dumps({"FRDMINC_FLEET_RO_GH_APP_ID": "424242"}), encoding="utf-8")
    ss = _make_fake_secretspec(tmp_path, declared=list(app_tok.ALL_SECRET_NAMES), store_path=store, log_path=log)

    val = app_tok.ss_get_secret_bytes(app_tok.SECRET_APP_ID, reason="test", secretspec_bin=str(ss))
    assert val == b"424242"

    with pytest.raises(app_tok.GhAppTokenError, match="declared but unset"):
        app_tok.ss_get_secret_bytes(app_tok.SECRET_INSTALLATION_ID, reason="test", secretspec_bin=str(ss))


def test_http_refuses_3xx_redirects_without_forwarding_bearer(rsa_keypair: tuple[bytes, Path]) -> None:
    pem_bytes, _ = rsa_keypair
    api = _FakeGitHubAPI(pem_bytes, redirect_rate_limit=True)
    try:
        with pytest.raises(app_tok.GhAppTokenError, match="HTTP 302"):
            app_tok.probe_rate_limit(api.token_value, api_base=api.base_url)
        assert api.redirect_target_hit is False
    finally:
        api.close()


def test_get_or_mint_token_caches_enforces_read_only_and_hardens_cache(
    rsa_keypair: tuple[bytes, Path], tmp_path: Path
) -> None:
    pem_bytes, _ = rsa_keypair
    api = _FakeGitHubAPI(pem_bytes)
    try:
        secrets_map = {
            app_tok.SECRET_APP_ID: b"424242",
            app_tok.SECRET_INSTALLATION_ID: b"987654",
            app_tok.SECRET_PRIVATE_KEY: pem_bytes,
        }
        existing_parent = tmp_path / "existing-dir"
        existing_parent.mkdir(mode=0o755)
        existing_parent.chmod(0o755)
        cache_path = existing_parent / "token.json"

        t1 = app_tok.get_or_mint_token(
            cache_path=cache_path,
            api_base=api.base_url,
            secret_reader=lambda n, _r: secrets_map[n],
        )
        assert api.mint_count == 1
        assert t1.token == api.token_value
        assert stat.S_IMODE(cache_path.stat().st_mode) == 0o600
        # Existing parent dir mode must NOT be mutated (L1)
        assert stat.S_IMODE(existing_parent.stat().st_mode) == 0o755
        # Non-colliding lock path (M4)
        assert Path(f"{cache_path}.lock").exists()
        assert api.last_access_token_body == {"permissions": dict(app_tok.READ_ONLY_PERMISSIONS)}

        # Second call hits cache with zero API calls
        t2 = app_tok.get_or_mint_token(
            cache_path=cache_path,
            api_base=api.base_url,
            secret_reader=lambda n, _r: secrets_map[n],
        )
        assert api.mint_count == 1
        assert t2.token == t1.token

        # NaN/Infinity/mismatched api_base in cache are rejected and re-minted (H3)
        raw_doc = json.loads(cache_path.read_text(encoding="utf-8"))
        raw_doc["api_base"] = "https://api.github.com"
        cache_path.write_text(json.dumps(raw_doc), encoding="utf-8")
        cache_path.chmod(0o600)
        app_tok.get_or_mint_token(
            cache_path=cache_path,
            api_base=api.base_url,
            secret_reader=lambda n, _r: secrets_map[n],
        )
        assert api.mint_count == 2

        nan_payload = cache_path.read_text(encoding="utf-8").replace(str(raw_doc["expires_epoch"]), "NaN")
        cache_path.write_text(nan_payload, encoding="utf-8")
        cache_path.chmod(0o600)
        app_tok.get_or_mint_token(
            cache_path=cache_path,
            api_base=api.base_url,
            secret_reader=lambda n, _r: secrets_map[n],
        )
        assert api.mint_count == 3

        # World-readable cache file is rejected and re-minted
        cache_path.chmod(0o644)
        app_tok.get_or_mint_token(
            cache_path=cache_path,
            api_base=api.base_url,
            secret_reader=lambda n, _r: secrets_map[n],
        )
        assert api.mint_count == 4
        assert stat.S_IMODE(cache_path.stat().st_mode) == 0o600

        # Non-read permission from server fails closed
        api.bad_perm = True
        with pytest.raises(app_tok.GhAppTokenError, match="non-read"):
            app_tok.get_or_mint_token(
                cache_path=cache_path,
                api_base=api.base_url,
                secret_reader=lambda n, _r: secrets_map[n],
                force_refresh=True,
            )
        api.bad_perm = False

        # Non-string permission entry fails closed (H3)
        api.non_str_perm = True
        with pytest.raises(app_tok.GhAppTokenError, match="non-string"):
            app_tok.get_or_mint_token(
                cache_path=cache_path,
                api_base=api.base_url,
                secret_reader=lambda n, _r: secrets_map[n],
                force_refresh=True,
            )
        api.non_str_perm = False

        # Non-UTF-8 secret bytes raise GhAppTokenError without leaking raw bytes (M4)
        bad_bytes = b"\xff\xfeSECRET_BYTES"
        with pytest.raises(app_tok.GhAppTokenError, match="UTF-8") as uexc:
            app_tok.get_or_mint_token(
                cache_path=cache_path,
                api_base=api.base_url,
                secret_reader=lambda n, _r: bad_bytes if n == app_tok.SECRET_APP_ID else secrets_map[n],
                force_refresh=True,
            )
        assert "SECRET_BYTES" not in str(uexc.value)
    finally:
        api.close()


def test_refuses_symlink_cache(tmp_path: Path) -> None:
    target = tmp_path / "real.json"
    target.write_text("{}", encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(app_tok.GhAppTokenError, match="symlink"):
        app_tok.get_or_mint_token(cache_path=link, api_base="http://127.0.0.1:1")


def test_ade_gh_ro_token_cli_status_and_run(rsa_keypair: tuple[bytes, Path], tmp_path: Path) -> None:
    pem_bytes, _ = rsa_keypair
    api = _FakeGitHubAPI(pem_bytes)
    try:
        cache_path = tmp_path / "token.json"
        app_tok._write_cached_token(
            cache_path,
            app_tok.MintedToken(
                token=api.token_value,
                expires_at="2099-01-01T00:00:00Z",
                expires_epoch=4070908800.0,
                app_id="424242",
                installation_id="987654",
                permissions=dict(app_tok.READ_ONLY_PERMISSIONS),
                api_base=api.base_url,
            ),
        )
        env = dict(os.environ)
        env[app_tok.ENV_TOKEN_CACHE] = str(cache_path)
        env[app_tok.ENV_API_BASE] = api.base_url
        env["GITHUB_TOKEN"] = "should_be_cleared"

        st = subprocess.run([str(TOKEN_CLI), "status", "--json"], env=env, capture_output=True, text=True, check=False)
        assert st.returncode == 0, st.stderr
        assert api.token_value not in st.stdout
        assert api.token_value not in st.stderr
        doc = json.loads(st.stdout)
        assert doc["ok"] is True
        assert doc["rate_limit"]["core"]["limit"] == 5000
        assert doc["rate_limit"]["graphql"]["limit"] == 5000

        run_p = subprocess.run(
            [
                str(TOKEN_CLI),
                "run",
                "--",
                sys.executable,
                "-c",
                "import os, sys; assert os.environ.get('GH_TOKEN') == sys.argv[1]; assert 'GITHUB_TOKEN' not in os.environ; print('ok')",
                api.token_value,
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert run_p.returncode == 0, run_p.stderr
        assert run_p.stdout.strip() == "ok"
    finally:
        api.close()


def test_setup_preflight_missing_declaration_and_dry_run(tmp_path: Path) -> None:
    store = tmp_path / "store.json"
    log = tmp_path / "log.jsonl"
    ss_missing = _make_fake_secretspec(tmp_path, declared=[app_tok.SECRET_APP_ID], store_path=store, log_path=log)
    p_fail = subprocess.run(
        [str(SETUP_CLI), "--dry-run", "--no-notify", "--secretspec-bin", str(ss_missing)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_fail.returncode == 3
    assert "FRDMINC_FLEET_RO_GH_APP_PRIVATE_KEY" in p_fail.stderr

    ss_ok = _make_fake_secretspec(tmp_path, declared=list(app_tok.ALL_SECRET_NAMES), store_path=store, log_path=log)
    p_ok = subprocess.run(
        [str(SETUP_CLI), "--dry-run", "--no-notify", "--secretspec-bin", str(ss_ok)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_ok.returncode == 0, p_ok.stderr
    summary = json.loads(p_ok.stdout)
    assert summary["dry_run"] is True
    assert summary["org"] == "frdminc"
    assert summary["secrets_declared"] == list(app_tok.ALL_SECRET_NAMES)
    assert not store.exists()


def test_setup_manifest_flow_end_to_end_preconnect_single_use_and_zero_leak(
    rsa_keypair: tuple[bytes, Path], tmp_path: Path
) -> None:
    pem_bytes, _ = rsa_keypair
    api = _FakeGitHubAPI(pem_bytes, transient_install_500s=1)
    store = tmp_path / "store.json"
    ss_log = tmp_path / "ss.jsonl"
    paseo_log = tmp_path / "paseo.jsonl"
    cache_path = tmp_path / "token.json"
    ss = _make_fake_secretspec(tmp_path, declared=list(app_tok.ALL_SECRET_NAMES), store_path=store, log_path=ss_log)
    fake_paseo = tmp_path / "fake-paseo"
    # Exit 5 simulates Paseo queueing on a busy lead (M5)
    fake_paseo.write_text(
        f"""#!{sys.executable}
import json, pathlib, sys
pathlib.Path({str(paseo_log)!r}).write_text(json.dumps(sys.argv[1:]), encoding="utf-8")
print(json.dumps({{"ok": True, "status": "queued"}}))
sys.exit(5)
""",
        encoding="utf-8",
    )
    fake_paseo.chmod(0o755)
    proc = None
    idle_sock = None
    try:
        env = dict(os.environ)
        env[app_tok.ENV_TOKEN_CACHE] = str(cache_path)
        proc = subprocess.Popen(
            [
                str(SETUP_CLI),
                "--org",
                "frdminc",
                "--no-browser",
                "--timeout",
                "30",
                "--notify-agent",
                "67aec411-07a7-4631-86b4-ee1b98063611",
                "--api-base",
                api.base_url,
                "--github-base",
                api.base_url,
                "--secretspec-bin",
                str(ss),
                "--paseo-bin",
                str(fake_paseo),
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        start_url = None
        stdout_lines: list[str] = []
        assert proc.stdout is not None
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            line = proc.stdout.readline()
            if not line:
                break
            stdout_lines.append(line)
            m = re.search(r"http://127\.0\.0\.1:(\d+)/start", line)
            if m:
                start_url = m.group(0)
                cb_port = int(m.group(1))
                break
        assert start_url is not None

        # Open an idle preconnect socket (browser speculative TCP connect) — must NOT wedge server (H2)
        idle_sock = socket.create_connection(("127.0.0.1", cb_port), timeout=5)

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(start_url, timeout=5) as resp:
            start_html = resp.read().decode("utf-8")

        # Verify state is on POST action URL and redirect_url is query-free (H2)
        action_match = re.search(r"action='[^']+/organizations/frdminc/settings/apps/new\?state=([A-Za-z0-9_-]+)'", start_html)
        assert action_match is not None, start_html
        state = action_match.group(1)
        assert f"http://127.0.0.1:{cb_port}/callback&quot;" in start_html or f"http://127.0.0.1:{cb_port}/callback\"" in start_html
        assert "/callback?state=" not in start_html

        base_cb = f"http://127.0.0.1:{cb_port}/callback"

        # Wrong CSRF state returns 403
        with pytest.raises(urllib.error.HTTPError) as bad_cb:
            opener.open(f"{base_cb}?state=wrong&code=testcode12345", timeout=5)
        assert bad_cb.value.code == 403

        # Valid callback completes the flow; immediate replay with bad code must NOT clobber code (H2)
        with opener.open(f"{base_cb}?state={state}&code=testcode12345", timeout=5) as cb_resp:
            assert cb_resp.status == 200
        try:
            with pytest.raises(urllib.error.HTTPError) as replay:
                opener.open(f"{base_cb}?state={state}&code=bad", timeout=2)
            assert replay.value.code == 409
        except (urllib.error.URLError, ConnectionError, OSError):
            pass  # server may already have shut down after capturing code

        rest_out, err = proc.communicate(timeout=15)
        full_out = "".join(stdout_lines) + rest_out
        assert proc.returncode == 0, f"stdout={full_out}\nstderr={err}"
        assert "ade-gh-ro-app-setup: OK" in full_out
        assert "notified=True" in full_out

        # Zero secret leaks in stdout, stderr, sudo-secretspec argv log, or paseo send payload
        pem_snippet = pem_bytes.decode("utf-8").splitlines()[1]
        paseo_argv = json.loads(paseo_log.read_text(encoding="utf-8"))
        assert "--" in paseo_argv
        paseo_payload = json.dumps(paseo_argv)
        ss_argv_log = ss_log.read_text(encoding="utf-8")
        for blob in (full_out, err, paseo_payload, ss_argv_log):
            assert api.token_value not in blob
            assert pem_snippet not in blob
            assert "BEGIN RSA PRIVATE KEY" not in blob
            assert "BEGIN PRIVATE KEY" not in blob

        saved = json.loads(store.read_text(encoding="utf-8"))
        assert saved[app_tok.SECRET_APP_ID] == "424242"
        assert saved[app_tok.SECRET_INSTALLATION_ID] == "987654"
        assert "PRIVATE KEY" in saved[app_tok.SECRET_PRIVATE_KEY]
    finally:
        if idle_sock is not None:
            idle_sock.close()
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        api.close()


def test_setup_import_existing_rejects_write_capable_app_before_storing_pem(
    rsa_keypair: tuple[bytes, Path], tmp_path: Path
) -> None:
    pem_bytes, _ = rsa_keypair
    pem_file = tmp_path / "existing.pem"
    pem_file.write_bytes(pem_bytes)
    store = tmp_path / "store.json"
    log = tmp_path / "log.jsonl"
    ss = _make_fake_secretspec(tmp_path, declared=list(app_tok.ALL_SECRET_NAMES), store_path=store, log_path=log)

    # Write-capable App rejected via GET /app BEFORE storing PEM (M3)
    api_write = _FakeGitHubAPI(pem_bytes, app_write_perm=True)
    try:
        p_wr = subprocess.run(
            [
                str(SETUP_CLI),
                "--import-existing",
                "--app-id",
                "424242",
                "--pem-file",
                str(pem_file),
                "--no-notify",
                "--api-base",
                api_write.base_url,
                "--secretspec-bin",
                str(ss),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_wr.returncode == 5
        assert not store.exists()
    finally:
        api_write.close()

    # Low core limit -> exit 7
    api_low = _FakeGitHubAPI(pem_bytes, core_limit=60)
    try:
        env = dict(os.environ)
        env[app_tok.ENV_TOKEN_CACHE] = str(tmp_path / "cache-low.json")
        p_low = subprocess.run(
            [
                str(SETUP_CLI),
                "--import-existing",
                "--app-id",
                "424242",
                "--pem-file",
                str(pem_file),
                "--no-notify",
                "--api-base",
                api_low.base_url,
                "--secretspec-bin",
                str(ss),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_low.returncode == 7
    finally:
        api_low.close()

    # Valid 5000/5000 -> exit 0
    api_ok = _FakeGitHubAPI(pem_bytes, core_limit=5000, gql_limit=5000)
    try:
        env = dict(os.environ)
        env[app_tok.ENV_TOKEN_CACHE] = str(tmp_path / "cache-ok.json")
        p_ok = subprocess.run(
            [
                str(SETUP_CLI),
                "--import-existing",
                "--app-id",
                "424242",
                "--pem-file",
                str(pem_file),
                "--no-notify",
                "--api-base",
                api_ok.base_url,
                "--secretspec-bin",
                str(ss),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_ok.returncode == 0, p_ok.stderr
        assert "core=4999/5000 graphql=5000/5000" in p_ok.stdout
    finally:
        api_ok.close()

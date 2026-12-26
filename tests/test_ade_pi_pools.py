"""config/pi-pool-acceptance.toml + bin/ade_pi_pools: auto-routing acceptance gate."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
BIN = REPO / "bin"
sys.path.insert(0, str(BIN))
import ade_pi_pools as pools  # noqa: E402
import pi_defaults as defaults  # noqa: E402
import route_agent as router  # noqa: E402

MODELS = ["zai/glm-5.3-flash", "cursor/composer-2.5"]


def reading(left):
    return {"remaining": left, "age_s": 0, "windows": {"weekly": left}}


@pytest.fixture(autouse=True)
def isolate(monkeypatch, tmp_path):
    previous = router.POLICY
    shipped, _ = router.load_effective_policy(root=REPO, home=tmp_path, environ={})
    router.apply_policy(shipped)
    monkeypatch.setenv("ADE_PI_DEFAULTS_BLOCKS", str(tmp_path / "blocks.json"))
    monkeypatch.setattr(router, "AIUSE_CONFIG", tmp_path / "no-config.toml")
    monkeypatch.setattr(router, "paseo_providers", lambda: {"pi", "claude", "codex", "cursor"})
    monkeypatch.setattr(router, "kind_rows", lambda *_: [])
    try:
        yield
    finally:
        router.apply_policy(previous)


def write_acceptance(tmp_path, text: str) -> Path:
    path = tmp_path / "pi-pool-acceptance.toml"
    path.write_text(text)
    return path


def test_shipped_file_accepts_only_the_live_cursor_zai_and_anthropic_shortlist():
    rows = pools.load_acceptance(REPO / "config" / "pi-pool-acceptance.toml")
    assert rows["anthropic"]["accepted"] is True and rows["cursor"]["accepted"] is True and rows["zai"]["accepted"] is True
    # antigravity was accepted 2026-11-19 and switched off 2026-11-21 (operator: native Paseo antigravity provider only)
    for name in ("antigravity", "grok", "sipb", "go", "clinepass", "venice", "rfab"):
        assert rows[name]["accepted"] is False
    # OpenAI stays unaccepted (pay-as-you-go with no verified balance meter; pins M2).
    assert not (rows.get("openai") or {}).get("accepted")
    # clinepass and go dispatch through Pi (`agent = "pi"`) with per-role grants only,
    # staying globally unaccepted (`accepted = false`) so the fail-closed gate reports them.
    assert set(pools.routing_pi_services()) == {"anthropic", "clinepass", "cursor", "go", "zai"}
    code, status, blocking = pools.check_auto(REPO / "config" / "pi-pool-acceptance.toml")
    assert not any(row["blocks_auto"] for row in status if row["pool"] in {"venice", "rfab"})
    assert code == 2 and blocking == ["clinepass", "go"]


def test_unaccepted_routing_pi_service_blocks_check_and_auto_choose(monkeypatch, tmp_path):
    path = write_acceptance(tmp_path, """
[pools.cursor]
accepted = false
note = "revoked for test"

[pools.zai]
accepted = true
""")
    monkeypatch.setenv("PI_POOL_ACCEPTANCE", str(path))
    assert pools.unaccepted_auto_services() == {"anthropic", "clinepass", "cursor", "go"}
    code, _, blocking = pools.check_auto()
    assert code == 2 and blocking == ["anthropic", "clinepass", "cursor", "go"]
    result = defaults.choose("research", MODELS, quota={"cursor": reading(90), "zai": reading(80)})   # zai has no code since 2026-11-21
    assert result["service"] == "zai"
    result = defaults.choose("research", MODELS, quota={"cursor": reading(90), "zai": reading(90)},
                             excluded={"zai"})
    assert result["service"] is None
    assert "unaccepted pool(s): anthropic, clinepass, cursor, go" in result["reason"]
    assert "pi-pool-acceptance.toml" in result["reason"]


def test_missing_acceptance_row_for_a_routing_pi_service_fails_closed(monkeypatch, tmp_path):
    path = write_acceptance(tmp_path, """
[pools.zai]
accepted = true
""")
    monkeypatch.setenv("PI_POOL_ACCEPTANCE", str(path))
    assert pools.unaccepted_auto_services() == {"anthropic", "clinepass", "cursor", "go"}
    assert pools.check_auto()[0] == 2


def test_missing_acceptance_file_blocks_every_routing_pi_service(monkeypatch, tmp_path):
    monkeypatch.setenv("PI_POOL_ACCEPTANCE", str(tmp_path / "absent.toml"))
    assert pools.unaccepted_auto_services() == {"anthropic", "clinepass", "cursor", "go", "zai"}
    assert pools.check_auto()[0] == 2
    assert defaults.choose("code", MODELS, quota={"cursor": reading(90), "zai": reading(90)})["service"] is None


def test_cli_check_and_ls_exit_codes(tmp_path):
    import os
    path = write_acceptance(tmp_path, """
[pools.cursor]
accepted = true

[pools.zai]
accepted = false
""")
    env = {**os.environ, "PI_POOL_ACCEPTANCE": str(path), "PYTHONPATH": str(BIN)}
    check = subprocess.run([sys.executable, str(BIN / "ade-pi-pools"), "check", "--json"],
                           capture_output=True, text=True, env=env, cwd=str(REPO))
    assert check.returncode == 2, check.stderr
    payload = json.loads(check.stdout)
    assert payload["ready"] is False and "zai" in payload["blocking"]
    ls = subprocess.run([sys.executable, str(BIN / "ade-pi-pools"), "ls", "--json"],
                        capture_output=True, text=True, env=env, cwd=str(REPO))
    assert ls.returncode == 0
    assert {r["pool"] for r in json.loads(ls.stdout)["pools"]} >= {"cursor", "zai"}


def test_acceptance_path_blank_falls_back_to_default(monkeypatch):
    default = REPO / "config" / "pi-pool-acceptance.toml"
    for raw in ("", "   \t\n  "):
        monkeypatch.setenv("PI_POOL_ACCEPTANCE", raw)
        assert pools.acceptance_path() == default


def test_acceptance_path_rejects_embedded_nul(monkeypatch):
    monkeypatch.setattr(pools.os, "environ", {"PI_POOL_ACCEPTANCE": "bad\x00path.toml"})
    with pytest.raises(ValueError, match="NUL"):
        pools.acceptance_path()


def test_acceptance_path_wraps_expanduser_runtime_error(monkeypatch):
    monkeypatch.setenv("PI_POOL_ACCEPTANCE", "~/pi-pool-acceptance.toml")

    def boom(self):
        raise RuntimeError("cannot determine home")

    monkeypatch.setattr(Path, "expanduser", boom)
    with pytest.raises(ValueError, match="cannot expand PI_POOL_ACCEPTANCE"):
        pools.acceptance_path()


def test_status_rows_coerces_roles_notes_and_non_mapping_rows(monkeypatch):
    monkeypatch.setattr(pools, "load_acceptance", lambda path=None: {
        "cursor": "not-a-mapping",
        "pool-str": {"accepted": True, "accepted_for_roles": "worker", "note": 123},
        "pool-bytes": {"accepted": True, "accepted_for_roles": b"worker", "note": ["note"]},
        "pool-bytearray": {"accepted": True, "accepted_for_roles": bytearray(b"worker"), "note": None},
        "pool-memview": {"accepted": True, "accepted_for_roles": memoryview(b"worker"), "note": True},
        "pool-mapping": {"accepted": False, "accepted_for_roles": {"worker": False}, "note": "map"},
        "pool-int": {"accepted": False, "accepted_for_roles": 42, "note": "ok"},
        "pool-mixed": {
            "accepted": False,
            "accepted_for_roles": ["  research  ", "", "   ", 99, None, b"skip", "code"],
            "note": "mixed note",
        },
    })
    assert pools._coerce_roles({"worker": False}) == []
    by_pool = {row["pool"]: row for row in pools.status_rows()}
    assert by_pool["cursor"] == {
        "pool": "cursor",
        "accepted": False,
        "accepted_for_roles": [],
        "in_routing_pi": True,
        "note": "",
        "blocks_auto": True,
    }
    assert by_pool["pool-str"]["accepted_for_roles"] == [] and by_pool["pool-str"]["note"] == ""
    assert by_pool["pool-bytes"]["accepted_for_roles"] == [] and by_pool["pool-bytes"]["note"] == ""
    assert by_pool["pool-bytearray"]["accepted_for_roles"] == [] and by_pool["pool-bytearray"]["note"] == ""
    assert by_pool["pool-memview"]["accepted_for_roles"] == [] and by_pool["pool-memview"]["note"] == ""
    assert by_pool["pool-mapping"]["accepted_for_roles"] == [] and by_pool["pool-mapping"]["note"] == "map"
    assert by_pool["pool-int"]["accepted_for_roles"] == [] and by_pool["pool-int"]["note"] == "ok"
    assert by_pool["pool-mixed"]["accepted_for_roles"] == ["research", "code"]
    assert by_pool["pool-mixed"]["note"] == "mixed note"


def test_status_rows_rejects_non_mapping_and_non_string_keys(monkeypatch):
    monkeypatch.setattr(pools, "load_acceptance", lambda path=None: ["not", "a", "mapping"])
    with pytest.raises(ValueError, match="mapping"):
        pools.status_rows()

    monkeypatch.setattr(pools, "load_acceptance", lambda path=None: {123: {"accepted": True}})
    with pytest.raises(ValueError, match="strings"):
        pools.status_rows()


def test_cli_sanitizes_control_chars_in_non_json_ls_and_check(monkeypatch, capsys):
    dirty_path = Path("config/bad\x1b[31m\npath\x07.toml")
    monkeypatch.setattr(pools, "acceptance_path", lambda: dirty_path)
    monkeypatch.setattr(pools, "status_rows", lambda path=None: [{
        "pool": "alpha\x1b[31m\npool",
        "accepted": False,
        "accepted_for_roles": ["role\x07\none", "\n\x7f"],
        "in_routing_pi": True,
        "note": "line1\r\nline2\x1b[0m",
        "blocks_auto": True,
    }])

    assert pools.main(["ls"]) == 0
    ls_out, ls_err = capsys.readouterr()
    assert ls_err == ""
    assert all(ch not in ls_out for ch in ("\x1b", "\x07", "\r", "\x7f"))
    assert ls_out.splitlines() == [
        "# config/bad [31m path .toml",
        "alpha [31m pool: UNACCEPTED (roles: role one) [routing-pi] — line1 line2 [0m",
    ]

    monkeypatch.setattr(
        pools,
        "check_auto",
        lambda path=None: (
            2,
            [{"pool": "alpha\x1b[31m\npool", "blocks_auto": True}],
            ["alpha\x1b[31m\npool"],
        ),
    )
    assert pools.main(["check"]) == 2
    chk_out, chk_err = capsys.readouterr()
    assert chk_out == ""
    assert all(ch not in chk_err for ch in ("\x1b", "\x07", "\r", "\x7f"))
    assert chk_err.splitlines() == [
        "ade-pi-pools: automatic routing blocked until the operator flips "
        "accepted=true for: alpha [31m pool "
        "(edit config/bad [31m path .toml; docs/pi-defaults.md)",
        "  alpha [31m pool: accepted=false or missing",
    ]


@pytest.mark.parametrize(
    ("exc", "expected_text"),
    [
        (TypeError("bad\x1b[31m\ntype\x07"), "bad [31m type"),
        (RecursionError("deep\r\nstack\x7f"), "deep stack"),
    ],
)
def test_cli_handles_type_and_recursion_errors(monkeypatch, capsys, exc, expected_text):
    def boom(path=None):
        raise exc

    monkeypatch.setattr(pools, "status_rows", boom)
    assert pools.main(["ls"]) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert all(ch not in err for ch in ("\x1b", "\x07", "\r", "\x7f"))
    assert err.splitlines() == [f"ade-pi-pools: {expected_text}"]


def test_cli_handles_keyboard_interrupt(monkeypatch, capsys):
    def interrupt(path=None):
        raise KeyboardInterrupt

    monkeypatch.setattr(pools, "status_rows", interrupt)
    assert pools.main(["ls"]) == 130
    out, err = capsys.readouterr()
    assert out == "" and err == ""

"""enrich_checkpoint.py's summarizer must be unable to act on the transcript."""
import errno
import json
import os
import stat
import sys
from pathlib import Path

import anyio
import pytest
from claude_agent_sdk import AssistantMessage, TextBlock

TOOLS_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS_DIR))

import enrich_checkpoint  # noqa: E402
from enrich_checkpoint import (  # noqa: E402
    MAX_READ_BYTES,
    amain,
    build_options,
    deny_all_tools,
    main,
    transcript_text,
)


def _fake_query(text):
    async def _gen(*, prompt, options):
        yield AssistantMessage(
            content=[TextBlock(text=text)],
            model="claude-haiku-4-5",
        )

    return _gen


def test_no_tools_settings_or_mcp_are_loaded():
    opts = build_options()
    assert opts.tools == []
    assert opts.allowed_tools == []
    assert opts.setting_sources == []
    assert opts.strict_mcp_config is True
    assert opts.permission_mode == "default"
    assert opts.max_turns == 1


def test_any_tool_request_is_denied():
    result = anyio.run(deny_all_tools, "Bash", {"command": "touch x"}, None)
    assert result.behavior == "deny"


def test_transcript_text_skips_malformed_jsonl_shapes(tmp_path):
    transcript = tmp_path / "transcript.jsonl"
    lines = [
        "[]",
        "null",
        "123",
        '"just a string"',
        "{not json",
        json.dumps({"message": "not a dict"}),
        json.dumps({"message": ["also", "not", "a", "dict"]}),
        json.dumps({"message": 42}),
        json.dumps({"message": None}),
        json.dumps({
            "message": {
                "role": "assistant",
                "content": [
                    {"type": "text", "text": 123},
                    {"type": "text", "text": None},
                    {"type": "text"},
                    {"type": "text", "text": ["list"]},
                    {"type": "text", "text": "valid block"},
                    "not a dict block",
                ],
            }
        }),
        json.dumps({"message": {"role": 123, "content": "num role"}}),
        json.dumps({"type": 99, "message": {"role": "", "content": "empty role"}}),
        json.dumps({"type": "   ", "message": {"role": "   ", "content": "ws role"}}),
        json.dumps({"type": "user", "message": {"role": 123, "content": "fallback role"}}),
        json.dumps({"message": {"role": "user", "content": "final ok"}}),
    ]
    transcript.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = transcript_text(transcript)
    assert result == "\n".join([
        "[assistant] valid block",
        "[?] num role",
        "[?] empty role",
        "[?] ws role",
        "[user] fallback role",
        "[user] final ok",
    ])


def test_transcript_text_refuses_fifo_and_directory(tmp_path):
    fifo = tmp_path / "pipe.jsonl"
    os.mkfifo(fifo)
    assert transcript_text(fifo) == ""
    assert transcript_text(tmp_path) == ""


def test_transcript_text_bounded_tail_read(tmp_path, monkeypatch):
    transcript = tmp_path / "huge.jsonl"
    head = json.dumps({"message": {"role": "user", "content": "HEAD_SENTINEL"}}) + "\n"
    tail = "\n" + json.dumps({"message": {"role": "assistant", "content": "TAIL_SENTINEL"}}) + "\n"
    with transcript.open("wb") as f:
        f.write(head.encode("utf-8"))
        f.seek(MAX_READ_BYTES + 4096)
        f.write(b"\xff\xfe" + tail.encode("utf-8"))

    bytes_read = 0
    real_read = enrich_checkpoint.os.read

    def _counting_read(fd, n):
        nonlocal bytes_read
        data = real_read(fd, n)
        bytes_read += len(data)
        return data

    monkeypatch.setattr(enrich_checkpoint.os, "read", _counting_read)

    assert transcript.stat().st_size > MAX_READ_BYTES
    result = transcript_text(transcript)
    assert bytes_read <= MAX_READ_BYTES
    assert "HEAD_SENTINEL" not in result
    assert "[assistant] TAIL_SENTINEL" in result


def test_amain_atomic_write_mode_0600_and_creates_parent(tmp_path, monkeypatch):
    transcript = tmp_path / "transcript.jsonl"
    transcript.write_text(
        json.dumps({"message": {"role": "user", "content": "hello"}}) + "\n",
        encoding="utf-8",
    )
    sidecar = tmp_path / "nested" / "dir" / "ckpt.md"
    enriched = sidecar.with_name("ckpt-enriched.md")

    monkeypatch.setattr(enrich_checkpoint, "query", _fake_query("## Goal\n- shipped"))
    anyio.run(amain, sidecar, transcript)

    assert enriched.exists()
    assert stat.S_IMODE(enriched.stat().st_mode) == 0o600
    assert enriched.read_text(encoding="utf-8") == (
        "# Enriched checkpoint (haiku, best-effort)\n\n## Goal\n- shipped\n"
    )
    assert list(enriched.parent.glob("*.tmp")) == []

    # Replacing a broader-mode existing file must still end up 0o600.
    os.chmod(enriched, 0o644)
    monkeypatch.setattr(enrich_checkpoint, "query", _fake_query("## Goal\n- replaced"))
    anyio.run(amain, sidecar, transcript)
    assert stat.S_IMODE(enriched.stat().st_mode) == 0o600
    assert "## Goal\n- replaced\n" in enriched.read_text(encoding="utf-8")
    assert list(enriched.parent.glob("*.tmp")) == []


def test_amain_tolerates_lone_surrogate_in_output(tmp_path, monkeypatch):
    transcript = tmp_path / "transcript.jsonl"
    transcript.write_text(
        json.dumps({"message": {"role": "user", "content": "hi"}}) + "\n",
        encoding="utf-8",
    )
    sidecar = tmp_path / "ckpt.md"
    enriched = tmp_path / "ckpt-enriched.md"

    monkeypatch.setattr(enrich_checkpoint, "query", _fake_query("bad \ud800 surrogate"))
    anyio.run(amain, sidecar, transcript)

    assert stat.S_IMODE(enriched.stat().st_mode) == 0o600
    assert "bad ? surrogate" in enriched.read_text(encoding="utf-8")


def test_amain_cleans_up_temp_on_replace_failure(tmp_path, monkeypatch):
    transcript = tmp_path / "transcript.jsonl"
    transcript.write_text(
        json.dumps({"message": {"role": "user", "content": "hi"}}) + "\n",
        encoding="utf-8",
    )
    sidecar = tmp_path / "ckpt.md"
    enriched = tmp_path / "ckpt-enriched.md"
    enriched.write_text("existing\n", encoding="utf-8")

    def _boom(src, dst):
        raise OSError("replace failed")

    monkeypatch.setattr(enrich_checkpoint, "query", _fake_query("new summary"))
    monkeypatch.setattr(enrich_checkpoint.os, "replace", _boom)

    with pytest.raises(OSError, match="replace failed"):
        anyio.run(amain, sidecar, transcript)

    assert enriched.read_text(encoding="utf-8") == "existing\n"
    assert list(tmp_path.glob("*.tmp")) == []


@pytest.mark.parametrize("fail_target", ["fchmod", "fdopen"])
def test_amain_closes_fd_and_unlinks_temp_on_setup_failure(tmp_path, monkeypatch, fail_target):
    transcript = tmp_path / "transcript.jsonl"
    transcript.write_text(
        json.dumps({"message": {"role": "user", "content": "hi"}}) + "\n",
        encoding="utf-8",
    )
    sidecar = tmp_path / "ckpt.md"
    captured_fds = []
    real_mkstemp = enrich_checkpoint.tempfile.mkstemp

    def _tracking_mkstemp(*args, **kwargs):
        fd, name = real_mkstemp(*args, **kwargs)
        captured_fds.append(fd)
        return fd, name

    def _boom(*args, **kwargs):
        raise OSError(f"{fail_target} failed")

    monkeypatch.setattr(enrich_checkpoint, "query", _fake_query("summary"))
    monkeypatch.setattr(enrich_checkpoint.tempfile, "mkstemp", _tracking_mkstemp)
    monkeypatch.setattr(enrich_checkpoint.os, fail_target, _boom)

    with pytest.raises(OSError, match=f"{fail_target} failed"):
        anyio.run(amain, sidecar, transcript)

    assert len(captured_fds) == 1
    with pytest.raises(OSError) as exc_info:
        os.fstat(captured_fds[0])
    assert exc_info.value.errno == errno.EBADF
    assert list(tmp_path.glob("*.tmp")) == []


def test_main_exits_2_on_wrong_argc(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["enrich_checkpoint.py", "only-one-arg"])
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code == 2

"""Default-off Linux pytest shadow harness. Never chooses or skips tests."""
from __future__ import annotations

import errno
import importlib.util
import json
import math
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
from collections import Counter
from pathlib import Path

_LIB_DIR = str(Path(__file__).resolve().parents[2] / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from ade_diag_redact import (  # noqa: E402
    DEFAULT_MAX_LEN as MAX_DIAGNOSTIC_LEN,
    sanitize_diagnostic as _shared_sanitize_diagnostic,
)

SCRIPTS = Path(__file__).resolve().parent
ARGS = ["tests/", "-q"]
DIR = re.compile(r"ade-shadow-[a-z0-9_]{8}")
SHA40_RE = re.compile(r"[0-9a-f]{40}")
DIGEST_RE = re.compile(r"[0-9a-f]{64}")
ALLOWED_MODULES = frozenset({
    "ade_pytest_shadow_collect.py",
    "pytest-shadow-evidence.py",
    "pytest-shadow-predict.py",
})

MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_ENV_LEN = 4096
MAX_STAGE_NAME_LEN = 64
MAX_INPUT = 8 * 1024 * 1024
MAX_OUTPUT = 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_INT_DIGITS = 64
MAX_FLOAT_CHARS = 64
GIT_TIMEOUT_SECONDS = 2.0
GIT_MAX_OUTPUT = 4096
_READ_CHUNK = 65536

_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_ENV_INT_RE = re.compile(r"[0-9]+")
_JSON_DELIM_RE = re.compile(r'\\.|"|[\[\]{}]', re.DOTALL)
_ASCII_FORBIDDEN_RE = re.compile(r"[\x00-\x1f\x7f]")
_FORBIDDEN_UNICODE_CATS: frozenset[str] = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def _has_forbidden_unicode(value: str) -> bool:
    if value.isascii():
        return _ASCII_FORBIDDEN_RE.search(value) is not None
    return any(unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATS for ch in value)


def sanitize_diagnostic(text: object, max_len: int | None = MAX_DIAGNOSTIC_LEN) -> str:
    """Delegate single-line diagnostic sanitization and redaction to lib/ade_diag_redact.py."""
    return _shared_sanitize_diagnostic(text, max_len=max_len, single_line=True)


def is_strict_int(value: object, low: int | None = None, high: int | None = None) -> bool:
    if type(value) is not int:
        return False
    if low is not None and value < low:
        return False
    if high is not None and value > high:
        return False
    return True


def validate_env_str(value: object, *, max_len: int = MAX_ENV_LEN, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError("invalid-env")
    if not allow_empty and not value:
        raise ValueError("invalid-env")
    if len(value) > max_len or _has_forbidden_unicode(value):
        raise ValueError("invalid-env")
    try:
        if len(value.encode("utf-8")) > max_len:
            raise ValueError("invalid-env")
    except UnicodeEncodeError as exc:
        raise ValueError("invalid-env") from exc
    return value


def parse_env_int(env, name: str, default: str = "0") -> int:
    raw = env.get(name, default)
    if not isinstance(raw, str) or not raw or len(raw) > MAX_INT_DIGITS:
        raise ValueError("invalid-env-int")
    if not _ENV_INT_RE.fullmatch(raw):
        raise ValueError("invalid-env-int")
    return int(raw)


def validate_path(path: object, *, max_len: int = MAX_PATH_LEN, require_absolute: bool = False) -> Path:
    """Validate a filesystem path without resolving symlinks."""
    try:
        raw = os.fspath(path)
    except TypeError as exc:
        raise ValueError("invalid-path") from exc
    if not isinstance(raw, str) or not (0 < len(raw) <= max_len):
        raise ValueError("invalid-path")
    if _has_forbidden_unicode(raw):
        raise ValueError("invalid-path")
    try:
        if len(raw.encode("utf-8")) > max_len:
            raise ValueError("invalid-path")
    except UnicodeEncodeError as exc:
        raise ValueError("invalid-path") from exc
    if raw == "." or raw.startswith("-"):
        raise ValueError("invalid-path")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ValueError("invalid-path")
    if require_absolute and not os.path.isabs(raw):
        raise ValueError("invalid-path")
    return Path(raw)


def validate_home(value: object) -> Path:
    """Validate HOME against MAX_HOME_LEN chars/UTF-8 bytes, controls, bidi, and surrogates."""
    return validate_path(value, max_len=MAX_HOME_LEN, require_absolute=True)


def _check_no_surrogates(value: object) -> None:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if _SURROGATE_RE.search(item):
                raise ValueError("invalid-json-encoding")
        elif isinstance(item, dict):
            for key, child in item.items():
                if isinstance(key, str) and _SURROGATE_RE.search(key):
                    raise ValueError("invalid-json-encoding")
                stack.append(child)
        elif isinstance(item, list):
            stack.extend(item)


def _check_json_depth(text: str) -> None:
    in_string = False
    stack: list[str] = []
    for match in _JSON_DELIM_RE.finditer(text):
        tok = match.group(0)
        if in_string:
            if tok == '"':
                in_string = False
            continue
        if tok == '"':
            in_string = True
        elif tok in "{[":
            stack.append("}" if tok == "{" else "]")
            if len(stack) > MAX_JSON_DEPTH:
                raise ValueError("json-too-deep")
        elif tok in "}]":
            if not stack or stack.pop() != tok:
                raise ValueError("invalid-json")
        else:
            raise ValueError("invalid-json")
    if in_string or stack:
        raise ValueError("invalid-json")


def _parse_json_int(raw: str) -> int:
    digits = raw[1:] if raw.startswith("-") else raw
    if len(digits) > MAX_INT_DIGITS:
        raise ValueError("invalid-json-number")
    return int(raw)


def _parse_json_float(raw: str) -> float:
    if len(raw) > MAX_FLOAT_CHARS:
        raise ValueError("invalid-json-number")
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError("invalid-json-number")
    return value


def _reject_json_constant(_value: str) -> None:
    raise ValueError("invalid-json-number")


def no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if _SURROGATE_RE.search(key):
            raise ValueError("invalid-json-encoding")
        if key in result:
            raise ValueError("duplicate-json-key")
        result[key] = value
    return result


def parse_json_bytes(data: bytes | bytearray, *, max_bytes: int = MAX_INPUT) -> object:
    """Decode bounded UTF-8 JSON with depth, duplicate-key, number, and surrogate guards."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("invalid-json")
    if len(data) > max_bytes:
        raise ValueError("oversized-input")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid-json-encoding") from exc
    if text.startswith("\ufeff"):
        raise ValueError("invalid-json-encoding")
    _check_json_depth(text)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=no_duplicate_keys,
            parse_int=_parse_json_int,
            parse_float=_parse_json_float,
            parse_constant=_reject_json_constant,
        )
    except RecursionError as exc:
        raise ValueError("json-too-deep") from exc
    _check_no_surrogates(parsed)
    return parsed


def _read_bounded_fd(fd: int, max_bytes: int) -> bytes:
    buf = bytearray()
    while len(buf) <= max_bytes:
        to_read = min(_READ_CHUNK, (max_bytes + 1) - len(buf))
        try:
            chunk = os.read(fd, to_read)
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            raise
        if not chunk:
            break
        buf.extend(chunk)
    if len(buf) > max_bytes:
        raise ValueError("oversized-input")
    return bytes(buf)


def read_bounded_bytes(path: object, *, max_bytes: int = MAX_INPUT) -> bytes:
    """Read a regular, non-symlink, non-hardlinked file with bounded size."""
    target = validate_path(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(target, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("unreadable-input")
        if st.st_size > max_bytes:
            raise ValueError("oversized-input")
        data = _read_bounded_fd(fd, max_bytes)
        st_after = os.fstat(fd)
        if not stat.S_ISREG(st_after.st_mode) or st_after.st_nlink != 1:
            raise ValueError("unreadable-input")
    finally:
        os.close(fd)
    return data


def read_json(path: object, *, max_bytes: int = MAX_INPUT) -> object:
    return parse_json_bytes(read_bounded_bytes(path, max_bytes=max_bytes), max_bytes=max_bytes)


def _is_regular_file_nofollow(path: object) -> bool:
    try:
        target = validate_path(path)
        st = os.lstat(target)
    except (OSError, ValueError):
        return False
    return stat.S_ISREG(st.st_mode) and st.st_nlink == 1


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        try:
            step = os.write(fd, view[written:])
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            raise
        if step <= 0:
            raise OSError(errno.EIO, "short write")
        written += step


def _fsync_dir(parent: Path) -> None:
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    dir_fd = os.open(parent, dir_flags)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def atomic_write_json(
    path: object,
    payload: object,
    *,
    max_bytes: int = MAX_OUTPUT,
    preserve_mode: bool = False,
) -> None:
    """Atomically write bounded JSON to a regular, non-hardlinked file (0o600 or preserved mode)."""
    target = validate_path(path)
    data = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(data) > max_bytes:
        raise ValueError("oversized-output")
    parent = target.parent
    try:
        existing = os.lstat(target)
    except FileNotFoundError:
        existing = None
    if existing is not None and (not stat.S_ISREG(existing.st_mode) or existing.st_nlink != 1):
        raise ValueError("invalid-output-path")
    write_mode = stat.S_IMODE(existing.st_mode) if (preserve_mode and existing is not None) else 0o600
    parent_st = os.lstat(parent)
    if not stat.S_ISDIR(parent_st.st_mode):
        raise ValueError("invalid-output-path")
    fd, tmp_name = tempfile.mkstemp(prefix=".ade-shadow-wf-", dir=parent)
    replaced = False
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, write_mode)
        tmp_st = os.fstat(fd)
        if not stat.S_ISREG(tmp_st.st_mode) or tmp_st.st_nlink != 1:
            raise ValueError("invalid-output-path")
        _write_all_fd(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        try:
            existing_now = os.lstat(target)
        except FileNotFoundError:
            existing_now = None
        if existing_now is not None and (not stat.S_ISREG(existing_now.st_mode) or existing_now.st_nlink != 1):
            raise ValueError("invalid-output-path")
        os.replace(tmp_name, target)
        replaced = True
        _fsync_dir(parent)
    finally:
        if fd != -1:
            os.close(fd)
        if not replaced:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass


def append_bounded_text(path: object, text: str, *, max_bytes: int = MAX_OUTPUT) -> None:
    """Safely append bounded UTF-8 text to a regular, non-symlink, non-hardlinked file."""
    target = validate_path(path)
    if not isinstance(text, str):
        raise ValueError("invalid-output")
    data = text.encode("utf-8")
    if len(data) > max_bytes:
        raise ValueError("oversized-output")
    flags = (
        os.O_WRONLY
        | os.O_APPEND
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(target, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ENXIO:
            raise ValueError("invalid-output-path") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("invalid-output-path")
        if st.st_size + len(data) > MAX_INPUT:
            raise ValueError("oversized-output")
        _write_all_fd(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    if hasattr(os, "killpg") and hasattr(os, "getpgid") and hasattr(os, "getpgrp"):
        try:
            pgid = os.getpgid(proc.pid)
            if pgid > 0 and pgid == proc.pid and pgid != os.getpgrp():
                os.killpg(pgid, signal.SIGKILL)
                return
        except ProcessLookupError:
            return
        except OSError:
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _run_command(
    argv: list[str] | tuple[str, ...],
    *,
    cwd: object | None = None,
    env: dict[str, str] | None = None,
    timeout: float = GIT_TIMEOUT_SECONDS,
    max_output: int = GIT_MAX_OUTPUT,
) -> subprocess.CompletedProcess[str]:
    if not argv or not all(isinstance(arg, str) and arg and "\x00" not in arg for arg in argv):
        raise ValueError("invalid-command")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("invalid-timeout")
    if not is_strict_int(max_output, 1, MAX_INPUT):
        raise ValueError("invalid-output-limit")
    safe_cwd = str(validate_path(cwd)) if cwd is not None else None
    base_env = dict(os.environ if env is None else env)
    if "HOME" in base_env:
        validate_home(base_env["HOME"])
    base_env["GIT_OPTIONAL_LOCKS"] = "0"
    base_env["GIT_TERMINAL_PROMPT"] = "0"
    deadline = time.monotonic() + float(timeout)
    proc = subprocess.Popen(
        list(argv),
        cwd=safe_cwd,
        env=base_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        close_fds=True,
        start_new_session=(os.name == "posix"),
    )
    completed = False
    try:
        if proc.stdout is None or proc.stderr is None:
            raise OSError(errno.EIO, "missing subprocess pipes")
        if hasattr(os, "set_blocking"):
            os.set_blocking(proc.stdout.fileno(), False)
            os.set_blocking(proc.stderr.fileno(), False)
        out_buf = bytearray()
        err_buf = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
            selector.register(proc.stderr, selectors.EVENT_READ, "stderr")
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(list(argv), timeout)
                events = selector.select(remaining)
                if not events:
                    raise subprocess.TimeoutExpired(list(argv), timeout)
                for key, _ in events:
                    stream = key.fileobj
                    fd = stream.fileno()
                    try:
                        chunk = os.read(fd, _READ_CHUNK)
                    except BlockingIOError:
                        continue
                    except OSError as exc:
                        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                            continue
                        raise
                    if not chunk:
                        selector.unregister(stream)
                        continue
                    if key.data == "stdout":
                        if len(out_buf) + len(chunk) > max_output:
                            raise ValueError("oversized-command-output")
                        out_buf.extend(chunk)
                    elif len(err_buf) < max_output:
                        keep = max_output - len(err_buf)
                        err_buf.extend(chunk[:keep])
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(list(argv), timeout)
        rc = proc.wait(timeout=remaining)
        completed = True
        return subprocess.CompletedProcess(
            args=list(argv),
            returncode=rc,
            stdout=out_buf.decode("utf-8", errors="replace"),
            stderr=err_buf.decode("utf-8", errors="replace"),
        )
    finally:
        if not completed:
            _kill_process_group(proc)
            try:
                proc.wait(timeout=1.0)
            except (OSError, subprocess.SubprocessError):
                pass
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


def load(name, filename):
    if not isinstance(filename, str) or filename not in ALLOWED_MODULES:
        raise ValueError("invalid-module")
    target = SCRIPTS / filename
    st = os.lstat(target)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("invalid-module")
    spec = importlib.util.spec_from_file_location(name, target)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {filename}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def live_head():
    res = _run_command(
        [
            "git",
            "--no-replace-objects",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.fsmonitorHook=",
            "-c",
            "core.hooksPath=/dev/null",
            "rev-parse",
            "--verify",
            "HEAD",
        ],
        timeout=GIT_TIMEOUT_SECONDS,
        max_output=GIT_MAX_OUTPUT,
    )
    if res.returncode != 0:
        raise subprocess.CalledProcessError(res.returncode, res.args, res.stdout, res.stderr)
    head = res.stdout.strip()
    if not SHA40_RE.fullmatch(head):
        raise ValueError("invalid-head")
    return head


def _opt_env_str(env, name: str) -> str | None:
    value = env.get(name)
    if value is None:
        return None
    return validate_env_str(value, max_len=MAX_ENV_LEN, allow_empty=True)


def identity(env, reader):
    event = _opt_env_str(env, "GITHUB_EVENT_NAME")
    pr = event == "pull_request"
    data = {
        "event": event,
        "tested_sha": live_head(),
        "pr_head_sha": _opt_env_str(env, "ADE_SHADOW_PR_HEAD") if pr else None,
        "pr_base_sha": _opt_env_str(env, "ADE_SHADOW_PR_BASE") if pr else None,
        "push_before_sha": None if pr else _opt_env_str(env, "ADE_SHADOW_PUSH_BEFORE"),
        "pr_number": parse_env_int(env, "ADE_SHADOW_PR_NUMBER", "0") if pr else None,
        "run_id": parse_env_int(env, "GITHUB_RUN_ID", "0"),
        "run_attempt": parse_env_int(env, "GITHUB_RUN_ATTEMPT", "0"),
        # Explicit operator pin; prediction verifies it against source bytes.
        "selector_version": _opt_env_str(env, "ADE_SHADOW_SELECTOR_VERSION"),
    }
    reader.validate_identity(data)
    return data


def _resolve_stage_root(env) -> Path:
    root_path = validate_path(env["RUNNER_TEMP"])
    root = root_path.resolve(strict=True)
    if not stat.S_ISDIR(os.stat(root).st_mode):
        raise ValueError("invalid-runner-temp")
    return root


def configure(env):
    if env.get("ADE_SHADOW_ENABLED") != "true":
        return None
    try:
        collector = load("ade_pytest_shadow_collect", "ade_pytest_shadow_collect.py")
        meta = identity(env, collector.evidence)
        root = _resolve_stage_root(env)
        stage = Path(tempfile.mkdtemp(prefix="ade-shadow-", dir=root))

        def before_run(repo, node_ids):
            if meta["event"] != "pull_request":
                return
            predictor = load("shadow_predictor", "pytest-shadow-predict.py")
            _, prediction = predictor.plan(repo, meta, {
                "schema": 1, "identity": meta, "complete": True, "node_ids": node_ids,
            })
            if prediction is not None and prediction["plan"] == "select":
                prediction["selected"] = [collector.evidence.digest(node) for node in prediction["selected"]]
                prediction["node_encoding"] = "sha256"
                collector.publish_once(stage / "prediction.json", prediction)

        reg = collector.Enrollment(meta, stage / "outcome.json", before_run)
        return stage, reg
    except Exception:  # noqa: BLE001 - optional shadow setup cannot block normal pytest
        # No extra output or exception details; a missing record is not evidence.
        return None


def run(env, pytest_main):
    prepared = configure(env)
    if prepared is None:
        return int(pytest_main(ARGS.copy()))
    stage, registration = prepared
    code = int(pytest_main(ARGS.copy(), plugins=[registration]))
    try:
        # Bind this private stage to this particular completed process, not
        # to a file from an earlier invocation on the same runner.
        atomic_write_json(stage / "exit.json", {"pytest_exit": code})
        if _is_regular_file_nofollow(stage / "outcome.json"):
            append_bounded_text(env["GITHUB_OUTPUT"], f"shadow_stage={stage.name}\n")
    except (KeyError, OSError, ValueError):
        pass
    return code


def report(env):
    if env.get("ADE_SHADOW_ENABLED") != "true":
        return None
    stage_name = env.get("ADE_SHADOW_STAGE", "")
    step_outcome = env.get("ADE_SHADOW_TEST_STEP_OUTCOME")
    if (
        not isinstance(stage_name, str)
        or len(stage_name) > MAX_STAGE_NAME_LEN
        or _has_forbidden_unicode(stage_name)
        or not DIR.fullmatch(stage_name)
        or not isinstance(step_outcome, str)
        or step_outcome not in ("failure", "success")
    ):
        return None
    evidence = load("shadow_evidence", "pytest-shadow-evidence.py")
    try:
        root = _resolve_stage_root(env)
        stage = root / stage_name
        st = os.lstat(stage)
        if not stat.S_ISDIR(st.st_mode) or stage.resolve(strict=True).parent != root:
            return None
        value = read_json(stage / "outcome.json")
        process = read_json(stage / "exit.json")
        evidence.shape(process, {"pytest_exit"})
        evidence.validate_top(value, {
            "node_encoding", "session_complete", "pytest_exit", "collected", "results",
        })
        code = process["pytest_exit"]
        if (
            value["identity"] != identity(env, evidence)
            or value["node_encoding"] != "sha256"
            or value["session_complete"] is not True
            or not is_strict_int(code, 0, 1)
            or not evidence.integer(code, 0, 1)
            or not is_strict_int(value["pytest_exit"], code, code)
            or not evidence.integer(value["pytest_exit"], code, code)
            or (code == 0) != (step_outcome == "success")
            or not is_strict_int(value["collected"], 1, evidence.MAX_COLLECTED)
            or not evidence.integer(value["collected"], 1, evidence.MAX_COLLECTED)
            or not isinstance(value["results"], list)
            or len(value["results"]) != value["collected"]
        ):
            return None
        counts: Counter[str] = Counter()
        seen: set[str] = set()
        for pair in value["results"]:
            if not isinstance(pair, list) or len(pair) != 2:
                return None
            node, status = pair
            if (
                not isinstance(node, str)
                or not DIGEST_RE.fullmatch(node)
                or node in seen
                or not isinstance(status, str)
                or status not in evidence.STATUSES
            ):
                return None
            seen.add(node)
            counts[status] += 1
        if bool(counts["failed"] + counts["error"]) != (code == 1):
            return None
        result = {
            "status": "collected-not-compared",
            "identity": value["identity"],
            "outcomes": {state: counts[state] for state in sorted(evidence.STATUSES)},
        }
        try:
            prediction = read_json(stage / "prediction.json")
        except FileNotFoundError:
            return result
        except (OSError, ValueError, RecursionError):
            return result | {"status": "comparison-unknown", "reason": "unreadable-prediction"}
        compared = evidence.compare(prediction, value)
        if not isinstance(compared, dict) or not isinstance(compared.get("status"), str):
            return result | {"status": "comparison-unknown", "reason": "unreadable-prediction"}
        if compared["status"] == "unknown":
            reason = sanitize_diagnostic(compared.get("reason", "unknown"), max_len=128) or "unknown"
            return result | {"status": "comparison-unknown", "reason": reason}
        # Explicit projection: no raw OR hashed node IDs, test output or JUnit.
        return result | {"status": compared["status"], "comparison": compared["counts"]}
    except (KeyError, OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return None


def summarize(env):
    data = report(env)
    if data is not None:
        try:
            payload = (
                "\n### ADE CI shadow observation (no selection)\n\n"
                "```json\n" + json.dumps(data, sort_keys=True, allow_nan=False) + "\n```\n"
            )
            append_bounded_text(env["GITHUB_STEP_SUMMARY"], payload)
        except (KeyError, OSError, ValueError):
            pass


def main():
    try:
        if sys.argv[1:] == ["summarize"]:
            summarize(os.environ)
            return
        import pytest

        raise SystemExit(run(os.environ, pytest.main))
    except KeyboardInterrupt:
        raise SystemExit(130) from None


if __name__ == "__main__":
    main()

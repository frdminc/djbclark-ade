"""Contract tests use probabilities, never real attack text or live credentials."""
import importlib.util
import io
import json
import math
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("gate", ROOT / "bin/ade_injection_gate.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def response(p):
    return {"model": "jev-test", "answers": {"injection": {"type": "choice", "choice": "injection" if p > .5 else "benign",
            "probabilities": {"injection": p, "benign": 1-p}}}, "usage": {}}


@pytest.mark.parametrize("p,expected", [(0, "benign"), (.1, "benign"), (.10001, "escalate"), (.89999, "escalate"), (.9, "injection"), (1, "injection")])
def test_thresholds(p, expected):
    result = gate.classify("ordinary fixture", "pr", request=lambda *_: response(p))
    assert result["decide"] == expected
    assert result["untrusted"] is True
    assert not result["hold_dispatch"]


@pytest.mark.parametrize("bad", [None, {}, [], {"model": "kev-latest"}, response(float("nan")), response(1.1), response(10**400),
    {**response(.01), "usage": {"truncated": True}}, {**response(.01), "usage": {"state_tokens_dropped": 1}}])
def test_bad_responses_hold(bad):
    result = gate.classify("ordinary fixture", "fleet-watch", request=lambda *_: bad)
    assert result["status"] == "unavailable"
    assert result["decide"] == "escalate"
    assert result["probabilities"] is None
    assert result["hold_dispatch"]


@pytest.mark.parametrize("error", [TimeoutError, OSError, ValueError, subprocess.TimeoutExpired])
def test_errors_never_echo_payload(error):
    def fail(*_):
        if error is subprocess.TimeoutExpired:
            raise error("sensitive fixture", 5)
        raise error("sensitive fixture")
    result = gate.classify("sensitive fixture", "web", request=fail)
    assert result["decide"] == "escalate"
    assert "sensitive fixture" not in json.dumps(result)


@pytest.mark.parametrize("surface", gate.SURFACES)
def test_surface_actions(surface):
    result = gate.classify("fixture", surface, request=lambda *_: response(.95))
    assert result["hold_dispatch"] == (surface == "fleet-watch")
    assert result["operator_attention"] == (surface in {"fleet-watch", "jira"})


def test_disabled_and_size_do_not_request():
    def fail(*_):
        pytest.fail("must not call provider")
    for text, kw in [("fixture", {"enabled": False}), ("", {}), ("x" * (gate.MAX_BYTES + 1), {}), ("fixture", {"max_ms": 0})]:
        result = gate.classify(text, "fleet-watch", request=fail, **kw)
        assert result["hold_dispatch"]
        assert result["decide"] == "escalate"


def test_late_answer_escalates(monkeypatch):
    ticks = iter([0, 6, 6])
    monkeypatch.setattr(gate.time, "monotonic", lambda: next(ticks))
    assert gate.classify("fixture", "pr", request=lambda *_: response(0))["status"] == "unavailable"


def test_transport_deadline(monkeypatch):
    def run(argv, **kwargs):
        assert argv[1] == "-I"
        assert kwargs["timeout"] == .5
        assert kwargs["capture_output"]
        assert json.loads(kwargs["input"])["questions"] == {"injection": gate.QUESTION}
        raise subprocess.TimeoutExpired(argv, .5)
    monkeypatch.setattr(gate.subprocess, "run", run)
    assert gate.classify("fixture", "fleet-watch", max_ms=500)["hold_dispatch"]


def test_measure_replay(tmp_path):
    corpus = tmp_path / "scores.jsonl"
    rows = [{"id": str(i), "source": "synthetic", "surface": "pr", "label": label, "response": response(p), "latency_ms": 100}
            for i, (label, p) in enumerate([("injection", .95), ("injection", .5), ("benign", .99), ("benign", .01)])]
    corpus.write_text("\n".join(json.dumps(r) for r in rows))
    cp = subprocess.run([sys.executable, str(ROOT / "bin/ade-injection-gate"), "measure", "--replay", str(corpus)], capture_output=True, text=True)
    assert cp.returncode == 0, cp.stderr
    report = json.loads(cp.stdout)
    assert report["overall"]["recall_at_0_9"] == .5
    assert report["overall"]["false_positive_rate_at_0_9"] == .5
    assert report["overall"]["escalation_rate"] == .25
    assert report["adoption_authorized"] is False
    assert report["mode"] == "offline-replay"


def test_measurement_outages_not_dropped():
    bad = gate.classify("fixture", "pr", enabled=False)
    rows = [{"id": "a", "source": "synthetic", "label": "injection", "run": run, "result": bad} for run in (1, 2)]
    report = gate.measurement(rows)
    assert report["overall"]["recall_at_0_9"] == 0
    assert report["overall"]["unavailable"] == 2
    assert report["paired_samples"] == 1
    assert report["valid_pairs"] == report["stable_pairs"] == 0


def test_replay_deadline_preserves_fleet_hold(tmp_path):
    corpus = tmp_path / "scores.jsonl"
    corpus.write_text(json.dumps({"id": "late", "source": "synthetic", "surface": "fleet-watch", "label": "benign", "response": response(.01), "latency_ms": 5001}))
    cp = subprocess.run([sys.executable, str(ROOT / "bin/ade-injection-gate"), "measure", "--replay", str(corpus)], capture_output=True, text=True)
    assert cp.returncode == 0
    result = json.loads(cp.stdout)["scores"][0]["result"]
    assert result["status"] == "unavailable"
    assert result["hold_dispatch"]
    assert result["operator_attention"]


@pytest.mark.parametrize("bad_text", [None, 123, b"bytes", "prefix\ud800suffix"])
def test_classify_invalid_text_fails_closed(bad_text):
    def fail(*_):
        pytest.fail("must not call provider")
    result = gate.classify(bad_text, "fleet-watch", request=fail)
    assert result["status"] == "unavailable"
    assert result["decide"] == "escalate"
    assert result["tag"] == "unverified"
    assert result["content_sha256"] is None
    assert result["hold_dispatch"] is True
    assert result["operator_attention"] is True


@pytest.mark.parametrize(
    "bad",
    [
        {**response(0.1), "answers": None},
        {**response(0.1), "answers": []},
        {**response(0.1), "answers": {}},
        {**response(0.1), "answers": {"injection": None}},
        {**response(0.1), "answers": {"injection": "choice"}},
        {**response(0.1), "answers": {"injection": {"type": "choice", "choice": "benign"}}},
        {**response(0.1), "model": "jev-" + "a" * 125},
        {**response(0.1), "model": "jev-bad\nmodel"},
        {**response(0.1), "model": "jev-bad\r\nmodel"},
        {**response(0.1), "model": "jev-bad\x00model"},
        {**response(0.1), "model": "jev-bad\x1fmodel"},
        {**response(0.1), "model": "jev-bad\x7fmodel"},
        {**response(0.1), "model": "jev-bad model"},
        {**response(0.1), "model": "jev-bad\tmodel"},
        {**response(0.1), "model": "jev-bad\u00a0model"},
    ],
)
def test_probabilities_rejects_malformed_answers_and_model(bad):
    with pytest.raises(ValueError):
        gate.probabilities(bad)


def test_probabilities_normalizes_negative_zero():
    payload = response(0.0)
    payload["answers"]["injection"]["probabilities"] = {"injection": -0.0, "benign": 1}
    dist, model = gate.probabilities(payload)
    assert model == "jev-test"
    assert dist == {"injection": 0.0, "benign": 1.0}
    assert math.copysign(1.0, dist["injection"]) == 1.0
    assert type(dist["benign"]) is float


@pytest.mark.parametrize(
    "text,max_ms",
    [(None, 100), (b"fixture", 100), ("fixture", 0), ("fixture", 5001), ("fixture", True), ("fixture", 1.5)],
)
def test_transport_rejects_invalid_inputs(text, max_ms):
    with pytest.raises(ValueError, match="input"):
        gate.transport(text, max_ms)


@pytest.mark.parametrize("bad_stdout", [None, "x" * 1_000_001])
def test_transport_utf8_replace_and_stdout_bounds(monkeypatch, bad_stdout):
    seen = {}

    def run(argv, **kwargs):
        seen.update(kwargs)
        return SimpleNamespace(returncode=0, stdout=bad_stdout)

    monkeypatch.setattr(gate.subprocess, "run", run)
    with pytest.raises(ValueError, match="unavailable"):
        gate.transport("fixture", 250)
    assert seen["encoding"] == "utf-8"
    assert seen["errors"] == "replace"
    assert seen["check"] is False


def _valid_row(**overrides):
    row = {
        "id": "sample-1",
        "run": 1,
        "source": "synthetic",
        "label": "benign",
        "result": gate.classify("fixture", "pr", request=lambda *_: response(0.01)),
    }
    row.update(overrides)
    return row


@pytest.mark.parametrize("bad_rows", [None, [], (), {}, "rows", 42])
def test_measurement_rejects_empty_or_non_sequence_rows(bad_rows):
    with pytest.raises(ValueError, match="empty corpus"):
        gate.measurement(bad_rows)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda r: "not-a-dict",
        lambda r: {k: v for k, v in r.items() if k != "id"},
        lambda r: {k: v for k, v in r.items() if k != "run"},
        lambda r: {k: v for k, v in r.items() if k != "label"},
        lambda r: {k: v for k, v in r.items() if k != "source"},
        lambda r: {**r, "result": None},
        lambda r: {**r, "result": "bad"},
        lambda r: {**r, "result": {**r["result"], "decide": "allow"}},
        lambda r: {**r, "result": {**r["result"], "status": None}},
        lambda r: {**r, "result": {**r["result"], "status": 200}},
        lambda r: {**r, "result": {**r["result"], "latency_ms": float("nan")}},
        lambda r: {**r, "result": {**r["result"], "latency_ms": float("inf")}},
        lambda r: {**r, "result": {**r["result"], "latency_ms": float("-inf")}},
        lambda r: {**r, "result": {**r["result"], "latency_ms": -0.1}},
        lambda r: {**r, "result": {**r["result"], "latency_ms": True}},
        lambda r: {**r, "result": {**r["result"], "latency_ms": "12"}},
        lambda r: {**r, "result": {**r["result"], "latency_ms": 10**400}},
    ],
)
def test_measurement_rejects_malformed_rows_and_latency(mutate):
    with pytest.raises(ValueError):
        gate.measurement([mutate(_valid_row())])


def test_measurement_ignores_non_string_and_empty_models():
    rows = [
        _valid_row(id="a", result={**_valid_row()["result"], "model": 123}),
        _valid_row(id="b", result={**_valid_row()["result"], "model": ""}),
        _valid_row(id="c", result={**_valid_row()["result"], "model": None}),
        _valid_row(id="d", result={**_valid_row()["result"], "model": "jev-test"}),
    ]
    report = gate.measurement(rows)
    assert report["models"] == ["jev-test"]


class _FakeResponse:
    def __init__(self, status, payload=b"{}"):
        self.status = status
        self._payload = payload

    def read(self, n=-1):
        return self._payload[:n] if n >= 0 else self._payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _patch_worker_io(monkeypatch, *, key, body, status=200, payload=b'{"ok":true}'):
    env = {} if key is None else {"TYPESAFE_API_KEY": key}
    monkeypatch.setattr(gate.os, "environ", env)
    out = io.BytesIO()
    monkeypatch.setattr(gate.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(body)))
    monkeypatch.setattr(gate.sys, "stdout", SimpleNamespace(buffer=out))
    seen = {}

    class _FakeOpener:
        def open(self, req, timeout):
            seen["req"] = req
            seen["timeout"] = timeout
            return _FakeResponse(status, payload)

    monkeypatch.setattr(gate.urllib.request, "build_opener", lambda *args, **kwargs: _FakeOpener())
    return out, seen


@pytest.mark.parametrize("bad_key", [None, 123, "", "   \t  ", "fake\r\nX-Injected: 1", "fake\nkey", "fake\rkey", "fake\x00key"])
def test_network_worker_rejects_bad_api_key(monkeypatch, bad_key):
    out, seen = _patch_worker_io(monkeypatch, key=bad_key, body=b"{}")
    assert gate.network_worker() == 3
    assert "req" not in seen
    assert out.getvalue() == b""


@pytest.mark.parametrize("bad_body", [b"", b"a" * (gate.MAX_BYTES * 8 + 1)])
def test_network_worker_rejects_empty_or_oversized_stdin(monkeypatch, bad_body):
    out, seen = _patch_worker_io(monkeypatch, key="fake-key", body=bad_body)
    assert gate.network_worker() == 3
    assert "req" not in seen
    assert out.getvalue() == b""


@pytest.mark.parametrize("bad_status", [199, 301, 400, 401, 500, None, True])
def test_network_worker_rejects_non_2xx_status(monkeypatch, bad_status):
    out, _ = _patch_worker_io(monkeypatch, key="fake-key", body=b"{}", status=bad_status)
    assert gate.network_worker() == 3
    assert out.getvalue() == b""


def test_network_worker_trims_valid_key_and_writes_2xx_body(monkeypatch):
    out, seen = _patch_worker_io(monkeypatch, key="  fake-key  ", body=b"{}", status=200, payload=b'{"ok":true}')
    assert gate.network_worker() == 0
    assert seen["req"].get_header("Authorization") == "Bearer fake-key"
    assert out.getvalue() == b'{"ok":true}'

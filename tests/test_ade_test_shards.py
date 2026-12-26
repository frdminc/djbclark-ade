"""Unit and CLI tests for bin/ade_test_shards.py and bin/ade-test-shards."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN_DIR = REPO_ROOT / "bin"
WRAPPER = BIN_DIR / "ade-test-shards"

if str(BIN_DIR) not in sys.path:
    sys.path.insert(0, str(BIN_DIR))

import ade_test_shards as ats  # noqa: E402


def _run(*args: str, cwd: Path = REPO_ROOT, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(WRAPPER), *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
    )


def _write(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


def test_wrapper_is_executable_and_runs_from_other_cwd(tmp_path: Path) -> None:
    mode = WRAPPER.stat().st_mode
    assert mode & stat.S_IXUSR

    collected = _write(tmp_path / "collected.txt", "tests/test_a.py::test_1\n1 test collected in 0.01s\n")
    durations = _write(tmp_path / "durations.json", '{"tests/test_a.py": 1.5}\n')

    # Put a trap `pytest` earlier on PATH to prove the wrapper never executes pytest.
    trap_dir = tmp_path / "trap_bin"
    trap_dir.mkdir()
    trap = trap_dir / "pytest"
    trap.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
    trap.chmod(0o755)
    env = {**os.environ, "PATH": f"{trap_dir}{os.pathsep}{os.environ.get('PATH', '')}"}

    proc = subprocess.run(
        [str(WRAPPER), "plan", "--collected", str(collected), "--durations", str(durations), "--shards", "1"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    manifest = json.loads(proc.stdout)
    assert manifest == {
        "version": 1,
        "shards": [{"index": 0, "files": ["tests/test_a.py"], "weight": 1.5}],
        "unweighted_files": [],
    }


def test_plan_determinism_and_input_order_independence(tmp_path: Path) -> None:
    collected_a = _write(
        tmp_path / "c1.txt",
        "\n".join(
            [
                "tests/test_c.py::test_1",
                "tests/test_a.py::test_1",
                "tests/test_b.py::test_1",
                "tests/test_d.py::test_1",
                "",
                "4 tests collected in 0.12s",
            ]
        )
        + "\n",
    )
    collected_b = _write(
        tmp_path / "c2.txt",
        "\n".join(
            [
                "tests/test_d.py::test_1",
                "tests/test_b.py::test_1",
                "tests/test_c.py::test_1",
                "tests/test_a.py::test_1",
            ]
        )
        + "\n",
    )
    dur_a = _write(
        tmp_path / "d1.json",
        '{"tests/test_a.py": 5, "tests/test_b.py": 5, "tests/test_c.py": 2, "tests/test_d.py": 2}',
    )
    dur_b = _write(
        tmp_path / "d2.json",
        '{"tests/test_d.py": 2, "tests/test_c.py": 2, "tests/test_b.py": 5, "tests/test_a.py": 5}',
    )

    out1 = _run("plan", "--collected", str(collected_a), "--durations", str(dur_a), "--shards", "2")
    out2 = _run("plan", "--collected", str(collected_b), "--durations", str(dur_b), "--shards", "2")
    assert out1.returncode == 0
    assert out2.returncode == 0
    assert out1.stdout == out2.stdout

    manifest = json.loads(out1.stdout)
    assert manifest["shards"] == [
        {"index": 0, "files": ["tests/test_a.py", "tests/test_c.py"], "weight": 7.0},
        {"index": 1, "files": ["tests/test_b.py", "tests/test_d.py"], "weight": 7.0},
    ]


def test_plan_decimal_tie_break_avoids_float_drift(tmp_path: Path) -> None:
    collected = _write(
        tmp_path / "c.txt",
        "\n".join(
            [
                "tests/test_a.py::test_1",
                "tests/test_b.py::test_1",
                "tests/test_c.py::test_1",
                "tests/test_d.py::test_1",
            ]
        )
        + "\n",
    )
    # Using binary floats, 0.1 + 0.2 > 0.3, which would wrongly pick shard 1 for test_d.
    # Exact Decimal treats both shards at 0.3 and breaks ties to the lowest index (0).
    durations = _write(
        tmp_path / "d.json",
        json.dumps(
            {
                "tests/test_a.py": 0.3,
                "tests/test_b.py": 0.2,
                "tests/test_c.py": 0.1,
                "tests/test_d.py": 0.05,
            }
        ),
    )
    res = _run("plan", "--collected", str(collected), "--durations", str(durations), "--shards", "2")
    assert res.returncode == 0, res.stderr
    shards = json.loads(res.stdout)["shards"]
    assert shards[0] == {"index": 0, "files": ["tests/test_a.py", "tests/test_d.py"], "weight": 0.35}
    assert shards[1] == {"index": 1, "files": ["tests/test_b.py", "tests/test_c.py"], "weight": 0.3}


def test_plan_serial_file_isolation_and_single_shard(tmp_path: Path) -> None:
    collected = _write(
        tmp_path / "c.txt",
        "\n".join(
            [
                "tests/test_a.py::test_1",
                "tests/test_b.py::test_1",
                "tests/test_c.py::test_1",
                "tests/test_serial_2.py::test_1",
                "tests/test_serial_1.py::test_1",
            ]
        )
        + "\n",
    )
    durations = _write(
        tmp_path / "d.json",
        json.dumps(
            {
                "tests/test_a.py": 10.0,
                "tests/test_b.py": 5.0,
                "tests/test_c.py": 4.0,
                "tests/test_serial_1.py": 1.0,
                "tests/test_serial_2.py": 2.0,
            }
        ),
    )
    serial = _write(
        tmp_path / "serial.txt",
        "# serial tests\n\ntests/test_serial_2.py\n./tests/test_serial_1.py\ntests/test_serial_1.py\ntests/test_absent.py\n",
    )

    res = _run(
        "plan",
        "--collected",
        str(collected),
        "--durations",
        str(durations),
        "--shards",
        "3",
        "--serial-file",
        str(serial),
    )
    assert res.returncode == 0
    assert "warning: serial file not in collected tests: tests/test_absent.py" in res.stderr
    shards = json.loads(res.stdout)["shards"]
    assert shards[0] == {
        "index": 0,
        "files": ["tests/test_serial_1.py", "tests/test_serial_2.py"],
        "weight": 3.0,
    }
    assert shards[1] == {"index": 1, "files": ["tests/test_a.py"], "weight": 10.0}
    assert shards[2] == {"index": 2, "files": ["tests/test_b.py", "tests/test_c.py"], "weight": 9.0}

    # With N=1, serial files remain first in shard 0 ahead of remaining files.
    res_one = _run(
        "plan",
        "--collected",
        str(collected),
        "--durations",
        str(durations),
        "--shards",
        "1",
        "--serial-file",
        str(serial),
    )
    assert res_one.returncode == 0
    single_files = json.loads(res_one.stdout)["shards"][0]["files"]
    assert single_files[:2] == ["tests/test_serial_1.py", "tests/test_serial_2.py"]
    assert single_files[2:] == ["tests/test_a.py", "tests/test_b.py", "tests/test_c.py"]


def test_plan_median_weight_for_unweighted_files(tmp_path: Path) -> None:
    collected = _write(
        tmp_path / "c.txt",
        "\n".join(
            [
                "tests/test_1.py::test_x",
                "tests/test_2.py::test_x",
                "tests/test_3.py::test_x",
                "tests/test_4.py::test_x",
                "tests/test_new_b.py::test_x",
                "tests/test_new_a.py::test_x",
            ]
        )
        + "\n",
    )
    # Known weights for collected files: [1, 3, 5, 9] -> median 4.0.
    # Stale deleted file (1000.0) must not skew the median.
    durations = _write(
        tmp_path / "d.json",
        json.dumps(
            {
                "tests/test_1.py": 1.0,
                "tests/test_2.py": 3.0,
                "tests/test_3.py": 5.0,
                "tests/test_4.py": 9.0,
                "tests/test_deleted.py": 1000.0,
            }
        ),
    )
    res = _run("plan", "--collected", str(collected), "--durations", str(durations), "--shards", "2")
    assert res.returncode == 0, res.stderr
    manifest = json.loads(res.stdout)
    assert manifest["unweighted_files"] == ["tests/test_new_a.py", "tests/test_new_b.py"]
    # Total weight = 1 + 3 + 5 + 9 + 4 + 4 = 26.0
    assert round(sum(s["weight"] for s in manifest["shards"]), 6) == 26.0

    # When no collected files have weights, median is 0.0 and all files are unweighted.
    empty_dur = _write(tmp_path / "empty.json", "{}")
    res_zero = _run("plan", "--collected", str(collected), "--durations", str(empty_dur), "--shards", "2")
    assert res_zero.returncode == 0
    zero_manifest = json.loads(res_zero.stdout)
    assert sum(s["weight"] for s in zero_manifest["shards"]) == 0.0
    assert len(zero_manifest["unweighted_files"]) == 6


def test_plan_json_node_id_aggregation_and_ambiguity(tmp_path: Path) -> None:
    collected = _write(
        tmp_path / "c.txt",
        "tests/test_a.py::test_1\ntests/test_a.py::test_2\ntests/test_b.py::test_1\n",
    )
    durations = _write(
        tmp_path / "d.json",
        json.dumps(
            {
                "tests/test_a.py::test_1": 1.25,
                "tests/test_a.py::test_2": 2.75,
                "tests/test_b.py": 1.5,
            }
        ),
    )
    res = _run("plan", "--collected", str(collected), "--durations", str(durations), "--shards", "2")
    assert res.returncode == 0, res.stderr
    shards = json.loads(res.stdout)["shards"]
    assert shards[0] == {"index": 0, "files": ["tests/test_a.py"], "weight": 4.0}
    assert shards[1] == {"index": 1, "files": ["tests/test_b.py"], "weight": 1.5}

    ambig = _write(
        tmp_path / "ambig.json",
        json.dumps({"tests/test_a.py": 5.0, "tests/test_a.py::test_1": 1.0}),
    )
    res_ambig = _run("plan", "--collected", str(collected), "--durations", str(ambig), "--shards", "2")
    assert res_ambig.returncode == 2
    assert "ambiguous" in res_ambig.stderr


def test_plan_junit_xml_parsing_and_error_cases(tmp_path: Path) -> None:
    collected = _write(
        tmp_path / "c.txt",
        "\n".join(
            [
                "tests/test_alpha.py::test_1",
                "tests/test_alpha.py::TestCls::test_2",
                "tests/sub/test_beta.py::test_1",
                "tests/a/test_dup.py::test_1",
                "tests/b/test_dup.py::test_1",
                "tests/test_unweighted.py::test_1",
            ]
        )
        + "\n",
    )
    junit = _write(
        tmp_path / "junit.xml",
        """<?xml version="1.0" encoding="utf-8"?>
<testsuites>
  <testsuite name="pytest" tests="5">
    <testcase classname="tests.test_alpha" name="test_1" time="1.5" />
    <testcase classname="tests.test_alpha.TestCls" name="test_2" time="2.5" />
    <testcase classname="test_beta" name="test_1" time="3.0" />
    <testcase classname="test_dup" name="ambiguous_should_not_match" time="99.0" />
    <testcase classname="ignored" name="with_file_attr" file="tests/a/test_dup.py" time="0.5" />
  </testsuite>
</testsuites>
""",
    )
    res = _run("plan", "--collected", str(collected), "--durations", str(junit), "--shards", "2")
    assert res.returncode == 0, res.stderr
    manifest = json.loads(res.stdout)
    # test_alpha=4.0, test_beta=3.0, a/test_dup=0.5 -> median of [0.5, 3.0, 4.0] = 3.0
    # b/test_dup and test_unweighted are unweighted (3.0 each), proving ambiguous test_dup did not match.
    assert manifest["unweighted_files"] == ["tests/b/test_dup.py", "tests/test_unweighted.py"]
    assert round(sum(s["weight"] for s in manifest["shards"]), 6) == 13.5

    # Reject DOCTYPE/ENTITY, missing time, negative time, and malformed XML.
    for name, body in [
        ("dtd.xml", '<!DOCTYPE foo [<!ENTITY x "y">]><testsuite/>'),
        ("notime.xml", '<testsuite><testcase classname="tests.test_alpha" name="t"/></testsuite>'),
        ("negtime.xml", '<testsuite><testcase classname="tests.test_alpha" name="t" time="-0.1"/></testsuite>'),
        ("nantime.xml", '<testsuite><testcase classname="tests.test_alpha" name="t" time="NaN"/></testsuite>'),
        ("badroot.xml", '<report><testcase classname="a" name="b" time="1"/></report>'),
        ("broken.xml", "<testsuite><testcase"),
    ]:
        bad = _write(tmp_path / name, body)
        bad_res = _run("plan", "--collected", str(collected), "--durations", str(bad), "--shards", "2")
        assert bad_res.returncode == 2, f"{name}: {bad_res.stderr}"


def test_plan_force_full_and_atomic_output(tmp_path: Path) -> None:
    collected = _write(
        tmp_path / "c.txt",
        "tests/test_b.py::test_1\ntests/test_a.py::test_1\ntests/test_serial.py::test_1\n",
    )
    serial = _write(tmp_path / "serial.txt", "tests/test_serial.py\n")
    out_file = tmp_path / "manifest.json"

    res = _run(
        "plan",
        "--collected",
        str(collected),
        "--shards",
        "4",
        "--serial-file",
        str(serial),
        "--force-full",
        "--output",
        str(out_file),
    )
    assert res.returncode == 0, res.stderr
    assert res.stdout == ""
    manifest = json.loads(out_file.read_text(encoding="utf-8"))
    assert manifest == {
        "version": 1,
        "shards": [
            {
                "index": 0,
                "files": ["tests/test_serial.py", "tests/test_a.py", "tests/test_b.py"],
                "weight": 0.0,
            }
        ],
        "unweighted_files": ["tests/test_a.py", "tests/test_b.py", "tests/test_serial.py"],
    }
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]

    missing_parent = _run(
        "plan",
        "--collected",
        str(collected),
        "--force-full",
        "--output",
        str(tmp_path / "no_such_dir" / "manifest.json"),
    )
    assert missing_parent.returncode == 2


def test_parse_collected_handles_warnings_and_complex_parametrized_ids() -> None:
    text = "\n".join(
        [
            "tests/test_ade_agent_mode.py::test_invalid[../x]",
            'tests/test_ade_agent_mode.py::test_json[0-{"error":{"message":"offline"}}]',
            "./tests/test_ade_agent_mode.py::test_space[a b]",
            "  /tmp/tests/test_foo.py:12: DeprecationWarning: foo::bar",
            "tests/test_foo.py:12: UserWarning: something::else",
            "-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html",
            "<Module tests/test_foo.py>",
            "= warnings summary =",
            "3 tests collected in 0.12s",
            "",
        ]
    )
    parsed = ats.parse_collected(text, "test")
    assert parsed == [
        "tests/test_ade_agent_mode.py::test_invalid[../x]",
        'tests/test_ade_agent_mode.py::test_json[0-{"error":{"message":"offline"}}]',
        "tests/test_ade_agent_mode.py::test_space[a b]",
    ]


def test_verify_ok_and_failure_modes(tmp_path: Path) -> None:
    canonical = _write(
        tmp_path / "canonical.txt",
        "tests/test_a.py::test_1\ntests/test_a.py::test_2\ntests/test_b.py::test_1\n",
    )
    manifest = _write(
        tmp_path / "manifest.json",
        json.dumps(
            {
                "version": 1,
                "shards": [
                    {"index": 0, "files": ["tests/test_a.py"], "weight": 1.0},
                    {"index": 1, "files": ["tests/test_b.py"], "weight": 1.0},
                ],
                "unweighted_files": [],
            }
        ),
    )
    shard0 = _write(tmp_path / "s0.txt", "tests/test_a.py::test_1\ntests/test_a.py::test_2\n")
    shard1 = _write(tmp_path / "s1.txt", "tests/test_b.py::test_1\n")

    ok = _run("verify", "--manifest", str(manifest), "--collected", str(canonical), "--collected-shard", str(shard0), str(shard1))
    assert ok.returncode == 0, ok.stderr
    assert "verify: ok (3 node IDs across 2 files in 2 shard(s))" in ok.stdout

    # Missing file from manifest
    partial_manifest = _write(
        tmp_path / "partial_manifest.json",
        json.dumps(
            {
                "version": 1,
                "shards": [{"index": 0, "files": ["tests/test_a.py"], "weight": 1.0}],
                "unweighted_files": [],
            }
        ),
    )
    miss_file = _run(
        "verify",
        "--manifest",
        str(partial_manifest),
        "--collected",
        str(canonical),
        "--collected-shard",
        str(shard0),
        str(shard1),
    )
    assert miss_file.returncode == 1
    assert "collected test files absent from manifest: 1" in miss_file.stderr
    assert "tests/test_b.py" in miss_file.stderr
    assert "shard count mismatch" in miss_file.stderr

    # Omitted and duplicated IDs capped at first 20 + counts
    many_canon_ids = [f"tests/test_a.py::test_{i:02d}" for i in range(25)]
    many_canon = _write(tmp_path / "many_canon.txt", "\n".join(many_canon_ids) + "\n")
    many_manifest = _write(
        tmp_path / "many_manifest.json",
        json.dumps({"version": 1, "shards": [{"index": 0, "files": ["tests/test_a.py"], "weight": 1.0}]}),
    )
    empty_shard = _write(tmp_path / "empty_shard.txt", "no tests collected in 0.01s\n")
    omit_res = _run(
        "verify",
        "--manifest",
        str(many_manifest),
        "--collected",
        str(many_canon),
        "--collected-shard",
        str(empty_shard),
    )
    assert omit_res.returncode == 1
    assert "omitted node IDs: 25" in omit_res.stderr
    assert "... (+5 more)" in omit_res.stderr

    # Cross-shard + intra-shard duplicates
    dup_s0 = _write(tmp_path / "dup_s0.txt", "tests/test_a.py::test_1\ntests/test_a.py::test_1\n")
    dup_s1 = _write(tmp_path / "dup_s1.txt", "tests/test_a.py::test_1\ntests/test_b.py::test_1\n")
    dup_res = _run(
        "verify",
        "--manifest",
        str(manifest),
        "--collected",
        str(canonical),
        "--collected-shard",
        str(dup_s0),
        str(dup_s1),
    )
    assert dup_res.returncode == 1
    assert "omitted node IDs: 1" in dup_res.stderr
    assert "tests/test_a.py::test_2" in dup_res.stderr
    assert "duplicated node IDs across shards: 1" in dup_res.stderr
    assert "tests/test_a.py::test_1 (x3)" in dup_res.stderr


@pytest.mark.parametrize(
    "bad_conclusion",
    ["failure", "cancelled", "skipped", None, "timed_out", "SUCCESS"],
)
def test_gate_rejects_each_bad_conclusion(tmp_path: Path, bad_conclusion: str | None) -> None:
    results = _write(
        tmp_path / "results.json",
        json.dumps(
            [
                {"shard": 0, "conclusion": "success"},
                {"shard": 1, "conclusion": bad_conclusion},
            ]
        ),
    )
    res = _run("gate", "--expected", "2", "--results", str(results))
    assert res.returncode == 1
    assert f"shard 1: conclusion={json.dumps(bad_conclusion)}" in res.stderr


def test_gate_ok_and_structural_failures(tmp_path: Path) -> None:
    ok_results = _write(
        tmp_path / "ok.json",
        json.dumps(
            [
                {"shard": 1, "conclusion": "success"},
                {"shard": 0, "conclusion": "success"},
            ]
        ),
    )
    ok = _run("gate", "--expected", "2", "--results", str(ok_results))
    assert ok.returncode == 0
    assert "gate: ok (2 shard(s) succeeded)" in ok.stdout

    # Missing, duplicate, extra, and failed combined -> one reason line per problem.
    bad_results = _write(
        tmp_path / "bad.json",
        json.dumps(
            [
                {"shard": 0, "conclusion": "success"},
                {"shard": 0, "conclusion": "failure"},
                {"shard": 3, "conclusion": "success"},
            ]
        ),
    )
    bad = _run("gate", "--expected", "3", "--results", str(bad_results))
    assert bad.returncode == 1
    lines = bad.stderr.strip().splitlines()
    assert "duplicate shard 0 (count=2)" in lines
    assert 'shard 0: conclusion="failure" (expected "success")' in lines
    assert "missing shard 1" in lines
    assert "missing shard 2" in lines
    assert "extra shard 3 (count=1)" in lines


def test_exit_2_on_non_utf8_empty_and_bad_usage(tmp_path: Path) -> None:
    binary = tmp_path / "binary.bin"
    binary.write_bytes(b"\xff\xfe\x00invalid")
    empty = _write(tmp_path / "empty.txt", "   \n")
    valid_c = _write(tmp_path / "c.txt", "tests/test_a.py::test_1\n")
    valid_d = _write(tmp_path / "d.json", '{"tests/test_a.py": 1.0}\n')
    bool_d = _write(tmp_path / "bool.json", '{"tests/test_a.py": true}\n')
    neg_d = _write(tmp_path / "neg.json", '{"tests/test_a.py": -1.0}\n')
    summary_only = _write(tmp_path / "summary.txt", "no tests collected in 0.01s\n")
    bad_gate_bool = _write(tmp_path / "gate_bool.json", '[{"shard": true, "conclusion": "success"}]\n')

    cases = [
        ("plan", "--collected", str(binary), "--durations", str(valid_d), "--shards", "1"),
        ("plan", "--collected", str(valid_c), "--durations", str(binary), "--shards", "1"),
        ("plan", "--collected", str(empty), "--durations", str(valid_d), "--shards", "1"),
        ("plan", "--collected", str(valid_c), "--durations", str(empty), "--shards", "1"),
        ("plan", "--collected", str(summary_only), "--durations", str(valid_d), "--shards", "1"),
        ("plan", "--collected", str(valid_c), "--durations", str(bool_d), "--shards", "1"),
        ("plan", "--collected", str(valid_c), "--durations", str(neg_d), "--shards", "1"),
        ("plan", "--collected", str(valid_c), "--durations", str(valid_d), "--shards", "0"),
        ("plan", "--collected", str(tmp_path / "missing.txt"), "--durations", str(valid_d), "--shards", "1"),
        ("plan", "--collected", str(valid_c)),
        ("gate", "--expected", "1", "--results", str(binary)),
        ("gate", "--expected", "1", "--results", str(empty)),
        ("gate", "--expected", "1", "--results", str(bad_gate_bool)),
        ("gate", "--expected", "0", "--results", str(valid_d)),
        ("verify", "--manifest", str(empty), "--collected", str(valid_c), "--collected-shard", str(valid_c)),
        ("verify", "--manifest", str(binary), "--collected", str(valid_c), "--collected-shard", str(valid_c)),
    ]
    for args in cases:
        res = _run(*args)
        assert res.returncode == 2, f"expected exit 2 for {args}, got {res.returncode}: {res.stderr}"


@pytest.mark.parametrize(
    "banner",
    [
        "==================================== ERRORS ====================================",
        "____________________ ERROR collecting tests/test_broken.py _____________________",
        "!!!!!!!!!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!!",
        "ERROR collecting tests/test_broken.py",
        "ERROR tests/test_broken.py - ImportError: boom",
        "ERROR: file or directory not found: tests/missing.py",
        "1 test collected, 1 error in 0.05s",
        "========================= 1 error in 0.05s =========================",
    ],
)
def test_parse_collected_fails_closed_on_collection_error_banners(tmp_path: Path, banner: str) -> None:
    errored = f"tests/test_ok.py::test_1\n{banner}\n"
    with pytest.raises(ats.InputError):
        ats.parse_collected(errored, "--collected")

    cfile = _write(tmp_path / "errored.txt", errored)
    dfile = _write(tmp_path / "d.json", '{"tests/test_ok.py": 1.0}\n')
    res = _run("plan", "--collected", str(cfile), "--durations", str(dfile), "--shards", "1")
    assert res.returncode == 2


def test_verify_enforces_contiguous_indices_and_per_shard_membership(tmp_path: Path) -> None:
    canon = ["tests/test_serial.py::test_s", "tests/test_par.py::test_p"]
    canon_file = _write(tmp_path / "canon.txt", "\n".join(canon) + "\n")

    # 1. Non-contiguous / out-of-order shard indices fail closed (exit 2 via CLI, False via API).
    for bad_indices in ([0, 5], [1, 0]):
        bad_manifest_json = json.dumps(
            {
                "version": 1,
                "shards": [
                    {"index": bad_indices[0], "files": ["tests/test_serial.py"], "weight": 1.0},
                    {"index": bad_indices[1], "files": ["tests/test_par.py"], "weight": 1.0},
                ],
            }
        )
        with pytest.raises(ats.InputError):
            ats._parse_manifest(bad_manifest_json, "--manifest")
        ok_raw, probs_raw = ats.verify_shards(
            [
                {"index": bad_indices[0], "files": ["tests/test_serial.py"]},
                {"index": bad_indices[1], "files": ["tests/test_par.py"]},
            ],
            canon,
            [["tests/test_serial.py::test_s"], ["tests/test_par.py::test_p"]],
        )
        assert ok_raw is False
        assert any("contiguous 0..1" in p for p in probs_raw)

        bad_m_path = _write(tmp_path / f"bad_m_{bad_indices[0]}_{bad_indices[1]}.json", bad_manifest_json)
        s0 = _write(tmp_path / "s0.txt", "tests/test_serial.py::test_s\n")
        s1 = _write(tmp_path / "s1.txt", "tests/test_par.py::test_p\n")
        res_bad_m = _run(
            "verify",
            "--manifest",
            str(bad_m_path),
            "--collected",
            str(canon_file),
            "--collected-shard",
            str(s0),
            str(s1),
        )
        assert res_bad_m.returncode == 2

    # 2. Serial-file misplacement: shard 0 collects 0 tests while shard 1 runs both serial + parallel!
    valid_m = _write(
        tmp_path / "valid_m.json",
        json.dumps(
            {
                "version": 1,
                "shards": [
                    {"index": 0, "files": ["tests/test_serial.py"], "weight": 1.0},
                    {"index": 1, "files": ["tests/test_par.py"], "weight": 1.0},
                ],
            }
        ),
    )
    empty_s0 = _write(tmp_path / "empty_s0.txt", "no tests collected in 0.01s\n")
    both_s1 = _write(tmp_path / "both_s1.txt", "\n".join(canon) + "\n")
    misplaced_res = _run(
        "verify",
        "--manifest",
        str(valid_m),
        "--collected",
        str(canon_file),
        "--collected-shard",
        str(empty_s0),
        str(both_s1),
    )
    assert misplaced_res.returncode == 1
    assert "shard 0 missing assigned manifest files: 1" in misplaced_res.stderr
    assert "shard 1 collected node IDs outside its manifest files: 1" in misplaced_res.stderr

    # 3. Swapped shard collections also fail verification (exit 1).
    s0_ok = _write(tmp_path / "s0_ok.txt", "tests/test_serial.py::test_s\n")
    s1_ok = _write(tmp_path / "s1_ok.txt", "tests/test_par.py::test_p\n")
    swapped_res = _run(
        "verify",
        "--manifest",
        str(valid_m),
        "--collected",
        str(canon_file),
        "--collected-shard",
        str(s1_ok),
        str(s0_ok),
    )
    assert swapped_res.returncode == 1
    assert "shard 0 collected node IDs outside its manifest files" in swapped_res.stderr
    assert "shard 1 collected node IDs outside its manifest files" in swapped_res.stderr


def test_junit_cdata_comments_module_skips_and_bounded_read(tmp_path: Path) -> None:
    xml_ok = """<?xml version="1.0" encoding="utf-8"?>
<!-- comment mentioning <!DOCTYPE html> and <!ENTITY foo "bar"> -->
<testsuite name="pytest">
  <testcase classname="tests.test_a" name="test_html" time="1.25">
    <system-out><![CDATA[<!DOCTYPE html><html></html>]]></system-out>
  </testcase>
  <testcase classname="" name="tests.test_skip" time="0.001">
    <skipped message="module-level skip" />
  </testcase>
  <testcase classname="" file="tests/test_b.py" name="tests.test_b" time="0.75">
    <skipped message="module-level skip with file" />
  </testcase>
  <testcase classname="" name="" time="0.001">
    <skipped message="anonymous collector skip" />
  </testcase>
</testsuite>
"""
    durs = ats.parse_durations(xml_ok, "--durations", ["tests/test_a.py", "tests/test_b.py"])
    assert durs["tests/test_a.py"] == ats.Decimal("1.25")
    assert durs["tests/test_b.py"] == ats.Decimal("0.75")

    # Real DTD after comment is still rejected.
    with pytest.raises(ats.InputError):
        ats.parse_durations(
            '<!-- comment --><!DOCTYPE testsuite [<!ENTITY x "y">]><testsuite/>',
            "--durations",
            ["tests/test_a.py"],
        )

    # Bounded _read_utf8 rejects files exceeding max_bytes.
    big = _write(tmp_path / "big.txt", "a" * 128)
    assert ats._read_utf8(str(big), "--collected", max_bytes=128) == "a" * 128
    with pytest.raises(ats.InputError, match="exceeds maximum size"):
        ats._read_utf8(str(big), "--collected", max_bytes=127)


@pytest.mark.parametrize(
    "bad_path",
    [
        "..",
        "../escape.py",
        "tests/../../escape.py",
        "tests/../test_a.py",
        "/etc/passwd.py",
        "\\abs\\test_a.py",
        "C:\\repo\\tests\\test_a.py",
        "-s.py",
        "./-s.py",
        "--collect-only.py",
        "tests/-s.py",
    ],
)
def test_normalize_rel_path_rejects_traversal_absolute_and_leading_dash(
    tmp_path: Path, bad_path: str
) -> None:
    with pytest.raises(ats.InputError):
        ats.normalize_rel_path(bad_path, source="test")

    if ":" not in bad_path and not bad_path.startswith("--"):
        cfile = _write(tmp_path / "bad_c.txt", f"{bad_path}::test_1\n")
        res = _run("plan", "--collected", str(cfile), "--force-full")
        assert res.returncode == 2


def test_json_durations_rejects_duplicate_normalized_node_ids() -> None:
    with pytest.raises(ats.InputError, match="duplicate normalized node ID"):
        ats.parse_durations(
            json.dumps({"./tests/test_a.py::test_1": 1.0, "tests/test_a.py::test_1": 2.0}),
            "--durations",
            ["tests/test_a.py"],
        )


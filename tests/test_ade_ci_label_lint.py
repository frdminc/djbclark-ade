import json
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest

TOOL = Path(__file__).resolve().parents[1] / "bin/ade-ci-label-lint"


def run(*args):
    return subprocess.run([sys.executable, str(TOOL), *map(str, args)], capture_output=True, text=True)


def workflow(tmp_path, source, name="ci.yml"):
    directory = tmp_path / ".github" / "workflows"
    directory.mkdir(parents=True, exist_ok=True)
    file = directory / name
    file.write_text(textwrap.dedent(source).lstrip("\n"), encoding="utf-8")
    return file


@pytest.mark.parametrize("label", [
    "ubuntu-latest", "ubuntu-24.04", "ubuntu-22.04", "ubuntu-20.04",
    "ubuntu-slim", "ubuntu-24.04-arm", "ubuntu-22.04-arm", "ubuntu-26.04",
    "ubuntu-26.04-arm", "ubuntu-latest-8-cores",
    "macos-26", "macos-latest", "windows-2025", "windows-latest",
])
def test_hosted_labels(tmp_path, label):
    path = workflow(tmp_path, f"jobs:\n  build:\n    runs-on: {label}\n")
    result = run("--private", "--json", tmp_path, path)
    assert result.returncode == 1
    assert json.loads(result.stdout) == {
        "violations": [{"path": str(path), "line": 3, "job": "build", "label": label}],
        "errors": [],
    }


def test_sequences_mapping_matrix_and_non_job_text(tmp_path):
    workflow(tmp_path, """
        jobs:
          flow:
            runs-on: [self-hosted, ubuntu-22.04]
          block:
            runs-on:
              - self-hosted
              - windows-latest
          group:
            runs-on:
              group: private-group
              labels: macos-latest
          matrix:
            strategy:
              matrix:
                os: [self-hosted, ubuntu-24.04]
                unrelated: [ubuntu-20.04]
                include:
                  - os: macos-26
            runs-on: "${{ matrix['os'] }}"
          step:
            runs-on: self-hosted
            steps:
              - run: |
                  runs-on: ubuntu-latest
        """, "ci.yaml")
    result = run("--private", "--json", tmp_path)
    assert result.returncode == 1
    assert [item["label"] for item in json.loads(result.stdout)["violations"]] == [
        "ubuntu-22.04", "windows-latest", "macos-latest", "ubuntu-24.04", "macos-26",
    ]


def test_overrides_and_allowed_labels(tmp_path):
    workflow(tmp_path, """
        jobs:
          scalar:
            runs-on: 'ubuntu-latest' # ade-ci-label-lint: allow-hosted migration
          list:
            runs-on: [ubuntu-24.04, macos-26] # ade-ci-label-lint: allow-hosted migration
          block:
            runs-on: # ade-ci-label-lint: allow-hosted migration
              - ubuntu-22.04
          item:
            runs-on:
              - windows-latest # ade-ci-label-lint: allow-hosted migration
              - self-hosted
          allowed:
            runs-on: [self-hosted, blacksmith-2vcpu-ubuntu-2404, warp-ubuntu]
          called:
            uses: owner/repo/.github/workflows/test.yml@main
        """)
    assert run("--private", tmp_path).returncode == 0

    path = workflow(tmp_path, """
        jobs:
          missing-reason:
            runs-on: ubuntu-latest # ade-ci-label-lint: allow-hosted
          fake:
            runs-on:
              - ubuntu-latest
              - 'label # ade-ci-label-lint: allow-hosted fake'
        """, "extra.yml")
    result = run("--private", path)
    assert result.returncode == 1
    assert "missing-reason" in result.stdout
    assert "fake" in result.stdout
    assert run(path).returncode == 0
    assert run("--private", "--allow-hosted", path).returncode == 0


def test_bad_input_and_no_workflows(tmp_path):
    assert run("--private", tmp_path).returncode == 0
    assert run("--private").returncode == 2
    assert run("--private", tmp_path / "absent.yml").returncode == 2
    path = workflow(tmp_path, "jobs: [")
    result = run("--private", "--json", path)
    assert result.returncode == 2
    report = json.loads(result.stdout)
    assert report["violations"] == []
    assert str(path) in report["errors"][0]


@pytest.mark.parametrize("target_exists", [True, False])
@pytest.mark.parametrize("kind", ["file", "workflows", "github"])
def test_symlinks_are_rejected(tmp_path, target_exists, kind):
    repo = tmp_path / "repo"
    target = tmp_path / "outside"
    if kind == "file":
        link = repo / ".github" / "workflows" / "escape.yml"
        if target_exists:
            target.write_text("outside-content: [secret", encoding="utf-8")
    else:
        link = repo / ".github"
        if kind == "workflows":
            link /= "workflows"
        if target_exists:
            directory = target / "workflows" if kind == "github" else target
            directory.mkdir(parents=True)
            (directory / "escape.yml").write_text("outside-content: [secret", encoding="utf-8")
    link.parent.mkdir(parents=True)
    link.symlink_to(target, target_is_directory=kind != "file")
    for path in (repo, repo / ".github" / "workflows" / "escape.yml"):
        result = run("--private", "--json", path)
        assert result.returncode == 2
        assert "symlink" in json.loads(result.stdout)["errors"][0]
        assert "outside-content" not in result.stdout


@pytest.mark.parametrize("format_args", [[], ["--json"]])
def test_yaml_diagnostic_does_not_expose_source(tmp_path, format_args):
    path = workflow(tmp_path, "TOP_SECRET_KEY: [unclosed_token_12345")
    result = run("--private", *format_args, path)
    assert result.returncode == 2
    diagnostic = json.loads(result.stdout)["errors"][0] if format_args else result.stderr
    assert str(path) in diagnostic
    assert "invalid YAML (ParserError) at line 1, column" in diagnostic
    assert "TOP_SECRET_KEY" not in diagnostic
    assert "unclosed_token_12345" not in diagnostic


@pytest.mark.parametrize("source", [
    "jobs: " + "[" * 100 + "null" + "]" * 100,
    "cycle: &cycle [*cycle]\njobs: {}",
    "base: &n0 [self-hosted]\n" + "".join(
        f"node{i}: &n{i} [*n{i-1}, *n{i-1}, *n{i-1}, *n{i-1}]\n" for i in range(1, 10)
    ) + "jobs: {}",
])
def test_yaml_bounds(tmp_path, source):
    result = run("--private", "--json", workflow(tmp_path, source))
    assert result.returncode == 2
    assert "node/depth limit" in json.loads(result.stdout)["errors"][0]


@pytest.mark.parametrize(("matrix", "runner", "expected"), [
    ("{os: [[self-hosted, linux], [ubuntu-24.04]]}", "${{ matrix.os }}", "ubuntu-24.04"),
    ("{include: [{os: [self-hosted, ubuntu-24.04]}]}", "${{ matrix.os }}", "ubuntu-24.04"),
    ("{os: [ubuntu-24.04]}", "' ${{ matrix.os }} '", "ubuntu-24.04"),
    ("{os: [ubuntu-24.04]}", '"${{ matrix[ \'os\' ] }}"', "ubuntu-24.04"),
    ("{include: [{runner: {os: macos-26}}]}", "${{ matrix.runner.os }}", "macos-26"),
    ("{runner: [{os: [windows-latest]}]}", """'${{ matrix.runner[ "os" ] }}'""", "windows-latest"),
    ("{runner: {os: [ubuntu-24.04]}}", "${{ matrix.runner.os }}", "ubuntu-24.04"),
    ("{}", "[self-hosted, [linux, [ubuntu-24.04]]]", "ubuntu-24.04"),
    ("{}", "|\n      ubuntu-latest", "ubuntu-latest"),
    ("{}", ">\n      ubuntu-latest", "ubuntu-latest"),
])
def test_nested_and_padded_runner_labels(tmp_path, matrix, runner, expected):
    path = workflow(tmp_path, f"jobs:\n  build:\n    strategy:\n      matrix: {matrix}\n    runs-on: {runner}\n")
    result = run("--private", "--json", path)
    assert result.returncode == 1
    assert [violation["label"] for violation in json.loads(result.stdout)["violations"]] == [expected]


@pytest.mark.parametrize("source", [
    "jobs: {}\njobs: {build: {runs-on: ubuntu-latest}}",
    "jobs: {build: {runs-on: {labels: self-hosted, labels: ubuntu-latest}}}",
    "jobs: {build: {strategy: {matrix: {}, matrix: {os: [ubuntu-latest]}}}}",
    "jobs: { [a, b]: { runs-on: ubuntu-latest } }",
    "jobs: {42: {runs-on: ubuntu-latest}}",
    "jobs: {null: {runs-on: ubuntu-latest}}",
    "jobs: {~: {runs-on: ubuntu-latest}}",
    """jobs: {on: {runs-on: self-hosted}, "on": {runs-on: ubuntu-latest}}""",
    "jobs: {off: {runs-on: self-hosted}, off: {runs-on: ubuntu-latest}}",
])
def test_invalid_mapping_keys(tmp_path, source):
    result = run("--private", "--json", workflow(tmp_path, source))
    assert result.returncode == 2
    assert "key at line" in json.loads(result.stdout)["errors"][0]
    assert not result.stderr


def test_mapping_labels_header_waiver(tmp_path):
    path = workflow(tmp_path, """
        jobs:
          build:
            runs-on:
              group: private-group
              labels: # ade-ci-label-lint: allow-hosted migration
                - ubuntu-latest
        """)
    assert run("--private", path).returncode == 0


def test_repeated_matrix_lookup_is_bounded(tmp_path):
    labels = "\n".join("      - ${{ matrix.os }}" for _ in range(150))
    items = ", ".join(["self-hosted"] * 150)
    path = workflow(tmp_path, f"jobs:\n  build:\n    strategy:\n      matrix: {{os: [{items}]}}\n    runs-on:\n{labels}\n")
    result = run("--private", "--json", path)
    assert result.returncode == 2
    assert "matrix runner lookup exceeds traversal limit" in json.loads(result.stdout)["errors"][0]


@pytest.mark.parametrize("explicit", [False, True])
def test_symlinked_ancestor_above_repo_is_allowed(tmp_path, explicit):
    repo = tmp_path / "private" / "repo"
    path = workflow(repo, "jobs: {build: {runs-on: ubuntu-latest}}")
    alias = tmp_path / "host-alias"
    alias.symlink_to(repo.parent, target_is_directory=True)
    argument = alias / repo.name
    if explicit:
        argument /= path.relative_to(repo)
    result = run("--private", "--json", argument)
    assert result.returncode == 1
    assert [violation["label"] for violation in json.loads(result.stdout)["violations"]] == ["ubuntu-latest"]


def test_explicit_parent_traversal_through_workflow_symlink_is_rejected(tmp_path):
    repo = tmp_path / "repo"
    workflow(repo, "jobs: {}")
    outside = tmp_path / "outside" / "child"
    outside.mkdir(parents=True)
    (outside.parent / "escape.yml").write_text("jobs: {}", encoding="utf-8")
    alias = repo / ".github" / "workflows" / "alias"
    alias.symlink_to(outside, target_is_directory=True)
    result = run("--private", "--json", alias / ".." / "escape.yml")
    assert result.returncode == 2
    assert "symlink" in json.loads(result.stdout)["errors"][0]


@pytest.mark.parametrize(("matrix", "selector"), [
    ("{OS: [ubuntu-24.04]}", "matrix.os"),
    ("{OS: [ubuntu-24.04]}", "MATRIX.os"),
    ("{include: [{Runner: {OS: ubuntu-24.04}}]}", "MaTrIx.runner.os"),
])
def test_matrix_selectors_match_case_insensitively(tmp_path, matrix, selector):
    path = workflow(tmp_path, f"jobs:\n  build:\n    strategy:\n      matrix: {matrix}\n    runs-on: ${{{{ {selector} }}}}\n")
    result = run("--private", "--json", path)
    assert result.returncode == 1
    assert [violation["label"] for violation in json.loads(result.stdout)["violations"]] == ["ubuntu-24.04"]


@pytest.mark.parametrize("job_id", ["on", "off", "yes", "no", "true", "false", "y", "n"])
@pytest.mark.parametrize(("label", "exit_code"), [("self-hosted", 0), ("ubuntu-latest", 1)])
def test_unquoted_boolean_like_job_ids(tmp_path, job_id, label, exit_code):
    path = workflow(tmp_path, f"jobs: {{{job_id}: {{runs-on: {label}}}}}")
    result = run("--private", "--json", path)
    assert result.returncode == exit_code
    report = json.loads(result.stdout)
    assert report["errors"] == []
    assert [violation["job"] for violation in report["violations"]] == ([job_id] if exit_code else [])


@pytest.mark.parametrize(("expression", "violation"), [
    ("${{ vars.CI_RUNNER || 'groundbox-2vcpu-ubuntu-2404' }}", None),
    ("${{ vars.CI_RUNNER || 'groundbox-flex-2vcpu' }}", None),
    ('${{ VaRs.ci_runner||"ubicloud-standard-2-ubuntu-2404"}}', None),
    ("${{ vars.CI_RUNNER || 'blacksmith-2vcpu-ubuntu-2404' }}", None),
    ("${{ vars.CI_RUNNER || 'self-hosted' }}", None),
    ("${{ vars.CI_RUNNER || 'ubuntu-latest' }}", "ubuntu-latest"),
    ('${{ VARS.CI_RUNNER || "ubuntu-24.04" }}', "ubuntu-24.04"),
    ("${{  VaRs.ci_runner||'macos-26'}}", "macos-26"),
    ('${{ vars.CI_RUNNER || "windows-latest" }}', "windows-latest"),
    ("${{ vars.CI_RUNNER || 'ubuntu-latest' }} # ade-ci-label-lint: allow-hosted approved runner", None),
    ("${{ vars.CI_RUNNER || 'ubuntu-latest' }} # ade-ci-label-lint: allow-hosted", "ubuntu-latest"),
    ("${{ vars['CI_RUNNER'] || 'ubuntu-latest' }}", "ubuntu-latest"),
    ('${{ vars["CI_RUNNER"] || "macos-26" }}', "macos-26"),
    ("${{ VaRs[ 'ci_runner' ] || 'groundbox-flex-2vcpu' }}", None),
    ('${{ vars["CI_RUNNER"] || "ade-linux-x64" }}', None),
    ('${{ vars["CI_RUNNER"] || "ubuntu-latest" }} # ade-ci-label-lint: allow-hosted approved runner', None),
])
def test_variable_default(tmp_path, expression, violation):
    path = workflow(tmp_path, f"jobs:\n  build:\n    runs-on: {expression}\n")
    result = run("--private", "--json", path)
    assert result.returncode == (1 if violation else 0)
    assert json.loads(result.stdout) == {
        "violations": [{"path": str(path), "line": 3, "job": "build", "label": violation}] if violation else [],
        "errors": [],
    }

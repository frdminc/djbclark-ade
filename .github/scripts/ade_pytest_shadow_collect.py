"""Opt-in pytest outcome capture for ADE shadow evidence; never selects tests."""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import tempfile
from pathlib import Path

import pytest

PLUGIN = "ade_pytest_shadow_collect"
SPEC = importlib.util.spec_from_file_location(
    "shadow_evidence", Path(__file__).with_name("pytest-shadow-evidence.py")
)
evidence = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evidence)


def checked_head(root):
    return subprocess.check_output(
        ["git", "rev-parse", "--verify", "HEAD"], cwd=root, stderr=subprocess.DEVNULL,
        timeout=2, text=True,
    ).strip()


def full_invocation(config):
    """Only the normal named suite and explicit collector invocation qualify."""
    return (
        config.invocation_params.dir == config.rootpath
        and tuple(config.invocation_params.args) in (("tests/", "-q"), ("tests/", "-q", "-p", PLUGIN))
        and not os.environ.get("PYTEST_ADDOPTS")
        and not config.getini("addopts")
        and not config.getoption("numprocesses", default=0)
    )


def terminal(phases):
    setup, call, teardown = (phases.get(phase) for phase in ("setup", "call", "teardown"))
    if setup is None or teardown is None or (setup == "passed") != (call is not None):
        return None
    if setup == "failed" or teardown == "failed":
        return "error"
    if call == "failed":
        return "failed"
    if "skipped" in (setup, call, teardown):
        return "skipped"
    return "passed"


def publish_once(path, record):
    # A stalled/failed writer must never replace evidence for another attempt.
    data = json.dumps(record, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(data) > evidence.MAX_INPUT:
        return
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".ade-shadow-", delete=False) as handle:
            temp = Path(handle.name)
            handle.write(data)
        os.link(temp, path)  # Atomic and fails if the final filename exists.
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


class Collector:
    def __init__(self, identity, path, before_run=None):
        self.before_run = before_run
        self.identity = identity
        self.path = path
        self.catalog = None
        self.invalid = False
        self.finished_collection = False
        self.phases = {}

    def ids(self, items):
        if not 0 < len(items) <= evidence.MAX_COLLECTED:
            self.invalid = True
            return set()
        if not all(evidence.valid_node(item.nodeid) for item in items):
            self.invalid = True
            return set()
        ids = {evidence.digest(item.nodeid) for item in items}
        if len(ids) != len(items):
            self.invalid = True
        return ids

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_collection_modifyitems(self, items):
        if self.catalog is not None:
            self.invalid = True
        self.catalog = self.ids(items)
        yield
        if self.ids(items) != self.catalog:
            self.invalid = True

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_collection_finish(self, session):
        yield
        self.finished_collection = bool(self.catalog) and self.ids(session.items) == self.catalog
        if self.before_run is not None and self.finished_collection and not self.invalid:
            try:
                # Same observed full invocation, before test results are known.
                # The raw catalogue never leaves process memory.
                self.before_run(session.config.rootpath, [item.nodeid for item in session.items])
            except Exception:  # noqa: BLE001 - optional predictor failure cannot change required pytest
                pass

    def pytest_collectreport(self, report):
        # Module/collector skip/failure is not a per-item skip. Its missing
        # nodes cannot certify full-suite collection.
        if report.outcome != "passed":
            self.invalid = True

    def pytest_deselected(self, items):
        if items:
            self.invalid = True

    def pytest_runtest_logreport(self, report):
        if self.invalid:
            return
        if not evidence.valid_node(report.nodeid):
            self.invalid = True
            return
        node = evidence.digest(report.nodeid)
        if (not self.finished_collection or not self.catalog or node not in self.catalog
                or report.outcome not in ("passed", "failed", "skipped")
                or report.when not in ("setup", "call", "teardown")):
            # A retry/repeated phase is not a proven terminal history yet.
            self.invalid = True
            return
        phases = self.phases.setdefault(node, {})
        if report.when in phases:
            self.invalid = True
            return
        phases[report.when] = report.outcome

    @pytest.hookimpl(hookwrapper=True, tryfirst=True)
    def pytest_sessionfinish(self, session):
        yield
        try:
            exit_code = int(session.exitstatus)
            complete = (
                not self.invalid and self.finished_collection and self.catalog is not None
                and session.testscollected == len(self.catalog)
                and self.phases.keys() == self.catalog and exit_code in (0, 1)
                and checked_head(session.config.rootpath) == self.identity["tested_sha"]
            )
            results = []
            if complete:
                for node, phases in sorted(self.phases.items()):
                    status = terminal(phases)
                    if status is None:
                        complete = False
                        results = []
                        break
                    results.append([node, status])
            publish_once(self.path, {
                "schema": evidence.SCHEMA, "identity": self.identity, "node_encoding": "sha256",
                "session_complete": complete, "pytest_exit": exit_code,
                "collected": len(self.catalog or ()), "results": results,
            })
        except (OSError, ValueError, subprocess.SubprocessError):
            # Missing or unsuitable evidence is unknown, without changing pytest.
            return


class Enrollment:
    """Programmatic plugin loading without extra pytest CLI arguments or PYTHONPATH."""
    def __init__(self, record, path, before_run=None):
        self.before_run = before_run
        self.record = record
        self.path = path

    def pytest_configure(self, config):
        if not full_invocation(config):
            return
        try:
            evidence.validate_identity(self.record)
            if checked_head(config.rootpath) != self.record["tested_sha"]:
                return
        except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
            return
        config.pluginmanager.register(Collector(self.record, self.path, self.before_run))


def pytest_configure(config):
    identity = os.environ.get("ADE_SHADOW_IDENTITY")
    outcome = os.environ.get("ADE_SHADOW_OUTCOME")
    if not identity or not outcome or not full_invocation(config):
        return
    try:
        record = evidence.read_input(Path(identity))
    except (OSError, ValueError, RecursionError):
        return
    Enrollment(record, Path(outcome)).pytest_configure(config)

#!/usr/bin/env python3
"""ci_capacity_fallback: shared CI runner capacity fallback router and policy engine.

Solves: classify GitHub Actions runner capacity exhaustion separately from test failures, cap initial hosted
acquisition retries per exact (repo, head_sha, job), predict local UI impact for isolated local VM admission,
coordinate 5-minute cooldown + final hosted retry, evaluate WarpBuild fallback SKU/cost/eligibility and
time-limited operator approval tokens (scope, expiry, budget, dedup) with zero secret reads or token logging,
and present optional user-chosen app closures without automatic app quits.

Usage:
    ci-capacity-fallback decide --repo OWNER/NAME --head 40HEX --job JOB --runner-label LABEL [options]
    ci-capacity-fallback record --repo OWNER/NAME --head 40HEX --job JOB --attempt ID --source SRC --classification CLS
    ci-capacity-fallback classify --input JSON_FILE

See docs/ci-runners.md and docs/approval-window.md.
"""
from __future__ import annotations

import argparse
import asyncio
import dataclasses
import fcntl
import fnmatch
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time
import tomllib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = ROOT / "config" / "ci-capacity.toml"
DEFAULT_STATE_DIR = Path.home() / ".local" / "state" / "load-watch"

HEAD_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$")
SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/ -]{0,127}$")
GATE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
WORKFLOW_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.ya?ml$")
JOB_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,99}$")
BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
APPROVAL_GATE_TIMEOUT_S = 5.0

# Patterns identifying GitHub-hosted runner acquisition / capacity exhaustion when zero steps ran.
# Intentionally excludes "no matching runner" (often a runs-on label typo/misconfiguration).
CAPACITY_ANNOTATION_RE = re.compile(
    r"(?:"
    r"no\s+hosted\s+runner"
    r"|unable\s+to\s+acquire\s+(?:a\s+)?runner"
    r"|runner\s+acquisition"
    r"|job\s+was\s+not\s+acquired\s+by\s+(?:a\s+)?runner"
    r"|the\s+job\s+was\s+not\s+acquired"
    r"|could\s+not\s+be\s+provisioned"
    r"|hosted\s+runner\s+(?:is\s+)?unavailable"
    r"|runner\s+capacity"
    r")",
    re.IGNORECASE,
)

RUNNING_STATUSES = frozenset({"queued", "in_progress", "waiting", "pending", "requested"})
VALID_CLASSIFICATIONS = frozenset({"capacity", "test_failure", "running", "success", "cancelled", "other"})
VALID_SOURCES = frozenset({"github_hosted", "local_vm", "warpbuild"})
VALID_VM_KINDS = frozenset({"tart", "container", "none"})

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+")


def _clean(text: Any, limit: int = 200) -> str:
    if not isinstance(text, str):
        return ""
    return _CTRL_RE.sub(" ", text).strip()[:limit]


def _finite(val: Any) -> Optional[float]:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    f = float(val)
    return f if math.isfinite(f) else None


def _safe_ts(val: Any, default: float = 0.0) -> float:
    f = _finite(val)
    return default if f is None else f


def validate_repo(repo: str) -> str:
    if not isinstance(repo, str) or not REPO_RE.fullmatch(repo.strip()):
        raise ValueError(f"invalid repository OWNER/NAME: {repo!r}")
    return repo.strip()


def validate_head_sha(head_sha: str) -> str:
    if not isinstance(head_sha, str):
        raise ValueError("head_sha must be a 40-hex commit SHA")
    low = head_sha.strip().lower()
    if not HEAD_SHA_RE.fullmatch(low):
        raise ValueError(f"head_sha must be an exact 40-hex commit SHA: {head_sha!r}")
    return low


def validate_job(job: str) -> str:
    if not isinstance(job, str) or not SAFE_IDENT_RE.fullmatch(job.strip()):
        raise ValueError(f"invalid job identifier: {job!r}")
    return job.strip()


def job_key_str(repo: str, head_sha: str, job: str) -> str:
    """Canonical exact-head key for attempts and dispatch deduplication."""
    return json.dumps([validate_repo(repo).lower(), validate_head_sha(head_sha), validate_job(job)])


def dedup_digest(repo: str, head_sha: str, job: str) -> str:
    return hashlib.sha256(job_key_str(repo, head_sha, job).encode("utf-8")).hexdigest()[:16]


# Optional host signals: (HostPressure field, policy field, "max"|"min" bound, short name).
HOST_SIGNALS = (
    ("event_loop_delay_ms", "max_event_loop_delay_ms", "max", "event-loop-delay"),
    ("swap_used_fraction", "max_swap_used_fraction", "max", "swap-used"),
    ("compressor_fraction", "max_compressor_fraction", "max", "compressor-size"),
    ("cpu_speed_limit_pct", "min_cpu_speed_limit_pct", "min", "thermal-limit"),
    ("psi_cpu_some_avg10", "max_psi_cpu_some_avg10", "max", "psi-cpu"),
    ("psi_memory_some_avg10", "max_psi_memory_some_avg10", "max", "psi-memory"),
    ("psi_io_some_avg10", "max_psi_io_some_avg10", "max", "psi-io"),
)


# ------------------------------------------------------------------ policy config


@dataclass(frozen=True)
class WarpSku:
    hosted_labels: Tuple[str, ...]
    sku: str
    platform: str
    arch: str
    vcpus: int
    ram_gb: int
    rate_per_min_usd: float
    min_billable_minutes: int
    rate_source: str


@dataclass(frozen=True)
class FreeCloudProvider:
    name: str
    free_minutes_per_month: int
    default_label: str
    labels: Tuple[str, ...]
    rate_per_min_usd: float
    no_card_advertised: bool
    enabled: bool
    docs_url: str
    flex_default_label: Optional[str] = None
    disabled_reason: str = "disabled"
    billing_credit_usd_per_month: Optional[float] = None
    invoice_credit_unverified: bool = False
    card_required: bool = False


@dataclass(frozen=True)
class PrivateFreeCloudPolicy:
    fallback_order: Tuple[str, ...]
    runner_variable: str
    owned_overflow_label: str
    no_card_policy: bool
    allowed_orgs: Tuple[str, ...]
    providers: Tuple[FreeCloudProvider, ...]


@dataclass(frozen=True)
class CapacityPolicy:
    initial_hosted_attempts: int = 2
    cooldown_seconds: int = 300
    post_cooldown_hosted_attempts: int = 1
    running_stale_seconds: int = 7200
    max_load_per_core: float = 5.0
    max_compressor_churn_pages_s: float = 60000.0
    max_pageins_s: float = 150.0
    max_swapins_s: float = 20.0
    min_available_mb: float = 1000.0
    ui_headroom_margin_mb: float = 2048.0
    max_foreground_stall_ms: float = 250.0
    default_peak_ram_mb: float = 4096.0
    default_peak_cores: float = 2.0
    default_duration_min: float = 10.0
    approval_gate_name: str = "load-watch-ci-warpbuild-fallback"
    allowed_orgs: Tuple[str, ...] = ("frdminc",)
    monthly_budget_usd: float = 10.0
    max_single_job_usd: float = 2.0
    allowed_events: Tuple[str, ...] = ("push", "pull_request", "workflow_dispatch", "schedule")
    skus: Tuple[WarpSku, ...] = ()
    max_event_loop_delay_ms: float = 100.0
    max_swap_used_fraction: float = 0.95
    max_compressor_fraction: float = 0.50
    min_cpu_speed_limit_pct: float = 80.0
    max_psi_cpu_some_avg10: float = 60.0
    max_psi_memory_some_avg10: float = 10.0
    max_psi_io_some_avg10: float = 40.0
    pools: Tuple[Tuple[str, str], ...] = ()
    hosted_only_branches: Tuple[str, ...] = ()
    opt_ins: Tuple["DispatchOptIn", ...] = ()
    private_free_cloud: Optional[PrivateFreeCloudPolicy] = None

    def local_denied(self, repo_names: Sequence[str], job: str) -> bool:
        """True when a `local_allowed = false` row covers this job. Repositories match by name alone (any owner)."""
        names = {str(n).strip().rstrip("/").rsplit("/", 1)[-1].lower().removesuffix(".git") for n in repo_names}
        return any(not o.local_allowed and o.repo.rsplit("/", 1)[-1].lower() in names and o.names_job(job)
                   for o in self.opt_ins)

    def branch_hosted_only(self, repo_names: Sequence[str], branch: Optional[str]) -> bool:
        """True when `branch` is a tag, detached sentinel, or matches global/per-repo hosted_only_branches."""
        raw = str(branch or "").strip()
        if not raw:
            return False
        if raw == "HEAD" or raw.startswith("refs/tags/"):
            return True
        norm = raw[len("refs/heads/"):] if raw.startswith("refs/heads/") else raw
        names = {str(n).strip().rstrip("/").rsplit("/", 1)[-1].lower().removesuffix(".git") for n in repo_names}
        patterns: List[str] = list(self.hosted_only_branches)
        for o in self.opt_ins:
            if o.repo.rsplit("/", 1)[-1].lower() in names:
                patterns.extend(o.hosted_only_branches)
        return any(fnmatch.fnmatchcase(norm, p) for p in patterns)

    def has_opt_in(self, repo_names: Sequence[str]) -> bool:
        """True when any repo name matches a configured [[dispatch.opt_in]] repository."""
        names = {str(n).strip().rstrip("/").rsplit("/", 1)[-1].lower().removesuffix(".git") for n in repo_names}
        return any(o.repo.rsplit("/", 1)[-1].lower() in names for o in self.opt_ins)

    def trusted_local_remote(self, repo_names: Sequence[str], remote_url: str) -> bool:
        """For opted-in repos, require a GitHub tracking remote to match an opted-in OWNER/REPO (never a fork)."""
        names = {str(n).strip().rstrip("/").rsplit("/", 1)[-1].lower().removesuffix(".git") for n in repo_names}
        matched_opt_ins = [o.repo.lower() for o in self.opt_ins if o.repo.rsplit("/", 1)[-1].lower() in names]
        if not matched_opt_ins:
            return True
        slug = _github_repo_slug(remote_url)
        return slug is not None and slug in matched_opt_ins

    def pool_for(self, label: str) -> str:
        low = str(label or "").strip().lower()
        return dict(self.pools).get(low, low)


@dataclass(frozen=True)
class DispatchOptIn:
    repo: str
    workflow: str
    runner_labels: Tuple[str, ...]
    hosted_only_branches: Tuple[str, ...] = ()
    fallback_jobs: Tuple[str, ...] = ()
    local_allowed: bool = True

    def names_job(self, job: str) -> bool:
        """Whether free job text (a matrix row, a command line) names one of these jobs or this workflow."""
        words = [*self.fallback_jobs, self.workflow.rsplit(".", 1)[0]]
        return any(re.search(rf"(?<![A-Za-z0-9]){re.escape(w)}(?![A-Za-z0-9])", job or "", re.I) for w in words)


def _load_private_free_cloud(raw: Any) -> PrivateFreeCloudPolicy:
    def strings(table: dict, key: str, pattern: str) -> Tuple[str, ...]:
        values = table.get(key)
        if (not isinstance(values, list) or not values
                or not all(isinstance(value, str) and re.fullmatch(pattern, value) for value in values)
                or len({value.lower() for value in values}) != len(values)):
            raise ValueError(f"private_free_cloud.{key} must contain distinct valid names")
        return tuple(values)

    if not isinstance(raw, dict) or raw.get("no_card_policy") is not True:
        raise ValueError("private_free_cloud must be a table with no_card_policy = true")
    variable = raw.get("runner_variable")
    if not isinstance(variable, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", variable) or variable.upper().startswith("GITHUB_"):
        raise ValueError("invalid private_free_cloud.runner_variable")
    overflow = raw.get("owned_overflow_label")
    if (
        not isinstance(overflow, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", overflow)
        or overflow.lower() in {"self-hosted", "linux", "windows", "macos", "x64", "arm", "arm64"}
        or re.match(r"(?:ubuntu|macos|windows)-", overflow, re.I)
    ):
        raise ValueError("private_free_cloud.owned_overflow_label must be a custom runner label")
    orgs = strings(raw, "allowed_orgs", r"[A-Za-z0-9][A-Za-z0-9-]*")
    names = r"[a-z0-9][a-z0-9-]*"
    order = strings(raw, "fallback_order", names)
    entries = raw.get("providers")
    if not isinstance(entries, list) or not entries or not all(isinstance(entry, dict) for entry in entries):
        raise ValueError("private_free_cloud.providers must be a nonempty array of tables")

    providers = {}
    reserved = {"self-hosted", "block", "warpbuild", "github-hosted"}
    for entry in entries:
        name = entry.get("name")
        if not isinstance(name, str) or not re.fullmatch(names, name) or name in reserved or name in providers:
            raise ValueError(f"invalid or duplicate private_free_cloud provider name: {name!r}")
        minutes = entry.get("free_minutes_per_month")
        if type(minutes) is not int or minutes < 0:
            raise ValueError(f"invalid free_minutes_per_month for {name}")
        labels = strings(entry, "labels", rf"{re.escape(name)}-[a-z0-9][a-z0-9.-]*")
        default = entry.get("default_label")
        if default not in labels:
            raise ValueError(f"invalid default_label for {name}")
        rate = entry.get("rate_per_min_usd")
        if type(rate) not in (int, float) or _finite(rate) is None or rate < 0:
            raise ValueError(f"invalid rate_per_min_usd for {name}")
        no_card = entry.get("no_card_advertised")
        enabled = entry.get("enabled")
        if type(enabled) is not bool or type(no_card) is not bool:
            raise ValueError(f"{name}: enabled and no_card_advertised must be boolean")
        flex = entry.get("flex_default_label")
        if "flex_default_label" in entry and flex not in labels:
            raise ValueError(f"invalid flex_default_label for {name}")
        reason = entry.get("disabled_reason", "disabled")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError(f"invalid disabled_reason for {name}")
        url = entry.get("docs_url")
        if not isinstance(url, str) or not re.fullmatch(r"https://[^\s]+", url):
            raise ValueError(f"invalid docs_url for {name}")
        credit = entry.get("billing_credit_usd_per_month")
        if "billing_credit_usd_per_month" in entry and (
            type(credit) not in (int, float) or _finite(credit) is None or credit < 0
        ):
            raise ValueError(f"invalid billing_credit_usd_per_month for {name}")
        unverified = entry.get("invoice_credit_unverified", False)
        card_required = entry.get("card_required", False)
        if type(unverified) is not bool or type(card_required) is not bool:
            raise ValueError(f"{name}: invoice_credit_unverified and card_required must be boolean")
        providers[name] = FreeCloudProvider(
            name=name, free_minutes_per_month=minutes, default_label=default, labels=labels,
            rate_per_min_usd=rate, no_card_advertised=no_card, enabled=enabled,
            docs_url=url, flex_default_label=flex, disabled_reason=reason,
            billing_credit_usd_per_month=credit, invoice_credit_unverified=unverified,
            card_required=card_required,
        )
    if order[-2:] != ("self-hosted", "block") or set(order[:-2]) - providers.keys():
        raise ValueError("private_free_cloud.fallback_order must name configured providers followed by self-hosted and block")
    return PrivateFreeCloudPolicy(
        fallback_order=order, runner_variable=variable, owned_overflow_label=overflow,
        no_card_policy=True, allowed_orgs=tuple(org.lower() for org in orgs), providers=tuple(providers.values()),
    )


def load_policy(path: Optional[Path] = None) -> CapacityPolicy:
    """Load and validate config/ci-capacity.toml. Fails closed with ValueError on malformed config."""
    cfg_path = Path(path) if path is not None else DEFAULT_CONFIG_PATH
    with cfg_path.open("rb") as f:
        data = tomllib.load(f)
    ver = data.get("schema_version")
    if isinstance(ver, bool) or ver != 1:
        raise ValueError(f"unsupported ci-capacity schema_version: {ver!r}")
    hosted = data.get("hosted") or {}
    local_ui = data.get("local_ui") or {}
    wb = data.get("warpbuild") or {}

    gate_name = str(wb.get("approval_gate_name") or "").strip()
    if not GATE_NAME_RE.fullmatch(gate_name):
        raise ValueError(f"invalid approval_gate_name: {gate_name!r}")

    skus: List[WarpSku] = []
    for raw in wb.get("skus") or []:
        labels = tuple(str(x).strip().lower() for x in (raw.get("hosted_labels") or []) if str(x).strip())
        sku_name = str(raw.get("sku") or "").strip()
        rate = _finite(raw.get("rate_per_min_usd"))
        min_min = raw.get("min_billable_minutes", 1)
        if not labels or not sku_name or rate is None or rate < 0 or isinstance(min_min, bool) or not isinstance(min_min, int) or min_min < 1:
            raise ValueError(f"invalid warpbuild SKU entry: {raw!r}")
        skus.append(WarpSku(
            hosted_labels=labels,
            sku=sku_name,
            platform=str(raw.get("platform") or "").strip().lower(),
            arch=str(raw.get("arch") or "").strip().lower(),
            vcpus=int(raw.get("vcpus") or 0),
            ram_gb=int(raw.get("ram_gb") or 0),
            rate_per_min_usd=rate,
            min_billable_minutes=min_min,
            rate_source=_clean(str(raw.get("rate_source") or ""), 160),
        ))

    def _pos_int(tbl: dict, key: str, default: int, lo: int = 0) -> int:
        v = tbl.get(key, default)
        if isinstance(v, bool) or not isinstance(v, int) or v < lo:
            raise ValueError(f"invalid integer {key}: {v!r}")
        return v

    def _pos_float(tbl: dict, key: str, default: float, lo: float = 0.0) -> float:
        v = _finite(tbl.get(key, default))
        if v is None or v < lo:
            raise ValueError(f"invalid float {key}: {tbl.get(key)!r}")
        return v

    allowed_events = tuple(str(e).strip().lower() for e in (wb.get("allowed_events") or []) if str(e).strip())
    if not allowed_events:
        raise ValueError("warpbuild.allowed_events must be a non-empty allowlist")

    dispatch = data.get("dispatch") or {}
    if dispatch and dispatch.get("contract_version") != 1:
        raise ValueError(f"unsupported dispatch.contract_version: {dispatch.get('contract_version')!r}")

    def _str_list(tbl: dict, key: str) -> Tuple[str, ...]:
        v = tbl.get(key, [])
        if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() for x in v):
            raise ValueError(f"{key} must be a list of nonempty strings")
        return tuple(x.strip() for x in v)

    sku_names = {s.sku for s in skus}
    opt_ins: List[DispatchOptIn] = []
    for raw in dispatch.get("opt_in") or []:
        o_repo = validate_repo(raw.get("repo"))
        workflow = str(raw.get("workflow") or "")
        labels = _str_list(raw, "runner_labels")
        jobs, local = _str_list(raw, "fallback_jobs"), raw.get("local_allowed", True)
        if (not WORKFLOW_RE.fullmatch(workflow) or not labels or any(x not in sku_names for x in labels)
                or not jobs or not all(JOB_ID_RE.fullmatch(j) for j in jobs) or not isinstance(local, bool)):
            raise ValueError("invalid dispatch.opt_in entry (workflow file name, fallback_jobs job ids, runner_labels from "
                             f"warpbuild.skus, boolean local_allowed): {raw!r}")
        if any(o.repo.lower() == o_repo.lower() and o.workflow == workflow and set(o.fallback_jobs) & set(jobs)
               for o in opt_ins):
            raise ValueError(f"dispatch.opt_in lists a job twice: {o_repo} {workflow}")
        opt_ins.append(DispatchOptIn(o_repo, workflow, labels, _str_list(raw, "hosted_only_branches"), jobs, local))

    pools = hosted.get("pools") or {}
    if not isinstance(pools, dict) or not all(isinstance(v, str) and v.strip() for v in pools.values()):
        raise ValueError("hosted.pools must map runner labels to pool names")

    return CapacityPolicy(
        private_free_cloud=_load_private_free_cloud(data["private_free_cloud"]) if "private_free_cloud" in data else None,
        pools=tuple((str(k).strip().lower(), v.strip().lower()) for k, v in pools.items()),
        hosted_only_branches=_str_list(dispatch, "hosted_only_branches"),
        opt_ins=tuple(opt_ins),
        **{pf: _pos_float(local_ui, pf, getattr(CapacityPolicy, pf), lo=0.0) for _, pf, _, _ in HOST_SIGNALS},
        initial_hosted_attempts=_pos_int(hosted, "initial_attempts", 2, lo=1),
        cooldown_seconds=_pos_int(hosted, "cooldown_seconds", 300, lo=0),
        post_cooldown_hosted_attempts=_pos_int(hosted, "post_cooldown_attempts", 1, lo=1),
        running_stale_seconds=_pos_int(hosted, "running_stale_seconds", 7200, lo=60),
        max_load_per_core=_pos_float(local_ui, "max_load_per_core", 5.0, lo=0.1),
        max_compressor_churn_pages_s=_pos_float(local_ui, "max_compressor_churn_pages_s", 60000.0, lo=0.0),
        max_pageins_s=_pos_float(local_ui, "max_pageins_s", 150.0, lo=0.0),
        max_swapins_s=_pos_float(local_ui, "max_swapins_s", 20.0, lo=0.0),
        min_available_mb=_pos_float(local_ui, "min_available_mb", 1000.0, lo=0.0),
        ui_headroom_margin_mb=_pos_float(local_ui, "ui_headroom_margin_mb", 2048.0, lo=0.0),
        max_foreground_stall_ms=_pos_float(local_ui, "max_foreground_stall_ms", 250.0, lo=0.0),
        default_peak_ram_mb=_pos_float(local_ui, "default_peak_ram_mb", 4096.0, lo=0.0),
        default_peak_cores=_pos_float(local_ui, "default_peak_cores", 2.0, lo=0.0),
        default_duration_min=_pos_float(local_ui, "default_duration_min", 10.0, lo=0.1),
        approval_gate_name=gate_name,
        allowed_orgs=tuple(str(o).strip().lower() for o in (wb.get("allowed_orgs") or []) if str(o).strip()),
        monthly_budget_usd=_pos_float(wb, "monthly_budget_usd", 10.0, lo=0.0),
        max_single_job_usd=_pos_float(wb, "max_single_job_usd", 2.0, lo=0.0),
        allowed_events=allowed_events,
        skus=tuple(skus),
    )


# ------------------------------------------------------------------ classification


@dataclass(frozen=True)
class AttemptClassification:
    classification: str  # capacity | test_failure | running | success | cancelled | other
    reason: str
    steps_executed: int
    capacity_signal: bool


def _executed_steps(payload: Dict[str, Any]) -> int:
    """Count steps that actually started or executed in a GitHub Actions job payload.

    When `steps` list is present, it is authoritative (even if a synthetic `steps_count` contradicts it).
    """
    steps = payload.get("steps")
    if isinstance(steps, list):
        started = 0
        for s in steps:
            if not isinstance(s, dict):
                continue
            st = str(s.get("status") or "").lower()
            if s.get("started_at") or s.get("completed_at") or st in ("in_progress", "completed"):
                started += 1
        return started
    explicit = payload.get("steps_count")
    if isinstance(explicit, int) and not isinstance(explicit, bool) and explicit >= 0:
        return explicit
    return -1  # unknown (fail closed: never misclassify unknown as zero-step capacity)


def classify_ci_attempt(payload: Dict[str, Any]) -> AttemptClassification:
    """Classify a CI job/attempt separately into capacity exhaustion vs test failure vs running/success."""
    if not isinstance(payload, dict):
        return AttemptClassification("other", "payload is not an object", -1, False)

    status = str(payload.get("status") or "").strip().lower()
    conclusion = str(payload.get("conclusion") or "").strip().lower()
    steps_n = _executed_steps(payload)

    if status in RUNNING_STATUSES or (status and status != "completed" and not conclusion):
        return AttemptClassification("running", f"job status is {status or 'active'}", steps_n, False)
    if conclusion == "success":
        return AttemptClassification("success", "job concluded with success", steps_n, False)

    texts: List[str] = []
    for key in ("annotation", "message", "error", "failure_reason"):
        v = payload.get(key)
        if isinstance(v, str) and v.strip():
            texts.append(v)
    anns = payload.get("annotations")
    if isinstance(anns, list):
        for item in anns:
            if isinstance(item, str) and item.strip():
                texts.append(item)
            elif isinstance(item, dict):
                for k in ("message", "title", "raw_details"):
                    v = item.get(k)
                    if isinstance(v, str) and v.strip():
                        texts.append(v)

    cap_hit = any(CAPACITY_ANNOTATION_RE.search(t) for t in texts)

    if steps_n == 0 and cap_hit and conclusion in ("", "failure", "cancelled", "timed_out", "startup_failure", "action_required"):
        return AttemptClassification(
            "capacity",
            "zero executed steps with hosted runner acquisition/capacity annotation",
            0,
            True,
        )

    if conclusion in ("failure", "timed_out", "startup_failure", "action_required"):
        if steps_n > 0:
            return AttemptClassification(
                "test_failure",
                f"job executed {steps_n} step(s) and concluded {conclusion}",
                steps_n,
                cap_hit,
            )
        return AttemptClassification(
            "test_failure",
            f"job concluded {conclusion} without zero-step hosted capacity proof",
            steps_n,
            cap_hit,
        )

    if conclusion == "cancelled":
        return AttemptClassification(
            "cancelled",
            "job cancelled without zero-step hosted capacity annotation",
            steps_n,
            cap_hit,
        )

    return AttemptClassification("other", f"unrecognized status={status!r} conclusion={conclusion!r}", steps_n, cap_hit)


# ------------------------------------------------------------------ local UI impact predictor


@dataclass(frozen=True)
class HostPressure:
    cores: int
    load1_per_core: float
    compressor_churn_pages_s: float
    pageins_s: float
    available_mb: float
    swapins_s: float = 0.0
    foreground_stall_ms: Optional[float] = 0.0
    ui_responsive: bool = True
    tart_running: bool = False
    container_running: bool = False
    # Optional host signals (HOST_SIGNALS); None means not measured.
    event_loop_delay_ms: Optional[float] = None
    swap_used_fraction: Optional[float] = None
    compressor_fraction: Optional[float] = None
    cpu_speed_limit_pct: Optional[float] = None
    psi_cpu_some_avg10: Optional[float] = None
    psi_memory_some_avg10: Optional[float] = None
    psi_io_some_avg10: Optional[float] = None


@dataclass(frozen=True)
class AppClosureCandidate:
    app: str
    bundle_id: str
    rss_mb: float
    cpu_pct: float = 0.0
    protected: bool = False


@dataclass(frozen=True)
class JobSpec:
    repo: str
    head_sha: str
    job: str
    runner_label: str
    peak_ram_mb: Optional[float] = None
    peak_cores: Optional[float] = None
    duration_min: Optional[float] = None
    isolated_vm_kind: str = "tart"  # tart | container | none
    isolated_vm_available: bool = False
    # Fail-closed WarpBuild safety attestations: None (unattested) and True both block WarpBuild eligibility.
    uses_secrets: Optional[bool] = None
    has_environment: Optional[bool] = None
    has_write_permissions: Optional[bool] = None
    from_fork: Optional[bool] = None
    event: str = ""
    branch: Optional[str] = None


@dataclass(frozen=True)
class LocalUiPrediction:
    admitted: bool
    ui_impact: str  # low | moderate | high
    predicted_load_per_core: Optional[float]
    predicted_available_mb: Optional[float]
    vm_kind: str
    evidence_label: str
    reasons: Tuple[str, ...]
    optional_app_closures: Tuple[Dict[str, Any], ...]  # strictly user-chosen; auto_quit is ALWAYS False
    auto_quit: bool = False


def predict_local_ui_impact(
    pressure: Optional[HostPressure],
    spec: JobSpec,
    policy: CapacityPolicy,
    app_candidates: Sequence[AppClosureCandidate] = (),
) -> LocalUiPrediction:
    """Predict local UI impact from host pressure, foreground responsiveness, and measured job peaks.

    Strictly read-only and fail-closed on missing, non-finite, or negative metrics: never quits or freezes apps.
    """
    vm_kind = (spec.isolated_vm_kind or "none").strip().lower()
    if vm_kind not in VALID_VM_KINDS:
        vm_kind = "none"
    peak_ram = policy.default_peak_ram_mb if spec.peak_ram_mb is None else spec.peak_ram_mb
    peak_cores = policy.default_peak_cores if spec.peak_cores is None else spec.peak_cores

    reasons: List[str] = []
    if not spec.isolated_vm_available or vm_kind == "none":
        reasons.append("isolated-vm-unavailable")

    if pressure is None:
        reasons.append("missing-host-pressure")
        return LocalUiPrediction(
            admitted=False,
            ui_impact="high",
            predicted_load_per_core=None,
            predicted_available_mb=None,
            vm_kind=vm_kind,
            evidence_label="local-isolated-vm",
            reasons=tuple(reasons),
            optional_app_closures=(),
            auto_quit=False,
        )

    cores = pressure.cores
    load1 = _finite(pressure.load1_per_core)
    churn = _finite(pressure.compressor_churn_pages_s)
    pageins = _finite(pressure.pageins_s)
    avail = _finite(pressure.available_mb)
    swapins = _finite(pressure.swapins_s)
    stall = None if pressure.foreground_stall_ms is None else _finite(pressure.foreground_stall_ms)
    pram = _finite(peak_ram)
    pcores = _finite(peak_cores)

    # Reject non-finite OR negative host-pressure / peak metrics (e.g. -1 collector sentinels) fail-closed.
    if (isinstance(cores, bool) or not isinstance(cores, int) or cores < 1
            or load1 is None or churn is None or pageins is None or avail is None or swapins is None
            or stall is None or pram is None or pcores is None
            or load1 < 0 or churn < 0 or pageins < 0 or avail < 0 or swapins < 0
            or stall < 0 or pram < 0 or pcores < 0):
        reasons.append("invalid-pressure-or-peak-metric")
        return LocalUiPrediction(
            admitted=False,
            ui_impact="high",
            predicted_load_per_core=None,
            predicted_available_mb=None,
            vm_kind=vm_kind,
            evidence_label="local-isolated-vm",
            reasons=tuple(reasons),
            optional_app_closures=(),
            auto_quit=False,
        )

    # Mutual exclusion (skills/ci-resources/SKILL.md): tart VM and Apple container cannot coexist.
    if vm_kind == "tart" and pressure.container_running:
        reasons.append("vm-conflict:container-running")
    if vm_kind == "container" and pressure.tart_running:
        reasons.append("vm-conflict:tart-running")

    pred_load = round(load1 + (pcores / float(cores)), 3)
    pred_avail = round(avail - pram, 1)

    if not pressure.ui_responsive or stall > policy.max_foreground_stall_ms:
        reasons.append(f"foreground-unresponsive:stall_ms={stall:.0f}>{policy.max_foreground_stall_ms:.0f}")
    if churn > policy.max_compressor_churn_pages_s:
        reasons.append(f"compressor-churn:{churn:.0f}>{policy.max_compressor_churn_pages_s:.0f}")
    if pageins > policy.max_pageins_s:
        reasons.append(f"pageins:{pageins:.1f}>{policy.max_pageins_s:.1f}")
    if swapins > policy.max_swapins_s:
        reasons.append(f"swapins:{swapins:.1f}>{policy.max_swapins_s:.1f}")
    if pred_load > policy.max_load_per_core:
        reasons.append(f"predicted-load:{pred_load:.2f}>{policy.max_load_per_core:.2f}")
    if pred_avail < policy.min_available_mb:
        reasons.append(f"predicted-ram:{pred_avail:.0f}MB<{policy.min_available_mb:.0f}MB")

    for field, policy_field, bound, name in HOST_SIGNALS:
        raw = getattr(pressure, field)
        if raw is None:
            continue
        value, line = _finite(raw), getattr(policy, policy_field)
        if value is None or value < 0:
            reasons.append(f"invalid-host-signal:{name}")
        elif (value > line) if bound == "max" else (value < line):
            reasons.append(f"{name}:{value:g}{'>' if bound == 'max' else '<'}{line:g}")

    admitted = len(reasons) == 0

    if admitted:
        ample_ram = pred_avail >= (policy.min_available_mb + policy.ui_headroom_margin_mb)
        ample_cpu = pred_load <= (policy.max_load_per_core * 0.75)
        ui_impact = "low" if (ample_ram and ample_cpu) else "moderate"
    else:
        severe = any(
            r.startswith(("foreground-unresponsive", "compressor-churn", "swapins", "vm-conflict", "thermal-limit", "psi-memory"))
            for r in reasons
        ) or pred_avail < 0
        ui_impact = "high" if severe else "moderate"

    non_ram_blockers = [r for r in reasons if not r.startswith("predicted-ram:")]
    ram_deficit = max(0.0, policy.min_available_mb - pred_avail)
    closures: List[Dict[str, Any]] = []
    for cand in sorted(app_candidates, key=lambda c: (-c.rss_mb, c.app.lower())):
        if cand.protected:
            continue
        rss = _finite(cand.rss_mb)
        cpu = _finite(cand.cpu_pct)
        if rss is None or rss <= 0:
            continue
        closures.append({
            "app": _clean(cand.app, 80),
            "bundle_id": _clean(cand.bundle_id, 120),
            "reclaimable_ram_mb": round(rss, 1),
            "cpu_pct": round(max(0.0, cpu or 0.0), 1),
            "would_clear_ram_deficit": bool(ram_deficit > 0 and rss >= ram_deficit and not non_ram_blockers),
            "auto_quit": False,
        })

    return LocalUiPrediction(
        admitted=admitted,
        ui_impact=ui_impact,
        predicted_load_per_core=pred_load,
        predicted_available_mb=pred_avail,
        vm_kind=vm_kind,
        evidence_label="local-isolated-vm",
        reasons=tuple(reasons),
        optional_app_closures=tuple(closures[:8]),
        auto_quit=False,
    )


# ------------------------------------------------------------------ host signals (read-only collector)


def _run_text(argv: Sequence[str]) -> Optional[str]:
    try:
        r = subprocess.run(list(argv), capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    return r.stdout if r.returncode == 0 else None


def parse_psi_some_avg10(text: str) -> Optional[float]:
    m = re.search(r"^some\s+avg10=([0-9]+(?:\.[0-9]+)?)\s", text, re.M)
    return float(m.group(1)) if m else None


def parse_swap_used_fraction(text: str) -> Optional[float]:
    """`sysctl -n vm.swapusage`: used / total of this host's swap (0 when no swap is allocated)."""
    got = {k: float(v) for k, v in re.findall(r"(total|used) = ([0-9.]+)M", text)}
    if set(got) != {"total", "used"}:
        return None
    return round(got["used"] / got["total"], 4) if got["total"] > 0 else 0.0


def parse_compressor_fraction(vm_stat: str, ram_bytes: float) -> Optional[float]:
    page = re.search(r"page size of (\d+) bytes", vm_stat)
    used = re.search(r"^Pages occupied by compressor:\s+(\d+)", vm_stat, re.M)
    if not page or not used or ram_bytes <= 0:
        return None
    return round(int(used.group(1)) * int(page.group(1)) / ram_bytes, 4)


def parse_cpu_speed_limit(pmset_therm: str) -> Optional[float]:
    """`pmset -g therm`; None when macOS reports no limit line (Apple silicon often prints only notes)."""
    m = re.search(r"CPU_Speed_Limit\s*=\s*(\d+)", pmset_therm)
    return float(m.group(1)) if m else None


def event_loop_delay_ms(samples: int = 5, interval_s: float = 0.02) -> float:
    """Worst wake-up overshoot of an asyncio timer: how late this host runs a ready task."""
    async def _probe() -> float:
        loop = asyncio.get_running_loop()
        worst = 0.0
        for _ in range(samples):
            start = loop.time()
            await asyncio.sleep(interval_s)
            worst = max(worst, loop.time() - start - interval_s)
        return round(worst * 1000.0, 3)

    return asyncio.run(_probe())


def collect_host_signals(proc_pressure: Path = Path("/proc/pressure"), platform: str = sys.platform,
                         run: Callable[[Sequence[str]], Optional[str]] = _run_text) -> Dict[str, float]:
    """The optional HostPressure signals this host can report. Unreadable ones are left out, never guessed."""
    out: Dict[str, Optional[float]] = {"event_loop_delay_ms": event_loop_delay_ms()}
    if platform == "darwin":
        swap, vm, ram, therm = (run(a) for a in (["/usr/sbin/sysctl", "-n", "vm.swapusage"], ["/usr/bin/vm_stat"],
                                                 ["/usr/sbin/sysctl", "-n", "hw.memsize"], ["/usr/bin/pmset", "-g", "therm"]))
        if swap:
            out["swap_used_fraction"] = parse_swap_used_fraction(swap)
        if vm and ram and ram.strip().isdigit():
            out["compressor_fraction"] = parse_compressor_fraction(vm, float(ram.strip()))
        if therm:
            out["cpu_speed_limit_pct"] = parse_cpu_speed_limit(therm)
    else:
        for res in ("cpu", "memory", "io"):
            try:
                out[f"psi_{res}_some_avg10"] = parse_psi_some_avg10((proc_pressure / res).read_text())
            except OSError:
                pass
    return {k: v for k, v in out.items() if v is not None}


# ------------------------------------------------------------------ optional app-closure savings (reuses gui_hog_savings)

GUI_STATE_DIR = Path(os.environ.get("LW_STATE_DIR", Path.home() / ".local/state/load-watch"))


def estimate_app_closure_savings(state_dir: Path, apps: Sequence[str], days: int = 30,
                                 now: Optional[float] = None) -> Dict[str, Any]:
    """Measured gui-hog history for the apps the user chose (bundle id or name). Estimates only; nothing is closed."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import gui_hog_savings as ghs

    now = time.time() if now is None else now
    per = ghs.collect(ghs.read_events(state_dir, days, now), ghs.read_would_show(state_dir, days, now))
    rows: List[Dict[str, Any]] = []
    for want in apps:
        key = want.strip().casefold()
        hit = next((v for k, v in per.items() if key in (k, str(v["name"]).casefold())), None)
        evidence, cores, rss = "none", None, None
        if hit and hit["freezes"]:
            evidence, cores, rss = "freeze-history", ghs._stats(hit["freezes"]), ghs._stats(hit["rss"])
        elif hit and hit["shows"]:
            evidence, cores, rss = "dialog-samples", ghs._stats(hit["shows"]), ghs._stats(hit["show_rss"])
        rows.append({"app": _clean(want, 80), "evidence": evidence, "samples": cores["n"] if cores else 0,
                     "cores_freed_est": cores["median"] if cores else None,
                     "rss_held_mb": rss["median"] if rss else None})
    return {"days": days, "apps": rows, "auto_quit": False,
            "note": "medians of past readings; rss_held_mb is what the app held, an upper bound on what quitting it may release"}


# ------------------------------------------------------------------ repo opt-in trusted dispatch (docs/ci-runners.md section G)

REQUIRED_DISPATCH_INPUTS: Tuple[str, ...] = ("expected_sha", "runner_label", "timeout_minutes", "fallback_job")
_SCP_GITHUB_RE = re.compile(r"^(?:[^/@\s:]+@)?github\.com:([^/\s]+)/([^/\s]+?)(?:\.git)?/?$", re.I)


def _github_repo_slug(remote_url: str) -> Optional[str]:
    """Host-anchored GitHub OWNER/REPO parser for HTTPS/SSH/git URLs and SCP-style git@github.com:OWNER/REPO (#1179)."""
    raw = str(remote_url or "").strip()
    if not raw or any(ch.isspace() for ch in raw):
        return None
    if "://" in raw:
        try:
            parts = urlsplit(raw)
            _ = parts.port
        except ValueError:
            return None
        if parts.scheme.lower() not in ("https", "http", "ssh", "git"):
            return None
        if (parts.hostname or "").lower() != "github.com":
            return None
        if parts.query or parts.fragment:
            return None
        segs = [s for s in parts.path.strip("/").split("/") if s]
        if len(segs) != 2:
            return None
        owner, repo = segs[0], segs[1].removesuffix(".git")
    else:
        m = _SCP_GITHUB_RE.fullmatch(raw)
        if not m:
            return None
        owner, repo = m.group(1), m.group(2)
    if not owner or not repo or ".." in owner or ".." in repo:
        return None
    slug = f"{owner}/{repo}"
    if not REPO_RE.fullmatch(slug):
        return None
    return slug.lower()


_BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*\s*$")


def _strip_yaml_comment(line: str) -> str:
    """Strip unquoted `# ...` comment from a YAML line."""
    in_sq = False
    in_dq = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx]
    return line


def _is_block_scalar_header(code_part: str) -> bool:
    if ":" not in code_part:
        return False
    val = code_part.split(":", 1)[1].strip()
    return bool(_BLOCK_SCALAR_RE.fullmatch(val))


def verify_workflow_dispatch_contract(workflow_text: str) -> Tuple[bool, Tuple[str, ...]]:
    """Verify a workflow YAML string declares top-level `on.workflow_dispatch.inputs` with all 4
    `ade-ci-fallback-dispatch/v1` inputs, skipping block scalars and non-`on:` sections (#1179)."""
    lines = str(workflow_text or "").splitlines()
    n = len(lines)
    i = 0
    while i < n:
        raw_line = lines[i]
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            i += 1
            continue
        stripped = raw_line.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = len(raw_line) - len(stripped)
        code = _strip_yaml_comment(stripped).rstrip()
        if indent != 0:
            i += 1
            continue
        # Top-level key (indent == 0). Skip any top-level block scalar cleanly.
        if _is_block_scalar_header(code):
            i += 1
            while i < n:
                s = lines[i].lstrip(" ")
                if s and (len(lines[i]) - len(s)) <= 0:
                    break
                i += 1
            continue
        if ":" not in code:
            i += 1
            continue
        top_key, top_rest = code.split(":", 1)
        if top_key.strip().strip("\"'") != "on" or top_rest.strip():
            i += 1
            continue

        # Inside top-level `on:` block mapping.
        j = i + 1
        on_child_indent: Optional[int] = None
        while j < n:
            l2 = lines[j]
            if "\t" in l2[: len(l2) - len(l2.lstrip(" \t"))]:
                j += 1
                continue
            s2 = l2.lstrip(" ")
            if not s2 or s2.startswith("#"):
                j += 1
                continue
            ind2 = len(l2) - len(s2)
            if ind2 <= 0:
                break
            c2 = _strip_yaml_comment(s2).rstrip()
            if on_child_indent is None:
                on_child_indent = ind2
            if ind2 == on_child_indent and ":" in c2:
                k2, rest2 = c2.split(":", 1)
                if k2.strip().strip("\"'") == "workflow_dispatch" and not rest2.strip():
                    # Found top-level `on.workflow_dispatch:` mapping; inspect its direct `inputs:`.
                    found_inputs: set[str] = set()
                    k = j + 1
                    wd_child_indent: Optional[int] = None
                    while k < n:
                        l3 = lines[k]
                        if "\t" in l3[: len(l3) - len(l3.lstrip(" \t"))]:
                            k += 1
                            continue
                        s3 = l3.lstrip(" ")
                        if not s3 or s3.startswith("#"):
                            k += 1
                            continue
                        ind3 = len(l3) - len(s3)
                        if ind3 <= ind2:
                            break
                        c3 = _strip_yaml_comment(s3).rstrip()
                        if wd_child_indent is None:
                            wd_child_indent = ind3
                        if ind3 == wd_child_indent and ":" in c3:
                            k3, rest3 = c3.split(":", 1)
                            if k3.strip().strip("\"'") == "inputs" and not rest3.strip():
                                m = k + 1
                                input_key_indent: Optional[int] = None
                                while m < n:
                                    l4 = lines[m]
                                    if "\t" in l4[: len(l4) - len(l4.lstrip(" \t"))]:
                                        m += 1
                                        continue
                                    s4 = l4.lstrip(" ")
                                    if not s4 or s4.startswith("#"):
                                        m += 1
                                        continue
                                    ind4 = len(l4) - len(s4)
                                    if ind4 <= ind3:
                                        break
                                    c4 = _strip_yaml_comment(s4).rstrip()
                                    if input_key_indent is None:
                                        input_key_indent = ind4
                                    if ind4 == input_key_indent and ":" in c4:
                                        inp_name = c4.split(":", 1)[0].strip().strip("\"'")
                                        if inp_name:
                                            found_inputs.add(inp_name)
                                    if _is_block_scalar_header(c4):
                                        m += 1
                                        while m < n:
                                            bs = lines[m].lstrip(" ")
                                            if bs and (len(lines[m]) - len(bs)) <= ind4:
                                                break
                                            m += 1
                                        continue
                                    m += 1
                                k = m
                                continue
                        if _is_block_scalar_header(c3):
                            k += 1
                            while k < n:
                                bs = lines[k].lstrip(" ")
                                if bs and (len(lines[k]) - len(bs)) <= ind3:
                                    break
                                k += 1
                            continue
                        k += 1
                    missing = tuple(inp for inp in REQUIRED_DISPATCH_INPUTS if inp not in found_inputs)
                    return len(missing) == 0, missing
            if _is_block_scalar_header(c2):
                j += 1
                while j < n:
                    bs = lines[j].lstrip(" ")
                    if bs and (len(lines[j]) - len(bs)) <= ind2:
                        break
                    j += 1
                continue
            j += 1
        i = j
        continue
    return False, REQUIRED_DISPATCH_INPUTS


def plan_trusted_dispatch(policy: CapacityPolicy, *, repo: str, head_sha: str, branch: str, workflow: str,
                          runner_label: str, timeout_minutes: int, job: str,
                          source_sha: Optional[str] = None,
                          workflow_text: Optional[str] = None) -> Dict[str, Any]:
    """Validate one fallback `workflow_dispatch` against the opt-in list and return its argv. Runs nothing and
    authorizes no spend: `decide` (approval window, budget, dedup) stays the spend gate."""
    repo, head_sha = validate_repo(repo), validate_head_sha(head_sha)
    if not BRANCH_RE.fullmatch(branch or "") or ".." in branch or branch.startswith("refs/"):
        raise ValueError(f"branch must be a plain branch name: {branch!r}")
    rows = [o for o in policy.opt_ins if o.repo.lower() == repo.lower() and o.workflow == workflow]
    if not rows:
        raise ValueError(f"repository/workflow is not opted in to trusted dispatch: {repo} {workflow!r}")
    entry = next((o for o in rows if job in o.fallback_jobs), None)
    if entry is None:
        raise ValueError(f"job is not in this workflow's fallback jobs: {job!r}")
    if source_sha:
        source_sha = validate_head_sha(source_sha)
        if source_sha == head_sha:
            raise ValueError("source_sha is the merge commit to test; omit it to test the head itself")
    if repo.split("/")[0].lower() not in policy.allowed_orgs:
        raise ValueError(f"repository owner is not an allowed WarpBuild org: {repo}")
    if runner_label not in entry.runner_labels:
        raise ValueError(f"runner label is not in this repository's allowlist: {runner_label!r}")
    if any(fnmatch.fnmatchcase(branch, p) for p in policy.hosted_only_branches + entry.hosted_only_branches):
        raise ValueError(f"branch is hosted-only: {branch}")
    if workflow_text is not None:
        ok_wf, missing_inputs = verify_workflow_dispatch_contract(workflow_text)
        if not ok_wf:
            raise ValueError(
                f"target workflow lacks ade-ci-fallback-dispatch/v1 workflow_dispatch inputs: {', '.join(missing_inputs)}"
            )
    max_minutes = max((int(policy.max_single_job_usd / s.rate_per_min_usd + 1e-9) if s.rate_per_min_usd else 360
                       for s in policy.skus if s.sku == runner_label), default=0)
    if isinstance(timeout_minutes, bool) or not 1 <= timeout_minutes <= min(max_minutes, 360):
        raise ValueError(f"timeout_minutes must be 1..{min(max_minutes, 360)} for {runner_label}")
    inputs = {"expected_sha": head_sha, "runner_label": runner_label, "timeout_minutes": str(timeout_minutes),
              "fallback_job": job}
    if source_sha:
        inputs["source_sha"] = source_sha
    argv = ["gh", "workflow", "run", workflow, "--repo", repo, "--ref", branch]
    for k, v in inputs.items():
        argv += ["-f", f"{k}={v}"]
    return {"contract": "ade-ci-fallback-dispatch/v1", "contract_version": 1, "repo": repo, "head_sha": head_sha, "ref": branch, "workflow": workflow, "job": job, "local_allowed": entry.local_allowed,
            "workflow_contract_verified": workflow_text is not None,
            "inputs": inputs, "argv": argv, "executes": False}


# ------------------------------------------------------------------ WarpBuild eligibility & cost


@dataclass(frozen=True)
class WarpBuildQuote:
    eligible: bool
    sku: Optional[str]
    billed_minutes: int
    recommended_timeout_minutes: int
    estimated_cost_usd: Optional[float]
    rate_per_min_usd: Optional[float]
    rate_source: str
    reasons: Tuple[str, ...]


def evaluate_warpbuild_quote(spec: JobSpec, policy: CapacityPolicy) -> WarpBuildQuote:
    """Determine WarpBuild fallback eligibility (fail-closed positive attestations + event allowlist), SKU, and rounded cost."""
    reasons: List[str] = []
    repo = validate_repo(spec.repo)
    org = repo.split("/", 1)[0].lower()
    if org not in policy.allowed_orgs:
        reasons.append(f"ineligible:owner-not-allowed-org:{org}")

    if spec.uses_secrets is True:
        reasons.append("ineligible:job-uses-secrets")
    elif spec.uses_secrets is not False:
        reasons.append("ineligible:secrets-unattested")

    if spec.has_environment is True:
        reasons.append("ineligible:job-uses-environment")
    elif spec.has_environment is not False:
        reasons.append("ineligible:environment-unattested")

    if spec.has_write_permissions is True:
        reasons.append("ineligible:job-has-write-permissions")
    elif spec.has_write_permissions is not False:
        reasons.append("ineligible:write-permissions-unattested")

    if spec.from_fork is True:
        reasons.append("ineligible:fork-pull-request")
    elif spec.from_fork is not False:
        reasons.append("ineligible:fork-origin-unattested")

    event = (spec.event or "").strip().lower()
    if event not in policy.allowed_events:
        reasons.append(f"ineligible:event-not-allowed:{event or 'empty'}")

    branch_s = (spec.branch or "").strip()
    if not branch_s:
        reasons.append("ineligible:branch-missing")
    elif policy.branch_hosted_only([repo], branch_s):
        reasons.append(f"ineligible:hosted-only-branch:{_clean(branch_s, 80)}")

    label = (spec.runner_label or "").strip().lower()
    matched: Optional[WarpSku] = None
    for s in policy.skus:
        if label in s.hosted_labels:
            matched = s
            break
    if matched is None:
        reasons.append(f"ineligible:no-compatible-sku:{label or 'empty'}")
        return WarpBuildQuote(
            eligible=False,
            sku=None,
            billed_minutes=0,
            recommended_timeout_minutes=0,
            estimated_cost_usd=None,
            rate_per_min_usd=None,
            rate_source="",
            reasons=tuple(reasons),
        )

    dur = policy.default_duration_min if spec.duration_min is None else spec.duration_min
    dur_f = _finite(dur)
    if dur_f is None or dur_f <= 0:
        dur_f = policy.default_duration_min
    billed_minutes = max(matched.min_billable_minutes, int(math.ceil(dur_f)))
    est_cost = round(billed_minutes * matched.rate_per_min_usd, 4)

    return WarpBuildQuote(
        eligible=len(reasons) == 0,
        sku=matched.sku,
        billed_minutes=billed_minutes,
        recommended_timeout_minutes=billed_minutes,
        estimated_cost_usd=est_cost,
        rate_per_min_usd=matched.rate_per_min_usd,
        rate_source=matched.rate_source,
        reasons=tuple(reasons),
    )


# ------------------------------------------------------------------ time-limited operator token


@dataclass(frozen=True)
class TokenCheck:
    active: bool
    gate: str
    reason: str
    ttl_s: Optional[int] = None
    expires_epoch: Optional[int] = None
    gate_override_used: bool = False


def _helper_env(home: Path) -> Dict[str, str]:
    """Scrubbed environment matching bin/load-watch helper_env() so caller BASH_ENV cannot spoof exit 0."""
    env = {"PATH": "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(home)}
    for k in ("USER", "LOGNAME", "LANG", "LC_ALL", "TERM"):
        if k in os.environ:
            env[k] = os.environ[k]
    return env


def check_approval_gate_token(
    gate_name: str,
    *,
    now: Optional[float] = None,
    gate_bin: Optional[Path] = None,
    home: Optional[Path] = None,
) -> TokenCheck:
    """Check an active time-limited operator approval token via existing `approval-gate check --gate NAME`.

    Strictly read-only and fail-closed:
      - Never reads secret stores or logs raw token nonces/values.
      - Production callers resolve `~/.local/bin/approval-gate`. `ADE_APPROVAL_GATE_BIN` is honored ONLY when
        `ADE_APPROVAL_GATE_ALLOW_OVERRIDE=1` is also set (so a stray test env var cannot authorize spend), and
        any non-default binary is surfaced as `gate_override_used=True`.
    """
    now_t = time.time() if now is None else now
    if not isinstance(gate_name, str) or not GATE_NAME_RE.fullmatch(gate_name):
        return TokenCheck(False, _clean(str(gate_name), 64), "invalid-gate-name")

    eff_home = Path.home() if home is None else Path(home)
    default_bin = eff_home / ".local" / "bin" / "approval-gate"
    override_used = False
    if gate_bin is not None:
        resolved_bin = Path(gate_bin)
        override_used = resolved_bin != default_bin
    else:
        override = os.environ.get("ADE_APPROVAL_GATE_BIN", "").strip()
        allow_override = os.environ.get("ADE_APPROVAL_GATE_ALLOW_OVERRIDE", "").strip() == "1"
        if override and allow_override:
            resolved_bin = Path(override)
            override_used = True
        else:
            resolved_bin = default_bin

    try:
        if not (resolved_bin.is_absolute() and resolved_bin.is_file() and os.access(resolved_bin, os.X_OK)):
            return TokenCheck(False, gate_name, "approval-gate-unavailable", gate_override_used=override_used)
        r = subprocess.run(
            [str(resolved_bin), "check", "--gate", gate_name],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=APPROVAL_GATE_TIMEOUT_S,
            env=_helper_env(eff_home),
            check=False,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return TokenCheck(False, gate_name, "approval-gate-error", gate_override_used=override_used)

    if r.returncode != 0:
        return TokenCheck(False, gate_name, "token-closed-or-denied", gate_override_used=override_used)

    vals: Dict[str, str] = {}
    for raw in r.stdout.splitlines():
        if "=" not in raw:
            continue
        k, v = raw.split("=", 1)
        k = k.strip()
        if k in vals:
            return TokenCheck(False, gate_name, "malformed-gate-output", gate_override_used=override_used)
        vals[k] = v.strip()

    ttl_s, exp_s = vals.get("ttl", ""), vals.get("expires_epoch", "")
    if not (re.fullmatch(r"[0-9]+", ttl_s) and re.fullmatch(r"[0-9]+", exp_s)):
        return TokenCheck(False, gate_name, "malformed-gate-output", gate_override_used=override_used)
    ttl, exp = int(ttl_s), int(exp_s)
    if ttl < 1 or exp <= int(now_t):
        return TokenCheck(False, gate_name, "token-expired", gate_override_used=override_used)
    return TokenCheck(True, gate_name, "token-active", ttl_s=ttl, expires_epoch=exp, gate_override_used=override_used)


# ------------------------------------------------------------------ state store (exact-head attempts + fail-closed dispatch ledger)


def _month_bucket(epoch_s: float) -> str:
    return datetime.fromtimestamp(epoch_s, tz=timezone.utc).strftime("%Y-%m")


class CapacityStore:
    """File-locked atomic JSON state store for exact-head CI attempts and WarpBuild dispatch dedup/budget.

    Stores ONLY non-secret operational metadata. Dispatch ledger reads FAIL CLOSED on any corruption or
    unreadable file (never silently resetting dedup or monthly spend, and never overwriting a damaged ledger).
    """

    def __init__(self, state_dir: Optional[Path] = None):
        self.state_dir = Path(state_dir) if state_dir is not None else DEFAULT_STATE_DIR
        self.attempts_path = self.state_dir / "ci-capacity-attempts.json"
        self.dispatches_path = self.state_dir / "ci-capacity-dispatches.json"
        self.lock_path = self.state_dir / "ci-capacity.lock"

    def _read_attempts_json(self) -> Dict[str, Any]:
        try:
            data = json.loads(self.attempts_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _validate_dispatch_record(self, key: Any, rec: Any) -> bool:
        if not isinstance(key, str) or not key or not isinstance(rec, dict):
            return False
        month = rec.get("month")
        if not isinstance(month, str) or not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", month):
            return False
        cost = _finite(rec.get("estimated_cost_usd"))
        if cost is None or cost < 0:
            return False
        try:
            expected_key = job_key_str(rec.get("repo", ""), rec.get("head_sha", ""), rec.get("job", ""))
        except (ValueError, TypeError):
            return False
        return expected_key == key

    def _read_dispatch_ledger(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Fail-closed dispatch ledger reader.

        Returns `(dict, None)` ONLY when the file is missing (`FileNotFoundError` -> empty `{}`) or valid
        UTF-8 JSON whose top-level object is a dict whose entries each carry valid identity (`repo`,
        `head_sha`, `job` matching key) and budget (`month`, non-negative finite `estimated_cost_usd`)
        fields. Any other OSError, decode error, JSON error, or malformed entry returns
        `(None, "dispatch-ledger-unreadable")` so callers block auto-dispatch and preserve the file.
        """
        try:
            raw = self.dispatches_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}, None
        except (OSError, UnicodeDecodeError):
            return None, "dispatch-ledger-unreadable"
        try:
            data = json.loads(raw)
        except ValueError:
            return None, "dispatch-ledger-unreadable"
        if not isinstance(data, dict):
            return None, "dispatch-ledger-unreadable"
        for k, rec in data.items():
            if not self._validate_dispatch_record(k, rec):
                return None, "dispatch-ledger-unreadable"
        return data, None

    def _write_json_atomic(self, path: Path, data: Dict[str, Any]) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(self.state_dir))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, sort_keys=True)
                f.write("\n")
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _with_lock(self, fn: Callable[[], Any]) -> Any:
        self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with self.lock_path.open("a", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                return fn()
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    def record_attempt(
        self,
        *,
        repo: str,
        head_sha: str,
        job: str,
        attempt_id: str,
        source: str,
        classification: str,
        observed_at: Optional[float] = None,
        run_id: Optional[str] = None,
        reason: str = "",
        evidence_label: Optional[str] = None,
        runner_label: Optional[str] = None,
    ) -> Dict[str, Any]:
        key = job_key_str(repo, head_sha, job)
        if source not in VALID_SOURCES:
            raise ValueError(f"invalid attempt source: {source!r}")
        if classification not in VALID_CLASSIFICATIONS:
            raise ValueError(f"invalid classification: {classification!r}")
        att = _clean(attempt_id, 128)
        if not att:
            raise ValueError("attempt_id must be nonempty")
        ts = time.time() if observed_at is None else _finite(observed_at)
        if ts is None:
            raise ValueError(f"invalid observed_at timestamp: {observed_at!r}")
        label = evidence_label or ("local-isolated-vm" if source == "local_vm" else source)

        def _mutate() -> Dict[str, Any]:
            data = self._read_attempts_json()
            bucket = data.get(key)
            if not isinstance(bucket, dict):
                bucket = {}
            existing = bucket.get(att)
            first_ts = _safe_ts(existing.get("observed_at"), ts) if isinstance(existing, dict) else ts
            cap_ts: Optional[float] = None
            if classification == "capacity":
                if isinstance(existing, dict) and existing.get("classification") == "capacity":
                    prev_cap = _finite(existing.get("capacity_observed_at"))
                    if prev_cap is None:
                        prev_cap = _finite(existing.get("updated_at"))
                    cap_ts = prev_cap if prev_cap is not None else ts
                else:
                    cap_ts = ts
            rec = {
                "repo": validate_repo(repo),
                "head_sha": validate_head_sha(head_sha),
                "job": validate_job(job),
                "attempt_id": att,
                "source": source,
                "classification": classification,
                "observed_at": first_ts,
                "updated_at": ts,
                "capacity_observed_at": cap_ts,
                "run_id": _clean(run_id, 64) if run_id else None,
                "reason": _clean(reason, 200),
                "evidence_label": _clean(label, 64),
                "runner_label": (_clean(runner_label, 64).lower() if runner_label else
                                 (existing.get("runner_label") if isinstance(existing, dict) else None)),
            }
            bucket[att] = rec
            data[key] = bucket
            self._write_json_atomic(self.attempts_path, data)
            return rec

        return self._with_lock(_mutate)

    def list_attempts(self, repo: str, head_sha: str, job: str) -> List[Dict[str, Any]]:
        key = job_key_str(repo, head_sha, job)
        data = self._read_attempts_json()
        bucket = data.get(key)
        if not isinstance(bucket, dict):
            return []
        rows = [r for r in bucket.values() if isinstance(r, dict)]
        rows.sort(key=lambda r: (_safe_ts(r.get("observed_at"), 0.0), str(r.get("attempt_id", ""))))
        return rows

    def pool_capacity_ts(self, repo: str, head_sha: str, pool: str, policy: CapacityPolicy,
                         exclude_job: str) -> Optional[float]:
        """Latest hosted capacity observation by ANOTHER job of runner pool `pool` on this exact head, else None."""
        want = (validate_repo(repo).lower(), validate_head_sha(head_sha))
        latest: Optional[float] = None
        for bucket in self._read_attempts_json().values():
            for row in (bucket.values() if isinstance(bucket, dict) else ()):
                if not isinstance(row, dict) or row.get("classification") != "capacity" or row.get("source") != "github_hosted":
                    continue
                if (str(row.get("repo") or "").lower(), str(row.get("head_sha") or "").lower()) != want:
                    continue
                label = row.get("runner_label")
                if row.get("job") == exclude_job or not label or policy.pool_for(label) != pool:
                    continue
                ts = _finite(row.get("capacity_observed_at"))
                if ts is not None and (latest is None or ts > latest):
                    latest = ts
        return latest

    def monthly_warpbuild_spend(self, now: Optional[float] = None) -> Optional[float]:
        """Return total estimated USD spend for the UTC month of `now`, or None if ledger is unreadable."""
        now_t = time.time() if now is None else now
        month = _month_bucket(now_t)
        data, err = self._read_dispatch_ledger()
        if err is not None or data is None:
            return None
        total = 0.0
        for rec in data.values():
            if not isinstance(rec, dict):
                continue
            if rec.get("month") == month:
                c = _finite(rec.get("estimated_cost_usd"))
                if c is not None and c > 0:
                    total += c
        return round(total, 4)

    def get_dispatch(self, repo: str, head_sha: str, job: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Return `(existing_record, error_reason)`. Fails closed with `(None, 'dispatch-ledger-unreadable')`."""
        key = job_key_str(repo, head_sha, job)
        data, err = self._read_dispatch_ledger()
        if err is not None or data is None:
            return None, err
        rec = data.get(key)
        return (rec if isinstance(rec, dict) else None), None

    def try_claim_warpbuild_dispatch(
        self,
        *,
        repo: str,
        head_sha: str,
        job: str,
        sku: str,
        estimated_cost_usd: float,
        billed_minutes: int,
        policy: CapacityPolicy,
        token: TokenCheck,
        now: Optional[float] = None,
        record: bool = True,
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """Atomically verify ledger integrity + dedup + budget and (when record=True) reserve the WarpBuild slot."""
        key = job_key_str(repo, head_sha, job)
        now_t = time.time() if now is None else now
        month = _month_bucket(now_t)

        def _claim() -> Tuple[bool, str, Dict[str, Any]]:
            data, err = self._read_dispatch_ledger()
            if err is not None or data is None:
                return False, "dispatch-ledger-unreadable", {"path": str(self.dispatches_path)}
            existing = data.get(key)
            if isinstance(existing, dict):
                return False, "already-dispatched", {
                    "dedup_digest": dedup_digest(repo, head_sha, job),
                    "existing_dispatch": existing,
                }
            if estimated_cost_usd > policy.max_single_job_usd:
                return False, "over-single-job-budget", {
                    "estimated_cost_usd": estimated_cost_usd,
                    "max_single_job_usd": policy.max_single_job_usd,
                }
            spent = 0.0
            for rec in data.values():
                if isinstance(rec, dict) and rec.get("month") == month:
                    c = _finite(rec.get("estimated_cost_usd"))
                    if c is not None and c > 0:
                        spent += c
            spent = round(spent, 4)
            projected = round(spent + estimated_cost_usd, 4)
            if projected > policy.monthly_budget_usd:
                return False, "over-monthly-budget", {
                    "spent_this_month_usd": spent,
                    "estimated_cost_usd": estimated_cost_usd,
                    "monthly_budget_usd": policy.monthly_budget_usd,
                }
            rec = {
                "repo": validate_repo(repo),
                "head_sha": validate_head_sha(head_sha),
                "job": validate_job(job),
                "dedup_digest": dedup_digest(repo, head_sha, job),
                "sku": sku,
                "billed_minutes": billed_minutes,
                "recommended_timeout_minutes": billed_minutes,
                "estimated_cost_usd": estimated_cost_usd,
                "month": month,
                "dispatched_at": now_t,
                "gate": token.gate,
                "token_expires_epoch": token.expires_epoch,
                "evidence_label": "warpbuild-fallback",
            }
            if record:
                data[key] = rec
                self._write_json_atomic(self.dispatches_path, data)
            return True, "dispatched" if record else "eligible-dry-run", {
                "dispatch": rec,
                "spent_before_usd": spent,
                "budget_remaining_after_usd": round(policy.monthly_budget_usd - projected, 4),
            }

        return self._with_lock(_claim)

    def release_warpbuild_dispatch(
        self,
        *,
        repo: str,
        head_sha: str,
        job: str,
        reason: str = "",
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """Atomically release a recorded WarpBuild dispatch claim (e.g. rollback on HTTP 422 before run starts, #1179)."""
        key = job_key_str(repo, head_sha, job)
        digest = dedup_digest(repo, head_sha, job)

        def _release() -> Tuple[bool, str, Dict[str, Any]]:
            data, err = self._read_dispatch_ledger()
            if err is not None or data is None:
                return False, "dispatch-ledger-unreadable", {"path": str(self.dispatches_path)}
            existing = data.get(key)
            if not isinstance(existing, dict):
                return False, "not-found", {"dedup_digest": digest}
            del data[key]
            self._write_json_atomic(self.dispatches_path, data)
            return True, "released", {
                "dedup_digest": digest,
                "released_dispatch": existing,
                "reason": _clean(reason, 200),
            }

        return self._with_lock(_release)


# ------------------------------------------------------------------ main decision router


def decide_capacity_fallback(
    spec: JobSpec,
    *,
    policy: Optional[CapacityPolicy] = None,
    store: Optional[CapacityStore] = None,
    attempts: Optional[Sequence[Dict[str, Any]]] = None,
    pressure: Optional[HostPressure] = None,
    app_candidates: Sequence[AppClosureCandidate] = (),
    token_checker: Optional[Callable[[str, float], TokenCheck]] = None,
    now: Optional[float] = None,
    record_dispatch: bool = True,
) -> Dict[str, Any]:
    """Evaluate the deterministic CI runner capacity fallback flow for one exact (repo, head_sha, job)."""
    pol = load_policy() if policy is None else policy
    st = CapacityStore() if store is None else store
    now_t = time.time() if now is None else float(now)

    repo = validate_repo(spec.repo)
    head_sha = validate_head_sha(spec.head_sha)
    job = validate_job(spec.job)

    raw_attempts = list(st.list_attempts(repo, head_sha, job)) if attempts is None else list(attempts)
    exact_attempts: List[Dict[str, Any]] = []
    for row in raw_attempts:
        if not isinstance(row, dict):
            continue
        r_head = str(row.get("head_sha") or "").strip().lower()
        r_repo = str(row.get("repo") or "").strip().lower()
        r_job = str(row.get("job") or "").strip()
        if r_head == head_sha and r_repo == repo.lower() and r_job == job:
            exact_attempts.append(row)
    exact_attempts.sort(key=lambda r: (_safe_ts(r.get("observed_at"), 0.0), str(r.get("attempt_id", ""))))

    stale_running = 0
    active_running: List[Dict[str, Any]] = []
    for r in exact_attempts:
        if r.get("classification") != "running":
            continue
        ref_ts = _safe_ts(r.get("updated_at"), _safe_ts(r.get("observed_at"), 0.0))
        if ref_ts > 0 and (now_t - ref_ts) > pol.running_stale_seconds:
            stale_running += 1
        else:
            active_running.append(r)

    base: Dict[str, Any] = {
        "repo": repo,
        "head_sha": head_sha,
        "job": job,
        "runner_label": spec.runner_label,
        "dry_run": not record_dispatch,
        "provenance": {
            "exact_head_sha": head_sha,
            "dedup_digest": dedup_digest(repo, head_sha, job),
            "attempts_on_head": len(exact_attempts),
            "stale_running_ignored": stale_running,
        },
        "auto_quit": False,
    }

    # 1. Never replay success or active running jobs; never mask a real test failure as capacity fallback.
    success_rows = [r for r in exact_attempts if r.get("classification") == "success"]
    if success_rows:
        return {
            **base,
            "action": "noop_already_passed",
            "reason": "job already succeeded on this exact head_sha",
            "evidence_label": success_rows[-1].get("evidence_label") or success_rows[-1].get("source"),
        }

    if active_running:
        return {
            **base,
            "action": "noop_running",
            "reason": "job is already running on this exact head_sha; never replay",
            "running_attempt_id": active_running[-1].get("attempt_id"),
        }

    test_failures = [r for r in exact_attempts if r.get("classification") == "test_failure"]
    if test_failures:
        return {
            **base,
            "action": "report_test_failure",
            "reason": "real test failure observed on this exact head_sha (not runner capacity exhaustion)",
            "failed_attempt_id": test_failures[-1].get("attempt_id"),
        }

    hosted_cap = [
        r for r in exact_attempts
        if r.get("source") == "github_hosted" and r.get("classification") == "capacity"
    ]
    hosted_cap_n = len(hosted_cap)
    base["hosted_capacity_attempts"] = hosted_cap_n

    local_vm_failed = [
        r for r in exact_attempts
        if r.get("source") == "local_vm" and r.get("classification") in ("capacity", "cancelled", "other")
    ]
    base["local_vm_failed_attempts"] = len(local_vm_failed)

    # A sibling matrix job that just found the same runner pool exhausted holds back every hosted retry of that pool.
    pool = pol.pool_for(spec.runner_label)
    pool_ts = st.pool_capacity_ts(repo, head_sha, pool, pol, job)
    pool_wait = 0 if pool_ts is None else int(math.ceil(max(0.0, pol.cooldown_seconds - max(0.0, now_t - pool_ts))))
    base["runner_pool"] = pool

    def _pool_cooldown(next_action: str) -> Dict[str, Any]:
        return {
            **base,
            "action": "cooldown_wait",
            "cooldown_scope": "runner-pool",
            "wait_seconds": pool_wait,
            "cooldown_seconds": pol.cooldown_seconds,
            "next_action": next_action,
            "reason": f"another job of runner pool {_clean(pool, 64)} hit hosted capacity exhaustion; shared cooldown",
        }

    # 2. Max `initial_hosted_attempts` (2) initial hosted acquisition attempts.
    if hosted_cap_n < pol.initial_hosted_attempts:
        if pool_wait > 0:
            return _pool_cooldown("retry_hosted")
        return {
            **base,
            "action": "retry_hosted",
            "attempt_number": hosted_cap_n + 1,
            "max_initial_hosted_attempts": pol.initial_hosted_attempts,
            "reason": f"within initial hosted acquisition cap ({hosted_cap_n}/{pol.initial_hosted_attempts})",
        }

    local_pred = predict_local_ui_impact(pressure, spec, pol, app_candidates)
    extra_local_blocks: List[str] = []
    if spec.from_fork is True:
        extra_local_blocks.append("fork-pr-not-local")
    elif spec.from_fork is not False:
        extra_local_blocks.append("unattested-fork-status")
    event_s = (spec.event or "").strip().lower()
    if event_s == "pull_request_target":
        extra_local_blocks.append("pull-request-target-not-local")
    elif not event_s:
        extra_local_blocks.append("missing-event")
    elif event_s not in pol.allowed_events:
        extra_local_blocks.append(f"event-not-allowed:{_clean(event_s, 40)}")
    if spec.uses_secrets is True or spec.has_environment is True or spec.has_write_permissions is True:
        extra_local_blocks.append("hosted-only-job")
    if spec.uses_secrets is None:
        extra_local_blocks.append("unattested-secrets")
    if spec.has_environment is None:
        extra_local_blocks.append("unattested-environment")
    if spec.has_write_permissions is None:
        extra_local_blocks.append("unattested-write-permissions")
    branch_s = (spec.branch or "").strip()
    if not branch_s:
        extra_local_blocks.append("missing-branch")
    elif pol.branch_hosted_only([repo], branch_s):
        extra_local_blocks.append("hosted-only-branch")
    if pol.local_denied([repo], job):
        extra_local_blocks.append("local-not-allowed")
    if extra_local_blocks:
        local_pred = dataclasses.replace(
            local_pred, admitted=False, reasons=type(local_pred.reasons)([*local_pred.reasons, *extra_local_blocks])
        )
    local_dict = dataclasses.asdict(local_pred)
    base["local_ui_prediction"] = local_dict

    # 3. After 2 initial hosted capacity attempts: choose admitted isolated local VM (unless a local VM attempt
    #    already aborted/failed on this exact head), else 5m cooldown + 1 final hosted attempt.
    max_total_hosted = pol.initial_hosted_attempts + max(1, pol.post_cooldown_hosted_attempts)
    if hosted_cap_n < max_total_hosted:
        if local_pred.admitted and not local_vm_failed:
            return {
                **base,
                "action": "run_local_isolated_vm",
                "vm_kind": local_pred.vm_kind,
                "evidence_label": "local-isolated-vm",
                "reason": "initial hosted attempts exhausted on capacity; isolated local VM admitted with acceptable UI impact",
            }
        def _cap_ts(row: Dict[str, Any]) -> float:
            for field in ("capacity_observed_at", "updated_at", "observed_at"):
                v = _finite(row.get(field))
                if v is not None:
                    return v
            return now_t

        last_cap_ts = max(_cap_ts(r) for r in hosted_cap)
        elapsed = max(0.0, now_t - last_cap_ts)
        if elapsed < pol.cooldown_seconds:
            wait_s = int(math.ceil(pol.cooldown_seconds - elapsed))
            return {
                **base,
                "action": "cooldown_wait",
                "wait_seconds": wait_s,
                "cooldown_seconds": pol.cooldown_seconds,
                "next_action": "retry_hosted_final",
                "reason": (
                    "prior local isolated VM attempt did not succeed; wait out cooldown before final hosted attempt"
                    if local_vm_failed
                    else "local isolated VM not admitted; wait out 5-minute cooldown before final hosted attempt"
                ),
            }
        if pool_wait > 0:
            return _pool_cooldown("retry_hosted_final")
        return {
            **base,
            "action": "retry_hosted_final",
            "attempt_number": hosted_cap_n + 1,
            "reason": "cooldown elapsed after unadmitted/failed local VM; make one final hosted acquisition attempt",
        }

    # 4. All hosted attempts (2 initial + 1 post-cooldown) hit capacity: evaluate WarpBuild + token vs operator options.
    quote = evaluate_warpbuild_quote(spec, pol)
    quote_dict = dataclasses.asdict(quote)
    base["warpbuild"] = quote_dict

    existing_dispatch, ledger_err = st.get_dispatch(repo, head_sha, job)
    if existing_dispatch is not None:
        return {
            **base,
            "action": "noop_already_dispatched",
            "reason": "WarpBuild fallback already dispatched for this exact (repo, head_sha, job)",
            "dedup_digest": dedup_digest(repo, head_sha, job),
            "existing_dispatch": existing_dispatch,
        }

    check_fn = token_checker if token_checker is not None else (lambda g, t: check_approval_gate_token(g, now=t))
    tok = check_fn(pol.approval_gate_name, now_t)
    token_summary = {
        "active": bool(tok.active),
        "gate": _clean(tok.gate, 64),
        "reason": _clean(tok.reason, 80),
        "ttl_s": tok.ttl_s,
        "expires_epoch": tok.expires_epoch,
        "gate_override_used": bool(tok.gate_override_used),
    }
    base["approval_token"] = token_summary

    auto_block_reason: Optional[str] = None
    if ledger_err is not None:
        auto_block_reason = ledger_err
    elif not quote.eligible:
        auto_block_reason = quote.reasons[0] if quote.reasons else "warpbuild-ineligible"
    elif not tok.active or tok.ttl_s is None or tok.ttl_s < 1 or tok.expires_epoch is None or tok.expires_epoch <= int(now_t):
        auto_block_reason = tok.reason or "token-inactive"
    else:
        assert quote.sku is not None and quote.estimated_cost_usd is not None
        ok, claim_reason, detail = st.try_claim_warpbuild_dispatch(
            repo=repo,
            head_sha=head_sha,
            job=job,
            sku=quote.sku,
            estimated_cost_usd=quote.estimated_cost_usd,
            billed_minutes=quote.billed_minutes,
            policy=pol,
            token=tok,
            now=now_t,
            record=record_dispatch,
        )
        if ok:
            return {
                **base,
                "action": "dispatch_warpbuild_auto" if record_dispatch else "would_dispatch_warpbuild_auto",
                "reason": (
                    "active eligible operator approval token covers compatible WarpBuild fallback within budget"
                    if record_dispatch
                    else "dry-run: active eligible operator approval token would auto-dispatch compatible WarpBuild fallback"
                ),
                "sku": quote.sku,
                "billed_minutes": quote.billed_minutes,
                "recommended_timeout_minutes": quote.recommended_timeout_minutes,
                "estimated_cost_usd": quote.estimated_cost_usd,
                "evidence_label": "warpbuild-fallback",
                "dispatch_detail": detail,
            }
        if claim_reason == "already-dispatched":
            return {
                **base,
                "action": "noop_already_dispatched",
                "reason": "WarpBuild fallback already dispatched for this exact (repo, head_sha, job)",
                "dispatch_detail": detail,
            }
        auto_block_reason = claim_reason

    spent_month = st.monthly_warpbuild_spend(now=now_t)
    return {
        **base,
        "action": "present_options",
        "reason": f"hosted capacity exhausted after {hosted_cap_n} attempts; unattended auto-dispatch not active ({auto_block_reason})",
        "auto_dispatch_blocked_by": auto_block_reason,
        "options": [
            {
                "id": "warpbuild",
                "eligible": quote.eligible,
                "sku": quote.sku,
                "billed_minutes": quote.billed_minutes,
                "recommended_timeout_minutes": quote.recommended_timeout_minutes,
                "estimated_cost_usd": quote.estimated_cost_usd,
                "rate_per_min_usd": quote.rate_per_min_usd,
                "rate_source": quote.rate_source,
                "monthly_spent_usd": spent_month,
                "monthly_budget_usd": pol.monthly_budget_usd,
                "reasons": list(quote.reasons),
            },
            {
                "id": "local_isolated_vm",
                "admitted": local_pred.admitted,
                "vm_kind": local_pred.vm_kind,
                "ui_impact": local_pred.ui_impact,
                "predicted_load_per_core": local_pred.predicted_load_per_core,
                "predicted_available_mb": local_pred.predicted_available_mb,
                "evidence_label": "local-isolated-vm",
                "reasons": list(local_pred.reasons),
                "optional_app_closures": list(local_pred.optional_app_closures),
                "auto_quit": False,
            },
            {
                "id": "defer",
                "reason": "wait for GitHub-hosted runner capacity to recover",
            },
        ],
    }


# ------------------------------------------------------------------ CLI


def _require_bool(obj: Dict[str, Any], key: str, default: bool) -> bool:
    if key not in obj:
        return default
    val = obj[key]
    if not isinstance(val, bool):
        raise ValueError(f"pressure field {key!r} must be a JSON boolean, got {type(val).__name__}")
    return val


def _parse_pressure_json(raw: Optional[str]) -> Tuple[Optional[HostPressure], List[AppClosureCandidate]]:
    if not raw:
        return None, []
    p = Path(raw)
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("pressure JSON must be an object")
    pr_raw = data.get("pressure") if isinstance(data.get("pressure"), dict) else data
    cores = pr_raw["cores"]
    if isinstance(cores, bool) or not isinstance(cores, int):
        raise ValueError("pressure field 'cores' must be an integer")
    pressure = HostPressure(
        cores=cores,
        load1_per_core=float(pr_raw["load1_per_core"]),
        compressor_churn_pages_s=float(pr_raw["compressor_churn_pages_s"]),
        pageins_s=float(pr_raw["pageins_s"]),
        available_mb=float(pr_raw["available_mb"]),
        swapins_s=float(pr_raw.get("swapins_s", 0.0)),
        foreground_stall_ms=pr_raw.get("foreground_stall_ms", 0.0),
        ui_responsive=_require_bool(pr_raw, "ui_responsive", True),
        tart_running=_require_bool(pr_raw, "tart_running", False),
        container_running=_require_bool(pr_raw, "container_running", False),
        **{f: pr_raw.get(f) for f, _, _, _ in HOST_SIGNALS},
    )
    cands: List[AppClosureCandidate] = []
    for item in data.get("app_candidates") or []:
        if not isinstance(item, dict):
            continue
        cands.append(AppClosureCandidate(
            app=str(item.get("app") or ""),
            bundle_id=str(item.get("bundle_id") or ""),
            rss_mb=float(item.get("rss_mb") or 0.0),
            cpu_pct=float(item.get("cpu_pct") or 0.0),
            protected=_require_bool(item, "protected", False),
        ))
    return pressure, cands


def _resolve_attestation(positive: bool, negative: bool) -> Optional[bool]:
    if negative:
        return True
    if positive:
        return False
    return None


def _repo_is_private(repo: str) -> Optional[bool]:
    try:
        result = subprocess.run(
            ["gh", "repo", "view", f"https://github.com/{repo}", "--json", "nameWithOwner,isPrivate"],
            capture_output=True, text=True, check=True, timeout=10,
        )
        payload = json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    if not isinstance(payload, dict) or str(payload.get("nameWithOwner")).lower() != repo.lower():
        return None
    private = payload.get("isPrivate")
    return private if type(private) is bool else None


def _private_fallback(policy: Optional[PrivateFreeCloudPolicy], args: argparse.Namespace) -> Dict[str, Any]:
    repo = validate_repo(args.repo)
    if policy is None:
        raise ValueError("private_free_cloud policy is missing")
    if repo.split("/", 1)[0].lower() not in policy.allowed_orgs:
        return {"action": "refuse_third_party", "repo": repo, "safe_target": "github-hosted",
                "reason": "organization is outside the private free-cloud allowlist"}

    private = _repo_is_private(repo)
    if private is not True:
        reason = "repository is public" if private is False else "repository privacy could not be verified"
        return {"action": "refuse_third_party", "repo": repo, "safe_target": "github-hosted", "reason": reason}

    from_fork = _resolve_attestation(args.attested_not_fork, args.from_fork)
    attestations = {
        "secrets": _resolve_attestation(args.attested_no_secrets, args.uses_secrets),
        "environment": _resolve_attestation(args.attested_no_environment, args.has_environment),
        "write permissions": _resolve_attestation(args.attested_read_only, args.has_write_permissions),
        "fork origin": from_fork,
    }
    unsafe = [f"{name} ({'present' if value else 'unattested'})"
              for name, value in attestations.items() if value is not False]
    if unsafe:
        decision = {"action": "refuse_third_party", "repo": repo, "safe_target": "github-hosted",
                    "reason": ", ".join(unsafe)}
        if from_fork is False:
            decision["trusted_private_same_repo_target"] = "self-hosted"
        return decision

    providers = {provider.name: provider for provider in policy.providers}
    unknown = (set(args.exhausted) | set(args.unavailable)) - providers.keys() - {"self-hosted"}
    if unknown:
        raise ValueError(f"unknown private fallback capacity exclusions: {', '.join(sorted(unknown))}")

    skipped = []
    base = {"repo": repo, "skipped_providers": skipped, "no_card_policy": policy.no_card_policy}
    for index, name in enumerate(policy.fallback_order):
        if name == "block":
            break
        provider = providers.get(name)
        if provider and not provider.enabled:
            reason = provider.disabled_reason
        elif name in args.exhausted or (provider and provider.free_minutes_per_month == 0):
            reason = "exhausted"
        elif name in args.unavailable:
            reason = "unavailable"
        elif name == "self-hosted":
            return {
                **base, "action": "use_self_hosted_overflow", "runner_label": policy.owned_overflow_label,
                "ci_runner_var": policy.runner_variable, "ci_runner_value": policy.owned_overflow_label,
            }
        else:
            label = provider.default_label
            if args.preferred_label in provider.labels:
                label = args.preferred_label
            elif args.flex and provider.flex_default_label:
                label = provider.flex_default_label
            decision = {
                **base, "action": "use_runner", "provider": name, "runner_label": label,
                "ci_runner_var": policy.runner_variable, "ci_runner_value": label,
                "remaining_chain": list(policy.fallback_order[index + 1:]),
            }
            if provider.billing_credit_usd_per_month is not None:
                decision.update(
                    billing_credit_usd_per_month=provider.billing_credit_usd_per_month,
                    invoice_credit_unverified=provider.invoice_credit_unverified,
                    card_required=provider.card_required,
                )
            return decision
        skipped.append({"provider": name, "reason": reason})

    return {**base, "action": "block", "runner_label": None,
            "reason": "No free cloud capacity or owned overflow remains; do not auto-bill"}


ATTESTATION_FLAGS = (
    "--attested-no-secrets", "--attested-no-environment", "--attested-read-only", "--attested-not-fork",
    "--uses-secrets", "--has-environment", "--has-write-permissions", "--from-fork",
)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="ci-capacity-fallback", description="Shared CI runner capacity fallback router")
    ap.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    ap.add_argument("--state-dir", type=Path, default=DEFAULT_STATE_DIR)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_cls = sub.add_parser("classify", help="Classify a GitHub Actions job JSON payload")
    p_cls.add_argument("--input", type=Path, required=True, help="Path to job JSON file")

    p_rec = sub.add_parser("record", help="Record a classified CI attempt for an exact (repo, head_sha, job)")
    p_rec.add_argument("--repo", required=True)
    p_rec.add_argument("--head", required=True, dest="head_sha")
    p_rec.add_argument("--job", required=True)
    p_rec.add_argument("--attempt", required=True, dest="attempt_id")
    p_rec.add_argument("--source", choices=sorted(VALID_SOURCES), default="github_hosted")
    p_rec.add_argument("--classification", choices=sorted(VALID_CLASSIFICATIONS), required=True)
    p_rec.add_argument("--run-id", default=None)
    p_rec.add_argument("--reason", default="")
    p_rec.add_argument("--observed-at", type=float, default=None)

    p_rec.add_argument("--runner-label", default=None, help="Hosted runner label (shares its pool's cooldown)")

    sub.add_parser("host-signals", help="Print this host's optional pressure signals as JSON (read-only)")

    p_sav = sub.add_parser("app-savings", help="Estimate what closing apps YOU name might save, from gui-hog history")
    p_sav.add_argument("--app", action="append", required=True, help="App bundle id or name (repeatable)")
    p_sav.add_argument("--days", type=int, default=30)
    p_sav.add_argument("--gui-state-dir", type=Path, default=GUI_STATE_DIR)

    p_plan = sub.add_parser("dispatch-plan", help="Validate a repo opt-in fallback dispatch and print its argv (runs nothing)")
    p_plan.add_argument("--repo", required=True)
    p_plan.add_argument("--head", required=True, dest="head_sha")
    p_plan.add_argument("--branch", required=True)
    p_plan.add_argument("--workflow", required=True)
    p_plan.add_argument("--runner-label", required=True)
    p_plan.add_argument("--timeout-minutes", type=int, required=True)
    p_plan.add_argument("--job", required=True, help="the one fallback job to run")
    p_plan.add_argument("--source-sha", default=None, help="merge commit of --head to test instead of --head")
    p_plan.add_argument(
        "--workflow-file",
        default=None,
        help="optional path to target branch workflow YAML (or '-' for stdin) to verify ade-ci-fallback-dispatch/v1 inputs before dispatch",
    )

    p_rel = sub.add_parser(
        "release-dispatch",
        help="Release a recorded WarpBuild dispatch claim (e.g. rollback on HTTP 422 before workflow starts)",
    )
    p_rel.add_argument("--repo", required=True)
    p_rel.add_argument("--head", required=True, dest="head_sha")
    p_rel.add_argument("--job", required=True)
    p_rel.add_argument("--reason", default="")

    p_private = sub.add_parser("private-fallback", help="Recommend the next runner for a verified private repository")
    p_private.add_argument("--repo", required=True, help="OWNER/NAME; visibility is verified with gh")
    p_private.add_argument("--exhausted", action="append", default=[], metavar="PROVIDER")
    p_private.add_argument("--unavailable", action="append", default=[], metavar="PROVIDER")
    p_private.add_argument("--preferred-label")
    p_private.add_argument("--flex", action="store_true")
    p_private.add_argument("--json", action="store_true")

    p_dec = sub.add_parser("decide", help="Compute the capacity fallback decision for an exact (repo, head_sha, job)")
    p_dec.add_argument("--repo", required=True)
    p_dec.add_argument("--head", required=True, dest="head_sha")
    p_dec.add_argument("--job", required=True)
    p_dec.add_argument("--runner-label", required=True)
    p_dec.add_argument("--peak-ram-mb", type=float, default=None)
    p_dec.add_argument("--peak-cores", type=float, default=None)
    p_dec.add_argument("--duration-min", type=float, default=None)
    p_dec.add_argument("--vm-kind", choices=sorted(VALID_VM_KINDS), default="tart")
    p_dec.add_argument("--vm-available", action="store_true")
    for parser in (p_dec, p_private):
        for flag in ATTESTATION_FLAGS:
            parser.add_argument(flag, action="store_true")
    p_dec.add_argument("--event", default="")
    p_dec.add_argument("--branch", default=None)
    p_dec.add_argument("--pressure-json", default=None)
    p_dec.add_argument("--now", type=float, default=None, help="Override clock (only permitted with --dry-run)")
    p_dec.add_argument("--dry-run", action="store_true", help="Do not record a WarpBuild dispatch claim")

    args = ap.parse_args(list(argv) if argv is not None else None)
    try:
        if args.cmd == "classify":
            payload = json.loads(args.input.read_text(encoding="utf-8"))
            res = classify_ci_attempt(payload)
            print(json.dumps(dataclasses.asdict(res), indent=2, sort_keys=True))
            return 0
        if args.cmd == "host-signals":
            print(json.dumps(collect_host_signals(), indent=2, sort_keys=True))
            return 0
        if args.cmd == "app-savings":
            print(json.dumps(estimate_app_closure_savings(args.gui_state_dir, args.app, args.days), indent=2, sort_keys=True))
            return 0
        if args.cmd == "dispatch-plan":
            wf_text: Optional[str] = None
            if args.workflow_file is not None:
                if args.workflow_file == "-":
                    wf_text = sys.stdin.read()
                else:
                    wf_text = Path(args.workflow_file).read_text(encoding="utf-8")
            plan = plan_trusted_dispatch(load_policy(args.config), repo=args.repo, head_sha=args.head_sha, branch=args.branch,
                                         workflow=args.workflow, runner_label=args.runner_label,
                                         timeout_minutes=args.timeout_minutes, job=args.job,
                                         source_sha=args.source_sha, workflow_text=wf_text)
            print(json.dumps(plan, indent=2, sort_keys=True))
            return 0
        if args.cmd == "private-fallback":
            decision = _private_fallback(load_policy(args.config).private_free_cloud, args)
            if args.json:
                print(json.dumps(decision, indent=2, sort_keys=True))
            else:
                print(f"{decision['action']}: {decision.get('runner_label') or decision['reason']}")
                if decision.get("invoice_credit_unverified"):
                    print("Metered runner: verify the billing credit on the first invoice with usage.")
                if decision["action"] == "refuse_third_party":
                    print("Safe target: github-hosted. Trusted same-repo private jobs may use owned self-hosted runners."
                          if "trusted_private_same_repo_target" in decision else "Safe target: github-hosted.")
            return 0
        store = CapacityStore(args.state_dir)
        if args.cmd == "release-dispatch":
            ok, status, detail = store.release_warpbuild_dispatch(
                repo=args.repo,
                head_sha=args.head_sha,
                job=args.job,
                reason=args.reason,
            )
            payload = {"released": ok, "status": status, **detail}
            print(json.dumps(payload, indent=2, sort_keys=True))
            if ok:
                return 0
            return 2 if status == "dispatch-ledger-unreadable" else 1
        if args.cmd == "record":
            rec = store.record_attempt(
                repo=args.repo,
                head_sha=args.head_sha,
                job=args.job,
                attempt_id=args.attempt_id,
                source=args.source,
                classification=args.classification,
                observed_at=args.observed_at,
                run_id=args.run_id,
                reason=args.reason,
                runner_label=args.runner_label,
            )
            print(json.dumps(rec, indent=2, sort_keys=True))
            return 0
        if args.cmd == "decide":
            if args.now is not None and not args.dry_run:
                raise ValueError("--now requires --dry-run on decide (live dispatches always use wall clock)")
            policy = load_policy(args.config)
            pressure, cands = _parse_pressure_json(args.pressure_json)
            spec = JobSpec(
                repo=args.repo,
                head_sha=args.head_sha,
                job=args.job,
                runner_label=args.runner_label,
                peak_ram_mb=args.peak_ram_mb,
                peak_cores=args.peak_cores,
                duration_min=args.duration_min,
                isolated_vm_kind=args.vm_kind,
                isolated_vm_available=args.vm_available,
                uses_secrets=_resolve_attestation(args.attested_no_secrets, args.uses_secrets),
                has_environment=_resolve_attestation(args.attested_no_environment, args.has_environment),
                has_write_permissions=_resolve_attestation(args.attested_read_only, args.has_write_permissions),
                from_fork=_resolve_attestation(args.attested_not_fork, args.from_fork),
                event=args.event,
                branch=args.branch,
            )
            decision = decide_capacity_fallback(
                spec,
                policy=policy,
                store=store,
                pressure=pressure,
                app_candidates=cands,
                now=args.now,
                record_dispatch=not args.dry_run,
            )
            print(json.dumps(decision, indent=2, sort_keys=True))
            return 0
    except (ValueError, KeyError, TypeError, OSError) as exc:
        print(f"ci-capacity-fallback: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

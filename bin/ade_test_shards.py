#!/usr/bin/env python3
"""Deterministic stdlib-only pytest shard planner, verifier, and CI gate.

Subcommands:
  plan    Assign collected pytest test files to N duration-balanced shards (LPT)
          using exact Decimal arithmetic for deterministic, tie-break-stable
          output. Supports JSON (`{"<node id or file path>": seconds}`) and
          JUnit XML duration inputs, `--serial-file` isolation in shard 0, and
          `--force-full` single-shard serial fallback.
  verify  Verify that the union of per-shard `pytest --collect-only -q` outputs
          matches the canonical collection exactly (no omissions, duplicates,
          or extras) and that every collected test file appears in the manifest.
  gate    Verify a shard results JSON list (`[{"shard": i, "conclusion": ...}]`)
          contains exactly shards 0..N-1 once each with conclusion `"success"`.

Exit codes:
  0  ok
  1  check failed (`verify` or `gate`)
  2  usage error or unreadable/invalid input (fail closed)

Never executes pytest or accesses the network.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import posixpath
import re
import statistics
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Sequence

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2
MANIFEST_VERSION = 1
MAX_REPORTED_IDS = 20
MAX_INPUT_BYTES = 64 * 1024 * 1024

_SKIP_PREFIXES = (
    "=",
    "-- ",
    "---",
    "*",
    "<",
    "no tests collected",
    "collected ",
    "FAILED ",
    "PASSED ",
    "SKIPPED ",
    "XFAIL ",
    "XPASS ",
)
_XML_COMMENT_OR_CDATA_RE = re.compile(r"<!\[CDATA\[.*?\]\]>|<!--.*?-->", re.DOTALL)
_XML_DTD_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_SUMMARY_RE = re.compile(r"^\d+(?:/\d+)?\s+tests?\s+collected\b")
_COLLECTION_ERROR_STRIPPED_RES = (
    re.compile(r"^=+\s*ERRORS\s*=+$"),
    re.compile(r"^_+\s*ERROR collecting\b"),
    re.compile(r"^!+\s*Interrupted:"),
    re.compile(r"^ERROR(?:\s+collecting\b|\s+\S+\.py\b|:)"),
    re.compile(r"^(?:=+\s*)?(?:\d+(?:/\d+)?\s+tests?\s+collected,\s+|no\s+tests\s+collected,\s+)\d+\s+errors?\b"),
    re.compile(r"^=+\s*[^=]*\b\d+\s+errors?\s+in\s+[0-9.]+s\b[^=]*=+$"),
)


class InputError(ValueError):
    """Raised on usage errors or unreadable/malformed input (maps to exit 2)."""


def _read_utf8(path_str: str, label: str, *, max_bytes: int = MAX_INPUT_BYTES) -> str:
    """Read a bounded text file strictly as UTF-8, raising InputError on failure."""
    if max_bytes < 1:
        raise InputError(f"{label}: max_bytes must be positive, got {max_bytes}")
    path = Path(path_str)
    try:
        with path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise InputError(f"{label} ({path_str}): cannot read file: {exc}") from exc
    if len(data) > max_bytes:
        raise InputError(f"{label} ({path_str}): file exceeds maximum size ({max_bytes} bytes)")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(f"{label} ({path_str}): invalid UTF-8: {exc}") from exc


def normalize_rel_path(raw: str, *, source: str = "input") -> str:
    """Normalize a repo-relative slash-delimited test path, failing closed on unsafe paths."""
    cleaned = raw.strip().replace("\\", "/")
    if not cleaned or "\x00" in cleaned:
        raise InputError(f"{source}: invalid empty or NUL-containing path {raw!r}")
    if cleaned.startswith("/") or (len(cleaned) >= 2 and cleaned[1] == ":" and cleaned[0].isalpha()):
        raise InputError(f"{source}: absolute path is not allowed: {raw!r}")
    if ".." in cleaned.split("/"):
        raise InputError(f"{source}: parent directory traversal ('..') is not allowed: {raw!r}")
    norm = posixpath.normpath(cleaned)
    if norm in ("", ".", "..") or norm.startswith(("/", "../")):
        raise InputError(f"{source}: invalid path {raw!r}")
    if norm.startswith("-") or posixpath.basename(norm).startswith("-"):
        raise InputError(f"{source}: leading '-' in path or filename is not allowed: {raw!r}")
    return norm


def node_file(node_id: str, *, source: str = "input") -> str:
    """Extract and normalize the file path portion of a pytest node ID."""
    if "::" not in node_id:
        raise InputError(f"{source}: expected pytest node ID containing '::', got {node_id!r}")
    file_part, _ = node_id.split("::", 1)
    return normalize_rel_path(file_part, source=source)


def _is_node_id_line(line: str) -> bool:
    """Return True if a line from `pytest --collect-only -q` is a test node ID."""
    if not line or line[0].isspace():
        return False
    if line.startswith(("ERROR ", "ERROR:")):
        return False
    if line.startswith(_SKIP_PREFIXES) or _SUMMARY_RE.match(line):
        return False
    if "::" not in line:
        return False
    file_part, rest = line.split("::", 1)
    if not file_part or not rest or ":" in file_part or "\x00" in line:
        return False
    return file_part.endswith(".py")


def _is_collection_error_line(raw_line: str) -> bool:
    """Return True if a `pytest --collect-only -q` line indicates a collection error or interruption."""
    line = raw_line.rstrip("\r")
    if not line:
        return False
    if not line[0].isspace() and line.startswith(("ERROR ", "ERROR:")):
        return True
    stripped = line.strip()
    return any(pattern.search(stripped) for pattern in _COLLECTION_ERROR_STRIPPED_RES)


def parse_collected(text: str, source: str, *, allow_empty: bool = False) -> list[str]:
    """Parse `pytest --collect-only -q` output into normalized node IDs.

    Preserves order and duplicates so `verify` can detect intra-shard as well
    as cross-shard duplicates. Fails closed on pytest collection errors or interruptions.
    """
    if not text.strip():
        raise InputError(f"{source}: collected input is empty")
    node_ids: list[str] = []
    for raw_line in text.splitlines():
        if _is_node_id_line(raw_line):
            file_part, rest = raw_line.split("::", 1)
            norm_file = normalize_rel_path(file_part, source=source)
            node_ids.append(f"{norm_file}::{rest}")
            continue
        if _is_collection_error_line(raw_line):
            raise InputError(f"{source}: pytest collection error/interruption detected: {raw_line.strip()}")
    if not node_ids and not allow_empty:
        raise InputError(f"{source}: no pytest node IDs found")
    return node_ids


def parse_serial_file(text: str, source: str) -> list[str]:
    """Parse a serial-file list (one test file path per line; `#` comments ok)."""
    files: list[str] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        norm = normalize_rel_path(stripped, source=source)
        if norm not in seen:
            seen.add(norm)
            files.append(norm)
    return files


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _parse_json_durations(text: str, source: str) -> dict[str, Decimal]:
    """Parse JSON `{"<node id or file path>": seconds}` aggregated per file."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise InputError(f"{source}: durations JSON must be an object")

    file_entries: dict[str, Decimal] = {}
    node_totals: dict[str, Decimal] = {}
    seen_nodes: set[str] = set()
    for key, value in data.items():
        if not isinstance(key, str) or not key.strip():
            raise InputError(f"{source}: duration key must be a non-empty string, got {key!r}")
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise InputError(f"{source}: duration for {key!r} must be a non-negative number")
        if not math.isfinite(value) or value < 0:
            raise InputError(f"{source}: duration for {key!r} must be finite and >= 0, got {value!r}")
        dur = Decimal(str(value))
        if "::" in key:
            _, rest = key.split("::", 1)
            fpath = node_file(key, source=source)
            norm_node = f"{fpath}::{rest}"
            if norm_node in seen_nodes:
                raise InputError(f"{source}: duplicate normalized node ID {norm_node!r}")
            seen_nodes.add(norm_node)
            node_totals[fpath] = node_totals.get(fpath, Decimal(0)) + dur
        else:
            fpath = normalize_rel_path(key, source=source)
            if fpath in file_entries:
                raise InputError(f"{source}: duplicate normalized path {fpath!r}")
            file_entries[fpath] = dur

    overlap = sorted(set(file_entries) & set(node_totals))
    if overlap:
        sample = ", ".join(overlap[:5])
        raise InputError(
            f"{source}: ambiguous file-level and node-ID durations for {sample}"
        )
    return {**file_entries, **node_totals}


def _resolve_junit_class_or_module(
    classname: str,
    source: str,
    module_to_file: dict[str, str],
    collected_modules: list[tuple[str, str]],
) -> str:
    if classname.endswith(".py") or "/" in classname:
        raw = classname if classname.endswith(".py") else f"{classname}.py"
        return normalize_rel_path(raw, source=source)

    parts = classname.split(".")
    for end in range(len(parts), 0, -1):
        candidate = ".".join(parts[:end])
        if candidate in module_to_file:
            return module_to_file[candidate]

    for end in range(len(parts), 0, -1):
        suffix = f".{'.'.join(parts[:end])}"
        matches = [fpath for mod, fpath in collected_modules if mod.endswith(suffix)]
        if len(matches) == 1:
            return matches[0]

    # Unmatched testcase (e.g., removed test file): produce a deterministic fallback
    # path that will not match any collected file.
    if len(parts) > 1 and parts[-1][:1].isupper():
        return normalize_rel_path("/".join(parts[:-1]) + ".py", source=source)
    return normalize_rel_path("/".join(parts) + ".py", source=source)


def _resolve_junit_file(
    elem: ET.Element,
    source: str,
    module_to_file: dict[str, str],
    collected_modules: list[tuple[str, str]],
) -> str | None:
    """Map a JUnit `<testcase>` element to a test file path (or None for skipped module collectors)."""
    file_attr = elem.attrib.get("file", "").strip()
    if file_attr:
        return normalize_rel_path(file_attr, source=source)

    classname = elem.attrib.get("classname", "").strip()
    if not classname:
        has_skipped = any(_local_tag(child.tag) == "skipped" for child in elem)
        name_attr = elem.attrib.get("name", "").strip()
        if has_skipped:
            if not name_attr:
                return None
            try:
                return _resolve_junit_class_or_module(
                    name_attr, source, module_to_file, collected_modules
                )
            except InputError:
                return None
        if "classname" in elem.attrib and name_attr:
            return _resolve_junit_class_or_module(
                name_attr, source, module_to_file, collected_modules
            )
        raise InputError(f"{source}: JUnit testcase missing 'classname' and 'file' attributes")

    return _resolve_junit_class_or_module(classname, source, module_to_file, collected_modules)


def _parse_junit_durations(
    text: str,
    source: str,
    collected_files: Sequence[str],
) -> dict[str, Decimal]:
    """Parse JUnit XML testcase times aggregated per test file."""
    scrubbed = _XML_COMMENT_OR_CDATA_RE.sub("", text)
    if _XML_DTD_RE.search(scrubbed):
        raise InputError(f"{source}: XML DOCTYPE/ENTITY declarations are not allowed")
    xml_parser = ET.XMLParser()
    expat_parser = getattr(xml_parser, "parser", None)
    if expat_parser is not None:
        def _reject_dtd(*_args: Any) -> None:
            raise InputError(f"{source}: XML DOCTYPE/ENTITY declarations are not allowed")

        expat_parser.StartDoctypeDeclHandler = _reject_dtd
        expat_parser.EntityDeclHandler = _reject_dtd
    try:
        xml_parser.feed(text)
        root = xml_parser.close()
    except ET.ParseError as exc:
        raise InputError(f"{source}: invalid JUnit XML: {exc}") from exc

    if _local_tag(root.tag) not in {"testsuites", "testsuite"}:
        raise InputError(
            f"{source}: expected JUnit root <testsuites> or <testsuite>, got <{_local_tag(root.tag)}>"
        )

    module_to_file: dict[str, str] = {}
    collected_modules: list[tuple[str, str]] = []
    for fpath in collected_files:
        if fpath.endswith(".py"):
            mod = fpath[:-3].replace("/", ".")
            module_to_file[mod] = fpath
            collected_modules.append((mod, fpath))

    totals: dict[str, Decimal] = {}
    for elem in root.iter():
        if _local_tag(elem.tag) != "testcase":
            continue
        time_attr = elem.attrib.get("time")
        if time_attr is None:
            raise InputError(f"{source}: JUnit testcase missing 'time' attribute")
        try:
            dur = Decimal(time_attr.strip())
        except InvalidOperation as exc:
            raise InputError(
                f"{source}: invalid JUnit testcase time {time_attr!r}"
            ) from exc
        if not dur.is_finite() or dur < 0:
            raise InputError(
                f"{source}: JUnit testcase time must be finite and >= 0, got {time_attr!r}"
            )
        fpath = _resolve_junit_file(elem, source, module_to_file, collected_modules)
        if fpath is None:
            continue
        totals[fpath] = totals.get(fpath, Decimal(0)) + dur
    return totals


def parse_durations(
    text: str,
    source: str,
    collected_files: Sequence[str],
) -> dict[str, Decimal]:
    """Parse JSON or JUnit XML durations into per-file Decimal seconds."""
    if not text.strip():
        raise InputError(f"{source}: durations input is empty")
    lead = text.lstrip()
    if lead.startswith("{"):
        return _parse_json_durations(text, source)
    if lead.startswith("<"):
        return _parse_junit_durations(text, source, collected_files)
    raise InputError(f"{source}: durations input must be a JSON object or JUnit XML")


def _weight_float(value: Decimal) -> float:
    return round(float(value), 6)


def plan_shards(
    collected_node_ids: Sequence[str],
    raw_durations: dict[str, Decimal],
    num_shards: int,
    *,
    serial_files: Sequence[str] = (),
    force_full: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    """Build a deterministic shard manifest from node IDs and per-file durations.

    Returns `(manifest, warnings)`.
    """
    if not force_full and num_shards < 1:
        raise InputError(f"--shards must be a positive integer, got {num_shards}")

    collected_files = sorted({node_file(nid, source="collected") for nid in collected_node_ids})
    if not collected_files:
        raise InputError("collected input contains no test files")

    known_weights = [raw_durations[f] for f in collected_files if f in raw_durations]
    if known_weights:
        median_raw = statistics.median(known_weights)
        median_weight = median_raw if isinstance(median_raw, Decimal) else Decimal(str(median_raw))
    else:
        median_weight = Decimal(0)

    weights: dict[str, Decimal] = {}
    unweighted_files: list[str] = []
    for fpath in collected_files:
        if fpath in raw_durations:
            weights[fpath] = raw_durations[fpath]
        else:
            weights[fpath] = median_weight
            unweighted_files.append(fpath)

    warnings: list[str] = []
    collected_set = set(collected_files)
    serial_present: list[str] = []
    serial_seen: set[str] = set()
    for sfile in serial_files:
        if sfile in serial_seen:
            continue
        serial_seen.add(sfile)
        if sfile in collected_set:
            serial_present.append(sfile)
        else:
            warnings.append(f"serial file not in collected tests: {sfile}")
    serial_present.sort()
    serial_set = set(serial_present)
    parallel_files = [f for f in collected_files if f not in serial_set]

    if force_full or num_shards == 1:
        ordered_files = serial_present + parallel_files
        total = sum((weights[f] for f in ordered_files), Decimal(0))
        manifest = {
            "version": MANIFEST_VERSION,
            "shards": [
                {
                    "index": 0,
                    "files": ordered_files,
                    "weight": _weight_float(total),
                }
            ],
            "unweighted_files": unweighted_files,
        }
        return manifest, warnings

    shard_files: list[list[str]] = [[] for _ in range(num_shards)]
    shard_weights: list[Decimal] = [Decimal(0) for _ in range(num_shards)]

    if serial_present:
        # Isolate serial files exclusively in shard 0; balance remaining files across 1..N-1.
        shard_files[0] = list(serial_present)
        shard_weights[0] = sum((weights[f] for f in serial_present), Decimal(0))
        candidate_indices = list(range(1, num_shards))
    else:
        candidate_indices = list(range(num_shards))

    lpt_files = sorted(parallel_files, key=lambda fpath: (-weights[fpath], fpath))
    for fpath in lpt_files:
        target = min(candidate_indices, key=lambda idx: (shard_weights[idx], idx))
        shard_files[target].append(fpath)
        shard_weights[target] += weights[fpath]

    shards = []
    for idx in range(num_shards):
        files_sorted = sorted(shard_files[idx])
        shards.append(
            {
                "index": idx,
                "files": files_sorted,
                "weight": _weight_float(shard_weights[idx]),
            }
        )
    manifest = {
        "version": MANIFEST_VERSION,
        "shards": shards,
        "unweighted_files": unweighted_files,
    }
    return manifest, warnings


def _format_capped(label: str, items: Sequence[str], *, counts: dict[str, int] | None = None) -> str:
    head = items[:MAX_REPORTED_IDS]
    lines = [f"{label}: {len(items)}"]
    for item in head:
        if counts is not None and item in counts:
            lines.append(f"  - {item} (x{counts[item]})")
        else:
            lines.append(f"  - {item}")
    remaining = len(items) - len(head)
    if remaining > 0:
        lines.append(f"  ... (+{remaining} more)")
    return "\n".join(lines)


def _parse_manifest(text: str, source: str) -> list[dict[str, Any]]:
    if not text.strip():
        raise InputError(f"{source}: manifest file is empty")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise InputError(f"{source}: manifest must be a JSON object")
    if data.get("version") != MANIFEST_VERSION:
        raise InputError(f"{source}: unsupported manifest version {data.get('version')!r}")
    shards = data.get("shards")
    if not isinstance(shards, list) or not shards:
        raise InputError(f"{source}: manifest 'shards' must be a non-empty list")

    parsed: list[dict[str, Any]] = []
    seen_indices: set[int] = set()
    for pos, entry in enumerate(shards):
        if not isinstance(entry, dict):
            raise InputError(f"{source}: shard entry {pos} must be an object")
        idx = entry.get("index")
        if isinstance(idx, bool) or not isinstance(idx, int) or idx < 0:
            raise InputError(f"{source}: shard entry {pos} has invalid index {idx!r}")
        if idx in seen_indices:
            raise InputError(f"{source}: duplicate shard index {idx}")
        seen_indices.add(idx)
        files = entry.get("files")
        if not isinstance(files, list) or not all(isinstance(f, str) and f.strip() for f in files):
            raise InputError(f"{source}: shard {idx} 'files' must be a list of non-empty strings")
        norm_files = [normalize_rel_path(f, source=source) for f in files]
        weight = entry.get("weight", 0.0)
        if isinstance(weight, bool) or not isinstance(weight, (int, float)) or not math.isfinite(weight) or weight < 0:
            raise InputError(f"{source}: shard {idx} has invalid weight {weight!r}")
        parsed.append({"index": idx, "files": norm_files, "weight": weight})
    expected_indices = list(range(len(parsed)))
    actual_indices = [s["index"] for s in parsed]
    if actual_indices != expected_indices:
        raise InputError(
            f"{source}: manifest shard indices must be contiguous 0..{len(parsed) - 1}, got {actual_indices}"
        )
    return parsed


def verify_shards(
    manifest_shards: Sequence[dict[str, Any]],
    canonical_ids: Sequence[str],
    shard_collections: Sequence[Sequence[str]],
) -> tuple[bool, list[str]]:
    """Verify manifest file coverage, contiguous 0..N-1 indices, and per-shard node-ID membership."""
    problems: list[str] = []

    expected_indices = list(range(len(manifest_shards)))
    actual_indices = [s.get("index") for s in manifest_shards]
    if (
        any(isinstance(idx, bool) or not isinstance(idx, int) for idx in actual_indices)
        or actual_indices != expected_indices
    ):
        problems.append(
            f"manifest shard indices must be contiguous 0..{len(manifest_shards) - 1}, got {actual_indices!r}"
        )

    if len(shard_collections) != len(manifest_shards):
        problems.append(
            f"shard count mismatch: manifest has {len(manifest_shards)} shard(s), "
            f"got {len(shard_collections)} collected shard file(s)"
        )

    canonical_counter = Counter(canonical_ids)
    canonical_dups = sorted(nid for nid, c in canonical_counter.items() if c > 1)
    if canonical_dups:
        problems.append(
            _format_capped("duplicated node IDs in canonical collection", canonical_dups, counts=dict(canonical_counter))
        )

    canonical_files = {node_file(nid, source="collected") for nid in canonical_counter}
    manifest_file_counter = Counter(
        normalize_rel_path(f, source="manifest")
        for shard in manifest_shards
        for f in shard["files"]
    )
    manifest_files = set(manifest_file_counter)

    missing_files = sorted(canonical_files - manifest_files)
    if missing_files:
        problems.append(_format_capped("collected test files absent from manifest", missing_files))

    extra_manifest_files = sorted(manifest_files - canonical_files)
    if extra_manifest_files:
        problems.append(_format_capped("manifest test files absent from canonical collection", extra_manifest_files))

    dup_manifest_files = sorted(f for f, c in manifest_file_counter.items() if c > 1)
    if dup_manifest_files:
        problems.append(
            _format_capped("test files duplicated in manifest", dup_manifest_files, counts=dict(manifest_file_counter))
        )

    for pos in range(min(len(manifest_shards), len(shard_collections))):
        shard = manifest_shards[pos]
        items = shard_collections[pos]
        shard_idx = shard.get("index", pos)
        expected_files = {
            normalize_rel_path(f, source=f"manifest shard {shard_idx}") for f in shard["files"]
        }
        actual_files: set[str] = set()
        misplaced: set[str] = set()
        for nid in items:
            fpath = node_file(nid, source=f"shard {shard_idx}")
            actual_files.add(fpath)
            if fpath not in expected_files:
                misplaced.add(nid)
        if misplaced:
            problems.append(
                _format_capped(
                    f"shard {shard_idx} collected node IDs outside its manifest files",
                    sorted(misplaced),
                )
            )
        missing_assigned = sorted((expected_files & canonical_files) - actual_files)
        if missing_assigned:
            problems.append(
                _format_capped(f"shard {shard_idx} missing assigned manifest files", missing_assigned)
            )

    shard_counter: Counter[str] = Counter()
    for items in shard_collections:
        shard_counter.update(items)

    canonical_set = set(canonical_counter)
    shard_set = set(shard_counter)

    omitted = sorted(canonical_set - shard_set)
    if omitted:
        problems.append(_format_capped("omitted node IDs", omitted))

    extra = sorted(shard_set - canonical_set)
    if extra:
        problems.append(_format_capped("unexpected extra node IDs", extra))

    duplicated = sorted(nid for nid, c in shard_counter.items() if c > 1)
    if duplicated:
        problems.append(
            _format_capped("duplicated node IDs across shards", duplicated, counts=dict(shard_counter))
        )

    return not problems, problems


def check_gate(expected: int, results_text: str, source: str) -> tuple[bool, list[str]]:
    """Validate shard CI conclusions; exit 0 only if 0..expected-1 succeed once each."""
    if expected < 1:
        raise InputError(f"--expected must be a positive integer, got {expected}")
    if not results_text.strip():
        raise InputError(f"{source}: results file is empty")
    try:
        data = json.loads(results_text)
    except json.JSONDecodeError as exc:
        raise InputError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(data, list):
        raise InputError(f"{source}: results JSON must be a list")

    entries: list[tuple[int, str | None]] = []
    for pos, item in enumerate(data):
        if not isinstance(item, dict):
            raise InputError(f"{source}: entry {pos} must be an object")
        if "shard" not in item or "conclusion" not in item:
            raise InputError(f"{source}: entry {pos} must contain 'shard' and 'conclusion'")
        shard = item["shard"]
        conclusion = item["conclusion"]
        if isinstance(shard, bool) or not isinstance(shard, int):
            raise InputError(f"{source}: entry {pos} 'shard' must be an integer, got {shard!r}")
        if conclusion is not None and not isinstance(conclusion, str):
            raise InputError(
                f"{source}: entry {pos} 'conclusion' must be a string or null, got {conclusion!r}"
            )
        entries.append((shard, conclusion))

    by_shard: dict[int, list[str | None]] = {}
    for shard, conclusion in entries:
        by_shard.setdefault(shard, []).append(conclusion)

    problems: list[str] = []
    for idx in range(expected):
        conclusions = by_shard.get(idx)
        if conclusions is None:
            problems.append(f"missing shard {idx}")
            continue
        if len(conclusions) > 1:
            problems.append(f"duplicate shard {idx} (count={len(conclusions)})")
        for conclusion in conclusions:
            if conclusion != "success":
                problems.append(f"shard {idx}: conclusion={json.dumps(conclusion)} (expected \"success\")")

    for idx in sorted(by_shard):
        if idx < 0 or idx >= expected:
            conclusions = by_shard[idx]
            problems.append(f"extra shard {idx} (count={len(conclusions)})")
            for conclusion in conclusions:
                if conclusion != "success":
                    problems.append(
                        f"shard {idx}: conclusion={json.dumps(conclusion)} (expected \"success\")"
                    )

    return not problems, problems


def atomic_write_text(path_str: str, content: str) -> None:
    """Atomically write UTF-8 text to `path_str` via temp file + fsync + replace."""
    dest = Path(path_str)
    parent = dest.parent
    if not parent.is_dir():
        raise InputError(f"--output ({path_str}): parent directory does not exist")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, dest)
        dir_fd = os.open(str(parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _positive_int(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"expected positive integer, got {raw!r}") from exc
    if value < 1:
        raise argparse.ArgumentTypeError(f"expected positive integer, got {value}")
    return value


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ade-test-shards",
        description=(
            "Deterministic stdlib-only pytest shard planner, coverage verifier, "
            "and CI gate (exit 0 ok, 1 check failed, 2 usage/input error)."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_plan = sub.add_parser(
        "plan",
        help="Plan duration-balanced test shards from pytest collect-only output.",
    )
    p_plan.add_argument("--collected", required=True, help="Path to `pytest --collect-only -q` output.")
    p_plan.add_argument(
        "--durations",
        help="Path to JSON duration map or JUnit XML report (optional only with --force-full).",
    )
    p_plan.add_argument(
        "--shards",
        type=_positive_int,
        help="Positive number of shards (required unless --force-full is set).",
    )
    p_plan.add_argument(
        "--serial-file",
        help="Optional file listing test paths (one per line) isolated in shard 0 alone.",
    )
    p_plan.add_argument(
        "--force-full",
        action="store_true",
        help="Emit the single-shard serial fallback plan (shard 0 containing all collected files).",
    )
    p_plan.add_argument(
        "--output",
        help="Write manifest JSON atomically to this file instead of stdout.",
    )

    p_verify = sub.add_parser(
        "verify",
        help="Verify shard collect-only outputs match canonical collection and manifest.",
    )
    p_verify.add_argument("--manifest", required=True, help="Path to shard manifest JSON.")
    p_verify.add_argument("--collected", required=True, help="Path to canonical `pytest --collect-only -q` output.")
    p_verify.add_argument(
        "--collected-shard",
        required=True,
        nargs="+",
        help="One `pytest --collect-only -q` output file per shard.",
    )

    p_gate = sub.add_parser(
        "gate",
        help="Verify shard CI results JSON contains exactly shards 0..N-1 with conclusion 'success'.",
    )
    p_gate.add_argument("--expected", required=True, type=_positive_int, help="Expected shard count N.")
    p_gate.add_argument("--results", required=True, help="Path to JSON list of {shard, conclusion} objects.")
    return parser


def _cmd_plan(args: argparse.Namespace) -> int:
    if not args.force_full:
        if args.durations is None:
            raise InputError("plan: --durations is required unless --force-full is set")
        if args.shards is None:
            raise InputError("plan: --shards is required unless --force-full is set")
    num_shards = 1 if args.force_full else args.shards

    collected_text = _read_utf8(args.collected, "--collected")
    node_ids = parse_collected(collected_text, "--collected")
    collected_files = sorted({node_file(nid, source="--collected") for nid in node_ids})

    if args.durations is not None:
        durations_text = _read_utf8(args.durations, "--durations")
        raw_durations = parse_durations(durations_text, "--durations", collected_files)
    else:
        raw_durations = {}

    serial_files: list[str] = []
    if args.serial_file is not None:
        serial_text = _read_utf8(args.serial_file, "--serial-file")
        serial_files = parse_serial_file(serial_text, "--serial-file")

    manifest, warnings = plan_shards(
        node_ids,
        raw_durations,
        num_shards,
        serial_files=serial_files,
        force_full=args.force_full,
    )
    for warning in warnings:
        print(f"ade-test-shards: warning: {warning}", file=sys.stderr)

    rendered = json.dumps(manifest, indent=2) + "\n"
    if args.output:
        atomic_write_text(args.output, rendered)
    else:
        sys.stdout.write(rendered)
    return EXIT_OK


def _cmd_verify(args: argparse.Namespace) -> int:
    manifest_text = _read_utf8(args.manifest, "--manifest")
    manifest_shards = _parse_manifest(manifest_text, "--manifest")

    canonical_text = _read_utf8(args.collected, "--collected")
    canonical_ids = parse_collected(canonical_text, "--collected")

    shard_collections: list[list[str]] = []
    for path_str in args.collected_shard:
        shard_text = _read_utf8(path_str, "--collected-shard")
        shard_collections.append(parse_collected(shard_text, path_str, allow_empty=True))

    ok, problems = verify_shards(manifest_shards, canonical_ids, shard_collections)
    if not ok:
        for problem in problems:
            print(problem, file=sys.stderr)
        return EXIT_FAIL

    file_count = len({node_file(nid, source="--collected") for nid in canonical_ids})
    print(
        f"verify: ok ({len(canonical_ids)} node IDs across {file_count} files "
        f"in {len(manifest_shards)} shard(s))"
    )
    return EXIT_OK


def _cmd_gate(args: argparse.Namespace) -> int:
    results_text = _read_utf8(args.results, "--results")
    ok, problems = check_gate(args.expected, results_text, "--results")
    if not ok:
        for problem in problems:
            print(problem, file=sys.stderr)
        return EXIT_FAIL
    print(f"gate: ok ({args.expected} shard(s) succeeded)")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return EXIT_OK if code == 0 else EXIT_USAGE

    try:
        if args.command == "plan":
            return _cmd_plan(args)
        if args.command == "verify":
            return _cmd_verify(args)
        if args.command == "gate":
            return _cmd_gate(args)
        raise InputError(f"unknown command: {args.command}")
    except InputError as exc:
        print(f"ade-test-shards: error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except OSError as exc:
        print(f"ade-test-shards: error: {exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())

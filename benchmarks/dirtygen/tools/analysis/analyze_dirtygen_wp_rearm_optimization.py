#!/usr/bin/env python3
"""Validate optimized rearm traces and compare legacy/optimized campaigns."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import csv
import hashlib
import json
import re
import shlex
import statistics
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable

from tools.audits import audit_dirtygen_wp_epoch as functional
from tools.audits import audit_dirtygen_wp_rearm_optimized as optimized_audit


class RearmOptimizationError(RuntimeError):
    pass


BACKENDS = ("wp-dirty", "shdlt")
BLOCKS = ("E0", "E1")
VALUES = (1, 8, 32, 128)
TIMING_FIELDS = (
    "workload_cycles", "workload_instret", "quiesce_cycles",
    "discover_cycles",
    "normalize_cycles", "harvest_cycles", "rearm_cycles", "hfence_cycles",
    "backend_reset_cycles", "resume_cycles", "pause_cycles", "epoch_cycles",
)
TIMING_BOUNDARY_FIELDS = (
    "workload_cycle_start", "workload_cycle_end", "quiesce_boundary",
    "discover_boundary", "harvest_boundary", "rearm_boundary",
    "hfence_boundary", "backend_reset_boundary", "resume_boundary",
)
LOADS = {"lb", "lbu", "lh", "lhu", "lw", "lwu", "ld"}
STORES = {"sb", "sh", "sw", "sd"}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def ratio(numerator: float, denominator: float) -> float | None:
    return None if denominator == 0 else numerator / denominator


def summarize(values: Iterable[float]) -> dict[str, float | int]:
    rows = list(values)
    if not rows:
        raise RearmOptimizationError("cannot summarize an empty sample set")
    median = statistics.median(rows)
    deviations = [abs(value - median) for value in rows]
    if len(rows) == 1:
        q1 = q3 = rows[0]
    else:
        q1, _, q3 = statistics.quantiles(rows, n=4, method="inclusive")
    return {
        "count": len(rows), "median": median, "min": min(rows),
        "max": max(rows), "mad": statistics.median(deviations),
        "q1_inclusive": q1, "q3_inclusive": q3,
        "iqr_inclusive": q3 - q1,
    }


def summarize_nullable(values: Iterable[float | None]) -> dict[str, Any]:
    rows = list(values)
    present = [value for value in rows if value is not None]
    if not present:
        return {
            "count": 0, "null_count": len(rows), "median": None,
            "min": None, "max": None, "mad": None,
            "q1_inclusive": None, "q3_inclusive": None,
            "iqr_inclusive": None,
        }
    result = summarize(present)
    result["null_count"] = len(rows) - len(present)
    return result


def _instructions(block: str) -> list[dict[str, Any]]:
    result = []
    for line in block.splitlines():
        matched = functional.INSTRUCTION_RE.match(line)
        if matched:
            result.append({"pc": int(matched.group(1), 16),
                           "mnemonic": matched.group(2),
                           "operands": matched.group(3) or ""})
    return result


def _one(rows: list[dict[str, Any]], context: str) -> dict[str, Any]:
    if len(rows) != 1:
        raise RearmOptimizationError(
            f"expected one {context}, found {len(rows)}")
    return rows[0]


def optimized_trace_contract(elf: Path, backend: str) -> dict[str, Any]:
    if backend not in BACKENDS:
        raise RearmOptimizationError(f"unknown backend {backend}")
    block = functional.function_disassembly(
        elf, "dirtygen_wp_rearm_from_bitmap")
    try:
        static = optimized_audit.audit_monotonic_rearm_block(block)
    except optimized_audit.AuditError as error:
        raise RearmOptimizationError(str(error)) from error
    rows = _instructions(block)
    keys = {
        "bitmap": _one([row for row in rows if row["mnemonic"] == "ld" and
                         row["operands"].endswith(",0(a2)")],
                       "bitmap load")["pc"],
        "pte_load": _one([row for row in rows if row["mnemonic"] == "ld" and
                           row["operands"].endswith(",0(a4)")],
                         "PTE load")["pc"],
        "pte_store": _one([row for row in rows if row["mnemonic"] == "sd" and
                            row["operands"].endswith(",0(a4)")],
                          "PTE store")["pc"],
        "metrics_load": _one([row for row in rows if
                               row["mnemonic"] == "ld" and
                               row["operands"].endswith(",0(a5)")],
                             "metrics load")["pc"],
        "metrics_store": _one([row for row in rows if
                                row["mnemonic"] == "sd" and
                                row["operands"].endswith(",0(a5)")],
                              "metrics store")["pc"],
    }
    collect = _instructions(functional.function_disassembly(
        elf, "dirtygen_perf_collect"))
    rearm_calls = [row for row in collect
                   if "<dirtygen_wp_rearm_from_bitmap>" in row["operands"]]
    rearm_call = _one(rearm_calls, "rearm call")["pc"]
    cycle_calls = [row for row in collect
                   if "<read_cycle_ordered>" in row["operands"]]
    before = [row for row in cycle_calls if row["pc"] < rearm_call]
    after = [row for row in cycle_calls if row["pc"] > rearm_call]
    pre_call = max(before, key=lambda row: row["pc"])["pc"] if before else None
    post_call = min(after, key=lambda row: row["pc"])["pc"] if after else None
    if pre_call is None or post_call is None:
        raise RearmOptimizationError("rearm lacks ordered cycle boundaries")
    caller_load = _one(
        [row for row in collect if pre_call < row["pc"] < rearm_call and
         row["mnemonic"] in LOADS], "caller backend load")["pc"]
    symbols = functional.symbols(elf)
    if "read_cycle_ordered" not in symbols or "gpt" not in symbols:
        raise RearmOptimizationError("ELF lacks timing or G-stage symbols")
    pte_base = symbols["gpt"] + 2 * 4096 + (0x10000 >> 12) * 8
    return {
        "status": "PASS", "backend": backend, "static_audit": static,
        "function_start": symbols["dirtygen_wp_rearm_from_bitmap"],
        "pre_cycle_call": pre_call, "rearm_call": rearm_call,
        "post_cycle_call": post_call,
        "rdcycle": symbols["read_cycle_ordered"] + 4,
        "caller_load": caller_load, "key_pcs": keys,
        "pte_base": pte_base,
    }


def _commit_pc(line: str) -> int | None:
    if not line.startswith("rv commit 0 "):
        return None
    fields = line.split()
    if len(fields) < 5:
        return None
    try:
        return int(fields[3], 16)
    except ValueError as error:
        raise RearmOptimizationError("invalid trace commit PC") from error


def _memory(line: str) -> dict[str, Any] | None:
    fields = line.split()
    if len(fields) < 8 or fields[0] != "rv" or \
            fields[1] not in {"load", "store"} or fields[2] != "exe":
        return None
    try:
        return {"kind": fields[1], "hart": int(fields[3], 0),
                "transaction": fields[4], "size": int(fields[5], 0),
                "address": int(fields[6], 16),
                "value": int(fields[7], 16)}
    except ValueError as error:
        raise RearmOptimizationError("invalid trace memory event") from error


def parse_trace_intervals(lines: Iterable[str],
                          contract: dict[str, Any]) -> list[dict[str, Any]]:
    memory_pcs = {
        contract["caller_load"]: ("caller_backend", "load"),
        contract["key_pcs"]["bitmap"]: ("bitmap", "load"),
        contract["key_pcs"]["pte_load"]: ("pte_load", "load"),
        contract["key_pcs"]["pte_store"]: ("pte_store", "store"),
        contract["key_pcs"]["metrics_load"]: ("metrics_load", "load"),
        contract["key_pcs"]["metrics_store"]: ("metrics_store", "store"),
    }
    state = "idle"
    active = False
    post_seen = False
    current: dict[str, Any] | None = None
    pending: list[dict[str, Any]] = []
    result = []
    for line in lines:
        event = _memory(line)
        if event is not None:
            if state == "interval":
                if event["hart"] != 0:
                    raise RearmOptimizationError("non-H0 rearm memory event")
                pending.append(event)
            continue
        pc = _commit_pc(line)
        if pc is None:
            continue
        if state == "idle":
            if pc == contract["pre_cycle_call"]:
                state = "await_start"
            continue
        if state == "await_start":
            if pc == contract["pre_cycle_call"]:
                raise RearmOptimizationError("nested rearm pre-boundary")
            if pc == contract["rdcycle"]:
                current = {
                    "interval_commits": 0, "function_commits": 0,
                    "events": {name: [] for name, _ in memory_pcs.values()},
                }
                state = "interval"
            continue
        assert current is not None
        if pc == contract["pre_cycle_call"]:
            raise RearmOptimizationError("nested rearm interval")
        if pc == contract["rdcycle"] and post_seen:
            if active or pending:
                raise RearmOptimizationError(
                    "open function or unattributed memory at interval end")
            result.append(current)
            current = None
            state = "idle"
            post_seen = False
            continue
        current["interval_commits"] += 1
        if pc in memory_pcs:
            name, kind = memory_pcs[pc]
            candidates = [index for index, item in enumerate(pending)
                          if item["kind"] == kind]
            if not candidates:
                raise RearmOptimizationError(
                    f"committed {name} lacks a {kind} event")
            current["events"][name].append(pending.pop(candidates[0]))
        if pc == contract["rearm_call"]:
            if active:
                raise RearmOptimizationError("nested rearm call")
            active = True
            continue
        if pc == contract["post_cycle_call"]:
            if not active:
                raise RearmOptimizationError("post-boundary without rearm")
            active = False
            post_seen = True
            continue
        if active:
            current["function_commits"] += 1
    if state != "idle" or current is not None:
        raise RearmOptimizationError("unterminated rearm trace interval")
    return result


def _dense_bitmap(pages: int) -> tuple[int, int]:
    low = (1 << min(pages, 64)) - 1 if pages else 0
    high_pages = max(0, pages - 64)
    high = (1 << high_pages) - 1 if high_pages else 0
    return low, high


def _expected_commits(backend: str, pages: int) -> tuple[int, int]:
    # Derived from the audited MONOTONIC_WORD CFG.  B=N for dense UNIQUE.
    function = (18 if backend == "wp-dirty" else 21) + 19 * pages
    return function, function + 15


def validate_trace_interval(interval: dict[str, Any], contract: dict[str, Any],
                            backend: str, pages: int) -> dict[str, Any]:
    events = interval["events"]
    function, full = _expected_commits(backend, pages)
    if interval["function_commits"] != function or \
            interval["interval_commits"] != full:
        raise RearmOptimizationError("optimized dynamic commit count differs")
    backend_value = 0 if backend == "wp-dirty" else 1
    if len(events["caller_backend"]) != 1 or \
            events["caller_backend"][0]["value"] != backend_value:
        raise RearmOptimizationError("caller backend value differs")
    bitmap = events["bitmap"]
    if len(bitmap) != 2 or tuple(row["value"] for row in bitmap) != \
            _dense_bitmap(pages) or bitmap[1]["address"] != \
            bitmap[0]["address"] + 8:
        raise RearmOptimizationError("bitmap word trace differs")
    expected_addresses = [contract["pte_base"] + page * 8
                          for page in range(pages)]
    loads, stores = events["pte_load"], events["pte_store"]
    if [row["address"] for row in loads] != expected_addresses or \
            [row["address"] for row in stores] != expected_addresses:
        raise RearmOptimizationError("PTE address/order differs")
    mask = 0x84 if backend == "wp-dirty" else 0x80
    for before, after in zip(loads, stores, strict=True):
        if before["size"] != 8 or after["size"] != 8 or \
                after["value"] != (before["value"] & ~mask):
            raise RearmOptimizationError("PTE RMW value differs")
    metric_loads, metric_stores = (events["metrics_load"],
                                   events["metrics_store"])
    if len(metric_loads) != pages or len(metric_stores) != pages:
        raise RearmOptimizationError("metrics update count differs")
    addresses = {row["address"] for row in metric_loads + metric_stores}
    if len(addresses) != 1:
        raise RearmOptimizationError("metrics use multiple addresses")
    for index, (before, after) in enumerate(
            zip(metric_loads, metric_stores, strict=True)):
        if before["value"] != index or after["value"] != index + 1:
            raise RearmOptimizationError("metrics update sequence differs")
    return {
        "function_commits": function, "interval_commits": full,
        "bitmap_word_loads": 2, "pte_loads": pages,
        "pte_stores": pages, "metrics_updates": pages,
        "pte_order": "ASCENDING", "unattributed_memory_events": 0,
    }


def check_optimized_trace(trace: Path, samples: dict[str, Any], elf: Path,
                          backend: str) -> dict[str, Any]:
    contract = optimized_trace_contract(elf, backend)
    rows = samples.get("samples", [])
    if len(rows) != 6:
        raise RearmOptimizationError("optimized report must contain six samples")
    pages = {row.get("canonical_dirty_pages") for row in rows}
    if len(pages) != 1 or not isinstance(next(iter(pages)), int):
        raise RearmOptimizationError("optimized sample dirty-page count differs")
    page_count = next(iter(pages))
    with trace.open(errors="replace") as stream:
        intervals = parse_trace_intervals(stream, contract)
    if len(intervals) != 6:
        raise RearmOptimizationError("optimized trace must contain six intervals")
    records = [validate_trace_interval(interval, contract, backend, page_count)
               for interval in intervals]
    return {
        "status": "PASS", "rearm_impl": "MONOTONIC_WORD",
        "evidence": "DYNAMIC_TRACE", "samples": len(records),
        "pages": page_count, "records": records,
        "per_commit_cycles": None,
        "per_commit_cycles_status": "NOT_COLLECTED",
    }


def checked_timing(sample: dict[str, Any], context: str) -> dict[str, int]:
    values = {name: sample[name] for name in TIMING_FIELDS}
    if values["harvest_cycles"] != (values["discover_cycles"] +
                                     values["normalize_cycles"]):
        raise RearmOptimizationError(f"{context}: harvest identity differs")
    pause = sum(values[name] for name in (
        "quiesce_cycles", "harvest_cycles", "rearm_cycles",
        "hfence_cycles", "backend_reset_cycles", "resume_cycles"))
    if values["pause_cycles"] != pause or values["epoch_cycles"] != \
            values["workload_cycles"] + values["pause_cycles"]:
        raise RearmOptimizationError(f"{context}: timing identity differs")
    return values


def measured(report: dict[str, Any], context: str) -> dict[int, dict[str, Any]]:
    rows = report.get("samples", {}).get("samples", [])
    warmups = [row for row in rows if row.get("warmup")]
    selected = {row.get("repetition"): row for row in rows
                if not row.get("warmup")}
    if len(warmups) != 1 or len(selected) != 5 or \
            set(selected) != set(range(5)) or len(rows) != 6:
        raise RearmOptimizationError(f"{context}: sample sequence differs")
    for repetition, row in selected.items():
        checked_timing(row, f"{context}/{repetition}")
    return selected


def _backend_metrics(old: dict[str, Any], new: dict[str, Any], pages: int) \
        -> dict[str, Any]:
    result = {}
    for field in TIMING_FIELDS:
        legacy, optimized = old[field], new[field]
        result[field] = {
            "legacy": legacy, "optimized": optimized,
            "removed": legacy - optimized,
            "speedup": ratio(legacy, optimized),
            "remaining_fraction": ratio(optimized, legacy),
        }
    result["rearm_cycles_per_dirty_page"] = {
        "legacy": ratio(old["rearm_cycles"], pages),
        "optimized": ratio(new["rearm_cycles"], pages),
        "removed": ratio(old["rearm_cycles"] - new["rearm_cycles"], pages),
        "speedup": ratio(old["rearm_cycles"], new["rearm_cycles"]),
        "remaining_fraction": ratio(new["rearm_cycles"],
                                    old["rearm_cycles"]),
    }
    return result


def _within_metrics(wp: dict[str, Any], shdlt: dict[str, Any]) \
        -> dict[str, Any]:
    runtime_gain = wp["workload_cycles"] - shdlt["workload_cycles"]
    pause_penalty = shdlt["pause_cycles"] - wp["pause_cycles"]
    epoch_gain = wp["epoch_cycles"] - shdlt["epoch_cycles"]
    if epoch_gain != runtime_gain - pause_penalty:
        raise RearmOptimizationError("epoch gain identity differs")
    return {
        "runtime_gain": runtime_gain, "pause_penalty": pause_penalty,
        "epoch_gain": epoch_gain,
        "runtime_speedup": ratio(wp["workload_cycles"],
                                 shdlt["workload_cycles"]),
        "epoch_speedup": ratio(wp["epoch_cycles"], shdlt["epoch_cycles"]),
    }


def compare_rows(legacy: dict[tuple[str, int, int, str], dict[str, Any]],
                 optimized: dict[tuple[str, int, int, str], dict[str, Any]]) \
        -> list[dict[str, Any]]:
    expected = {(block, value, repetition, backend)
                for block in BLOCKS for value in VALUES
                for repetition in range(5) for backend in BACKENDS}
    if set(legacy) != expected or set(optimized) != expected:
        raise RearmOptimizationError("campaign logical keys differ")
    rows = []
    for block in BLOCKS:
        for value in VALUES:
            for repetition in range(5):
                old = {backend: checked_timing(
                    legacy[(block, value, repetition, backend)],
                    f"legacy/{block}/{value}/{repetition}/{backend}")
                       for backend in BACKENDS}
                new = {backend: checked_timing(
                    optimized[(block, value, repetition, backend)],
                    f"optimized/{block}/{value}/{repetition}/{backend}")
                       for backend in BACKENDS}
                rows.append({
                    "block": block, "value": value,
                    "repetition": repetition,
                    "same_backend": {
                        backend: _backend_metrics(old[backend], new[backend],
                                                  value)
                        for backend in BACKENDS},
                    "within_impl": {
                        "legacy": _within_metrics(old["wp-dirty"],
                                                  old["shdlt"]),
                        "optimized": _within_metrics(new["wp-dirty"],
                                                     new["shdlt"]),
                    },
                })
    return rows


def summarize_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    groups = []
    for value in VALUES:
        selected = [row for row in rows if row["value"] == value]
        metrics: dict[str, Any] = {}
        for backend in BACKENDS:
            metrics[backend] = {}
            for field in (*TIMING_FIELDS, "rearm_cycles_per_dirty_page"):
                metrics[backend][field] = {
                    key: summarize_nullable(
                        row["same_backend"][backend][field][key]
                        for row in selected)
                    for key in ("legacy", "optimized", "removed", "speedup",
                                "remaining_fraction")
                }
        within = {}
        for implementation in ("legacy", "optimized"):
            within[implementation] = {
                field: summarize_nullable(
                    row["within_impl"][implementation][field]
                    for row in selected)
                for field in ("runtime_gain", "pause_penalty", "epoch_gain",
                              "runtime_speedup", "epoch_speedup")
            }
        groups.append({"value": value, "pairings": len(selected),
                       "same_backend": metrics, "within_impl": within})
    return {"status": "PASS", "groups": groups}


def _functional_sample(sample: dict[str, Any]) -> dict[str, Any]:
    excluded = set(TIMING_FIELDS) | set(TIMING_BOUNDARY_FIELDS)
    return {key: value for key, value in sample.items() if key not in excluded}


def load_campaign_document(folder: Path, implementation: str) \
        -> dict[str, Any]:
    manifest_path = folder / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    if manifest.get("status") != "PASS" or len(manifest.get("sources", [])) != 16:
        raise RearmOptimizationError("campaign manifest is not a 16-source PASS")
    expected_suite = ("rearm-opt-h1-unique" if implementation == "optimized"
                      else "h1-unique")
    if manifest.get("suite") != expected_suite:
        raise RearmOptimizationError("campaign suite identity differs")
    if implementation == "optimized":
        if manifest.get("rearm_impl") != "MONOTONIC_WORD" or \
                manifest.get("rearm_impl_id") != 1:
            raise RearmOptimizationError("optimized campaign identity differs")
    elif "rearm_impl" in manifest:
        raise RearmOptimizationError("legacy campaign unexpectedly has an impl ID")
    sources: dict[tuple[str, int, str], dict[str, Any]] = {}
    for metadata in manifest["sources"]:
        if metadata.get("role") != "primary" or \
                metadata.get("mode") != "architecture":
            raise RearmOptimizationError("campaign contains a non-primary source")
        if implementation == "optimized" and (
                metadata.get("rearm_impl") != "MONOTONIC_WORD" or
                metadata.get("rearm_impl_id") != 1):
            raise RearmOptimizationError("optimized source identity differs")
        if implementation == "legacy" and "rearm_impl" in metadata:
            raise RearmOptimizationError("legacy source unexpectedly has an impl ID")
        if metadata.get("validation_profile") != "measurement" or \
                metadata.get("profile") != "single" or \
                metadata.get("workload") != "unique" or \
                metadata.get("mode") != "architecture" or \
                metadata.get("seed") != 2 or \
                metadata.get("trace_mode") != "disabled":
            raise RearmOptimizationError("campaign source contract differs")
        key = (metadata["block"], metadata["value"], metadata["backend"])
        if key in sources:
            raise RearmOptimizationError("duplicate campaign source")
        report_path = Path(metadata["report"])
        if not report_path.is_file() or sha256(report_path) != \
                metadata.get("report_sha256"):
            raise RearmOptimizationError("campaign report hash differs")
        elf_path = Path(metadata["elf"])
        if not elf_path.is_file() or sha256(elf_path) != \
                metadata.get("elf_sha256"):
            raise RearmOptimizationError("campaign ELF hash differs")
        report = json.loads(report_path.read_text())
        expected_report_schema = (
            "shdlt-dirtygen-wp-rearm-optimized-h1-report-v1"
            if implementation == "optimized" else
            "shdlt-dirtygen-wp-measurement-h1-report-v1")
        if report.get("schema") != expected_report_schema:
            raise RearmOptimizationError("campaign report schema differs")
        samples = report.get("samples", {})
        if samples.get("backend") != metadata["backend"] or \
                samples.get("value") != metadata["value"] or \
                report.get("trace", {}).get("status") != "NOT_COLLECTED":
            raise RearmOptimizationError("report/source identity differs")
        sources[key] = {"metadata": metadata, "report": report}
    result = {}
    for (block, value, backend), source in sources.items():
        for repetition, sample in measured(
                source["report"],
                f"{implementation}/{block}/{value}/{backend}").items():
            key = (block, value, repetition, backend)
            if key in result:
                raise RearmOptimizationError("duplicate measured sample")
            result[key] = sample
    return {"manifest_path": manifest_path, "manifest": manifest,
            "sources": sources, "samples": result}


def validate_campaign_compatibility(legacy: dict[str, Any],
                                    optimized: dict[str, Any]) -> None:
    if set(legacy["sources"]) != set(optimized["sources"]):
        raise RearmOptimizationError("campaign source keys differ")
    for key in sorted(legacy["sources"]):
        old, new = legacy["sources"][key], optimized["sources"][key]
        old_meta, new_meta = old["metadata"], new["metadata"]
        for field in ("validation_profile", "profile", "workload", "value",
                      "hart_count", "backend", "seed", "gitlinks",
                      "workload_sha256", "timed_window_sha256",
                      "address_layout", "cpu_configuration",
                      "configuration_fingerprint", "host_timeout_seconds"):
            if old_meta.get(field) != new_meta.get(field):
                raise RearmOptimizationError(
                    f"cross-implementation source differs in {field}")
        for component in ("vexiiriscv", "spike", "rvls"):
            if old_meta.get("heads", {}).get(component) != \
                    new_meta.get("heads", {}).get(component):
                raise RearmOptimizationError(
                    f"cross-implementation {component} HEAD differs")
        old_rows = measured(old["report"], f"legacy/{key}")
        new_rows = measured(new["report"], f"optimized/{key}")
        for repetition in range(5):
            if _functional_sample(old_rows[repetition]) != \
                    _functional_sample(new_rows[repetition]):
                raise RearmOptimizationError(
                    "cross-implementation functional signature differs")


def load_json(path: Path, context: str) -> dict[str, Any]:
    if not path.is_file():
        raise RearmOptimizationError(f"missing {context}: {path}")
    document = json.loads(path.read_text())
    if not isinstance(document, dict):
        raise RearmOptimizationError(f"{context} is not an object")
    return document


def current_head(repo: Path) -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    except (OSError, subprocess.CalledProcessError) as error:
        raise RearmOptimizationError("cannot determine analysis HEAD") from error


def load_legacy_instruction_evidence(
        root: Path, legacy_manifest_sha256: str) -> dict[str, Any]:
    results_path = root / "results.json"
    summary_path = root / "rearm-cost-summary.json"
    dynamic_path = root / "dynamic-evidence.json"
    results = load_json(results_path, "legacy rearm attribution results")
    summary = load_json(summary_path, "legacy rearm cost summary")
    dynamic = load_json(dynamic_path, "legacy dynamic evidence")
    if results.get("status") != "PASS" or summary.get("status") != "PASS" or \
            dynamic.get("status") != "PASS":
        raise RearmOptimizationError("legacy instruction evidence is not PASS")
    counts = summary.get("formal_sample_counts", {})
    if counts != {"sources": 16, "raw": 96, "measured": 80,
                  "groups": 8}:
        raise RearmOptimizationError("legacy cost summary counts differ")
    summary_inputs = summary.get("inputs", {})
    if summary_inputs.get("phase5_manifest_sha256") != \
            legacy_manifest_sha256:
        raise RearmOptimizationError("legacy manifest provenance differs")
    if summary_inputs.get("dynamic_evidence_sha256") != sha256(dynamic_path):
        raise RearmOptimizationError("legacy dynamic evidence hash differs")
    stage = results.get("closure", {}).get("stages", {}).get(
        "stage4-complete-results.json", {})
    recorded = stage.get("outputs", {}).get(
        "rearm-cost-summary.json", {}).get("sha256")
    if recorded != sha256(summary_path):
        raise RearmOptimizationError("legacy cost summary result hash differs")

    rows: dict[tuple[int, str], dict[str, Any]] = {}
    for row in summary.get("rows", []):
        key = (row.get("pages"), row.get("backend"))
        if key in rows or key[0] not in VALUES or key[1] not in BACKENDS:
            raise RearmOptimizationError("legacy instruction row identity differs")
        instructions = row.get("instructions", {})
        if instructions.get("fixed_outside_function_commits") != 15 or \
                instructions.get("target_pte_loads") != key[0] or \
                instructions.get("target_pte_stores") != key[0] or \
                instructions.get("metrics_loads") != key[0] or \
                instructions.get("metrics_stores") != key[0]:
            raise RearmOptimizationError("legacy instruction work differs")
        rows[key] = row
    expected = {(value, backend) for value in VALUES for backend in BACKENDS}
    if set(rows) != expected:
        raise RearmOptimizationError("legacy instruction matrix differs")

    dynamic_keys = set()
    for source in dynamic.get("sources", []):
        try:
            pages = int(source.get("configuration", "").rsplit(":", 1)[1])
        except (IndexError, ValueError) as error:
            raise RearmOptimizationError(
                "legacy dynamic source identity differs") from error
        key = (pages, source.get("backend"))
        if source.get("mode") != "architecture" or pages not in (1, 128) or \
                key in dynamic_keys or len(source.get("samples", [])) != 6:
            raise RearmOptimizationError("legacy dynamic source matrix differs")
        expected_row = rows[key]["instructions"]
        for sample in source["samples"]:
            counts = sample.get("instruction_counts", {})
            if counts.get("function_commits") != \
                    expected_row["function_commits"] or \
                    counts.get("complete_timestamp_interval_commits") != \
                    expected_row["complete_timestamp_interval_commits"]:
                raise RearmOptimizationError(
                    "legacy dynamic commit evidence differs")
        dynamic_keys.add(key)
    if dynamic_keys != {(pages, backend) for pages in (1, 128)
                        for backend in BACKENDS}:
        raise RearmOptimizationError("legacy endpoint trace evidence differs")
    return {
        "root": root, "results_path": results_path,
        "summary_path": summary_path, "dynamic_path": dynamic_path,
        "results": results, "summary": summary, "dynamic": dynamic,
        "rows": rows,
    }


def load_optimized_static_evidence(path: Path) -> dict[str, Any]:
    document = load_json(path, "optimized static audit")
    if document.get("status") != "PASS" or \
            document.get("artifact_count") != 8 or \
            document.get("rearm_impl") != "MONOTONIC_WORD":
        raise RearmOptimizationError("optimized static audit differs")
    rows = {}
    for artifact in document.get("artifacts", []):
        key = (artifact.get("value"), artifact.get("backend"))
        selection = artifact.get("selection", {})
        rearm = artifact.get("rearm", {})
        model = rearm.get("work_model", {})
        if key in rows or key[0] not in VALUES or key[1] not in BACKENDS or \
                artifact.get("status") != "PASS" or \
                selection.get("rearm_impl") != 1 or \
                selection.get("rearm_impl_name") != "MONOTONIC_WORD" or \
                rearm.get("status") != "PASS" or \
                rearm.get("helper_calls") != 0 or \
                model.get("wp_total_instructions") != \
                "18 + 14*N + 5*B" or \
                model.get("shdlt_total_instructions") != \
                "21 + 14*N + 5*B":
            raise RearmOptimizationError("optimized static work model differs")
        rows[key] = artifact
    expected = {(value, backend) for value in VALUES for backend in BACKENDS}
    if set(rows) != expected:
        raise RearmOptimizationError("optimized static matrix differs")
    return {"path": path, "document": document, "rows": rows}


def load_optimized_gate(folder: Path,
                        optimized_campaign: dict[str, Any]) -> dict[str, Any]:
    manifest_path = folder / "manifest.json"
    results_path = folder / "gate-results.json"
    manifest = load_json(manifest_path, "optimized gate manifest")
    results = load_json(results_path, "optimized gate results")
    expected_results = {
        "status": "PASS", "processes": 8, "raw_samples": 48,
        "measured_samples": 40, "backend_pairs": 4, "mode_pairs": 4,
        "rvls_mismatches": 0, "attribution_errors": 0,
        "open_lifecycles": 0, "final_drain_residue": 0,
    }
    for key, value in expected_results.items():
        if results.get(key) != value:
            raise RearmOptimizationError(f"optimized gate {key} differs")
    if manifest.get("status") != "PASS" or \
            manifest.get("suite") != "rearm-opt-functional-gate" or \
            manifest.get("rearm_impl") != "MONOTONIC_WORD" or \
            manifest.get("rearm_impl_id") != 1 or \
            len(manifest.get("sources", [])) != 8 or \
            manifest.get("gate_results_sha256") != sha256(results_path):
        raise RearmOptimizationError("optimized gate manifest differs")

    dynamic = {}
    source_keys = set()
    for source in manifest["sources"]:
        key = (source.get("mode"), source.get("value"),
               source.get("backend"))
        if key in source_keys or key[0] not in ("architecture", "rvls") or \
                key[1] not in (1, 128) or key[2] not in BACKENDS or \
                source.get("status") != "passed" or \
                source.get("trace_mode") != "required" or \
                not source.get("trace_requested") or \
                not source.get("trace_generated") or \
                source.get("rearm_impl_id") != 1:
            raise RearmOptimizationError("optimized gate source differs")
        report_path = Path(source["report"])
        trace_path = Path(source["tracer"])
        elf_path = Path(source["elf"])
        for path, recorded, context in (
                (report_path, source.get("report_sha256"), "report"),
                (trace_path, source.get("trace_sha256"), "trace"),
                (elf_path, source.get("elf_sha256"), "ELF")):
            if not path.is_file() or sha256(path) != recorded:
                raise RearmOptimizationError(
                    f"optimized gate {context} hash differs")
        report = load_json(report_path, "optimized gate report")
        if report.get("status") != "PASS" or \
                report.get("trace", {}).get("status") != "PASS":
            raise RearmOptimizationError("optimized gate report differs")
        # Only the artifact identity is shared with the formal architecture
        # campaign; mode/block metadata intentionally differs.
        formal_sources = [item for (block, value, backend), item in
                          optimized_campaign["sources"].items()
                          if value == source["value"] and
                          backend == source["backend"]]
        if not formal_sources or any(
                item["metadata"].get("elf_sha256") != source["elf_sha256"]
                for item in formal_sources):
            raise RearmOptimizationError(
                "optimized gate/formal ELF identity differs")
        if source["mode"] == "architecture":
            dynamic[(source["value"], source["backend"])] = \
                check_optimized_trace(trace_path, report["samples"], elf_path,
                                      source["backend"])
        source_keys.add(key)
    expected_keys = {(mode, pages, backend)
                     for mode in ("architecture", "rvls")
                     for pages in (1, 128) for backend in BACKENDS}
    if source_keys != expected_keys or len(dynamic) != 4:
        raise RearmOptimizationError("optimized gate matrix differs")
    return {
        "folder": folder, "manifest_path": manifest_path,
        "results_path": results_path, "manifest": manifest,
        "results": results, "dynamic": dynamic,
    }


def build_instruction_work(
        legacy: dict[str, Any], optimized_static: dict[str, Any],
        optimized_gate: dict[str, Any]) -> dict[str, Any]:
    rows = []
    for value in VALUES:
        for backend in BACKENDS:
            old = legacy["rows"][(value, backend)]["instructions"]
            function_commits, interval_commits = _expected_commits(
                backend, value)
            if value in (1, 128):
                dynamic = optimized_gate["dynamic"][(value, backend)]
                for record in dynamic["records"]:
                    if record["function_commits"] != function_commits or \
                            record["interval_commits"] != interval_commits:
                        raise RearmOptimizationError(
                            "optimized endpoint trace/model mismatch")
                evidence = "DYNAMIC_TRACE_AND_STATIC_CFG"
            else:
                dynamic = None
                evidence = "STATIC_EXACT_DENSE_CFG"
            static_artifact = optimized_static["rows"][(value, backend)]
            expected_elf_sha = static_artifact["elf_sha256"]
            if not expected_elf_sha:
                raise RearmOptimizationError("optimized ELF evidence missing")
            rows.append({
                "pages": value, "backend": backend,
                "evidence": evidence,
                "legacy": {
                    "implementation": "LEGACY_SHIFT_RESTART",
                    "function_commits": old["function_commits"],
                    "interval_commits":
                    old["complete_timestamp_interval_commits"],
                    "commits_per_dirty_page":
                    old["complete_timestamp_interval_commits"] / value,
                    "repeated_shift_loop_commits":
                    old["repeated_shift_loop_commits"],
                    "pte_loads": old["target_pte_loads"],
                    "pte_stores": old["target_pte_stores"],
                    "metrics_updates": old["metrics_stores"],
                },
                "optimized": {
                    "implementation": "MONOTONIC_WORD",
                    "function_commits": function_commits,
                    "interval_commits": interval_commits,
                    "commits_per_dirty_page": interval_commits / value,
                    "monotonic_bit_advances": value,
                    "bitmap_word_loads": 2,
                    "pte_loads": value, "pte_stores": value,
                    "metrics_updates": value,
                    "dynamic_trace_samples":
                    None if dynamic is None else dynamic["samples"],
                    "elf_sha256": expected_elf_sha,
                },
                "removed": {
                    "function_commits": old["function_commits"] -
                    function_commits,
                    "interval_commits":
                    old["complete_timestamp_interval_commits"] -
                    interval_commits,
                    "interval_fraction": 1 - ratio(
                        interval_commits,
                        old["complete_timestamp_interval_commits"]),
                },
            })
    return {
        "schema": "shdlt-dirtygen-wp-rearm-instruction-work-v1",
        "status": "PASS", "rows": rows,
        "per_instruction_cycles": None,
        "per_instruction_cycles_status": "NOT_COLLECTED",
        "interpretation": (
            "Commit counts are dynamic at 1/128 pages and exact dense-CFG "
            "work at 8/32 pages; they are not standalone instruction latency."),
    }


def validate_static_campaign_artifacts(
        static: dict[str, Any], legacy: dict[str, Any],
        optimized: dict[str, Any]) -> None:
    for document, implementation, hash_field in (
            (legacy, "legacy", "legacy_elf_sha256"),
            (optimized, "optimized", "elf_sha256")):
        for (block, value, backend), source in document["sources"].items():
            artifact = static["rows"][(value, backend)]
            metadata = source["metadata"]
            if metadata.get("elf_sha256") != artifact.get(hash_field) or \
                    metadata.get("workload_sha256") != \
                    artifact.get("ranges", {}).get("workload_sha256") or \
                    metadata.get("timed_window_sha256") != \
                    artifact.get("ranges", {}).get("timed_window_sha256") or \
                    metadata.get("address_layout") != artifact.get("layout"):
                raise RearmOptimizationError(
                    f"{implementation} campaign/static artifact differs")


def _median(document: dict[str, Any]) -> float | int | None:
    return document.get("median")


def _number(value: float | int | None, digits: int = 2) -> str:
    if value is None:
        return "NOT_COLLECTED"
    if isinstance(value, int) or float(value).is_integer():
        return f"{int(value):,}"
    return f"{value:,.{digits}f}"


def render_report(inputs: dict[str, Any], summary: dict[str, Any],
                  instruction_work: dict[str, Any]) -> str:
    instructions = {(row["pages"], row["backend"]): row
                    for row in instruction_work["rows"]}
    lines = [
        "# Rearm Enumeration Optimization Report", "", "Status: **PASS**", "",
        "This is an offline, paired comparison of the frozen legacy "
        "`LEGACY_SHIFT_RESTART` campaign and the frozen optimized "
        "`MONOTONIC_WORD` campaign. No new simulation was run.", "",
        "## Input identity", "",
        f"- Legacy manifest: `{inputs['legacy']['manifest_sha256']}`",
        f"- Optimized manifest: `{inputs['optimized']['manifest_sha256']}`",
        f"- Optimized gate: `{inputs['optimized_gate']['manifest_sha256']}`",
        f"- Analysis HEAD: `{inputs['analysis_head']}`", "",
        "Absolute cycle-boundary timestamps are validated within each report "
        "but are intentionally excluded from cross-implementation functional "
        "identity. Derived timing and all functional fields remain strict.", "",
        "## Instruction work", "",
        "| Pages | Backend | Legacy interval commits | Optimized interval "
        "commits | Removed | Reduction | Evidence |",
        "|---:|---|---:|---:|---:|---:|---|",
    ]
    for value in VALUES:
        for backend in BACKENDS:
            row = instructions[(value, backend)]
            old = row["legacy"]["interval_commits"]
            new = row["optimized"]["interval_commits"]
            removed = row["removed"]["interval_commits"]
            lines.append(
                f"| {value} | {backend} | {old:,} | {new:,} | "
                f"{removed:,} | {removed / old:.2%} | {row['evidence']} |")
    lines += [
        "", "The 1/128-page endpoint counts are confirmed by architecture "
        "trace; 8/32-page counts are exact dense-bitmap CFG work. These counts "
        "are not per-instruction latency measurements.", "",
        "## Rearm cycle comparison", "",
        "| Pages | Backend | Legacy cycles | Optimized cycles | Removed | "
        "Speedup | Legacy cycles/page | Optimized cycles/page |",
        "|---:|---|---:|---:|---:|---:|---:|---:|",
    ]
    for group in summary["groups"]:
        value = group["value"]
        for backend in BACKENDS:
            metrics = group["same_backend"][backend]
            rearm = metrics["rearm_cycles"]
            per_page = metrics["rearm_cycles_per_dirty_page"]
            lines.append(
                f"| {value} | {backend} | "
                f"{_number(_median(rearm['legacy']))} | "
                f"{_number(_median(rearm['optimized']))} | "
                f"{_number(_median(rearm['removed']))} | "
                f"{_number(_median(rearm['speedup']))}x | "
                f"{_number(_median(per_page['legacy']))} | "
                f"{_number(_median(per_page['optimized']))} |")
    lines += ["", "## WP versus SHDLT within each implementation", "",
              "| Pages | Implementation | WP runtime | SHDLT runtime | "
              "Runtime speedup | WP pause | SHDLT pause | WP epoch | "
              "SHDLT epoch | Epoch speedup | Runtime gain | Pause penalty | "
              "Epoch gain |",
              "|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
              "---:|---:|"]
    for group in summary["groups"]:
        for implementation in ("legacy", "optimized"):
            metrics = group["within_impl"][implementation]
            wp = group["same_backend"]["wp-dirty"]
            shdlt = group["same_backend"]["shdlt"]
            lines.append(
                f"| {group['value']} | {implementation} | "
                f"{_number(_median(wp['workload_cycles'][implementation]))} | "
                f"{_number(_median(shdlt['workload_cycles'][implementation]))} | "
                f"{_number(_median(metrics['runtime_speedup']))}x | "
                f"{_number(_median(wp['pause_cycles'][implementation]))} | "
                f"{_number(_median(shdlt['pause_cycles'][implementation]))} | "
                f"{_number(_median(wp['epoch_cycles'][implementation]))} | "
                f"{_number(_median(shdlt['epoch_cycles'][implementation]))} | "
                f"{_number(_median(metrics['epoch_speedup']))}x | "
                f"{_number(_median(metrics['runtime_gain']))} | "
                f"{_number(_median(metrics['pause_penalty']))} | "
                f"{_number(_median(metrics['epoch_gain']))} |")
    lines += ["", "## Non-rearm intervals", "",
              "| Pages | Backend | Workload removed | Harvest removed | "
              "HFENCE removed | Pause removed | Epoch removed |",
              "|---:|---|---:|---:|---:|---:|---:|"]
    for group in summary["groups"]:
        for backend in BACKENDS:
            metrics = group["same_backend"][backend]
            fields = ["workload_cycles", "harvest_cycles", "hfence_cycles",
                      "pause_cycles", "epoch_cycles"]
            values = [_number(_median(metrics[field]["removed"]))
                      for field in fields]
            lines.append(f"| {group['value']} | {backend} | " +
                         " | ".join(values) + " |")
    lines += [
        "", "Small non-rearm timing deltas are reported as observations only. "
        "They are not subtracted, corrected, or attributed to the enumeration "
        "change. Functional signatures, guest code, layout, CPU configuration "
        "and synchronization remain identical.", "",
        "## Evidence boundary", "",
        "- Optimized functional/RVLS gate: PASS; mismatch, attribution, open "
        "lifecycle and final-drain residue are all zero.",
        "- Primary campaigns did not collect trace; their internal events remain "
        "`NOT_COLLECTED`.",
        "- Per-instruction cycles and standalone PTE access latency remain "
        "`NOT_COLLECTED`.",
        "- Full min/max/MAD/inclusive-IQR values are in `summary.json`; all "
        "differences and ratios are calculated per paired repetition first.", "",
        "## Reproduction", "", "```text",
        shlex.join(inputs["command"]), "```", "",
    ]
    return "\n".join(lines)


def load_campaign(folder: Path, implementation: str) \
        -> dict[tuple[str, int, int, str], dict[str, Any]]:
    return load_campaign_document(folder, implementation)["samples"]


def write_outputs(output: Path, inputs: dict[str, Any], rows: list[dict[str, Any]],
                  summary: dict[str, Any],
                  instruction_work: dict[str, Any]) -> None:
    if output.exists():
        raise RearmOptimizationError(f"refusing to overwrite {output}")
    output.mkdir(parents=True)
    documents = {
        "inputs.json": inputs,
        "paired-samples.json": {
            "schema": "shdlt-dirtygen-wp-rearm-optimization-pairs-v1",
            "status": "PASS", "logical_pairings": len(rows),
            "same_backend_cross_impl_pairings": len(rows) * len(BACKENDS),
            "rows": rows,
        },
        "instruction-work.json": instruction_work,
        "summary.json": summary,
    }
    for name, document in documents.items():
        (output / name).write_text(json.dumps(document, indent=2,
                                               sort_keys=True) + "\n")
    with (output / "paired-samples.csv").open("w", newline="") as stream:
        writer = csv.writer(stream)
        header = ["block", "value", "repetition", "backend"]
        for field in (*TIMING_FIELDS, "rearm_cycles_per_dirty_page"):
            for metric in ("legacy", "optimized", "removed", "speedup",
                           "remaining_fraction"):
                header.append(f"{field}_{metric}")
        writer.writerow(header)
        for row in rows:
            for backend in BACKENDS:
                values: list[Any] = [row["block"], row["value"],
                                     row["repetition"], backend]
                for field in (*TIMING_FIELDS,
                              "rearm_cycles_per_dirty_page"):
                    metric = row["same_backend"][backend][field]
                    values.extend(metric[name] for name in
                                  ("legacy", "optimized", "removed",
                                   "speedup", "remaining_fraction"))
                writer.writerow(values)
    report_path = output / "REARM_ENUMERATION_OPTIMIZATION_REPORT.md"
    report_path.write_text(render_report(inputs, summary, instruction_work))
    output_hashes = {
        name: sha256(output / name)
        for name in (*documents, "paired-samples.csv",
                     "REARM_ENUMERATION_OPTIMIZATION_REPORT.md")
    }
    results = {
        "schema": "shdlt-dirtygen-wp-rearm-optimization-results-v1",
        "status": "PASS", "legacy_impl": "LEGACY_SHIFT_RESTART",
        "optimized_impl": "MONOTONIC_WORD",
        "legacy": {"sources": 16, "raw_samples": 96,
                   "measured_samples": 80, "formal_pairings": 40},
        "optimized": {"sources": 16, "raw_samples": 96,
                      "measured_samples": 80, "formal_pairings": 40},
        "logical_pairings": len(rows),
        "same_backend_cross_impl_pairings": len(rows) * len(BACKENDS),
        "within_impl_formal_pairings": len(rows) * 2,
        "optimized_dynamic_trace_sources": 4,
        "optimized_dynamic_trace_intervals": 24,
        "new_simulation_runs": 0,
        "outputs": {name: {"sha256": digest, "status": "MATCH"}
                    for name, digest in output_hashes.items()},
        "next_stop": "REARM_OPT_FINAL_AUDIT_READY",
    }
    (output / "results.json").write_text(json.dumps(
        results, indent=2, sort_keys=True) + "\n")


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser()
    parser.add_argument("--legacy-campaign", type=Path, required=True)
    parser.add_argument("--legacy-cost-root", type=Path, required=True)
    parser.add_argument("--optimized-static-audit", type=Path, required=True)
    parser.add_argument("--optimized-gate", type=Path, required=True)
    parser.add_argument("--optimized-campaign", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(raw_argv)
    try:
        legacy_document = load_campaign_document(
            args.legacy_campaign.resolve(), "legacy")
        optimized_document = load_campaign_document(
            args.optimized_campaign.resolve(), "optimized")
        validate_campaign_compatibility(legacy_document, optimized_document)
        legacy_manifest_sha = sha256(args.legacy_campaign / "manifest.json")
        legacy_evidence = load_legacy_instruction_evidence(
            args.legacy_cost_root.resolve(), legacy_manifest_sha)
        optimized_static = load_optimized_static_evidence(
            args.optimized_static_audit.resolve())
        validate_static_campaign_artifacts(
            optimized_static, legacy_document, optimized_document)
        optimized_gate = load_optimized_gate(
            args.optimized_gate.resolve(), optimized_document)
        rows = compare_rows(legacy_document["samples"],
                            optimized_document["samples"])
        summary = summarize_rows(rows)
        summary.update({
            "schema": "shdlt-dirtygen-wp-rearm-optimization-summary-v1",
            "logical_pairings": len(rows),
            "same_backend_cross_impl_pairings": len(rows) * len(BACKENDS),
            "within_impl_formal_pairings": len(rows) * 2,
        })
        instruction_work = build_instruction_work(
            legacy_evidence, optimized_static, optimized_gate)
        repo = Path(__file__).resolve().parents[4]
        inputs = {
            "schema": "shdlt-dirtygen-wp-rearm-optimization-inputs-v1",
            "status": "PASS",
            "analysis_head": current_head(repo),
            "command": [str(Path(__file__).resolve()), *raw_argv],
            "legacy": {
                "campaign": str(args.legacy_campaign.resolve()),
                "manifest_sha256": legacy_manifest_sha,
                "tested_heads": legacy_document["manifest"].get(
                    "provenance", {}).get("heads", {}),
                "cost_results_sha256": sha256(
                    legacy_evidence["results_path"]),
                "cost_summary_sha256": sha256(
                    legacy_evidence["summary_path"]),
                "dynamic_evidence_sha256": sha256(
                    legacy_evidence["dynamic_path"]),
            },
            "optimized": {
                "campaign": str(args.optimized_campaign.resolve()),
                "manifest_sha256": sha256(
                    args.optimized_campaign / "manifest.json"),
                "tested_heads": optimized_document["manifest"].get(
                    "provenance", {}).get("heads", {}),
                "static_audit_sha256": sha256(
                    args.optimized_static_audit),
            },
            "optimized_gate": {
                "folder": str(args.optimized_gate.resolve()),
                "manifest_sha256": sha256(
                    optimized_gate["manifest_path"]),
                "results_sha256": sha256(optimized_gate["results_path"]),
                "status": "PASS", "rvls_mismatches": 0,
                "attribution_errors": 0, "open_lifecycles": 0,
                "final_drain_residue": 0,
            },
            "instruction_evidence": {
                "endpoints": "DYNAMIC_TRACE_AND_STATIC_CFG",
                "middle_scales": "STATIC_EXACT_DENSE_CFG",
                "formal_primary_trace": "NOT_COLLECTED",
                "per_instruction_cycles": "NOT_COLLECTED",
            },
            "comparison_contract": {
                "functional_signature_excludes": [
                    *TIMING_FIELDS, *TIMING_BOUNDARY_FIELDS],
                "absolute_boundaries_cross_impl_equal": False,
                "timing_contract_checked_per_sample": True,
                "new_simulation_runs": 0,
            },
        }
        write_outputs(args.output.resolve(), inputs, rows, summary,
                      instruction_work)
        return 0
    except (OSError, json.JSONDecodeError, RearmOptimizationError) as error:
        print(f"rearm optimization analysis: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

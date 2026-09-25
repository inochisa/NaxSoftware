#!/usr/bin/env python3
"""Validate optimized rearm traces and compare legacy/optimized campaigns."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import statistics
import sys
from pathlib import Path
from typing import Any, Iterable

import audit_dirtygen_wp_epoch as functional
import audit_dirtygen_wp_rearm_optimized as optimized_audit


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


def _backend_metrics(old: dict[str, Any], new: dict[str, Any]) \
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
                        backend: _backend_metrics(old[backend], new[backend])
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
            for field in TIMING_FIELDS:
                metrics[backend][field] = {
                    key: summarize(row["same_backend"][backend][field][key]
                                   for row in selected)
                    for key in ("removed", "speedup", "remaining_fraction")
                }
        within = {}
        for implementation in ("legacy", "optimized"):
            within[implementation] = {
                field: summarize(row["within_impl"][implementation][field]
                                 for row in selected)
                for field in ("runtime_gain", "pause_penalty", "epoch_gain",
                              "runtime_speedup", "epoch_speedup")
            }
        groups.append({"value": value, "pairings": len(selected),
                       "same_backend": metrics, "within_impl": within})
    return {"status": "PASS", "groups": groups}


def _functional_sample(sample: dict[str, Any]) -> dict[str, Any]:
    excluded = set(TIMING_FIELDS)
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


def load_campaign(folder: Path, implementation: str) \
        -> dict[tuple[str, int, int, str], dict[str, Any]]:
    return load_campaign_document(folder, implementation)["samples"]


def write_outputs(output: Path, inputs: dict[str, Any], rows: list[dict[str, Any]],
                  summary: dict[str, Any]) -> None:
    if output.exists():
        raise RearmOptimizationError(f"refusing to overwrite {output}")
    output.mkdir(parents=True)
    documents = {
        "inputs.json": inputs,
        "paired-samples.json": {"status": "PASS", "rows": rows},
        "summary.json": summary,
        "results.json": {"status": "PASS", "pairings": len(rows),
                         "legacy_impl": "LEGACY_SHIFT_RESTART",
                         "optimized_impl": "MONOTONIC_WORD"},
    }
    for name, document in documents.items():
        (output / name).write_text(json.dumps(document, indent=2,
                                               sort_keys=True) + "\n")
    with (output / "paired-samples.csv").open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(("block", "value", "repetition", "backend",
                         "rearm_removed", "rearm_speedup"))
        for row in rows:
            for backend in BACKENDS:
                metric = row["same_backend"][backend]["rearm_cycles"]
                writer.writerow((row["block"], row["value"],
                                 row["repetition"], backend,
                                 metric["removed"], metric["speedup"]))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--legacy-campaign", type=Path, required=True)
    parser.add_argument("--optimized-campaign", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        legacy_document = load_campaign_document(
            args.legacy_campaign.resolve(), "legacy")
        optimized_document = load_campaign_document(
            args.optimized_campaign.resolve(), "optimized")
        validate_campaign_compatibility(legacy_document, optimized_document)
        rows = compare_rows(legacy_document["samples"],
                            optimized_document["samples"])
        summary = summarize_rows(rows)
        inputs = {
            "status": "PASS",
            "legacy_manifest_sha256": sha256(args.legacy_campaign /
                                               "manifest.json"),
            "optimized_manifest_sha256": sha256(args.optimized_campaign /
                                                  "manifest.json"),
            "instruction_evidence": {
                "gate_trace": "DYNAMIC_TRACE",
                "h1_primary": "NOT_COLLECTED",
                "optimized_cfg": "STATIC_CFG",
                "per_instruction_cycles": "NOT_COLLECTED",
            },
        }
        write_outputs(args.output.resolve(), inputs, rows, summary)
        return 0
    except (OSError, json.JSONDecodeError, RearmOptimizationError) as error:
        print(f"rearm optimization analysis: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

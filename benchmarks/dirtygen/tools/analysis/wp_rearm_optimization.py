#!/usr/bin/env python3
"""Compare selected parsed legacy/optimized results; instruction audits are separate."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import json
import statistics
import sys
from pathlib import Path
from typing import Any, Iterable

from tools.shared.report_output import analyze_output
from tools.shared.input_files import read
from tools.shared.analysis_inputs import load_sources, paired_repetitions, write_json, write_csv


class RearmOptimizationError(RuntimeError):
    pass


BACKENDS = ("wp-dirty", "shdlt")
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


def compare_rows(legacy, optimized):
    if not legacy or set(legacy) != set(optimized):
        raise RearmOptimizationError("campaign logical keys differ")
    groups = sorted({key[:3] for key in legacy})
    expected = {(*key, backend) for key in groups for backend in BACKENDS}
    if set(legacy) != expected:
        raise RearmOptimizationError("campaign logical keys differ")
    rows = []
    for block, value, repetition in groups:
        for implementation in (legacy, optimized):
            wp = implementation[(block, value, repetition, "wp-dirty")]
            shdlt = implementation[(block, value, repetition, "shdlt")]
            common = ("canonical_bitmap0", "canonical_bitmap1", "canonical_dirty_pages",
                      "data_errors", "pte_errors", "rearm_pages", "hfence_acks", "reset_acks")
            if any(wp.get(field) != shdlt.get(field) for field in common):
                raise RearmOptimizationError("backend functional signature differs")
        old, new = {}, {}
        for backend in BACKENDS:
            key = (block, value, repetition, backend)
            if _functional_sample(legacy[key]) != _functional_sample(optimized[key]):
                raise RearmOptimizationError("cross-implementation functional signature differs")
            old[backend] = checked_timing(legacy[key], str(key))
            new[backend] = checked_timing(optimized[key], str(key))
        rows.append({"block": block, "value": value, "repetition": repetition,
            "same_backend": {backend: _backend_metrics(old[backend], new[backend], value) for backend in BACKENDS},
            "within_impl": {"legacy": _within_metrics(old["wp-dirty"], old["shdlt"]),
                            "optimized": _within_metrics(new["wp-dirty"], new["shdlt"])}})
    return rows


def summarize_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    groups = []
    for value in sorted({row["value"] for row in rows}):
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


def analyze(plan, root, output):
    if output.exists():
        raise FileExistsError(output)
    sources = load_sources(plan["sources"], root)
    matrices = {"legacy": {}, "optimized": {}}
    for pair in plan["pairs"]:
        selected = {impl: {backend: sources[name] for backend, name in pair[impl].items()}
                    for impl in matrices}
        if any(set(members) != set(BACKENDS) for members in selected.values()):
            raise ValueError("pair must contain both backends in each implementation")
        repetitions = paired_repetitions(*(rows for members in selected.values() for rows in members.values()))
        for impl, members in selected.items():
            for backend, samples in members.items():
                for repetition in repetitions:
                    key = (pair["block"], pair["value"], repetition, backend)
                    if key in matrices[impl]:
                        raise ValueError(f"duplicate pair: {key}")
                    matrices[impl][key] = samples[repetition]
    rows = compare_rows(matrices["legacy"], matrices["optimized"])
    summary = summarize_rows(rows)
    evidence = (read(root / plan["instruction_evidence"]) if "instruction_evidence" in plan else None)
    output.mkdir(parents=True)
    for name, data in (("inputs", plan), ("paired-samples", rows), ("summary", summary),
                       ("instruction-work", evidence)):
        write_json(output / f"{name}.json", data)
    write_csv(output / "paired-samples.csv", rows)
    result = {"status": "PASS", "logical_pairs": len(rows), "same_backend_pairs": 2 * len(rows),
              "instruction_evidence": "SELECTED_AUDIT_RESULT" if evidence is not None else "NOT_COLLECTED"}
    write_json(output / "results.json", result)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--overwrite", action="store_true", help="Replace reports after successful analysis; preserve previous directory")
    args = parser.parse_args(argv)
    try:
        result = analyze_output(analyze, read(args.inputs), args.root, args.output, overwrite=args.overwrite)
    except (OSError, ValueError, KeyError, TypeError, RearmOptimizationError) as error:
        parser.exit(1, f"Rearm comparison failed: {error}\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

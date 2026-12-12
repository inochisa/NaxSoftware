#!/usr/bin/env python3
"""Compare explicitly selected parsed WP/SHDLT samples; never replay a campaign."""
from __future__ import annotations
import argparse
import sys
from pathlib import Path
from typing import Any
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.reporting.wp_epoch_timing import _validate_timing, ReportError
from tools.shared import mc_access
from tools.shared.report_output import analyze_output
from tools.shared.input_files import read
from tools.shared.analysis_inputs import load_sources, paired_repetitions, summarize, write_json, write_csv

COMPARISON_SCHEMA = "shdlt-dirtygen-wp-selected-comparison-v2"

class ComparisonError(ValueError):
    pass

def _ratio(numerator: int | float, denominator: int | float) -> float | None:
    return None if denominator == 0 else numerator / denominator

def _instret(sample: dict[str, Any]) -> tuple[int | None, list[int]]:
    harts = sample.get("harts", [])
    vector = [int(row["workload_instret"]) for row in harts]
    scalar = sample.get("workload_instret")
    if scalar is not None:
        scalar = int(scalar)
    return scalar, vector

def _per_hart_faults(sample: dict[str, Any]) -> list[int]:
    if sample.get("harts"):
        return [int(row["wp_faults"]) for row in sample["harts"]]
    return [int(sample["wp_faults"])]

def compare_pair(wp, shdlt, equal_fields):
    results = []
    for repetition in paired_repetitions(wp, shdlt):
        left, right = wp[repetition], shdlt[repetition]
        if (left["harvest_backend"], right["harvest_backend"]) != ("WP_DIRTY", "SHDLT"):
            raise ComparisonError("backend identity differs")
        for sample in (left, right):
            if sample["epoch_cycles"] != sample["workload_cycles"] + sample["pause_cycles"]:
                raise ComparisonError("epoch timing identity differs")
        for field in equal_fields:
            if left[field] != right[field]:
                raise ComparisonError(f"functional field differs: {field}")
        dirty = int(left["canonical_dirty_pages"])
        if dirty < 0 or dirty != int(right["canonical_dirty_pages"]):
            raise ComparisonError("canonical dirty-page denominator differs")
        wp_instret, wp_hart_instret = _instret(left)
        sh_instret, sh_hart_instret = _instret(right)
        result = {
            "repetition": int(left["repetition"]),
            "wp_cycles": {name: int(left[f"{name}_cycles"])
                          for name in ("workload", "pause", "epoch")},
            "shdlt_cycles": {name: int(right[f"{name}_cycles"])
                             for name in ("workload", "pause", "epoch")},
            "runtime_gain": int(left["workload_cycles"]) -
                            int(right["workload_cycles"]),
            "pause_gain": int(left["pause_cycles"]) -
                          int(right["pause_cycles"]),
            "epoch_gain": int(left["epoch_cycles"]) -
                          int(right["epoch_cycles"]),
            "speedup": _ratio(int(left["epoch_cycles"]),
                              int(right["epoch_cycles"])),
            "runtime_speedup": _ratio(int(left["workload_cycles"]),
                                      int(right["workload_cycles"])),
            "canonical_dirty_pages": dirty,
            "cycles_per_dirty_page": {
                backend: {name: _ratio(
                    int(sample[f"{name}_cycles"]), dirty)
                    for name in ("workload", "pause", "epoch")}
                for backend, sample in (("wp-dirty", left),
                                        ("shdlt", right))},
            "wp_faults_per_dirty_page": _ratio(int(left["wp_faults"]), dirty),
            "wp_duplicate_ratio": _ratio(int(left["duplicate_faults"]),
                                         int(left["wp_faults"])),
            "wp_faults_per_hart": _per_hart_faults(left),
            "instret": {
                "wp": wp_instret, "shdlt": sh_instret,
                "scalar_delta": None if wp_instret is None or
                sh_instret is None else wp_instret - sh_instret,
                "wp_per_hart": wp_hart_instret,
                "shdlt_per_hart": sh_hart_instret,
                "per_hart_delta": [a - b for a, b in
                                   zip(wp_hart_instret, sh_hart_instret)],
            },
        }
        if len(wp_hart_instret) != len(sh_hart_instret):
            raise ComparisonError("per-hart instret vector length differs")
        results.append(result)
    return results

def _group_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    scalar = ("runtime_gain", "runtime_speedup", "pause_gain", "epoch_gain", "speedup",
              "wp_faults_per_dirty_page", "wp_duplicate_ratio")
    result = {name: summarize([row[name] for row in rows]) for name in scalar}
    for backend in ("wp-dirty", "shdlt"):
        for phase in ("workload", "pause", "epoch"):
            key = "wp_cycles" if backend == "wp-dirty" else "shdlt_cycles"
            result[f"{backend}_{phase}_cycles"] = summarize([row[key][phase] for row in rows])
            name = f"{backend}_{phase}_cycles_per_dirty_page"
            result[name] = summarize([
                row["cycles_per_dirty_page"][backend][phase] for row in rows])
    return result

def analyze(plan, root, output):
    if output.exists():
        raise ComparisonError(f"refusing to overwrite {output}")
    sources = load_sources(plan["sources"], root)
    groups, seen = [], set()
    access = plan.get("protocol") == mc_access.PREFIX
    used = set()
    for spec in plan["pairs"]:
        key = spec["id"]
        if key in seen:
            raise ComparisonError(f"duplicate pair: {key}")
        seen.add(key)
        wp, shdlt = sources[spec["wp"]], sources[spec["shdlt"]]
        if access:
            selection = spec["selection"]
            dims = mc_access.dimensions(selection["workload"], selection["hart_count"], selection["value"])
            for name, samples in ((spec["wp"], wp), (spec["shdlt"], shdlt)):
                if name in used or set(samples) != set(range(5)):
                    raise ComparisonError("reused MC ACCESS source or missing repetition")
                used.add(name)
                expected = dict(source_id=name, mode=selection["mode"], block=selection["block"],
                                simulation_seed=selection["seed"], hart_count=selection["hart_count"],
                                workload=selection["workload"].upper().replace("-", "_"), **dims)
                for row in samples.values():
                    if any(row.get(k) != v for k, v in expected.items()):
                        raise ComparisonError("MC ACCESS source differs from pair selection")
                    try:
                        _validate_timing(row, "mc", row["harts"], name)
                    except ReportError as error:
                        raise ComparisonError(str(error)) from error
            if any(selection.get(k) != v for k, v in dims.items()):
                raise ComparisonError("MC ACCESS pair dimensions differ")
        rows = compare_pair(wp, shdlt, spec["equal_fields"])
        references = []
        if "reference" in spec:
            reference = sources[spec["reference"]]
            for repetition in paired_repetitions(wp, shdlt, reference):
                baseline = reference[repetition]
                if any(baseline.get(f"{phase}_cycles") is not None
                       for phase in ("pause", "harvest", "rearm", "epoch")):
                    raise ComparisonError("NO_TRACKING is workload-only")
                runtime = baseline["workload_cycles"]
                references.append({"scope": "REFERENCE_ONLY", "pass_criterion": False,
                    "repetition": repetition, "no_tracking_workload_cycles": runtime,
                    "wp_workload_delta": wp[repetition]["workload_cycles"] - runtime,
                    "shdlt_workload_delta": shdlt[repetition]["workload_cycles"] - runtime,
                    "wp_workload_ratio": _ratio(wp[repetition]["workload_cycles"], runtime),
                    "shdlt_workload_ratio": _ratio(shdlt[repetition]["workload_cycles"], runtime)})
        groups.append({"key": key, "selection": spec.get("selection", {}),
                       "formal_pairings": rows, "summary": _group_summary(rows),
                       "no_tracking_reference": references})
    if access and used != set(sources):
        raise ComparisonError("unpaired MC ACCESS source")
    if not groups:
        raise ComparisonError("no selected pairs")
    document = {"schema": COMPARISON_SCHEMA, "inputs": plan, "groups": groups,
                "formal_pair_count": sum(len(group["formal_pairings"]) for group in groups)}
    write_comparison(document, output)
    return document


def write_comparison(document, output):
    if output.exists():
        raise ComparisonError(f"refusing to overwrite {output}")
    output.mkdir(parents=True)
    write_json(output / "comparison.json", document)
    write_csv(output / "comparison.csv", [
        {"pair": group["key"], **(group["selection"] if document["inputs"].get("protocol") == mc_access.PREFIX else {}), **row} for group in document["groups"]
        for row in group["formal_pairings"]])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--overwrite", action="store_true", help="Replace reports after successful analysis; preserve previous directory")
    args = parser.parse_args(argv)
    try:
        analyze_output(analyze, read(args.inputs), args.root, args.output, overwrite=args.overwrite)
    except (OSError, ValueError, KeyError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

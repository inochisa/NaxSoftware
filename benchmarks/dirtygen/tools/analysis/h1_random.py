#!/usr/bin/env python3
"""Compare user-selected parsed H1 random results, without campaign certification."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import json
from pathlib import Path
from typing import Any

from tools.shared.report_output import analyze_output
from tools.shared.input_files import read
from tools.shared.analysis_inputs import load_sources, paired_repetitions, write_json, write_csv, summarize

SCHEMA = "shdlt-h1-random-comparison-v2"
METRICS = (
    "workload_cycles", "workload_instret", "quiesce_cycles",
    "discover_cycles", "normalize_cycles", "harvest_cycles", "rearm_cycles",
    "hfence_cycles", "backend_reset_cycles", "resume_cycles", "pause_cycles",
    "epoch_cycles", "wp_faults", "unique_faults", "duplicate_faults",
    "committed_log_entries", "canonical_dirty_pages", "rearm_pages",
)
DERIVED = (
    "dirty_ratio", "first_dirty_fraction", "runtime_gain", "pause_penalty",
    "epoch_gain", "runtime_speedup", "epoch_speedup",
    "wp_reference_workload_delta", "shdlt_reference_workload_delta",
    "wp_reference_workload_ratio", "shdlt_reference_workload_ratio",
)
FUNCTIONAL_METRICS = (
    "missing", "extra", "duplicates", "idx_after", "raw_log_entries",
    "pte_errors", "data_errors", "control_errors", "rearm_function_errors",
    "hfence_acks", "reset_acks", "retry_count", "fault_hfences",
    "pte_transitions", "reprotect_pages", "fault_sepc_errors",
)
NOT_COLLECTED_CHECKS = (
    "full_pte_template_errors", "register_errors",
    "rearm_prestate_errors", "rearm_readback_errors",
)


class Phase5Error(RuntimeError):
    pass


def _ratio(numerator: int | float, denominator: int | float) -> float | None:
    return None if denominator == 0 else numerator / denominator


def _burst_counts(pattern: str, burst: dict[str, Any]) -> dict[str, Any]:
    requested, executed = burst["requested_lengths"], burst["executed_lengths"]
    if pattern == "uniform_random":
        if requested != "NOT_APPLICABLE" or executed != "NOT_APPLICABLE":
            raise Phase5Error("UNIFORM_RANDOM does not have requested bursts")
        return {"requested_burst_count": None, "executed_burst_count": None,
                "burst_collection_status": "NOT_APPLICABLE"}
    if (not isinstance(requested, list) or not isinstance(executed, list) or
            not requested or len(requested) != len(executed)):
        raise Phase5Error("requested/executed burst lists differ")
    return {"requested_burst_count": len(requested),
            "executed_burst_count": len(executed),
            "burst_collection_status": "COLLECTED"}


def _timing(row: dict[str, Any]) -> None:
    for name in METRICS[:12]:
        if type(row.get(name)) is not int or row[name] < 0:
            raise Phase5Error(f"missing/invalid timing field {name}")
    if row["harvest_cycles"] != row["discover_cycles"] + row["normalize_cycles"]:
        raise Phase5Error("harvest timing identity differs")
    if row["pause_cycles"] != sum(row[field] for field in (
            "quiesce_cycles", "harvest_cycles", "rearm_cycles",
            "hfence_cycles", "backend_reset_cycles", "resume_cycles")):
        raise Phase5Error("pause timing identity differs")
    if row["epoch_cycles"] != row["workload_cycles"] + row["pause_cycles"]:
        raise Phase5Error("epoch timing identity differs")


def _numeric(row: dict[str, Any], field: str) -> int:
    value = row.get(field)
    if type(value) is not int or value < 0:
        raise Phase5Error(f"{field} is missing or invalid")
    return value


def pair_sample(block: str, pattern: str, seed: int, repetition: int,
                wp: dict[str, Any], shdlt: dict[str, Any], reference: dict[str, Any],
                input_row: dict[str, Any]) -> dict[str, Any]:
    if (wp["harvest_backend"], shdlt["harvest_backend"]) != ("WP_DIRTY", "SHDLT"):
        raise Phase5Error("formal pair must contain WP_DIRTY and SHDLT")
    for backend in (wp, shdlt):
        _timing(backend)
        for name in NOT_COLLECTED_CHECKS:
            if (backend.get(name) is not None or
                    backend.get("collection_status", {}).get(name) != "NOT_COLLECTED"):
                raise Phase5Error(f"measurement {name} is not null/NOT_COLLECTED")
        for name in METRICS:
            _numeric(backend, name)
        if (backend.get("repetition") != repetition or backend.get("warmup") != 0 or
                backend.get("pattern") != pattern.upper() or
                backend.get("workload_seed") != seed or
                backend.get("simulation_seed") != input_row["simulation_seed"] or
                backend.get("canonical_dirty_pages") != input_row["distinct_dirty_pages"] or
                backend.get("operations") != input_row["operations"] or
                backend.get("tracked_pages") != input_row["tracked_pages"]):
            raise Phase5Error("measured sample/input identity differs")
    if (reference.get("repetition") != repetition or reference.get("warmup") != 0 or
            type(reference.get("workload_cycles")) is not int or
            reference["workload_cycles"] < 0 or reference.get("epoch_cycles") is not None):
        raise Phase5Error("NO_TRACKING repetition or timing scope differs")
    if (wp["canonical_bitmap0"], wp["canonical_bitmap1"]) != (
            shdlt["canonical_bitmap0"], shdlt["canonical_bitmap1"]):
        raise Phase5Error("backend canonical bitmap differs")
    d = input_row["distinct_dirty_pages"]
    if (wp["wp_faults"] != d or wp["unique_faults"] != d or
            wp["duplicate_faults"] != 0 or shdlt["committed_log_entries"] != d):
        raise Phase5Error("fault/log counts differ from frozen dirty set")
    runtime_gain = wp["workload_cycles"] - shdlt["workload_cycles"]
    pause_penalty = shdlt["pause_cycles"] - wp["pause_cycles"]
    epoch_gain = wp["epoch_cycles"] - shdlt["epoch_cycles"]
    if epoch_gain != runtime_gain - pause_penalty:
        raise Phase5Error("paired epoch gain identity differs")
    output: dict[str, Any] = {"block": block, "pattern": pattern,
        "workload_seed": seed, "simulation_seed": input_row["simulation_seed"],
        "repetition": repetition, "sequence_sha256": input_row["sequence_sha256"],
        "generator_version": input_row["generator_version"],
        "tracked_pages": input_row["tracked_pages"], "operations": input_row["operations"],
        "page_size_bytes": input_row["page_size_bytes"],
        "fixed_offset_bytes": input_row["fixed_offset_bytes"],
        "distinct_dirty_pages": d, "actual_page_switches": input_row["actual_page_switches"],
        "burst_x_min": input_row["burst_x_min"],
        "burst_x_max": input_row["burst_x_max"],
        "burst_x_actual_mean": input_row["burst_x_actual_mean"],
        "dirty_ratio": _ratio(d, input_row["tracked_pages"]),
        "first_dirty_fraction": _ratio(d, input_row["operations"]),
        "runtime_gain": runtime_gain, "pause_penalty": pause_penalty,
        "epoch_gain": epoch_gain,
        "runtime_speedup": _ratio(wp["workload_cycles"], shdlt["workload_cycles"]),
        "epoch_speedup": _ratio(wp["epoch_cycles"], shdlt["epoch_cycles"]),
        "reference_workload_cycles": reference["workload_cycles"],
        "reference_workload_instret": reference["workload_instret"],
        "reference_timing_scope": "GUEST_WORKLOAD_ONLY",
        "reference_comparison_role": "REFERENCE_ONLY",
        "reference_epoch_cycles": None,
        "physical_attempts": None, "cas_stalls": None,
        "collection_status": {"physical_attempts": "NOT_COLLECTED",
                              "cas_stalls": "NOT_COLLECTED",
                              "reference_epoch_cycles": "NOT_APPLICABLE"},
    }
    for label, source in (("wp", wp), ("shdlt", shdlt)):
        for name in METRICS:
            output[f"{label}_{name}"] = source[name]
        for name in FUNCTIONAL_METRICS:
            output[f"{label}_{name}"] = _numeric(source, name)
        for name in NOT_COLLECTED_CHECKS:
            output[f"{label}_{name}"] = None
            output["collection_status"][f"{label}_{name}"] = "NOT_COLLECTED"
        output[f"{label}_reference_workload_delta"] = (
            source["workload_cycles"] - reference["workload_cycles"])
        output[f"{label}_reference_workload_ratio"] = _ratio(
            source["workload_cycles"], reference["workload_cycles"])
    return output


def _stats(rows: list[dict]) -> dict[str, Any]:
    names = [f"{backend}_{metric}" for backend in ("wp", "shdlt") for metric in METRICS]
    names += list(DERIVED) + ["actual_page_switches", "distinct_dirty_pages",
                               "reference_workload_cycles"]
    return {name: summarize([row[name] for row in rows]) for name in names}


def summarize_rows(rows: list[dict]) -> dict[str, Any]:
    keys = [(r["block"], r["pattern"], r["workload_seed"], r["repetition"]) for r in rows]
    if not rows or len(set(keys)) != len(keys):
        raise Phase5Error("summary requires unique paired repetitions")
    by_input = {}
    for pattern, seed in sorted({(r["pattern"], r["workload_seed"]) for r in rows}):
        selected = [r for r in rows if (r["pattern"], r["workload_seed"]) == (pattern, seed)]
        blocks = {}
        for block in sorted({r["block"] for r in selected}):
            block_rows = [r for r in selected if r["block"] == block]
            blocks[block] = {"pair_count": len(block_rows), "metrics": _stats(block_rows)}
        by_input[f"{pattern}:ws{seed}"] = {
            "pattern": pattern, "workload_seed": seed, **blocks,
            "combined": {"pair_count": len(selected), "metrics": _stats(selected)}}
    cross_seed, counts = {}, {}
    for pattern in sorted({r["pattern"] for r in rows}):
        groups = [g for g in by_input.values() if g["pattern"] == pattern]
        cross_seed[pattern] = {name: summarize([g["combined"]["metrics"][name]["median"] for g in groups])
                               for name in groups[0]["combined"]["metrics"]}
        counts[pattern] = len(groups)
    return {"schema": SCHEMA + "-summary", "seed_level": by_input,
            "cross_seed_descriptive": cross_seed,
            "cross_seed_independent_inputs_per_pattern": counts,
            "cross_seed_unit": "per-seed median of selected paired repetitions"}


def analyze(plan: dict, root: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(output)
    sources = load_sources(plan["sources"], root)
    rows = []
    for pair in plan["pairs"]:
        inp, block = pair["input"], pair["block"]
        wp, shdlt, ref = (sources[pair[name]] for name in ("wp", "shdlt", "reference"))
        for repetition in paired_repetitions(wp, shdlt, ref):
            rows.append(pair_sample(block, inp["pattern"], inp["workload_seed"], repetition,
                                    wp[repetition], shdlt[repetition], ref[repetition], inp))
    summary = summarize_rows(rows)
    result = {"schema": SCHEMA, "status": "PASS", "sources": len(sources),
              "formal_pairings": len(rows), "physical_diagnostics": "NOT_COLLECTED"}
    output.mkdir(parents=True)
    for name, data in (("inputs", plan), ("paired-samples", rows),
                       ("summary", summary), ("results", result)):
        write_json(output / f"{name}.json", data)
    write_csv(output / "paired-samples.csv", rows)
    lines = ["# Selected H1 random comparison", "",
             "Generated analysis. Sources and provenance are recorded in inputs.json; no execution or hash audit is performed.", "",
             "| Pattern | Seed | Pairs | Dirty pages | Runtime speedup median | Epoch speedup median |",
             "|---|---:|---:|---:|---:|---:|"]
    for group in summary["seed_level"].values():
        metrics = group["combined"]["metrics"]
        lines.append(f"| {group['pattern']} | {group['workload_seed']} | {group['combined']['pair_count']} | "
                     f"{metrics['distinct_dirty_pages']['median']} | {metrics['runtime_speedup']['median']} | "
                     f"{metrics['epoch_speedup']['median']} |")
    lines.extend(["", "NO_TRACKING is a workload-only reference, not an epoch backend.",
                  "Cross-seed results describe the selected inputs, not population coverage."])
    (output / "report.md").write_text("\n".join(lines) + "\n")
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
    except (Phase5Error, OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"H1 random comparison failed: {error}\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

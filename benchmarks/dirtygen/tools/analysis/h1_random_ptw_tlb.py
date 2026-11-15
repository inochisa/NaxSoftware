#!/usr/bin/env python3
"""Offline paired comparison of H1 random workloads with the shadow PTW TLB."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import json
import math
import statistics
import sys
from pathlib import Path
from typing import Any

from tools.shared.report_output import analyze_output
from tools.shared.input_files import read
from tools.shared.analysis_inputs import load_sources, paired_repetitions, write_json, write_csv

SCHEMA = "shdlt-h1-random-implicit-ptw-tlb-comparison-v2"

CYCLE_FIELDS = (
    "workload_cycles", "quiesce_cycles", "discover_cycles",
    "normalize_cycles", "harvest_cycles", "rearm_cycles", "hfence_cycles",
    "backend_reset_cycles", "resume_cycles", "pause_cycles", "epoch_cycles",
)
SAMPLE_FIELDS = CYCLE_FIELDS + (
    "workload_instret", "wp_faults", "unique_faults", "duplicate_faults",
    "pte_transitions", "fault_hfences", "retry_count", "reprotect_pages",
    "idx_after", "raw_log_entries", "committed_log_entries",
    "canonical_dirty_pages", "rearm_pages",
    "missing", "extra", "duplicates", "pte_errors", "data_errors",
    "control_errors", "hfence_acks", "reset_acks",
)
FUNCTION_FIELDS = (
    "workload_seed", "simulation_seed", "sequence_sha256", "harvest_backend",
    "sample", "warmup", "repetition", "pattern", "operations",
    "tracked_pages", "dirty_pages", "canonical_dirty_pages",
    "expected_bitmap0", "expected_bitmap1", "canonical_bitmap0",
    "canonical_bitmap1", "missing", "extra", "duplicates", "idx_before",
    "idx_after", "idx_reset", "raw_log_entries", "committed_log_entries",
    "wp_faults", "unique_faults", "duplicate_faults", "pte_transitions",
    "fault_hfences", "retry_count", "reprotect_pages", "rearm_pages",
    "hfence_acks", "reset_acks", "pte_errors", "data_errors",
    "control_errors", "fault_gpa_errors", "fault_pte_state_errors",
    "index_errors", "reserved_bit_errors", "invalid_log_entries",
    "logger_event_errors", "initial_pte_errors", "status", "actual_cause",
    "workload_instret",
)
GROUP_FIELDS = ("pattern", "workload_seed", "block", "backend")
PAIRED_BACKEND_PREFIX = {"wp-dirty": "wp", "shdlt": "shdlt"}


class TlbAnalysisError(RuntimeError):
    pass


def ratio(numerator: int | float | None,
          denominator: int | float | None) -> float | None:
    if numerator is None or denominator in (None, 0):
        return None
    return numerator / denominator


def inclusive_quantile(values: list[float], probability: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * probability
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    weight = position - lower
    return ordered[lower] * (1 - weight) + ordered[upper] * weight


def summarize(values: list[int | float | None]) -> dict[str, Any]:
    usable = [float(value) for value in values if value is not None]
    if not usable:
        return {"count": len(values), "non_null_count": 0, "median": None,
                "min": None, "max": None, "mad": None,
                "q1_inclusive": None, "q3_inclusive": None,
                "iqr_inclusive": None}
    median = statistics.median(usable)
    q1 = inclusive_quantile(usable, 0.25)
    q3 = inclusive_quantile(usable, 0.75)
    return {"count": len(values), "non_null_count": len(usable),
            "median": median, "min": min(usable), "max": max(usable),
            "mad": statistics.median([abs(value - median) for value in usable]),
            "q1_inclusive": q1, "q3_inclusive": q3,
            "iqr_inclusive": q3 - q1 if q1 is not None and q3 is not None else None}


def validate_timing(row: dict[str, Any]) -> None:
    for field in CYCLE_FIELDS:
        value = row.get(field)
        if type(value) is not int or value < 0:
            raise TlbAnalysisError(f"invalid timing field {field}")
    if row["harvest_cycles"] != row["discover_cycles"] + row["normalize_cycles"]:
        raise TlbAnalysisError("harvest != discover + normalize")
    if row["pause_cycles"] != sum(row[field] for field in (
            "quiesce_cycles", "harvest_cycles", "rearm_cycles",
            "hfence_cycles", "backend_reset_cycles", "resume_cycles")):
        raise TlbAnalysisError("pause stage sum differs")
    if row["epoch_cycles"] != row["workload_cycles"] + row["pause_cycles"]:
        raise TlbAnalysisError("epoch != workload + pause")


def functional_signature(row: dict[str, Any]) -> dict[str, Any]:
    return {field: row.get(field) for field in FUNCTION_FIELDS}


def metric_deltas(with_tlb: dict[str, Any], without_tlb: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for field in CYCLE_FIELDS:
        new, old = with_tlb[field], without_tlb[field]
        result[field] = {"with_implicit_ptw_tlb": new,
                         "without_implicit_ptw_tlb": old,
                         "delta_with_minus_without": new - old,
                         "speedup_without_over_with": ratio(old, new),
                         "remaining_fraction": ratio(new, old)}
    for field in ("workload_instret",):
        result[field] = {"with_implicit_ptw_tlb": with_tlb[field],
                         "without_implicit_ptw_tlb": without_tlb[field],
                         "delta_with_minus_without":
                             with_tlb[field] - without_tlb[field]}
    return result


def compare_backend_sample(block: str, pattern: str, seed: int, repetition: int,
                           backend: str, with_tlb: dict[str, Any],
                           without_tlb: dict[str, Any],
                           input_row: dict[str, Any]) -> dict[str, Any]:
    validate_timing(with_tlb)
    validate_timing(without_tlb)
    expected_backend = {"wp-dirty": "WP_DIRTY", "shdlt": "SHDLT"}[backend]
    if any(row["harvest_backend"] != expected_backend for row in (with_tlb, without_tlb)):
        raise TlbAnalysisError("cross-profile comparison must use the same backend")
    if functional_signature(with_tlb) != functional_signature(without_tlb):
        raise TlbAnalysisError(
            f"{backend} function changed with PTW TLB: {block}/{pattern}/ws{seed}/r{repetition}")
    if (with_tlb.get("repetition"), with_tlb.get("warmup"),
            with_tlb.get("pattern"), with_tlb.get("workload_seed")) != (
            repetition, 0, pattern.upper(), seed):
        raise TlbAnalysisError("PTW-TLB sample identity differs")
    if with_tlb.get("canonical_dirty_pages") != input_row["distinct_dirty_pages"]:
        raise TlbAnalysisError("canonical dirty count differs from frozen input")
    return {"block": block, "pattern": pattern, "workload_seed": seed,
            "repetition": repetition, "backend": backend,
            "sequence_sha256": input_row["sequence_sha256"],
            "distinct_dirty_pages": input_row["distinct_dirty_pages"],
            "tracked_pages": input_row["tracked_pages"],
            "operations": input_row["operations"],
            "dirty_ratio": ratio(input_row["distinct_dirty_pages"], input_row["tracked_pages"]),
            "first_dirty_fraction": ratio(input_row["distinct_dirty_pages"], input_row["operations"]),
            "metrics": metric_deltas(with_tlb, without_tlb),
            "ptw_tlb_cycles": None,
            "collection_status": {"ptw_tlb_cycles": "NOT_COLLECTED"}}


def compare_wp_shdlt(block: str, pattern: str, seed: int, repetition: int,
                     wp: dict[str, Any], shdlt: dict[str, Any],
                     input_row: dict[str, Any]) -> dict[str, Any]:
    if (wp["harvest_backend"], shdlt["harvest_backend"]) != ("WP_DIRTY", "SHDLT"):
        raise TlbAnalysisError("formal pair must contain WP_DIRTY and SHDLT")
    if functional_signature(wp) != functional_signature(shdlt):
        # Backend-specific architectural activity differs legitimately.  The
        # shared dirty set, data/PTE oracle and epoch synchronization do not.
        shared = ("sample", "warmup", "repetition", "pattern", "operations",
                  "workload_seed", "simulation_seed", "sequence_sha256",
                  "tracked_pages", "dirty_pages", "canonical_dirty_pages",
                  "expected_bitmap0", "expected_bitmap1", "canonical_bitmap0",
                  "canonical_bitmap1", "missing", "extra", "duplicates",
                  "rearm_pages", "hfence_acks", "reset_acks", "pte_errors",
                  "data_errors", "control_errors", "status")
        if any(wp.get(field) != shdlt.get(field) for field in shared):
            raise TlbAnalysisError("WP/SHDLT common functional result differs")
    runtime_gain = wp["workload_cycles"] - shdlt["workload_cycles"]
    pause_penalty = shdlt["pause_cycles"] - wp["pause_cycles"]
    epoch_gain = wp["epoch_cycles"] - shdlt["epoch_cycles"]
    if epoch_gain != runtime_gain - pause_penalty:
        raise TlbAnalysisError("WP/SHDLT epoch gain identity differs")
    return {"block": block, "pattern": pattern, "workload_seed": seed,
            "repetition": repetition,
            "sequence_sha256": input_row["sequence_sha256"],
            "distinct_dirty_pages": input_row["distinct_dirty_pages"],
            "dirty_ratio": ratio(input_row["distinct_dirty_pages"], input_row["tracked_pages"]),
            "first_dirty_fraction": ratio(input_row["distinct_dirty_pages"], input_row["operations"]),
            "wp_workload_cycles": wp["workload_cycles"],
            "shdlt_workload_cycles": shdlt["workload_cycles"],
            "wp_pause_cycles": wp["pause_cycles"],
            "shdlt_pause_cycles": shdlt["pause_cycles"],
            "wp_epoch_cycles": wp["epoch_cycles"],
            "shdlt_epoch_cycles": shdlt["epoch_cycles"],
            "runtime_gain": runtime_gain, "pause_penalty": pause_penalty,
            "epoch_gain": epoch_gain,
            "runtime_speedup": ratio(wp["workload_cycles"], shdlt["workload_cycles"]),
            "epoch_speedup": ratio(wp["epoch_cycles"], shdlt["epoch_cycles"]),
            "wp_workload_instret": wp["workload_instret"],
            "shdlt_workload_instret": shdlt["workload_instret"],
            "wp_faults": wp.get("wp_faults"),
            "wp_unique_faults": wp.get("unique_faults"),
            "wp_duplicate_faults": wp.get("duplicate_faults"),
            "shdlt_valid_log_entries": shdlt.get("committed_log_entries"),
            "ptw_tlb_cycles": None,
            "collection_status": {"ptw_tlb_cycles": "NOT_COLLECTED"}}


def group_summaries(rows: list[dict[str, Any]], key_fields: tuple[str, ...],
                    metric_fields: tuple[str, ...]) -> list[dict[str, Any]]:
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for row in rows:
        groups.setdefault(tuple(row[field] for field in key_fields), []).append(row)
    output = []
    for key in sorted(groups):
        members = groups[key]
        output.append({**dict(zip(key_fields, key)), "count": len(members),
                       "metrics": {field: summarize([row.get(field) for row in members])
                                   for field in metric_fields}})
    return output


def backend_summaries(rows: list[dict[str, Any]],
                      key_fields: tuple[str, ...]) -> list[dict[str, Any]]:
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for row in rows:
        groups.setdefault(tuple(row[field] for field in key_fields), []).append(row)
    output = []
    for key in sorted(groups):
        members = groups[key]
        fields: dict[str, Any] = {}
        for metric in CYCLE_FIELDS:
            fields[metric] = {
                view: summarize([row["metrics"][metric][view] for row in members])
                for view in ("without_implicit_ptw_tlb", "with_implicit_ptw_tlb",
                             "delta_with_minus_without", "speedup_without_over_with",
                             "remaining_fraction")}
        fields["workload_instret"] = {
            view: summarize([row["metrics"]["workload_instret"][view]
                             for row in members])
            for view in ("without_implicit_ptw_tlb", "with_implicit_ptw_tlb",
                         "delta_with_minus_without")}
        first = members[0]
        output.append({**dict(zip(key_fields, key)), "count": len(members),
                       "distinct_dirty_pages": first["distinct_dirty_pages"],
                       "dirty_ratio": first["dirty_ratio"],
                       "first_dirty_fraction": first["first_dirty_fraction"],
                       "metrics": fields})
    return output


def analyze(plan: dict, root: Path, output: Path) -> dict:
    if output.exists():
        raise FileExistsError(output)
    sources = load_sources(plan["sources"], root)
    backend_rows, within_rows, reference_rows = [], [], []
    seen = set()
    for pair in plan["pairs"]:
        block, inp = pair["block"], pair["input"]
        pattern, seed = inp["pattern"], inp["workload_seed"]
        identity = (block, pattern, seed)
        if identity in seen:
            raise ValueError(f"duplicate pair: {identity}")
        seen.add(identity)
        selected = {profile: {backend: sources[name] for backend, name in pair[profile].items()}
                    for profile in ("without", "with")}
        for profile, members in selected.items():
            if set(members) - {"wp-dirty", "shdlt", "reference"} or not {"wp-dirty", "shdlt"} <= set(members):
                raise ValueError(f"{profile}: expected WP/SHDLT and optional reference")
        repetitions = paired_repetitions(*(rows for members in selected.values() for rows in members.values()))
        if ("reference" in selected["with"]) != ("reference" in selected["without"]):
            raise ValueError("reference must be selected for both profiles or neither")
        for repetition in repetitions:
            for backend in ("wp-dirty", "shdlt"):
                backend_rows.append(compare_backend_sample(
                    block, pattern, seed, repetition, backend,
                    selected["with"][backend][repetition],
                    selected["without"][backend][repetition], inp))
            for profile, members in selected.items():
                row = compare_wp_shdlt(block, pattern, seed, repetition,
                                      members["wp-dirty"][repetition], members["shdlt"][repetition], inp)
                within_rows.append({"profile": profile, **row})
                if "reference" in members:
                    ref = members["reference"][repetition]
                    if ref.get("epoch_cycles") is not None or ref.get("pause_cycles") is not None:
                        raise ValueError("NO_TRACKING reference contains epoch timing")
                    for backend in ("wp-dirty", "shdlt"):
                        sample = members[backend][repetition]
                        reference_rows.append({"profile": profile, "block": block,
                            "pattern": pattern, "workload_seed": seed, "backend": backend,
                            "repetition": repetition, "timing_scope": "GUEST_WORKLOAD_ONLY",
                            "comparison_role": "REFERENCE_ONLY",
                            "workload_delta": sample["workload_cycles"] - ref["workload_cycles"],
                            "workload_ratio": ratio(sample["workload_cycles"], ref["workload_cycles"]),
                            "pause_cycles": None, "epoch_cycles": None})
    if not seen:
        raise ValueError("no pairs selected")
    summary = {
        "backend_by_pattern_seed_block": backend_summaries(backend_rows, GROUP_FIELDS),
        "backend_by_pattern_seed": backend_summaries(backend_rows, ("pattern", "workload_seed", "backend")),
        "backend_by_pattern": backend_summaries(backend_rows, ("pattern", "backend")),
        "within_profile": group_summaries(within_rows, ("profile", "pattern", "workload_seed"),
            ("runtime_gain", "pause_penalty", "epoch_gain", "runtime_speedup", "epoch_speedup")),
        "reference_only": group_summaries(reference_rows, ("profile", "pattern", "workload_seed", "backend"),
                                         ("workload_delta", "workload_ratio")),
    }
    result = {"schema": SCHEMA, "status": "PASS", "sources": len(sources),
              "cross_profile_backend_samples": len(backend_rows), "backend_pairings": len(within_rows),
              "reference_only_pairings": len(reference_rows), "ptw_tlb_cycles": None,
              "ptw_tlb_cycles_status": "NOT_COLLECTED"}
    output.mkdir(parents=True)
    for name, data in (("inputs", plan), ("backend-samples", backend_rows),
                       ("paired-samples", within_rows), ("reference-only", reference_rows),
                       ("summary", summary), ("results", result)):
        write_json(output / f"{name}.json", data)
    write_csv(output / "paired-samples.csv", within_rows)
    lines = ["# Selected PTW-TLB comparison", "",
             "Generated analysis; input files and provenance labels are listed in inputs.json.", "",
             "| Profile | Pattern | Seed | Paired samples | Runtime speedup median | Epoch speedup median |",
             "|---|---|---:|---:|---:|---:|"]
    for group in summary["within_profile"]:
        metrics = group["metrics"]
        lines.append(f"| {group['profile']} | {group['pattern']} | {group['workload_seed']} | {group['count']} | "
                     f"{metrics['runtime_speedup']['median']} | {metrics['epoch_speedup']['median']} |")
    lines.extend(["", "Ratios are computed per repetition before aggregation. NO_TRACKING is reference-only.",
                  "No gate, file-integrity, or execution certification is performed by this analysis."])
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
    except (OSError, ValueError, KeyError, TypeError, TlbAnalysisError) as error:
        parser.exit(1, f"PTW-TLB comparison failed: {error}\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

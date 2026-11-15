#!/usr/bin/env python3
"""Compare user-selected B0--B3 single-hart parsed results."""
from __future__ import annotations
import argparse
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.shared.report_output import analyze_output
from tools.shared.input_files import read
from tools.shared.analysis_inputs import load_sources, paired_repetitions, summarize, write_json, write_csv

BASELINES = ("B0", "B1", "B2", "B3")
DELTA_METRICS = ("enable_cycles", "svadu_cycles", "log_cycles", "total_cycles", "active_total")
NORMALIZED_METRICS = ("enable_cycles_per_operation", "svadu_cycles_per_distinct_dirty_page",
                      "log_cycles_per_committed_log_entry", "total_cycles_per_distinct_dirty_page")
SUMMARY_METRICS = DELTA_METRICS + NORMALIZED_METRICS


def safe_divide(numerator, denominator):
    return numerator / denominator if denominator else None


def pair_sample(rows):
    if set(rows) != set(BASELINES) or any(row["baseline"] != name for name, row in rows.items()):
        raise ValueError("pair must contain B0--B3 with matching identities")
    if len({row["workload_instret"] for row in rows.values()}) != 1:
        raise ValueError("workload_instret differs")
    if len({row["operations"] for row in rows.values()}) != 1:
        raise ValueError("operations differ")
    cycles = {name: row["workload_cycles"] for name, row in rows.items()}
    b3 = rows["B3"]
    dirty, committed, operations = (b3[field] for field in
        ("expected_d_transitions", "expected_log_entries", "operations"))
    enable, svadu = cycles["B1"] - cycles["B0"], cycles["B2"] - cycles["B0"]
    log, total = cycles["B3"] - cycles["B2"], cycles["B3"] - cycles["B0"]
    return {"workload_instret": b3["workload_instret"],
        "distinct_dirty_pages": dirty, "committed_log_entries": committed,
        **{f"{name.lower()}_workload_cycles": value for name, value in cycles.items()},
        "enable_cycles": enable, "svadu_cycles": svadu, "log_cycles": log,
        "total_cycles": total, "active_total": cycles["B3"] - cycles["B1"],
        "enable_cycles_per_operation": safe_divide(enable, operations),
        "svadu_cycles_per_distinct_dirty_page": safe_divide(svadu, dirty),
        "log_cycles_per_committed_log_entry": safe_divide(log, committed),
        "total_cycles_per_distinct_dirty_page": safe_divide(total, dirty)}


def analyze(plan, root, output):
    if output.exists():
        raise ValueError(f"refusing to overwrite {output}")
    sources = load_sources(plan["sources"], root)
    groups, pairings, seen = [], [], set()
    for spec in plan["pairs"]:
        key = spec["id"]
        if key in seen:
            raise ValueError(f"duplicate pair: {key}")
        seen.add(key)
        selected = {name: sources[source] for name, source in spec["baselines"].items()}
        rows = []
        for repetition in paired_repetitions(*selected.values()):
            samples = {name: values[repetition] for name, values in selected.items()}
            for field in spec["equal_fields"]:
                if any(row[field] != next(iter(samples.values()))[field] for row in samples.values()):
                    raise ValueError(f"pair {key}: {field} differs")
            rows.append({"pair": key, "repetition": repetition, **pair_sample(samples)})
        pairings.extend(rows)
        groups.append({"id": key, "selection": spec.get("selection", {}), "pair_count": len(rows),
            "metrics": {field: summarize([row[field] for row in rows]) for field in SUMMARY_METRICS}})
    if not pairings:
        raise ValueError("no selected pairings")
    document = {"schema": "shdlt-dirtygen-perf-selected-comparison-v2", "inputs": plan,
                "pairings": pairings, "summaries": groups}
    output.mkdir(parents=True)
    write_json(output / "comparison.json", document)
    write_csv(output / "comparison.csv", pairings)
    return document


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

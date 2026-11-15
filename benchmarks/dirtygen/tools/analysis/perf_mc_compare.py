#!/usr/bin/env python3
"""Compare selected parsed MC samples and optional, separately parsed trace results."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.shared.report_output import analyze_output
from tools.shared.input_files import read
from tools.shared.analysis_inputs import load_sources, paired_repetitions, summarize, write_json, write_csv
from tools.analysis.perf_compare import safe_divide, BASELINES, DELTA_METRICS

PHYSICAL_FIELDS = ("physical_attempts", "committed", "superseded", "append_amplification", "superseded_ratio")


def sample_metrics(row):
    cycles = row["completion_cycles"]
    return {"completion_cycles": cycles,
            "aggregate_ops_per_cycle": safe_divide(row["total_operations"], cycles),
            "dirty_page_throughput": safe_divide(row["distinct_dirty_pages"], cycles)}


def deltas(rows):
    cycles = {name: row["completion_cycles"] for name, row in rows.items()}
    return {"enable_cycles": cycles["B1"] - cycles["B0"],
            "svadu_cycles": cycles["B2"] - cycles["B0"],
            "log_cycles": cycles["B3"] - cycles["B2"],
            "total_cycles": cycles["B3"] - cycles["B0"],
            "active_total": cycles["B3"] - cycles["B1"]}


def hart_vector(row, field):
    harts = {hart["hart"]: hart[field] for hart in row["harts"]}
    if len(harts) != len(row["harts"]):
        raise ValueError("duplicate hart")
    return harts


def ordinary_sample(rows):
    if set(rows) != set(BASELINES):
        raise ValueError("ordinary pair must contain B0--B3")
    for field in ("workload_instret", "operations"):
        vectors = [hart_vector(row, field) for row in rows.values()]
        if any(vector != vectors[0] for vector in vectors):
            raise ValueError(f"per-hart {field} differs")
    return {"per_hart_instret": list(hart_vector(rows["B0"], "workload_instret").values()),
            "baselines": {name: sample_metrics(row) for name, row in rows.items()}, **deltas(rows)}


def load_trace(spec, root):
    if "trace" not in spec:
        return None
    document = json.loads((root / spec["trace"]).read_text())
    rows = document["samples"]
    result = {row["sample"]: row for row in rows}
    if len(result) != len(rows):
        raise ValueError("duplicate trace sample")
    return result


def physical_metrics(trace):
    return {name: None if trace is None else trace[name] for name in PHYSICAL_FIELDS}


def prefilled_sample(rows, traces, match_fields):
    if set(rows) != {"B2", "B3"} or any(trace is None for trace in traces.values()):
        raise ValueError("PREFILLED requires B2/B3 and parsed traces")
    matched = all(traces["B2"][field] == traces["B3"][field] for field in match_fields)
    if matched and hart_vector(rows["B2"], "workload_instret") != hart_vector(rows["B3"], "workload_instret"):
        raise ValueError("PREFILLED instret differs")
    b2, b3 = (hart_vector(rows[name], "workload_cycles") for name in ("B2", "B3"))
    if set(b2) != set(b3):
        raise ValueError("PREFILLED hart sets differ")
    return {"B2": prefilled_observation(traces["B2"]),
            "B3": prefilled_observation(traces["B3"]),
            "signature_matched": matched,
            "unpaired_reason": None if matched else "selected observation fields differ",
            "completion_cycles_B3_minus_B2": rows["B3"]["completion_cycles"] - rows["B2"]["completion_cycles"] if matched else None,
            "per_hart_cycles_B3_minus_B2": [b3[hart] - b2[hart] for hart in sorted(b2)] if matched else None}


def prefilled_observation(row):
    return {"A": row["cas_attempts"], "attempting_harts": row["attempting_harts"],
            "winner_hart": row["winner_hart"], "loser_harts": row["loser_harts"],
            "observer_harts": row["observer_harts"],
            "physical_append_attempts": row["physical_attempts"],
            "committed_appends": row["committed"],
            "superseded_appends": row["superseded"],
            "append_amplification": row["append_amplification"],
            "superseded_ratio": row["superseded_ratio"]}

def analyze(plan, root, output):
    if output.exists():
        raise ValueError(f"refusing to overwrite {output}")
    sources = load_sources(plan["sources"], root)
    traces = {spec["id"]: load_trace(spec, root) for spec in plan["sources"]}
    pairings, observations, groups, by_group = [], [], [], {}
    for spec in plan["pairs"]:
        key = spec["id"]
        if key in by_group:
            raise ValueError(f"duplicate pair: {key}")
        selected = {name: sources[source] for name, source in spec["baselines"].items()}
        rows = []
        if spec["kind"] not in ("ordinary", "prefilled"):
            raise ValueError("unknown MC comparison kind")
        for repetition in paired_repetitions(*selected.values()):
            samples = {name: values[repetition] for name, values in selected.items()}
            if any(row["baseline"] != name for name, row in samples.items()):
                raise ValueError("baseline identity differs")
            for field in spec["equal_fields"]:
                if any(row[field] != next(iter(samples.values()))[field] for row in samples.values()):
                    raise ValueError(f"pair {key}: {field} differs")
            events = {name: None if traces[source] is None else traces[source][samples[name]["sample"]]
                      for name, source in spec["baselines"].items()}
            metrics = (ordinary_sample(samples) if spec["kind"] == "ordinary" else
                       prefilled_sample(samples, events, spec["observation_match_fields"]))
            rows.append({"pair": key, "repetition": repetition, **metrics,
                         "physical_logger": {name: physical_metrics(trace) for name, trace in events.items()},
                         "trace_status": {name: "NOT_COLLECTED" if trace is None else "COLLECTED"
                                          for name, trace in events.items()}})
        by_group[key] = rows
        if spec["kind"] == "ordinary":
            pairings.extend(rows)
            metrics = {field: summarize([row[field] for row in rows]) for field in DELTA_METRICS}
        else:
            observations.extend(rows)
            metrics = {"completion_cycles_B3_minus_B2": summarize([row["completion_cycles_B3_minus_B2"] for row in rows])}
        summary = {"id": key, "kind": spec["kind"], "selection": spec.get("selection", {}),
                   "sample_count": len(rows), "metrics": metrics}
        if spec["kind"] == "ordinary":
            summary["baselines"] = {name: {
                metric: summarize([row["baselines"][name][metric] for row in rows])
                for metric in rows[0]["baselines"][name]} for name in BASELINES}
        summary["physical_logger"] = {name: {
            field: summarize([row["physical_logger"][name][field] for row in rows])
            for field in PHYSICAL_FIELDS} for name in selected}
        groups.append(summary)
    if not by_group:
        raise ValueError("no selected pairs")
    scaling = []
    seen_scaling = set()
    for spec in plan.get("scaling", []):
        key = (spec["reference"], spec["target"])
        if key in seen_scaling:
            raise ValueError("duplicate scaling comparison")
        seen_scaling.add(key)
        reference, target = ({row["repetition"]: row for row in by_group[name]} for name in key)
        for repetition in paired_repetitions(reference, target):
            ratios = {}
            for baseline in BASELINES:
                speedup = safe_divide(reference[repetition]["baselines"][baseline]["completion_cycles"],
                                      target[repetition]["baselines"][baseline]["completion_cycles"])
                ratios[baseline] = {"speedup": speedup, "efficiency": None if speedup is None else safe_divide(speedup, spec["hart_count"])}
            scaling.append({"reference": key[0], "target": key[1], "repetition": repetition, "baselines": ratios})
    document = {"schema": "shdlt-dirtygen-perf-mc-selected-comparison-v3", "inputs": plan,
                "pairings": pairings, "observations": observations, "summaries": groups, "scaling": scaling}
    output.mkdir(parents=True)
    write_json(output / "comparison.json", document)
    if pairings:
        write_csv(output / "comparison.csv", pairings)
    if observations:
        write_csv(output / "prefilled.csv", observations)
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

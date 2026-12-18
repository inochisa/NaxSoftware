#!/usr/bin/env python3
"""Compare explicitly selected parsed WP/SHDLT samples; never replay a campaign."""
from __future__ import annotations
import argparse
import sys
from pathlib import Path
from typing import Any
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.reporting import mc_access_timing as local
from tools.reporting.wp_epoch_timing import _validate_timing, ReportError
from tools.shared import mc_access
from tools.inputs import mc_random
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
        per_page = ("workload", "pause", "epoch")
        phases = per_page
        access = left.get("harvest_policy") == local.POLICY
        if access:
            per_page += ("rearm",)
            phases += ("quiesce", "discover", "normalize", "harvest", "rearm", "hfence",
                       "backend_reset", "resume")
        result = {
            "repetition": int(left["repetition"]),
            "wp_cycles": {name: int(left[f"{name}_cycles"])
                          for name in phases},
            "shdlt_cycles": {name: int(right[f"{name}_cycles"])
                             for name in phases},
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
                    for name in per_page}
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
        if access:
            result.update(rearm_mode=left["rearm_mode"], rearm_acks=left["rearm_acks"])
        if "sequence_sha256" in left:
            result.update(pause_penalty=-result["pause_gain"], epoch_speedup=result["speedup"],
                          dirty_ratio=_ratio(dirty, left["selectable_pages"]),
                          first_dirty_fraction=_ratio(dirty, left["total_operations"]),
                          wp_faults=left["wp_faults"], wp_duplicate_faults=left["duplicate_faults"],
                          shdlt_entries=right["committed_log_entries"], cas_attempts=right["pte_cas_attempts"],
                          cas_retries=right["cas_retries"])
        if len(wp_hart_instret) != len(sh_hart_instret):
            raise ComparisonError("per-hart instret vector length differs")
        results.append(result)
    return results

def _group_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    scalar = ("runtime_gain", "runtime_speedup", "pause_gain", "epoch_gain", "speedup",
              "wp_faults_per_dirty_page", "wp_duplicate_ratio")
    result = {name: summarize([row[name] for row in rows]) for name in scalar}
    for backend in ("wp-dirty", "shdlt"):
        key = "wp_cycles" if backend == "wp-dirty" else "shdlt_cycles"
        for phase in rows[0]["cycles_per_dirty_page"][backend]:
            result[f"{backend}_{phase}_cycles"] = summarize([row[key][phase] for row in rows])
            name = f"{backend}_{phase}_cycles_per_dirty_page"
            result[name] = summarize([
                row["cycles_per_dirty_page"][backend][phase] for row in rows])
    return result

def write_hart_costs(sources, output, protocol=mc_access.PREFIX):
    rows, events, summaries = [], [], []
    for name, samples in sources.items():
        first = samples[0]
        wp = first["harvest_backend"] == "WP_DIRTY"
        for h in range(first["hart_count"]):
            key = dict(source_id=name, workload=first["workload"], layout=first["layout"],
                       rearm_impl=first["rearm_impl"], rearm_mode=first["rearm_mode"],
                       local_rearm_status=first["harts"][h]["collection_status"].get("rearm_begin", "COLLECTED"),
                       stores_per_hart=first["stores_per_hart"], hart_count=first["hart_count"],
                       backend=first["harvest_backend"], mode=first["mode"], block=first["block"],
                       simulation_seed=first["simulation_seed"], hart=h)
            if protocol == mc_random.PREFIX:
                key.update({k: first[k] for k in ("pages_per_hart", "workload_seed", "sequence_sha256")})
                stream = mc_random.verify_sample(first)[h]
                key.update(visited_pages=stream["visited_pages"], actual_page_switches=stream["actual_page_switches"],
                           hart_sequence_sha256=stream["sequence_sha256"])
            measured, pooled = [], []
            for rep in sorted(samples):
                sample = samples[rep]
                hart = sample["harts"][h]
                identity = dict(key, repetition=rep, sample=sample["sample"])
                costs = hart["local_cycles"]
                data = {k: hart.get(k) for k in (
                    "workload_instret", "wp_faults", "unique_faults", "duplicate_faults", "pte_transitions",
                    "wp_fault_cycles_total", "wp_fault_fraction", "wp_fault_cycles_per_faulted_page",
                    "local_entries", "pte_cas_attempts", "cas_retries",
                    "local_rearm_pages", "local_rearm_errors")}
                data.update({k: costs.get(k) for k in (
                    "workload_cycles", "exit_cycles", "local_harvest_cycles",
                    "join_wait_cycles", "rearm_dispatch_cycles",
                    "local_rearm_cycles", "rearm_sync_wait_cycles",
                    "local_hfence_cycles", "hfence_sync_cycles", "local_reset_cycles",
                    "reset_resume_wait_cycles", "local_epoch_cycles", "guest_overlap_cycles")})
                data["canonical_dirty_pages"] = sample["canonical_dirty_pages"]
                data["rearm_acks"] = sample["rearm_acks"]
                data["rearm_cycles"] = sample["rearm_cycles"] if h == 0 else None
                data["wp_fault_mean_cycles"] = hart["wp_fault_statistics"]["ALL"]["mean"] if wp else None
                data["wp_fault_cycles_per_dirty_page"] = _ratio(
                    hart["wp_fault_cycles_total"], sample["canonical_dirty_pages"]) if wp else None
                measured.append(data)
                rows.append(dict(identity, **data))
                for event in hart["faults"]:
                    events.append({**identity, **event})
                    pooled.append(event)
            summaries.append({**key, "metrics": {k: summarize([r[k] for r in measured])
                                                for k in measured[0]},
                              "fault_statistics": local.fault_statistics(pooled) if wp else None})
    write_csv(output / "per-hart.csv", rows)
    write_csv(output / "wp-faults.csv", events)
    write_json(output / "per-hart-summary.json", {
        "protocol": protocol, "harvest_policy": local.POLICY,
        "rearm_impl": mc_access.REARM,
        "fault_timing_scope": local.FAULT_SCOPE, "instrumented": True,
        "guest_overlap_cycles": {"status": "NOT_COLLECTED", "reason": "hart-local counters"},
        "groups": summaries, "hart_sample_count": len(rows), "fault_count": len(events)})


def analyze(plan, root, output):
    if output.exists():
        raise ComparisonError(f"refusing to overwrite {output}")
    protocol = plan.get("protocol")
    random = protocol == mc_random.PREFIX
    if protocol not in (None, mc_access.PREFIX, mc_random.PREFIX):
        raise ComparisonError("unsupported comparison protocol")
    ref_specs = [s for s in plan["sources"] if random and s["expected"].get("role") == "REFERENCE_ONLY"]
    ref_ids = {s["id"] for s in ref_specs}
    sources = load_sources([s for s in plan["sources"] if s["id"] not in ref_ids], root, protocol=protocol)
    refs = load_sources(ref_specs, root, protocol=mc_random.REF_PREFIX)
    if len(sources) + len(refs) != len(plan["sources"]):
        raise ComparisonError("duplicate epoch or reference identity")
    groups, seen = [], set()
    access = protocol == mc_access.PREFIX or random
    ref_blocks = {name: set() for name in refs}
    used = set()
    for spec in plan["pairs"]:
        key = spec["id"]
        if key in seen:
            raise ComparisonError(f"duplicate pair: {key}")
        seen.add(key)
        wp, shdlt = sources[spec["wp"]], sources[spec["shdlt"]]
        if access:
            selection = spec["selection"]
            if selection.get("rearm_impl") != mc_access.REARM:
                raise ComparisonError("MC ACCESS pair rearm implementation differs")
            args = selection["workload"], selection["hart_count"], selection["value"]
            dims = (mc_random.inputs(*args, selection["workload_seed"])[1] if random
                    else mc_access.dimensions(*args))
            for name, samples in ((spec["wp"], wp), (spec["shdlt"], shdlt)):
                if name in used or set(samples) != set(range(5)):
                    raise ComparisonError("reused MC ACCESS source or missing repetition")
                used.add(name)
                expected = dict(source_id=name, mode=selection["mode"], block=selection["block"],
                                simulation_seed=selection["seed"], hart_count=selection["hart_count"],
                                rearm_impl=mc_access.REARM,
                                workload=selection["workload"].upper().replace("-", "_"), **dims)
                for row in samples.values():
                    if any(row.get(k) != v for k, v in expected.items()):
                        raise ComparisonError("MC ACCESS source differs from pair selection")
                    try:
                        _validate_timing(row, "mc", row["harts"], name)
                        if (row.get("harvest_policy"), row.get("fault_timing_scope")) != (
                                local.POLICY, local.FAULT_SCOPE):
                            raise ComparisonError("missing MC ACCESS timing identity")
                        local.validate_sample(row, verify=True)
                    except ReportError as error:
                        raise ComparisonError(str(error)) from error
            if any(selection.get(k) != v for k, v in dims.items()):
                raise ComparisonError("MC ACCESS pair dimensions differ")
        rows = compare_pair(wp, shdlt, spec["equal_fields"])
        references = []
        if random and ("reference" in spec) != (selection["block"] != "G"):
            raise ComparisonError("random reference scope differs")
        if "reference" in spec:
            reference = (refs if random else sources)[spec["reference"]]
            if random:
                blocks = ref_blocks[spec["reference"]]
                if selection["block"] in blocks:
                    raise ComparisonError("reference repeated in one block")
                blocks.add(selection["block"])
            for repetition in paired_repetitions(wp, shdlt, reference):
                baseline = reference[repetition]
                if random and (any(baseline[k] != v for k, v in dims.items()) or
                        baseline["hart_count"] != selection["hart_count"] or
                        baseline["simulation_seed"] != selection["seed"] or baseline["epoch_protocol"] or
                        baseline["timing_scope"] != "GUEST_WORKLOAD_ONLY" or baseline["block"] != "R"):
                    raise ComparisonError("incompatible MC random reference")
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
    if any(blocks != {"E0", "E1"} for blocks in ref_blocks.values()):
        raise ComparisonError("each random reference must be used once per launch order")
    if not groups:
        raise ComparisonError("no selected pairs")
    document = {"schema": COMPARISON_SCHEMA, "inputs": plan, "groups": groups,
                "formal_pair_count": sum(len(group["formal_pairings"]) for group in groups)}
    if access:
        document.update(harvest_policy=local.POLICY, fault_timing_scope=local.FAULT_SCOPE,
                        rearm_impl=mc_access.REARM, instrumented=True)
    if random:
        document.update(reference_count=len(refs), independent_reference_samples=sum(map(len, refs.values())))
    write_comparison(document, output)
    if access:
        write_hart_costs(sources, output, protocol)
    return document


def write_comparison(document, output):
    if output.exists():
        raise ComparisonError(f"refusing to overwrite {output}")
    output.mkdir(parents=True)
    write_json(output / "comparison.json", document)
    write_csv(output / "comparison.csv", [
        {"pair": group["key"], **(group["selection"] if document["inputs"].get("protocol") in
                                    (mc_access.PREFIX, mc_random.PREFIX) else {}), **row} for group in document["groups"]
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

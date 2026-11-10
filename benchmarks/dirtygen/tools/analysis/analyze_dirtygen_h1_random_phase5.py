#!/usr/bin/env python3
"""Offline paired analysis of the frozen H1 random-page Phase-4 campaign."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import csv
import json
from pathlib import Path
from typing import Any

from tools.reporting import dirtygen_h1_random_report as random_report
from tools.analysis import dirtygen_wp_epoch_compare as epoch_compare
from tools.campaigns import run_dirtygen_h1_random_phase4 as phase4


SCHEMA = "shdlt-h1-random-phase5-comparison-v1"
ROOT_RELATIVE = Path("build/wp-dirty/h1-random-burst-v1-20261010")
CORRECTED_NAME = "phase4-architecture-reference-20261010-corrected-closure-20261011"
OUTPUT_NAME = "phase5-comparison-20261011-final"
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


def validate_gate_results(result: dict[str, Any]) -> None:
    expected = {"status": "PASS", "processes": 12, "raw_samples": 72,
                "measured_samples": 60, "mode_pairs": 6, "backend_pairs": 6,
                "rvls_mismatches": 0, "attribution_errors": 0,
                "open_lifecycles": 0, "final_drain_residue": 0}
    if any(result.get(name) != value for name, value in expected.items()):
        raise Phase5Error("Phase-3 architecture/RVLS gate is not a closed PASS")


def _read(path: Path) -> Any:
    if not path.is_file():
        raise Phase5Error(f"missing evidence: {path}")
    return json.loads(path.read_text())


def _check_hash(path: Path, expected: str, label: str) -> None:
    if not isinstance(expected, str) or not path.is_file() or phase4.sha256(path) != expected:
        raise Phase5Error(f"{label} SHA-256 differs: {path}")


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


def _samples(document: dict[str, Any]) -> list[dict[str, Any]]:
    rows = document.get("samples")
    if isinstance(rows, dict):
        rows = rows.get("samples")
    if not isinstance(rows, list) or len(rows) != 6:
        raise Phase5Error("source must contain six normalized samples")
    for ordinal, row in enumerate(rows):
        if (row.get("sample"), row.get("warmup"), row.get("repetition")) != (
                ordinal, int(ordinal == 0), max(0, ordinal - 1)):
            raise Phase5Error("sample order, warmup or repetition differs")
    return rows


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


def _input_matrix(bench: Path) -> tuple[dict[tuple[str, int], dict], list[dict]]:
    root = bench / ROOT_RELATIVE / "phase1-sequences"
    matrix: dict[tuple[str, int], dict] = {}
    rows = []
    for pattern in phase4.PATTERNS:
        for seed in phase4.SEEDS:
            folder = root / f"{pattern}-ws{seed}"
            frozen = random_report.load_input(folder)
            burst = _read(folder / "burst.json")
            oracle = frozen["oracle"]
            meta = frozen["meta"]
            if (meta.get("pattern") != pattern.upper() or
                    meta.get("workload_seed") != seed or
                    meta.get("tracked_pages") != 128 or
                    meta.get("operations") != 512 or
                    oracle.get("sequence_sha256") != frozen["sequence_sha256"] or
                    burst.get("actual_page_switches") != oracle.get("actual_page_switches")):
                raise Phase5Error(f"frozen input identity differs: {pattern} ws{seed}")
            matrix[(pattern, seed)] = frozen
            rows.append({
                "pattern": pattern, "workload_seed": seed,
                "simulation_seed": meta["simulation_seed"],
                "generator_version": meta["generator_version"],
                "tracked_pages": meta["tracked_pages"],
                "operations": meta["operations"],
                "page_size_bytes": meta["page_size_bytes"],
                "fixed_offset_bytes": meta["fixed_offset_bytes"],
                "sequence_sha256": frozen["sequence_sha256"],
                "distinct_dirty_pages": oracle["distinct_dirty_pages"],
                "dirty_ratio": oracle["distinct_dirty_pages"] / 128,
                "first_dirty_fraction": oracle["distinct_dirty_pages"] / 512,
                "actual_page_switches": oracle["actual_page_switches"],
                "burst_x_min": meta["burst_x_uniform_integer"][0],
                "burst_x_max": meta["burst_x_uniform_integer"][1],
                "burst_x_actual_mean": oracle["burst_x_actual_mean"],
                "actual_same_page_run_mean": sum(oracle["actual_run_lengths"]) /
                                             len(oracle["actual_run_lengths"]),
                "actual_same_page_run_count": len(oracle["actual_run_lengths"]),
                "requested_burst_mean": burst["requested_burst_mean"],
                "executed_burst_mean": burst["executed_burst_mean"],
                **_burst_counts(pattern, burst),
                "last_segment_truncated": burst["last_segment_truncated"],
                "input_sha256": phase4.sha256(folder / "input.json"),
                "oracle_sha256": phase4.sha256(folder / "oracle.json"),
                "burst_sha256": phase4.sha256(folder / "burst.json"),
                "sequence_file_sha256": phase4.sha256(folder / "page_ids.bin"),
            })
    return matrix, rows


def _load_evidence(bench: Path, corrected: Path, frozen: dict) -> tuple[dict, dict, dict, dict]:
    closure = _read(corrected / "results.json")
    expected_counts = (36, 216, 180, 18, 90, 9, 54, 45)
    count_fields = ("architecture_sources", "architecture_raw_samples",
                    "architecture_measured_samples", "backend_groups",
                    "measured_backend_pairs", "reference_sources",
                    "reference_raw_samples", "reference_measured_samples")
    if closure.get("status") != "PASS" or tuple(closure.get(name) for name in count_fields) != expected_counts:
        raise Phase5Error("Phase-4 corrected closure is not a complete PASS")
    for name, digest in closure.get("output_sha256", {}).items():
        _check_hash(corrected / name, digest, f"corrected {name}")
    closure_inputs = _read(corrected / "inputs.json")
    original = Path(closure_inputs["original_campaign"])
    for name, key in (("inputs.json", "original_inputs_sha256"),
                      ("campaign/manifest.json", "original_manifest_sha256"),
                      ("results.json", "original_results_sha256")):
        _check_hash(original / name, closure_inputs[key], f"original {name}")
    original_results = _read(original / "results.json")
    if (original_results.get("status") != "FAIL" or
            closure_inputs.get("original_campaign_status") != "FAIL_PRESERVED"):
        raise Phase5Error("original historical FAIL status was rewritten")
    inputs = _read(original / "inputs.json")
    manifest = _read(original / "campaign/manifest.json")
    phase2 = bench / ROOT_RELATIVE / "phase2-final-v10"
    for name, expected in inputs["phase2"]["files"].items():
        _check_hash(phase2 / name, expected, f"Phase-2 {name}")
    artifacts = _read(phase2 / "phase2-artifacts.json")
    artifact_map = phase4._artifact_index(artifacts)
    if len(artifact_map) != 27:
        raise Phase5Error("Phase-2 artifact matrix is incomplete")
    if len(manifest.get("executed_sources", [])) != 39:
        raise Phase5Error("original executed source ledger is incomplete")
    repo = bench.parents[3]
    epoch: dict[tuple[str, str, int, str], dict] = {}
    reference: dict[tuple[str, int], dict] = {}
    for execution in manifest["executed_sources"]:
        value = phase4._verify_existing_source(repo, original, execution, inputs,
                                                artifact_map, frozen,
                                                manifest["host_timeout_seconds"])
        meta = value["metadata"]
        _check_hash(Path(meta["elf"]), meta["elf_sha256"], "executed ELF")
        if meta["backend"] == "no-tracking":
            key = (meta["pattern"], meta["workload_seed"])
            if key in reference:
                raise Phase5Error(f"duplicate reference {key}")
            reference[key] = value
        else:
            key = (meta["block"], meta["pattern"], meta["workload_seed"], meta["backend"])
            if key in epoch:
                raise Phase5Error(f"duplicate architecture source {key}")
            epoch[key] = value
    gate_dir = bench / ROOT_RELATIVE / "phase3-functional-gate-rerun1"
    for name, field in (("inputs.json", "inputs_sha256"),
                        ("manifest.json", "manifest_sha256"),
                        ("gate-results.json", "gate_results_sha256")):
        _check_hash(gate_dir / name, closure_inputs["phase3_gate"][field],
                    f"Phase-3 {name}")
    gate_manifest = _read(gate_dir / "manifest.json")
    gate_results = _read(gate_dir / "gate-results.json")
    validate_gate_results(gate_results)
    gate_hashes = {row["source_id"]: row for row in closure_inputs["phase3_gate"]["reused_sources"]}
    reused = 0
    for meta in gate_manifest["sources"]:
        if not (meta.get("mode") == "architecture" and meta.get("block") == "E0" and
                meta.get("workload_seed") == 2):
            continue
        key = ("E0", meta["pattern"], 2, meta["backend"])
        if key in epoch:
            raise Phase5Error(f"duplicate Phase-3 reused source {key}")
        source_id = f"E0:{meta['pattern']}:ws2:{meta['backend']}"
        frozen_hashes = gate_hashes.get(source_id)
        if frozen_hashes is None:
            raise Phase5Error(f"reused source absent from corrected closure: {source_id}")
        folder = gate_dir / "runs" / f"{meta['ordinal']:02d}-{meta['pattern']}-architecture-{meta['backend']}"
        metadata_path = folder / "metadata.json"
        report_path = Path(meta["report"])
        _check_hash(metadata_path, frozen_hashes["metadata_sha256"], "reused metadata")
        _check_hash(report_path, frozen_hashes["report_sha256"], "reused report")
        _check_hash(folder / "console.log", frozen_hashes["console_sha256"], "reused console")
        if _read(metadata_path) != meta:
            raise Phase5Error("reused metadata differs from Phase-3 manifest")
        if (meta.get("status") != "passed" or meta.get("exit_code") != 0 or
                meta.get("timed_out") is not False or
                meta.get("source_sha256") != closure_inputs["phase3_gate"]["source_sha256"] or
                meta.get("gitlinks") != inputs["gitlinks"] or
                any(meta.get("heads", {}).get(name) != inputs["heads"].get(name)
                    for name in ("vexiiriscv", "spike", "rvls"))):
            raise Phase5Error("reused source execution/provenance differs")
        artifact = artifact_map[(meta["pattern"], 2, meta["backend"])]
        _check_hash(Path(meta["elf"]), artifact["elf_sha256"], "reused ELF")
        if any(meta.get(field) != artifact[field] for field in (
                "guest_sha256", "timed_window_sha256", "sequence_sha256")):
            raise Phase5Error("reused source artifact fingerprint differs")
        document = _read(report_path)
        phase4._validate_stored_epoch_report(document, frozen[(meta["pattern"], 2)],
                                              meta["backend"].upper().replace("-", "_"))
        epoch[key] = {"metadata": {**meta, "reused": True,
                       "layout_sha256": phase4.digest(artifact["addresses"]),
                       "execution_layout_sha256": phase4.execution_layout_sha256(artifact["addresses"]),
                       "simulation_seed": 2, "trace_status": "NOT_COLLECTED"},
                      "report": document, "report_sha256": meta["report_sha256"]}
        reused += 1
    expected_epoch = {(block, pattern, seed, backend) for block in ("E0", "E1")
                      for pattern in phase4.PATTERNS for seed in phase4.SEEDS
                      for backend in phase4.BACKENDS}
    expected_ref = {(pattern, seed) for pattern in phase4.PATTERNS for seed in phase4.SEEDS}
    if set(epoch) != expected_epoch or set(reference) != expected_ref or reused != 6:
        raise Phase5Error("architecture/reference source set is incomplete")
    for key, ref in reference.items():
        matched = [epoch[(block, *key, backend)] for block in ("E0", "E1")
                   for backend in phase4.BACKENDS]
        phase4._validate_reference(ref, matched)
    return epoch, reference, closure_inputs, {
        "corrected_results_sha256": phase4.sha256(corrected / "results.json"),
        "original_inputs_sha256": closure_inputs["original_inputs_sha256"],
        "original_manifest_sha256": closure_inputs["original_manifest_sha256"],
        "original_results_sha256": closure_inputs["original_results_sha256"],
        "phase3_gate_results_sha256": closure_inputs["phase3_gate"]["gate_results_sha256"],
        "phase3_gate": {name: gate_results[name] for name in (
            "status", "processes", "raw_samples", "measured_samples",
            "mode_pairs", "backend_pairs", "rvls_mismatches",
            "attribution_errors", "open_lifecycles", "final_drain_residue")},
    }


def _numeric(row: dict[str, Any], field: str) -> int:
    value = row.get(field)
    if type(value) is not int or value < 0:
        raise Phase5Error(f"{field} is missing or invalid")
    return value


def pair_sample(block: str, pattern: str, seed: int, repetition: int,
                wp: dict[str, Any], shdlt: dict[str, Any], reference: dict[str, Any],
                input_row: dict[str, Any]) -> dict[str, Any]:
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
            reference["workload_cycles"] <= 0 or reference.get("epoch_cycles") is not None):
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
        "dirty_ratio": d / input_row["tracked_pages"],
        "first_dirty_fraction": d / input_row["operations"],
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


def _pair_rows(epoch: dict, reference: dict, matrix_rows: list[dict]) -> list[dict]:
    expected_epoch = {(block, pattern, seed, backend)
                      for block in ("E0", "E1") for pattern in phase4.PATTERNS
                      for seed in phase4.SEEDS for backend in phase4.BACKENDS}
    expected_reference = {(pattern, seed) for pattern in phase4.PATTERNS
                          for seed in phase4.SEEDS}
    if set(epoch) != expected_epoch or set(reference) != expected_reference:
        raise Phase5Error("source matrix has missing/duplicate or unexpected identities")
    by_input = {(row["pattern"], row["workload_seed"]): row for row in matrix_rows}
    if set(by_input) != expected_reference or len(matrix_rows) != 9:
        raise Phase5Error("input matrix has missing/duplicate identities")
    rows = []
    for block in ("E0", "E1"):
        for pattern in phase4.PATTERNS:
            for seed in phase4.SEEDS:
                group = next(item for item in phase4.phase4_groups(block)
                             if item["pattern"] == pattern and item["workload_seed"] == seed)
                first = epoch[(block, pattern, seed, group["backend_order"][0])]
                second = epoch[(block, pattern, seed, group["backend_order"][1])]
                verified_pair = phase4.verify_backend_pair(group, first, second)
                wp = epoch[(block, pattern, seed, "wp-dirty")]
                shdlt = epoch[(block, pattern, seed, "shdlt")]
                ref = reference[(pattern, seed)]
                wp_rows, shdlt_rows, ref_rows = (_samples(item["report"]) for item in (wp, shdlt, ref))
                for repetition in range(5):
                    row = pair_sample(block, pattern, seed, repetition,
                        wp_rows[repetition + 1], shdlt_rows[repetition + 1],
                        ref_rows[repetition + 1], by_input[(pattern, seed)])
                    row.update({"wp_report_sha256": wp["report_sha256"],
                                "shdlt_report_sha256": shdlt["report_sha256"],
                                "reference_report_sha256": ref["report_sha256"],
                                "wp_elf_sha256": wp["metadata"]["elf_sha256"],
                                "shdlt_elf_sha256": shdlt["metadata"]["elf_sha256"],
                                "guest_sha256": wp["metadata"]["guest_sha256"],
                                "timed_window_sha256": wp["metadata"]["timed_window_sha256"],
                                "cpu_config_sha256": wp["metadata"]["cpu_config_sha256"],
                                "functional_signature_sha256": verified_pair["pairs"][repetition]["functional_signature_sha256"]})
                    rows.append(row)
    keys = {(row["block"], row["pattern"], row["workload_seed"], row["repetition"])
            for row in rows}
    if len(rows) != 90 or len(keys) != 90:
        raise Phase5Error("measured pairing is incomplete or duplicated")
    return rows


def _verify_corrected_pairs(corrected: Path, rows: list[dict]) -> None:
    closure = _read(corrected / "campaign/pair-closure.json")
    if (closure.get("status") != "PASS" or closure.get("group_count") != 18 or
            closure.get("measured_pair_count") != 90):
        raise Phase5Error("corrected paired evidence is not complete")
    recorded = {}
    for group in closure.get("groups", []):
        for pair in group.get("pairs", []):
            key = (pair.get("block"), pair.get("pattern"),
                   pair.get("workload_seed"), pair.get("repetition"))
            if key in recorded:
                raise Phase5Error("duplicate corrected paired evidence")
            recorded[key] = pair
    if len(recorded) != 90:
        raise Phase5Error("corrected paired evidence lacks repetitions")
    for row in rows:
        key = (row["block"], row["pattern"], row["workload_seed"], row["repetition"])
        frozen = recorded.get(key)
        if frozen is None or any(frozen.get(name) != row[name] for name in (
                "wp_report_sha256", "shdlt_report_sha256",
                "functional_signature_sha256")):
            raise Phase5Error(f"Phase-5 pairing differs from corrected Phase-4 closure: {key}")


def _stats(rows: list[dict]) -> dict[str, Any]:
    names = [f"{backend}_{metric}" for backend in ("wp", "shdlt") for metric in METRICS]
    names += list(DERIVED) + ["actual_page_switches", "distinct_dirty_pages",
                               "reference_workload_cycles"]
    return {name: epoch_compare.summarize([row[name] for row in rows]) for name in names}


def summarize_rows(rows: list[dict]) -> dict[str, Any]:
    expected = {(block, pattern, seed, repetition) for block in ("E0", "E1")
                for pattern in phase4.PATTERNS for seed in phase4.SEEDS
                for repetition in range(5)}
    actual = {(row.get("block"), row.get("pattern"), row.get("workload_seed"),
               row.get("repetition")) for row in rows}
    if len(rows) != 90 or actual != expected:
        raise Phase5Error("summary requires 90 unique paired repetitions")
    by_input = {}
    for pattern in phase4.PATTERNS:
        for seed in phase4.SEEDS:
            selected = [row for row in rows if row["pattern"] == pattern and
                        row["workload_seed"] == seed]
            if len(selected) != 10:
                raise Phase5Error("seed-level paired repetition count differs")
            blocks = {}
            for block in ("E0", "E1"):
                block_rows = [row for row in selected if row["block"] == block]
                if len(block_rows) != 5:
                    raise Phase5Error("block-level paired repetition count differs")
                blocks[block] = {"pair_count": 5, "metrics": _stats(block_rows)}
            by_input[f"{pattern}:ws{seed}"] = {
                "pattern": pattern, "workload_seed": seed,
                "E0": blocks["E0"], "E1": blocks["E1"],
                "combined": {"pair_count": 10, "metrics": _stats(selected)}}
    cross_seed = {}
    for pattern in phase4.PATTERNS:
        names = by_input[f"{pattern}:ws{phase4.SEEDS[0]}"]["combined"]["metrics"]
        cross_seed[pattern] = {name: epoch_compare.summarize([
            by_input[f"{pattern}:ws{seed}"]["combined"]["metrics"][name]["median"]
            for seed in phase4.SEEDS]) for name in names}
    return {"schema": "shdlt-h1-random-phase5-summary-v1",
            "seed_level": by_input, "cross_seed_descriptive": cross_seed,
            "cross_seed_independent_inputs_per_pattern": 3,
            "cross_seed_unit": "median of 10 paired repetitions per workload seed",
            "reference_independent_measured_samples": 45}


def _report(matrix: list[dict], summary: dict, provenance: dict) -> str:
    lines = ["# H1 Random Page/Burst: Phase 5 paired comparison", "",
             "Phase 4 corrected offline closure is PASS; its original campaign FAIL is preserved. "
             "This report uses stored, hash-checked normalized reports and does not rerun simulation.", "",
             "## Input and measured results", "",
             "Each line uses 10 paired measured repetitions (E0+E1). Cycles and ratios below "
             "are medians of paired observations, not ratios of independent medians.", "",
             "| Pattern | Seed | D/128 | D/512 | Switches | WP workload | SHDLT workload | Runtime × | WP pause | SHDLT pause | WP epoch | SHDLT epoch | Epoch × |",
             "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for input_row in matrix:
        key = f"{input_row['pattern']}:ws{input_row['workload_seed']}"
        metrics = summary["seed_level"][key]["combined"]["metrics"]
        med = lambda name: metrics[name]["median"]
        lines.append("| {pattern} | {seed} | {d}/{m} | {d}/{n} | {switches} | {wpw:,.0f} | {sw:,.0f} | {rs:.2f} | {wpp:,.0f} | {sp:,.0f} | {wpe:,.0f} | {se:,.0f} | {es:.2f} |".format(
            pattern=input_row["pattern"], seed=input_row["workload_seed"],
            d=input_row["distinct_dirty_pages"], m=input_row["tracked_pages"],
            n=input_row["operations"], switches=input_row["actual_page_switches"],
            wpw=med("wp_workload_cycles"), sw=med("shdlt_workload_cycles"),
            rs=med("runtime_speedup"), wpp=med("wp_pause_cycles"),
            sp=med("shdlt_pause_cycles"), wpe=med("wp_epoch_cycles"),
            se=med("shdlt_epoch_cycles"), es=med("epoch_speedup")))
    lines += ["", "## Input and phase detail", "",
              "Requested burst X is uniform on [1,8] for the two burst patterns. "
              "The actual same-page run mean is computed from the expanded array. "
              "Requested bursts are NOT_APPLICABLE for UNIFORM_RANDOM, which can form an "
              "accidental run longer than one access.", "",
              "| Pattern | Seed | Sequence SHA-256 | Requested X mean | Same-page run mean | WP faults | SHDLT valid logs | WP harvest | SHDLT harvest | WP rearm | SHDLT rearm | WP HFENCE | SHDLT HFENCE |",
              "|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for input_row in matrix:
        metrics = summary["seed_level"][f"{input_row['pattern']}:ws{input_row['workload_seed']}"]["combined"]["metrics"]
        med = lambda name: metrics[name]["median"]
        requested_mean = input_row["requested_burst_mean"]
        lines.append("| {pattern} | {seed} | `{sha}` | {burst} | {run:.2f} | {fault:.0f} | {log:.0f} | {wph:,.0f} | {sh:,.0f} | {wpr:,.0f} | {sr:,.0f} | {wpf:,.0f} | {sf:,.0f} |".format(
            pattern=input_row["pattern"], seed=input_row["workload_seed"],
            sha=input_row["sequence_sha256"],
            burst="NOT_APPLICABLE" if requested_mean is None else f"{requested_mean:.2f}",
            run=input_row["actual_same_page_run_mean"],
            fault=med("wp_wp_faults"), log=med("shdlt_committed_log_entries"),
            wph=med("wp_harvest_cycles"), sh=med("shdlt_harvest_cycles"),
            wpr=med("wp_rearm_cycles"), sr=med("shdlt_rearm_cycles"),
            wpf=med("wp_hfence_cycles"), sf=med("shdlt_hfence_cycles")))
    lines += ["", "## Paired gains and NO_TRACKING workload reference", "",
              "Reference deltas compare the same repetition to the one frozen NO_TRACKING "
              "source for that pattern and seed. They do not participate in formal backend PASS.", "",
              "| Pattern | Seed | Runtime gain | Pause penalty | Epoch gain | WP instret | SHDLT instret | NO_TRACKING workload | WP−ref | SHDLT−ref |",
              "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for input_row in matrix:
        metrics = summary["seed_level"][f"{input_row['pattern']}:ws{input_row['workload_seed']}"]["combined"]["metrics"]
        med = lambda name: metrics[name]["median"]
        lines.append("| {pattern} | {seed} | {rg:,.0f} | {pp:,.0f} | {eg:,.0f} | {wi:,.0f} | {si:,.0f} | {ref:,.0f} | {wd:,.0f} | {sd:,.0f} |".format(
            pattern=input_row["pattern"], seed=input_row["workload_seed"],
            rg=med("runtime_gain"), pp=med("pause_penalty"),
            eg=med("epoch_gain"), wi=med("wp_workload_instret"),
            si=med("shdlt_workload_instret"),
            ref=med("reference_workload_cycles"),
            wd=med("wp_reference_workload_delta"),
            sd=med("shdlt_reference_workload_delta")))
    lines += ["", "## Across-seed descriptive view", "",
              "The unit here is each seed's median of ten paired repetitions; "
              "the three seeds are not expanded into 30 independent random inputs.", "",
              "| Pattern | D range | Runtime speedup seed-median range | Epoch speedup seed-median range |",
              "|---|---:|---:|---:|"]
    for pattern in phase4.PATTERNS:
        dirty = [row["distinct_dirty_pages"] for row in matrix if row["pattern"] == pattern]
        cross = summary["cross_seed_descriptive"][pattern]
        lines.append("| {pattern} | {lo}–{hi} | {rlo:.2f}–{rhi:.2f} | {elo:.2f}–{ehi:.2f} |".format(
            pattern=pattern, lo=min(dirty), hi=max(dirty),
            rlo=cross["runtime_speedup"]["min"],
            rhi=cross["runtime_speedup"]["max"],
            elo=cross["epoch_speedup"]["min"],
            ehi=cross["epoch_speedup"]["max"]))
    lines += ["", "## Interpretation boundaries", "",
              "The preceding functional gate closed 12 architecture/RVLS processes, "
              "72 raw samples and six same-backend mode pairs; recorded RVLS mismatch, "
              "attribution, open-lifecycle and final-drain counts are all zero. The six "
              "compatible architecture sources are reused in E0/seed 2; RVLS cycles "
              "are excluded from this performance comparison.", "",
              "WP fault/unique counts and SHDLT committed valid-log counts equal the actual "
              "distinct dirty-page count for every measured sample. The report preserves "
              "the complete per-pair phases, gains and reference deltas in the JSON/CSV.", "",
              "Different patterns need not have equal dirty sets. D/M and D/N distinguish "
              "coverage and first-dirty density; page-switch counts describe the generated "
              "sequence. These three seeds are descriptive inputs, not comprehensive random "
              "coverage. Without cache/TLB diagnostics, differences between patterns cannot "
              "be assigned causally to locality.", "",
              "NO_TRACKING is GUEST_WORKLOAD_ONLY / REFERENCE_ONLY: nine sources and 45 "
              "independent measured samples. Reuse across E0/E1 does not increase that count; "
              "NO_TRACKING has no pause or epoch value and is not a third formal backend.", "",
              "The main architecture campaign did not collect physical attempts or CAS stalls. "
              "Those fields remain null/NOT_COLLECTED, not zero.", "",
              "## Provenance", "",
              f"- Corrected Phase 4 results SHA-256: `{provenance['corrected_results_sha256']}`",
              f"- Original historical FAIL results SHA-256: `{provenance['original_results_sha256']}`",
              "- Full per-input E0/E1 and seed-level statistics: `comparison/summary.json`.", ""]
    return "\n".join(lines)


def analyze(bench: Path, corrected: Path, output: Path) -> dict:
    if output.exists():
        raise Phase5Error(f"output already exists: {output}")
    frozen, matrix = _input_matrix(bench)
    epoch, reference, closure_inputs, provenance = _load_evidence(bench, corrected, frozen)
    rows = _pair_rows(epoch, reference, matrix)
    _verify_corrected_pairs(corrected, rows)
    summary = summarize_rows(rows)
    inputs = {"schema": "shdlt-h1-random-phase5-inputs-v1",
              "corrected_closure": str(corrected), "original_campaign": closure_inputs["original_campaign"],
              "tested_heads": closure_inputs["heads"], "gitlinks": closure_inputs["gitlinks"],
              "tested_source_fingerprint": closure_inputs["committed_source_fingerprint"],
              "analysis_head": phase4.git(bench.parents[1], "rev-parse", "HEAD"),
              "analysis_tool_sha256": phase4.sha256(Path(__file__)),
              "phase4_validator_sha256": phase4.sha256(Path(phase4.__file__)),
              "report_parser_sha256": phase4.sha256(Path(random_report.__file__)),
              "statistics_tool_sha256": phase4.sha256(Path(epoch_compare.__file__)),
              "source_report_hashes": {": ".join(map(str, key)): value["report_sha256"]
                                       for key, value in epoch.items()},
              "reference_report_hashes": {": ".join(map(str, key)): value["report_sha256"]
                                          for key, value in reference.items()},
              "provenance": provenance}
    output.mkdir(parents=True)
    (output / "comparison").mkdir()
    phase4.atomic_json(output / "input-matrix.json", matrix)
    phase4.atomic_json(output / "inputs.json", inputs)
    phase4.atomic_json(output / "comparison/paired-samples.json", rows)
    csv_rows = []
    for row in rows:
        flat = {key: value for key, value in row.items() if key != "collection_status"}
        for key in row["collection_status"]:
            flat[key] = row["collection_status"][key]
        csv_rows.append(flat)
    with (output / "comparison/paired-samples.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(csv_rows[0]))
        writer.writeheader()
        writer.writerows(csv_rows)
    phase4.atomic_json(output / "comparison/summary.json", summary)
    (output / "H1_RANDOM_BURST_BASELINE_REPORT.md").write_text(
        _report(matrix, summary, provenance))
    outputs = ("input-matrix.json", "inputs.json", "comparison/paired-samples.json",
               "comparison/paired-samples.csv", "comparison/summary.json",
               "H1_RANDOM_BURST_BASELINE_REPORT.md")
    result = {"schema": SCHEMA, "status": "PASS", "next_stop": "H1_RANDOM_FINAL_AUDIT_READY",
              "architecture_sources": 36, "architecture_raw_samples": 216,
              "architecture_measured_samples": 180, "backend_groups": 18,
              "formal_pairings": len(rows), "reference_sources": 9,
              "reference_raw_samples": 54, "reference_independent_measured_samples": 45,
              "phase3_mode_pairs": 6,
              "simulation_executed": False, "console_reparsed": False,
              "physical_diagnostics": "NOT_COLLECTED",
              "output_sha256": {name: phase4.sha256(output / name) for name in outputs}}
    phase4.atomic_json(output / "results.json", result)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bench", type=Path,
                        default=Path(__file__).resolve().parents[2])
    parser.add_argument("--corrected", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    corrected = args.corrected or args.bench / ROOT_RELATIVE / CORRECTED_NAME
    output = args.output or args.bench / ROOT_RELATIVE / OUTPUT_NAME
    try:
        result = analyze(args.bench, corrected, output)
    except (Phase5Error, phase4.Phase4Error, random_report.RandomReportError,
            OSError, ValueError, KeyError) as error:
        parser.exit(1, f"Phase 5 failed: {error}\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

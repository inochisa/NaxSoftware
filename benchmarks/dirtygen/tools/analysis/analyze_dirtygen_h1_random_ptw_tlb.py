#!/usr/bin/env python3
"""Offline paired comparison of H1 random workloads with the shadow PTW TLB."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import csv
import json
import math
import statistics
import sys
from pathlib import Path
from typing import Any

from tools.analysis import analyze_dirtygen_h1_random_phase5 as phase5
from tools.reporting import dirtygen_h1_random_report as random_report
from tools.campaigns import run_dirtygen_h1_random_phase4 as phase4


SCHEMA = "shdlt-h1-random-implicit-ptw-tlb-comparison-v1"
TLB_ROOT = Path("build/wp-dirty/h1-random-burst-implicit-ptw-tlb-v1-20261018")
DEFAULT_TLB_CAMPAIGN = Path("phase4-architecture-reference")
DEFAULT_TLB_GATE = Path("phase3-functional-gate")
OLD_ROOT = Path("build/wp-dirty/h1-random-burst-v1-20261010/phase6-final-audit-20261011")
OLD_PAIRED = Path("comparison/comparison/paired-samples.json")
OLD_RESULTS = Path("final-results.json")
TLB_FLAG = "--with-implicit-ptw-tlb"
KNOWN_REUSED_REFERENCE_FAILURE = (
    "NO_TRACKING reference matched sources [('E1', 'shdlt'), ('E1', 'wp-dirty')], "
    "expected E0/E1 x WP_DIRTY/SHDLT")
EXPECTED_REUSED_GATE_SOURCE_IDS = {
    f"E0:{pattern}:ws2:{backend}"
    for pattern in ("uniform_random", "round_robin_burst", "random_burst")
    for backend in ("wp-dirty", "shdlt")
}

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


def sha256(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path: Path) -> Any:
    if not path.is_file():
        raise TlbAnalysisError(f"missing input: {path}")
    try:
        return json.loads(path.read_text())
    except json.JSONDecodeError as error:
        raise TlbAnalysisError(f"invalid JSON: {path}: {error}") from error


def check_hash(path: Path, expected: str, label: str) -> None:
    if not isinstance(expected, str) or not path.is_file() or sha256(path) != expected:
        raise TlbAnalysisError(f"{label} SHA-256 mismatch: {path}")


def ratio(numerator: int | float | None,
          denominator: int | float | None) -> float | None:
    if numerator is None or denominator in (None, 0):
        return None
    return numerator / denominator


def _normalize_profile_command(command: list[str], expect_tlb: bool,
                               label: str) -> tuple[list[str], int]:
    """Remove only the TLB switch and fail-after safety limit for profile comparison."""
    if command.count(TLB_FLAG) != (1 if expect_tlb else 0):
        raise TlbAnalysisError(f"{label} has an unexpected implicit-PTW-TLB switch")
    normalized: list[str] = []
    fail_after: int | None = None
    index = 0
    while index < len(command):
        value = command[index]
        if value == TLB_FLAG:
            index += 1
            continue
        if value == "--fail-after":
            if fail_after is not None or index + 1 >= len(command):
                raise TlbAnalysisError(f"{label} has malformed --fail-after")
            try:
                fail_after = int(command[index + 1])
            except ValueError as error:
                raise TlbAnalysisError(f"{label} has nonnumeric --fail-after") from error
            if fail_after <= 0:
                raise TlbAnalysisError(f"{label} has invalid --fail-after")
            index += 2
            continue
        if value in ("--load-elf", "--name"):
            if index + 1 >= len(command):
                raise TlbAnalysisError(f"{label} has incomplete {value}")
            normalized.extend((value, "<artifact>" if value == "--load-elf"
                               else "<run-name>"))
            index += 2
            continue
        normalized.append(value)
        index += 1
    if fail_after is None:
        raise TlbAnalysisError(f"{label} lacks --fail-after")
    return normalized, fail_after


def validate_profile_command_pair(tlb_command: list[str],
                                  baseline_command: list[str],
                                  label: str) -> tuple[int, int]:
    tlb_normalized, tlb_limit = _normalize_profile_command(
        tlb_command, True, f"TLB {label}")
    baseline_normalized, baseline_limit = _normalize_profile_command(
        baseline_command, False, f"baseline {label}")
    if tlb_normalized != baseline_normalized:
        raise TlbAnalysisError(f"CPU/execution command differs beyond TLB switch and timeout: {label}")
    if tlb_limit < baseline_limit:
        raise TlbAnalysisError(f"TLB --fail-after is shorter than baseline: {label}")
    return baseline_limit, tlb_limit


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


def _ordered_sample_rows(document: dict[str, Any] | list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = document if isinstance(document, list) else document.get("samples")
    if isinstance(rows, dict):
        rows = rows.get("samples")
    if not isinstance(rows, list) or len(rows) != 6:
        raise TlbAnalysisError("source must have six ordered samples")
    for index, row in enumerate(rows):
        if (row.get("sample"), row.get("warmup"), row.get("repetition")) != (
                index, int(index == 0), max(0, index - 1)):
            raise TlbAnalysisError("sample/warmup/repetition order differs")
    return rows


def samples_from(document: dict[str, Any] | list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = _ordered_sample_rows(document)
    for row in rows:
        validate_timing(row)
    return rows


def reference_samples_from(document: dict[str, Any] | list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Validate NO_TRACKING workload-only rows without inventing epoch timing."""
    rows = _ordered_sample_rows(document)
    for row in rows:
        for field in ("workload_cycles", "workload_instret"):
            if type(row.get(field)) is not int or row[field] < 0:
                raise TlbAnalysisError(f"invalid reference timing field {field}")
        if row.get("pause_cycles") is not None or row.get("epoch_cycles") is not None:
            raise TlbAnalysisError("NO_TRACKING reference must not contain pause/epoch timing")
        status = row.get("collection_status", {})
        for field in ("pause_cycles", "epoch_cycles"):
            if status and status.get(field) != "NOT_APPLICABLE":
                raise TlbAnalysisError("NO_TRACKING pause/epoch status is not NOT_APPLICABLE")
    return rows


def functional_signature(row: dict[str, Any]) -> dict[str, Any]:
    return {field: row.get(field) for field in FUNCTION_FIELDS}


def validate_source_rows(rows: dict[tuple[str, int, str], dict[str, Any]],
                         expected: set[tuple[str, int, str]]) -> None:
    if set(rows) != expected:
        raise TlbAnalysisError(
            f"source matrix differs: missing={expected - set(rows)}, "
            f"extra={set(rows) - expected}")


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
            "dirty_ratio": input_row["distinct_dirty_pages"] /
                           input_row["tracked_pages"],
            "first_dirty_fraction": input_row["distinct_dirty_pages"] /
                                    input_row["operations"],
            "metrics": metric_deltas(with_tlb, without_tlb),
            "ptw_tlb_cycles": None,
            "collection_status": {"ptw_tlb_cycles": "NOT_COLLECTED"}}


def compare_wp_shdlt(block: str, pattern: str, seed: int, repetition: int,
                     wp: dict[str, Any], shdlt: dict[str, Any],
                     input_row: dict[str, Any]) -> dict[str, Any]:
    if functional_signature(wp) != functional_signature(shdlt):
        # Backend-specific architectural activity differs legitimately.  The
        # shared dirty set, data/PTE oracle and epoch synchronization do not.
        shared = ("sample", "warmup", "repetition", "pattern", "operations",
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
            "dirty_ratio": input_row["distinct_dirty_pages"] /
                           input_row["tracked_pages"],
            "first_dirty_fraction": input_row["distinct_dirty_pages"] /
                                    input_row["operations"],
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


def _read_baseline(bench: Path) -> tuple[dict, dict, dict, dict, dict]:
    root = bench / OLD_ROOT
    final_path = root / OLD_RESULTS
    final = read_json(final_path)
    if (final.get("status") != "PASS" or final.get("architecture_sources") != 36 or
            final.get("architecture_raw") != 216 or
            final.get("architecture_measured") != 180 or
            final.get("formal_pairs") != 90 or
            final.get("gitlinks_unchanged") is not True):
        raise TlbAnalysisError("frozen no-TLB Phase-6 results are not a closed PASS")
    for name, expected in final.get("output_sha256", {}).items():
        if name == "final-results.json":
            continue
        check_hash(root / name, expected, f"historical Phase-6 {name}")
    paired_path = root / OLD_PAIRED
    paired = read_json(paired_path)
    if len(paired) != 90:
        raise TlbAnalysisError("historical paired sample count is not 90")
    comparison_inputs = read_json(root / "comparison/inputs.json")
    closure_path = Path(comparison_inputs["corrected_closure"])
    closure = read_json(closure_path / "results.json")
    check_hash(closure_path / "results.json",
               comparison_inputs["provenance"]["corrected_results_sha256"],
               "historical corrected closure")
    phase_root = bench / "build/wp-dirty/h1-random-burst-v1-20261010"
    frozen = {(pattern, seed): random_report.load_input(
        phase_root / "phase1-sequences" / f"{pattern}-ws{seed}")
        for pattern in phase4.PATTERNS for seed in phase4.SEEDS}
    epoch, references, closure_inputs, provenance = phase5._load_evidence(
        bench.resolve(), closure_path, frozen)
    if provenance["corrected_results_sha256"] != \
            comparison_inputs["provenance"]["corrected_results_sha256"]:
        raise TlbAnalysisError("historical Phase-6 source closure changed")
    return final, comparison_inputs, paired, epoch, references


def _validate_corrected_closure_documents(original_manifest: dict,
                                          original_results: dict,
                                          closure_inputs: dict,
                                          closure_results: dict) -> None:
    """Accept only the known reference-closure validator failure, then its offline fix."""
    if (original_manifest.get("status") != "FAIL" or
            original_results.get("status") != "FAIL" or
            original_manifest.get("failure") != KNOWN_REUSED_REFERENCE_FAILURE or
            original_results.get("failure") != KNOWN_REUSED_REFERENCE_FAILURE or
            closure_inputs.get("original_campaign_status") != "FAIL_PRESERVED" or
            closure_inputs.get("original_failure") != KNOWN_REUSED_REFERENCE_FAILURE):
        raise TlbAnalysisError("original TLB campaign failure is not the known reuse-closure defect")
    if (closure_results.get("status") != "PASS" or
            closure_results.get("validation_method") != "OFFLINE_REVALIDATION" or
            closure_results.get("simulations_executed") != 0 or
            closure_results.get("original_campaign_status") != "FAIL_PRESERVED" or
            closure_results.get("architecture_sources") != 36 or
            closure_results.get("architecture_raw_samples") != 216 or
            closure_results.get("architecture_measured_samples") != 180 or
            closure_results.get("backend_groups") != 18 or
            closure_results.get("measured_backend_pairs") != 90 or
            closure_results.get("phase4_fresh_epoch_sources") != 30 or
            closure_results.get("reused_phase3_epoch_sources") != 6 or
            closure_results.get("reference_sources") != 9 or
            closure_results.get("reference_raw_samples") != 54 or
            closure_results.get("reference_measured_samples") != 45):
        raise TlbAnalysisError("offline corrected closure is not a complete 36-source PASS")


def _validate_gate_campaign_provenance(inputs: dict, gate_inputs: dict,
                                       manifest: dict) -> bool:
    """Return whether the six validated E0 sources were reused across Nax HEADs."""
    if inputs.get("gitlinks") != gate_inputs.get("gitlinks"):
        raise TlbAnalysisError("gate and campaign gitlinks differ")
    for component in ("vexiiriscv", "spike", "rvls"):
        if inputs.get("heads", {}).get(component) != gate_inputs.get(
                "heads", {}).get(component):
            raise TlbAnalysisError(f"gate/campaign {component} HEAD differs")
    gate_ref = inputs.get("phase3_gate", {})
    reused = gate_ref.get("reused_sources", [])
    campaign_nax_head = inputs.get("heads", {}).get("naxsoftware")
    gate_nax_head = gate_inputs.get("heads", {}).get("naxsoftware")
    campaign_source = inputs.get("source")
    gate_source = gate_inputs.get("source")
    provenance_differs = campaign_nax_head != gate_nax_head or \
        campaign_source != gate_source
    if not provenance_differs:
        return False
    ids = [row.get("source_id") for row in reused]
    if (manifest.get("reused_phase3_sources") != 6 or
            len(reused) != 6 or set(ids) != EXPECTED_REUSED_GATE_SOURCE_IDS or
            len(set(ids)) != 6 or
            any(not all(isinstance(row.get(field), str) and row[field]
                        for field in ("metadata_sha256", "report_sha256",
                                      "console_sha256")) for row in reused)):
        raise TlbAnalysisError(
            "NaxSoftware gate provenance differs without the exact six-source reuse closure")
    return True


def _read_tlb_campaign(repo: Path, bench: Path, root: Path,
                       expected_model_heads: dict[str, str],
                       expected_gitlinks: dict[str, str],
                       campaign_override: Path | None = None,
                       closure_override: Path | None = None,
                       gate_override: Path | None = None) -> tuple[
                           dict, dict, dict, dict, dict, dict]:
    gate_dir = gate_override or root / DEFAULT_TLB_GATE
    campaign_dir = campaign_override or root / DEFAULT_TLB_CAMPAIGN
    phase2_dir = bench / "build/wp-dirty/h1-random-burst-v1-20261010/phase2-final-v10"
    gate_inputs_path = gate_dir / "inputs.json"
    gate_manifest_path = gate_dir / "manifest.json"
    gate_results_path = gate_dir / "gate-results.json"
    gate_inputs = read_json(gate_inputs_path)
    gate_manifest = read_json(gate_manifest_path)
    gate_results = read_json(gate_results_path)
    for name, expected in gate_inputs.get("phase2_files", {}).items():
        check_hash(phase2_dir / name, expected, f"PTW-TLB gate Phase-2 {name}")
    if (gate_inputs.get("with_implicit_ptw_tlb") is not True or
            gate_inputs.get("cpu_option") != TLB_FLAG or
            gate_inputs.get("suite") != "h1-random-functional-gate-implicit-ptw-tlb" or
            gate_results.get("status") != "PASS" or
            gate_results.get("with_implicit_ptw_tlb") is not True or
            gate_results.get("processes") != 12 or
            gate_results.get("raw_samples") != 72 or
            gate_results.get("measured_samples") != 60 or
            gate_results.get("mode_pairs") != 6 or
            gate_results.get("backend_pairs") != 6 or
            gate_results.get("rvls_mismatches") != 0 or
            gate_results.get("attribution_errors") != 0 or
            gate_results.get("open_lifecycles") != 0 or
            gate_results.get("final_drain_residue") != 0):
        raise TlbAnalysisError("shadow-PTW-TLB functional/RVLS gate did not pass")
    if (gate_manifest.get("status") != "PASS" or
            len(gate_manifest.get("sources", [])) != 12 or
            gate_manifest.get("inputs_sha256") != sha256(gate_inputs_path) or
            gate_manifest.get("artifact_manifest_sha256") !=
            sha256(gate_dir / "artifact-manifest.json") or
            gate_manifest.get("gate_results_sha256") != sha256(gate_results_path)):
        raise TlbAnalysisError("shadow-PTW-TLB gate manifest/hash closure differs")
    gate_artifacts = read_json(gate_dir / "artifact-manifest.json")
    if len(gate_artifacts) != 6:
        raise TlbAnalysisError("gate artifact manifest is not six artifacts")
    for artifact in gate_artifacts.values():
        check_hash(Path(artifact["elf"]), artifact["elf_sha256"], "gate ELF")
    if gate_inputs.get("gitlinks") != expected_gitlinks:
        raise TlbAnalysisError("shadow-TLB gate gitlinks differ from historical baseline")
    for component, expected in expected_model_heads.items():
        if component == "naxsoftware":
            # Phase 4 may reuse the six seed-2/E0 sources from its separately
            # validated Phase-3 gate; their executable/artifact identity is
            # checked below against both the gate manifest and frozen baseline.
            continue
        if gate_inputs.get("heads", {}).get(component) != expected:
            raise TlbAnalysisError(f"shadow-TLB gate {component} HEAD differs")

    inputs_path = campaign_dir / "inputs.json"
    manifest_path = campaign_dir / "campaign/manifest.json"
    results_path = campaign_dir / "results.json"
    raw_pair_path = campaign_dir / "campaign/pair-closure.json"
    raw_references_path = campaign_dir / "reference/reference-results.json"
    inputs = read_json(inputs_path)
    manifest = read_json(manifest_path)
    raw_results = read_json(results_path)
    if manifest.get("inputs_sha256") != sha256(inputs_path):
        raise TlbAnalysisError("raw TLB campaign inputs hash differs from manifest")
    closure_inputs = closure_results = None
    if closure_override is not None:
        closure_inputs_path = closure_override / "inputs.json"
        closure_results_path = closure_override / "results.json"
        pair_path = closure_override / "campaign/pair-closure.json"
        references_path = closure_override / "reference/reference-results.json"
        closure_inputs = read_json(closure_inputs_path)
        closure_results = read_json(closure_results_path)
        if Path(closure_inputs.get("original_campaign", "")).resolve() != campaign_dir.resolve():
            raise TlbAnalysisError("corrected closure points at a different raw campaign")
        for field, path in (("original_inputs_sha256", inputs_path),
                            ("original_manifest_sha256", manifest_path),
                            ("original_results_sha256", results_path)):
            check_hash(path, closure_inputs.get(field), f"corrected closure {field}")
        for name, expected in closure_results.get("output_sha256", {}).items():
            check_hash(closure_override / name, expected,
                       f"corrected closure {name}")
        if closure_results.get("output_sha256", {}).get("inputs.json") != \
                sha256(closure_inputs_path):
            raise TlbAnalysisError("corrected closure inputs hash is not recorded")
        _validate_corrected_closure_documents(
            manifest, raw_results, closure_inputs, closure_results)
        if closure_inputs.get("with_implicit_ptw_tlb") is not True or \
                closure_inputs.get("validation_method") != "OFFLINE_REVALIDATION" or \
                closure_inputs.get("simulations_executed") != 0:
            raise TlbAnalysisError("corrected closure provenance is not offline TLB validation")
        if closure_inputs.get("phase3_gate", {}).get("files") != \
                inputs.get("phase3_gate", {}).get("files"):
            raise TlbAnalysisError("corrected closure and raw campaign cite different gates")
        pair_closure = read_json(pair_path)
        reference_document = read_json(references_path)
        results = closure_results
    else:
        pair_path = raw_pair_path
        references_path = raw_references_path
        pair_closure = read_json(pair_path)
        reference_document = read_json(references_path)
        results = raw_results
    if (inputs.get("with_implicit_ptw_tlb") is not True or
            inputs.get("cpu_option") != TLB_FLAG or
            inputs.get("suite") != "h1-random-architecture-reference-implicit-ptw-tlb" or
            results.get("with_implicit_ptw_tlb") is not True or
            results.get("status") != "PASS" or
            results.get("architecture_sources") != 36 or
            results.get("architecture_raw_samples") != 216 or
            results.get("architecture_measured_samples") != 180 or
            results.get("backend_pairings",
                        results.get("measured_backend_pairs")) != 90 or
            results.get("reference_sources") != 9 or
            results.get("reference_raw_samples") != 54 or
            results.get("reference_measured_samples") != 45 or
            pair_closure.get("status") != "PASS" or
            pair_closure.get("group_count") != 18 or
            pair_closure.get("measured_pair_count") != 90 or
            reference_document.get("status") != "PASS" or
            reference_document.get("comparison_role") != "REFERENCE_ONLY"):
        raise TlbAnalysisError("shadow-PTW-TLB campaign is not a closed 36-source PASS")
    expected_raw_status = "FAIL" if closure_override is not None else "PASS"
    if (manifest.get("status") != expected_raw_status or
            manifest.get("inputs_sha256") != sha256(inputs_path) or
            (closure_override is None and
             (manifest.get("results_sha256") != sha256(results_path) or
              manifest.get("pair_closure_sha256") != sha256(pair_path) or
              manifest.get("reference_results_sha256") != sha256(references_path))) or
            manifest.get("e0_barrier") != "PASS" or
            manifest.get("e1_barrier") != "PASS"):
        raise TlbAnalysisError("shadow-PTW-TLB raw campaign manifest does not close")
    if closure_override is None:
        for name, expected in results.get("output_sha256", {}).items():
            if name != "results.json":
                check_hash(campaign_dir / name, expected,
                           f"shadow-PTW-TLB campaign {name}")
    elif manifest.get("failure") != KNOWN_REUSED_REFERENCE_FAILURE or \
            raw_results.get("failure") != KNOWN_REUSED_REFERENCE_FAILURE:
        raise TlbAnalysisError("raw campaign failure reason differs from preserved defect")
    if (closure_override is not None and
            (pair_closure.get("status") != "PASS" or
             closure_results.get("output_sha256", {}).get(
                 "campaign/pair-closure.json") != sha256(closure_override /
                                                          "campaign/pair-closure.json") or
             closure_results.get("output_sha256", {}).get(
                 "reference/reference-results.json") != sha256(closure_override /
                                                                 "reference/reference-results.json"))):
        raise TlbAnalysisError("corrected pair/reference closure hashes differ")
    if inputs.get("heads") != manifest.get("heads") or \
            inputs.get("gitlinks") != manifest.get("gitlinks"):
        raise TlbAnalysisError("campaign input/manifest provenance differs")
    reused_gate_provenance = _validate_gate_campaign_provenance(
        inputs, gate_inputs, manifest)
    if inputs.get("spinal_verilator_flags") != gate_inputs.get(
            "spinal_verilator_flags") or inputs.get("makeflags") != gate_inputs.get(
                "makeflags"):
        raise TlbAnalysisError("gate/campaign host build parallelism differs")
    if (gate_inputs.get("spinal_verilator_flags") != "--threads 4" or
            gate_inputs.get("makeflags") != "-j4"):
        raise TlbAnalysisError("recorded simulator/build parallelism differs from requested setup")
    analysis_head = phase4.git(repo / "ext/NaxSoftware", "rev-parse", "HEAD")
    if phase4.gate_runner.indexed_gitlinks(repo) != expected_gitlinks:
        raise TlbAnalysisError("current indexed gitlinks differ from frozen inputs")
    source = phase4._committed_source_fingerprint(
        repo / "ext/NaxSoftware", inputs["heads"]["naxsoftware"])
    if source != inputs.get("source"):
        raise TlbAnalysisError("current committed source differs from tested campaign")
    phase2_provenance, phase2_artifacts, _ = phase4._verify_phase2(bench, phase2_dir)
    if phase2_provenance != inputs.get("phase2"):
        raise TlbAnalysisError("frozen Phase-2 artifact provenance differs")
    if len(phase2_artifacts) != 27:
        raise TlbAnalysisError("frozen Phase-2 matrix is incomplete")
    return inputs, manifest, results, pair_closure, reference_document, {
        "gate_inputs": gate_inputs, "gate_manifest": gate_manifest,
        "gate_results": gate_results, "gate_artifacts": gate_artifacts,
        "phase2_artifacts": phase2_artifacts,
        "gate_dir": gate_dir, "campaign_dir": campaign_dir,
        "closure_dir": closure_override,
        "closure_inputs": closure_inputs,
        "raw_results": raw_results,
        "reused_gate_provenance_differs": reused_gate_provenance,
        "analysis_head": analysis_head,
        "raw_pair_path": raw_pair_path,
        "raw_references_path": raw_references_path,
    }


def _load_tlb_sources(repo: Path, bench: Path, campaign_dir: Path,
                      gate_dir: Path, inputs: dict, manifest: dict,
                      reference_document: dict,
                      frozen: dict[tuple[str, int], dict]) -> tuple[
                          dict, dict]:
    epoch: dict[tuple[str, int, str], dict[str, Any]] = {}
    references: dict[tuple[str, int], dict[str, Any]] = {}
    expected = {(block, pattern, seed, backend)
                for block in ("E0", "E1") for pattern in phase4.PATTERNS
                for seed in phase4.SEEDS for backend in phase4.BACKENDS}
    run_records = manifest.get("executed_sources", [])
    for execution in run_records:
        metadata_path = Path(execution["metadata"])
        check_hash(metadata_path, execution["metadata_sha256"], "campaign metadata")
        metadata = read_json(metadata_path)
        if metadata.get("status") != "passed" or metadata.get(
                "with_implicit_ptw_tlb") is not True or \
                TLB_FLAG not in metadata.get("command", []) or \
                metadata.get("trace_mode") != "disabled" or \
                metadata.get("trace_requested") is not False or \
                metadata.get("trace_generated") is not False:
            raise TlbAnalysisError("primary source metadata does not prove TLB/no-trace policy")
        report_path = Path(metadata["report"])
        console_path = metadata_path.parent / "console.log"
        check_hash(report_path, metadata["report_sha256"], "campaign report")
        check_hash(console_path, metadata["console_sha256"], "campaign console")
        if sha256(Path(metadata["elf"])) != metadata.get("elf_sha256"):
            raise TlbAnalysisError("campaign ELF hash differs")
        report_doc = read_json(report_path)
        if report_doc.get("status") != "PASS" or \
                report_doc.get("trace", {}).get("status") != "NOT_COLLECTED":
            raise TlbAnalysisError("primary architecture report or trace status differs")
        pattern, seed = metadata["pattern"], metadata["workload_seed"]
        keybase = (pattern, seed)
        if metadata.get("sequence_sha256") != frozen[keybase]["sequence_sha256"]:
            raise TlbAnalysisError("source sequence differs from frozen deterministic input")
        if metadata.get("heads") != inputs.get("heads") or \
                metadata.get("gitlinks") != inputs.get("gitlinks") or \
                metadata.get("source_sha256") != inputs["source"]["sha256"]:
            raise TlbAnalysisError("source provenance differs from campaign inputs")
        if metadata.get("mode") == "architecture" and metadata.get("backend") in phase4.BACKENDS:
            key = (metadata["block"], pattern, seed, metadata["backend"])
            if key not in expected or key in epoch:
                raise TlbAnalysisError(f"duplicate/unexpected epoch source {key}")
            backend = metadata["backend"].upper().replace("-", "_")
            phase4._validate_stored_epoch_report(report_doc, frozen[keybase], backend)
            samples_from(report_doc["samples"])
            epoch[key] = {"metadata": metadata, "report": report_doc,
                          "report_sha256": metadata["report_sha256"]}
        elif metadata.get("backend") == "no-tracking":
            key = keybase
            if key in references:
                raise TlbAnalysisError(f"duplicate NO_TRACKING source {key}")
            phase4._validate_stored_reference_report(report_doc, metadata,
                                                       frozen[keybase])
            references[key] = {"metadata": metadata, "report": report_doc}
        else:
            raise TlbAnalysisError("unexpected TLB campaign source type")

    # Six seed-2/E0 architecture sources may have been reused from the matching
    # TLB gate.  Only import them when the phase-4 manifest says reuse occurred.
    gate_inputs = read_json(gate_dir / "inputs.json")
    gate_manifest = read_json(gate_dir / "manifest.json")
    gate_artifacts = read_json(gate_dir / "artifact-manifest.json")
    reused_count = manifest.get("reused_phase3_sources", 0)
    if reused_count not in (0, 6):
        raise TlbAnalysisError("phase-4 gate reuse count must be zero or six")
    if reused_count:
        reuse_rows = {(row["pattern"], row["workload_seed"], row["backend"]): row
                      for row in gate_manifest["sources"]
                      if row.get("mode") == "architecture" and
                      row.get("block") == "E0" and
                      row.get("workload_seed") == 2 and
                      row.get("status") == "passed"}
        if len(reuse_rows) != 6:
            raise TlbAnalysisError("gate lacks the six eligible seed-2 architecture sources")
        for (pattern, seed, backend), metadata in reuse_rows.items():
            key = ("E0", pattern, seed, backend)
            if key in epoch:
                raise TlbAnalysisError(f"gate source duplicated by campaign run {key}")
            artifact = gate_artifacts[f"{pattern}:{backend}"]
            if metadata.get("elf_sha256") != artifact.get("elf_sha256") or \
                    metadata.get("with_implicit_ptw_tlb") is not True:
                raise TlbAnalysisError("reused gate source artifact/TLB identity differs")
            source_dir = gate_dir / "runs" / (
                f"{int(metadata['ordinal']):02d}-{pattern}-architecture-{backend}")
            metadata_path = source_dir / "metadata.json"
            report_path = Path(metadata["report"])
            console_path = source_dir / "console.log"
            for field, path in (("report_sha256", report_path),
                                ("console_sha256", console_path)):
                check_hash(path, metadata[field], f"reused gate {field}")
            if read_json(metadata_path) != metadata:
                raise TlbAnalysisError("reused gate metadata differs from manifest")
            report_doc = read_json(report_path)
            if report_doc.get("status") != "PASS" or \
                    report_doc.get("trace", {}).get("status") != "NOT_COLLECTED":
                raise TlbAnalysisError("reused gate source has invalid trace/report state")
            backend_name = backend.upper().replace("-", "_")
            phase4._validate_stored_epoch_report(
                report_doc, frozen[(pattern, seed)], backend_name)
            metadata = {**metadata,
                        "layout_sha256": phase4.digest(artifact["addresses"]),
                        "execution_layout_sha256":
                            phase4.execution_layout_sha256(artifact["addresses"]),
                        "simulation_seed": 2}
            key = ("E0", pattern, seed, backend)
            epoch[key] = {"metadata": metadata, "report": report_doc,
                          "report_sha256": metadata["report_sha256"],
                          "reused": True}
    validate_source_rows(epoch, expected)
    expected_refs = {(pattern, seed) for pattern in phase4.PATTERNS
                     for seed in phase4.SEEDS}
    if set(references) != expected_refs:
        raise TlbAnalysisError("NO_TRACKING reference source matrix differs")
    if (reference_document.get("source_count") != 9 or
            len(reference_document.get("sources", [])) != 9):
        raise TlbAnalysisError("NO_TRACKING reference closure count differs")
    return epoch, references


def _input_rows(bench: Path) -> dict[tuple[str, int], dict[str, Any]]:
    root = bench / "build/wp-dirty/h1-random-burst-v1-20261010/phase1-sequences"
    result = {}
    for pattern in phase4.PATTERNS:
        for seed in phase4.SEEDS:
            frozen = random_report.load_input(root / f"{pattern}-ws{seed}")
            oracle = frozen["oracle"]
            result[(pattern, seed)] = {
                "pattern": pattern, "workload_seed": seed,
                "sequence_sha256": frozen["sequence_sha256"],
                "distinct_dirty_pages": oracle["distinct_dirty_pages"],
                "tracked_pages": frozen["meta"]["tracked_pages"],
                "operations": frozen["meta"]["operations"],
                "dirty_ratio": oracle["distinct_dirty_pages"] /
                               frozen["meta"]["tracked_pages"],
                "first_dirty_fraction": oracle["distinct_dirty_pages"] /
                                        frozen["meta"]["operations"],
                "generator_version": frozen["meta"]["generator_version"],
                "actual_page_switches": oracle["actual_page_switches"],
            }
    return result


def _validate_baseline_pair_rows(rows: list[dict[str, Any]], epoch: dict,
                                 input_rows: dict) -> dict[tuple, dict]:
    result = {}
    for row in rows:
        key = (row["block"], row["pattern"], row["workload_seed"],
               row["repetition"])
        if key in result or row.get("warmup", 0) != 0:
            raise TlbAnalysisError("historical paired rows duplicate or include warmup")
        input_row = input_rows[(row["pattern"], row["workload_seed"])]
        if row.get("sequence_sha256") != input_row["sequence_sha256"]:
            raise TlbAnalysisError("historical paired sequence hash differs")
        for backend in phase4.BACKENDS:
            paired_prefix = PAIRED_BACKEND_PREFIX[backend]
            source = epoch[(row["block"], row["pattern"],
                            row["workload_seed"], backend)]
            sample = samples_from(source["report"]["samples"])[row["repetition"] + 1]
            if row.get(f"{paired_prefix}_report_sha256") not in (
                    None, source["report_sha256"]):
                raise TlbAnalysisError("historical pair/source report hash differs")
            for field in SAMPLE_FIELDS:
                if row.get(f"{paired_prefix}_{field}") != sample.get(field):
                    raise TlbAnalysisError(
                        f"historical paired {backend}.{field} differs from source report")
            if row.get(f"{paired_prefix}_elf_sha256") != \
                    source["metadata"].get("elf_sha256"):
                raise TlbAnalysisError("historical paired ELF fingerprint differs")
        result[key] = row
    expected = {(block, pattern, seed, repetition)
                for block in ("E0", "E1") for pattern in phase4.PATTERNS
                for seed in phase4.SEEDS for repetition in range(5)}
    if set(result) != expected:
        raise TlbAnalysisError("historical paired keys are incomplete")
    return result


def _serialize_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    flattened = []
    columns = set()
    for row in rows:
        flat = {key: value for key, value in row.items() if key != "metrics"}
        for metric, values in row.get("metrics", {}).items():
            for name, value in values.items():
                flat[f"{metric}_{name}"] = value
        flattened.append(flat)
        columns.update(flat)
    ordered = sorted(columns)
    with path.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=ordered)
        writer.writeheader()
        writer.writerows(flattened)


def _write_report(path: Path, inputs: dict, summary: dict,
                  gate: dict, results: dict) -> None:
    lines = [
        "# H1 Random Workloads with Shadow Implicit PTW TLB",
        "",
        f"Status: {results['status']}.",
        "",
        "This is a paired comparison against the frozen no-TLB H1 random campaign. "
        "The CPU option `--with-implicit-ptw-tlb` enables the shadow page-walker TLB. "
        "No RTL, firmware, Spike, RVLS, sequence, or CPU/memory timing parameter was changed.",
        "",
        "The simulator model was built with `SPINAL_VERILATOR_FLAGS='--threads 4'`; "
        "generated C++ used `MAKEFLAGS=-j4`. Host elapsed time is not compared. "
        "Only firmware DUT cycle counters are analyzed. `PTW_TLB_CYCLES` is "
        "`NOT_COLLECTED`; it is never represented as zero.",
        "",
        "## Gate and campaign closure",
        "",
        (f"- Raw Phase-4 campaign status is preserved as `"
         f"{results['original_campaign_status']}`. Its only recorded failure was the "
         "reference-closure validator omitting six reused E0 sources; the corrected "
         f"offline closure is `{results['closure_validation_method']}` with "
         f"{results['simulations_executed_for_revalidation']} simulations executed."),
        (f"- The matching Phase-3 gate used NaxSoftware HEAD "
         f"`{inputs['phase3_gate_naxsoftware_head']}`; its source fingerprint "
         f"{'differs from' if inputs['phase3_gate_naxsoftware_source_differs'] else 'matches'} "
         "the Phase-4 tested source. The six reused E0/seed-2 source artifacts are "
         "independently checked against gate metadata and the frozen no-TLB ELF contract."),
        (f"- `--fail-after` was {inputs['execution_guard_limits']['baseline'][0]} cycles "
         "for the frozen no-TLB runs and "
         f"{inputs['execution_guard_limits']['with_implicit_ptw_tlb'][0]} cycles "
         "for the TLB runs. This is a run-stop safety ceiling, not a CPU timing knob; "
         "all reports completed successfully and no cycle estimate is inferred from it."),
        f"- Matching functional gate: {gate['processes']} sources, {gate['raw_samples']} raw / "
        f"{gate['measured_samples']} measured samples; RVLS mismatch, attribution, "
        f"open lifecycle and final-drain residue are all zero.",
        f"- Architecture matrix: {results['architecture_sources']} sources, "
        f"{results['architecture_raw_samples']} raw / {results['architecture_measured_samples']} "
        f"measured samples, {results['backend_pairings']} WP/SHDLT repetition pairs.",
        f"- Matching TLB gate reuse: {results['reused_gate_sources']} E0/seed-2 sources; "
        f"{results['new_architecture_processes']} additional architecture launches.",
        f"- NO_TRACKING: {results['reference_sources']} guest-runtime-only reference sources; "
        f"{results['reference_only_pairings']} derived reference comparisons reuse "
        f"{results['reference_measured_samples']} measured reference samples; "
        "reference-only, not a third backend or independent samples.",
        "",
        "## Per-pattern/seed/backend medians",
        "",
        "Each row summarizes five measured repetitions within a launch-order block; "
        "cross-block and cross-seed summaries are descriptive, not additional random inputs.",
        "",
        "| Pattern | Workload seed | Block | Backend | D/M | D/N | Workload cycles, no TLB → TLB | "
        "Pause cycles, no TLB → TLB | Epoch cycles, no TLB → TLB | TLB epoch speedup |",
        "|---|---:|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for row in summary["backend_by_pattern_seed_block"]:
        fields = row["metrics"]
        lines.append(
            f"| {row['pattern']} | {row['workload_seed']} | {row['block']} | "
            f"{row['backend']} | {row['dirty_ratio']:.3f} | "
            f"{row['first_dirty_fraction']:.3f} | "
            f"{fields['workload_cycles']['without_implicit_ptw_tlb']['median']:.1f} → "
            f"{fields['workload_cycles']['with_implicit_ptw_tlb']['median']:.1f} | "
            f"{fields['pause_cycles']['without_implicit_ptw_tlb']['median']:.1f} → "
            f"{fields['pause_cycles']['with_implicit_ptw_tlb']['median']:.1f} | "
            f"{fields['epoch_cycles']['without_implicit_ptw_tlb']['median']:.1f} → "
            f"{fields['epoch_cycles']['with_implicit_ptw_tlb']['median']:.1f} | "
            f"{fields['epoch_cycles']['speedup_without_over_with']['median']:.3f}× |")
    lines += [
        "",
        "## Interpretation boundaries",
        "",
        "- Per-sample deltas are calculated before summary statistics. Negative "
        "`with - without` cycle deltas mean fewer DUT cycles with the shadow PTW TLB.",
        "- A changed workload cycle count is an observed system effect; it is not "
        "assigned to one load, cache miss, or PTW operation without event-level evidence.",
        "- NO_TRACKING is compared only as `GUEST_WORKLOAD_ONLY / REFERENCE_ONLY`; "
        "its pause and epoch values remain `NOT_APPLICABLE`.",
        "- This campaign is H1 only, uses the same three frozen patterns and three "
        "workload seeds, and does not establish multi-hart or general-random coverage.",
        "",
        f"NaxSoftware tested HEAD: `{inputs['tested_heads']['naxsoftware']}`.",
        f"NaxSoftware analysis HEAD: `{inputs['analysis_naxsoftware_head']}`.",
        f"VexiiRiscv HEAD: `{inputs['tested_heads']['vexiiriscv']}`.",
        f"Input SHA-256: `{inputs['input_fingerprint_sha256']}`.",
        f"Historical no-TLB aggregate SHA-256: `{inputs['historical_final_results_sha256']}`.",
        "",
    ]
    path.write_text("\n".join(lines))


def analyze(repo: Path, root: Path, output: Path,
            campaign_override: Path | None = None,
            closure_override: Path | None = None,
            gate_override: Path | None = None) -> dict[str, Any]:
    repo = repo.resolve()
    bench = repo / "ext/NaxSoftware/benchmarks/dirtygen"
    root = root.resolve()
    output = output.resolve()
    if output.exists():
        raise TlbAnalysisError(f"refusing to overwrite {output}")
    final, historical_inputs, historical_paired, historical_epoch, historical_refs = \
        _read_baseline(bench)
    historical_root = bench / OLD_ROOT
    historical_results = read_json(historical_root / OLD_RESULTS)
    historical_rows = _input_rows(bench)
    historical_by_key = _validate_baseline_pair_rows(
        historical_paired, historical_epoch, historical_rows)
    expected_gitlinks = historical_inputs["gitlinks"]
    model_heads = historical_inputs["tested_heads"]
    inputs, manifest, results, pair_closure, references_doc, tlb_prov = \
        _read_tlb_campaign(repo, bench, root, model_heads, expected_gitlinks,
                           campaign_override, closure_override, gate_override)
    current = _input_rows(bench)
    gate_dir = tlb_prov["gate_dir"]
    campaign_dir = tlb_prov["campaign_dir"]
    frozen = {(pattern, seed): random_report.load_input(
        bench / "build/wp-dirty/h1-random-burst-v1-20261010/phase1-sequences" /
        f"{pattern}-ws{seed}") for pattern in phase4.PATTERNS for seed in phase4.SEEDS}
    tlb_epoch, tlb_references = _load_tlb_sources(
        repo, bench, campaign_dir, gate_dir, inputs, manifest, references_doc, frozen)
    tlb_command_meta = [source["metadata"] for source in tlb_epoch.values()] + [
        source["metadata"] for source in tlb_references.values()]
    baseline_command_meta = [source["metadata"] for source in historical_epoch.values()] + [
        source["metadata"] for source in historical_refs.values()]
    tlb_fail_after = sorted({
        _normalize_profile_command(meta["command"], True, "TLB source")[1]
        for meta in tlb_command_meta})
    baseline_fail_after = sorted({
        _normalize_profile_command(meta["command"], False, "baseline source")[1]
        for meta in baseline_command_meta})
    if len(tlb_fail_after) != 1 or len(baseline_fail_after) != 1:
        raise TlbAnalysisError("execution fail-after safety limits vary within a profile")
    if tlb_fail_after[0] < baseline_fail_after[0]:
        raise TlbAnalysisError("TLB run-stop safety ceiling is below baseline ceiling")

    tlb_rows: dict[tuple, dict] = {}
    old_rows: dict[tuple, dict] = {}
    backend_rows: list[dict[str, Any]] = []
    within_rows: list[dict[str, Any]] = []
    reference_rows: list[dict[str, Any]] = []
    reference_profile_rows: list[dict[str, Any]] = []
    expected_source_keys = {(block, pattern, seed, backend)
                            for block in ("E0", "E1")
                            for pattern in phase4.PATTERNS
                            for seed in phase4.SEEDS
                            for backend in phase4.BACKENDS}
    if set(tlb_epoch) != expected_source_keys:
        raise TlbAnalysisError("TLB architecture sources do not close the 36-source matrix")
    for source_key, tlb_source in tlb_epoch.items():
        block, pattern, seed, backend = source_key
        meta = tlb_source["metadata"]
        baseline_source = historical_epoch[source_key]
        baseline_meta = baseline_source["metadata"]
        if (meta.get("elf_sha256") != baseline_meta.get("elf_sha256") or
                meta.get("guest_sha256") != baseline_meta.get("guest_sha256") or
                meta.get("timed_window_sha256") != baseline_meta.get("timed_window_sha256") or
                meta.get("sequence_sha256") != baseline_meta.get("sequence_sha256") or
                meta.get("layout_sha256") != baseline_meta.get("layout_sha256") or
                meta.get("execution_layout_sha256") !=
                baseline_meta.get("execution_layout_sha256")):
            raise TlbAnalysisError(f"ELF/workload/layout differs across TLB profiles: {source_key}")
        if meta.get("command") is None or baseline_meta.get("command") is None:
            raise TlbAnalysisError("source command is required for CPU configuration comparison")
        validate_profile_command_pair(meta["command"], baseline_meta["command"],
                                       str(source_key))
        tlb_config = phase4.digest({
            "cmd": meta["command"][4:meta["command"].index("--load-elf")],
            "ready": "1.01", "latency": 0, "seed": 2})
        base_config = phase4.digest({
            "cmd": baseline_meta["command"][4:
                    baseline_meta["command"].index("--load-elf")],
            "ready": "1.01", "latency": 0, "seed": 2})
        if meta.get("cpu_config_sha256") != tlb_config or \
                baseline_meta.get("cpu_config_sha256") != base_config:
            raise TlbAnalysisError("recorded CPU configuration digest is invalid")
        tlb_samples = samples_from(tlb_source["report"]["samples"])
        old_samples = samples_from(baseline_source["report"]["samples"])
        input_row = current[(pattern, seed)]
        if meta["sequence_sha256"] != input_row["sequence_sha256"]:
            raise TlbAnalysisError("TLB and baseline sequence fingerprints differ")
        for index in range(1, 6):
            tlb_sample = tlb_samples[index]
            old_sample = old_samples[index]
            if functional_signature(tlb_sample) != functional_signature(old_sample):
                raise TlbAnalysisError(
                    f"functional outcome differs with PTW TLB: {source_key}/r{index-1}")
            key = (block, pattern, seed, backend, index - 1)
            if key in tlb_rows:
                raise TlbAnalysisError(f"duplicate TLB measured sample {key}")
            tlb_rows[key] = tlb_sample
            old_rows[key] = old_sample
            pair = compare_backend_sample(
                block, pattern, seed, index - 1, backend, tlb_sample,
                old_sample, input_row)
            backend_rows.append(pair)
    if len(tlb_rows) != 180 or len(old_rows) != 180:
        raise TlbAnalysisError("cross-profile backend sample count is not 180")
    expected_pair_keys = {(block, pattern, seed, repetition)
                          for block in ("E0", "E1") for pattern in phase4.PATTERNS
                          for seed in phase4.SEEDS for repetition in range(5)}
    if set(historical_by_key) != expected_pair_keys:
        raise TlbAnalysisError("historical paired source keys differ")
    for block, pattern, seed, repetition in sorted(expected_pair_keys):
        key = (block, pattern, seed, "wp-dirty", repetition)
        wp = tlb_rows[key]
        shdlt = tlb_rows[(block, pattern, seed, "shdlt", repetition)]
        within_rows.append(compare_wp_shdlt(
            block, pattern, seed, repetition, wp, shdlt, current[(pattern, seed)]))

    for (pattern, seed), source in tlb_references.items():
        ref_samples = reference_samples_from(source["report"]["samples"])
        old_reference = historical_refs[(pattern, seed)]
        old_reference_meta = old_reference["metadata"]
        ref_meta = source["metadata"]
        if any(ref_meta.get(field) != old_reference_meta.get(field) for field in (
                "elf_sha256", "guest_sha256", "timed_window_sha256",
                "sequence_sha256", "layout_sha256", "execution_layout_sha256")):
            raise TlbAnalysisError("NO_TRACKING artifact/layout differs across TLB profiles")
        validate_profile_command_pair(
            ref_meta["command"], old_reference_meta["command"],
            f"NO_TRACKING/{pattern}/ws{seed}")
        old_ref_samples = reference_samples_from(old_reference["report"]["samples"])
        for index in range(1, 6):
            tlb_ref, old_ref = ref_samples[index], old_ref_samples[index]
            if (tlb_ref.get("operations"), tlb_ref.get("status"),
                    tlb_ref.get("workload_instret"), tlb_ref.get("data_errors"),
                    tlb_ref.get("canonical_bitmap0"),
                    tlb_ref.get("canonical_bitmap1")) != (
                    old_ref.get("operations"), old_ref.get("status"),
                    old_ref.get("workload_instret"), old_ref.get("data_errors"),
                    old_ref.get("canonical_bitmap0"),
                    old_ref.get("canonical_bitmap1")):
                raise TlbAnalysisError("NO_TRACKING functional reference differs across TLB profiles")
            reference_profile_rows.append({
                "pattern": pattern, "workload_seed": seed,
                "repetition": index - 1,
                "timing_scope": "GUEST_WORKLOAD_ONLY",
                "comparison_role": "REFERENCE_ONLY",
                "with_implicit_ptw_tlb_workload_cycles":
                    tlb_ref["workload_cycles"],
                "without_implicit_ptw_tlb_workload_cycles":
                    old_ref["workload_cycles"],
                "workload_cycles_delta_with_minus_without":
                    tlb_ref["workload_cycles"] - old_ref["workload_cycles"],
                "speedup_without_over_with": ratio(
                    old_ref["workload_cycles"], tlb_ref["workload_cycles"]),
                "workload_instret": tlb_ref["workload_instret"],
                "pause_cycles": None, "epoch_cycles": None,
                "collection_status": {"pause_cycles": "NOT_APPLICABLE",
                                      "epoch_cycles": "NOT_APPLICABLE"}})
        for block in ("E0", "E1"):
            for backend in phase4.BACKENDS:
                epoch_source = tlb_epoch[(block, pattern, seed, backend)]
                epoch_samples = samples_from(epoch_source["report"]["samples"])
                if epoch_source["metadata"].get("sequence_sha256") != \
                        source["metadata"].get("sequence_sha256"):
                    raise TlbAnalysisError("NO_TRACKING sequence differs from TLB epoch source")
                for index in range(1, 6):
                    epoch_sample, reference_sample = epoch_samples[index], ref_samples[index]
                    if reference_sample.get("epoch_cycles") is not None or \
                            reference_sample.get("pause_cycles") is not None:
                        raise TlbAnalysisError("NO_TRACKING reference fabricated epoch timing")
                    reference_rows.append({
                        "block": block, "pattern": pattern,
                        "workload_seed": seed, "backend": backend,
                        "repetition": index - 1,
                        "timing_scope": "GUEST_WORKLOAD_ONLY",
                        "comparison_role": "REFERENCE_ONLY",
                        "epoch_workload_cycles": epoch_sample["workload_cycles"],
                        "reference_workload_cycles": reference_sample["workload_cycles"],
                        "workload_delta": epoch_sample["workload_cycles"] -
                                          reference_sample["workload_cycles"],
                        "workload_ratio": ratio(epoch_sample["workload_cycles"],
                                                 reference_sample["workload_cycles"]),
                        "pause_cycles": None, "epoch_cycles": None,
                        "collection_status": {"pause_cycles": "NOT_APPLICABLE",
                                              "epoch_cycles": "NOT_APPLICABLE"}})
    if (len(within_rows) != 90 or len(reference_rows) != 180 or
            len(reference_profile_rows) != 45):
        raise TlbAnalysisError(
            f"formal/reference pairing count differs: within={len(within_rows)}, "
            f"reference-only={len(reference_rows)}, "
            f"reference-profile={len(reference_profile_rows)}")

    # Add exact identifiers and old-profile fields to each paired backend row.
    for row in backend_rows:
        key = (row["block"], row["pattern"], row["workload_seed"],
               row["backend"], row["repetition"])
        baseline_pair = historical_by_key[(key[0], key[1], key[2], key[4])]
        row["historical_wp_shdlt_epoch_speedup"] = baseline_pair["epoch_speedup"]
        row["historical_wp_shdlt_runtime_speedup"] = baseline_pair["runtime_speedup"]
        row["historical_pair_report_fingerprint"] = baseline_pair[
            f"{PAIRED_BACKEND_PREFIX[row['backend']]}_report_sha256"]
    summary = {
        "backend_by_pattern_seed_block": [],
        "backend_by_pattern_seed": [],
        "backend_by_pattern": [],
        "wp_shdlt_by_pattern_seed": [],
        "wp_shdlt_by_pattern": [],
        "reference_only_by_pattern_seed_backend": [],
        "reference_profile_by_pattern_seed": [],
    }
    for key_fields, target in (
            (("pattern", "workload_seed", "block", "backend"),
             "backend_by_pattern_seed_block"),
            (("pattern", "workload_seed", "backend"),
             "backend_by_pattern_seed"),
            (("pattern", "backend"), "backend_by_pattern")):
        summary[target] = backend_summaries(backend_rows, key_fields)
    summary["wp_shdlt_by_pattern_seed"] = group_summaries(
        within_rows, ("pattern", "workload_seed"),
        ("runtime_gain", "pause_penalty", "epoch_gain", "runtime_speedup",
         "epoch_speedup", "distinct_dirty_pages", "dirty_ratio",
         "first_dirty_fraction", "wp_workload_cycles", "shdlt_workload_cycles",
         "wp_pause_cycles", "shdlt_pause_cycles", "wp_epoch_cycles",
         "shdlt_epoch_cycles"))
    summary["wp_shdlt_by_pattern"] = group_summaries(
        within_rows, ("pattern",),
        ("runtime_gain", "pause_penalty", "epoch_gain", "runtime_speedup",
         "epoch_speedup", "distinct_dirty_pages", "dirty_ratio",
         "first_dirty_fraction", "wp_workload_cycles", "shdlt_workload_cycles",
         "wp_pause_cycles", "shdlt_pause_cycles", "wp_epoch_cycles",
         "shdlt_epoch_cycles"))
    summary["reference_only_by_pattern_seed_backend"] = group_summaries(
        reference_rows, ("pattern", "workload_seed", "backend"),
        ("epoch_workload_cycles", "reference_workload_cycles",
         "workload_delta", "workload_ratio"))
    summary["reference_profile_by_pattern_seed"] = group_summaries(
        reference_profile_rows, ("pattern", "workload_seed"),
        ("with_implicit_ptw_tlb_workload_cycles",
         "without_implicit_ptw_tlb_workload_cycles",
         "workload_cycles_delta_with_minus_without",
         "speedup_without_over_with", "workload_instret"))

    gate_result = tlb_prov["gate_results"]
    gate_inputs = tlb_prov["gate_inputs"]
    closure_dir = tlb_prov["closure_dir"]
    closure_inputs = tlb_prov["closure_inputs"]
    raw_results = tlb_prov["raw_results"]
    pair_closure_path = (closure_dir / "campaign/pair-closure.json"
                         if closure_dir is not None else
                         campaign_dir / "campaign/pair-closure.json")
    reference_results_path = (closure_dir / "reference/reference-results.json"
                              if closure_dir is not None else
                              campaign_dir / "reference/reference-results.json")
    input_doc = {
        "schema": SCHEMA + "-inputs", "suite": "h1-random-architecture-reference-implicit-ptw-tlb",
        "with_implicit_ptw_tlb": True, "cpu_option": TLB_FLAG,
        "simulator_model_threads": 4, "cxx_build_jobs": 4,
        "dut_cycle_metrics_only": True,
        "ptw_tlb_cycles": "NOT_COLLECTED",
        "execution_guard_limits": {
            "baseline": baseline_fail_after,
            "with_implicit_ptw_tlb": tlb_fail_after,
            "comparison_policy": "only the run-stop ceiling may differ; all other command args match",
        },
        "tested_heads": inputs["heads"], "gitlinks": inputs["gitlinks"],
        "analysis_naxsoftware_head": tlb_prov["analysis_head"],
        "analysis_tool_sha256": sha256(Path(__file__).resolve()),
        "analysis_test_sha256": sha256(
            bench / "tests/test_dirtygen_h1_random_ptw_tlb.py"),
        "naxsoftware_source": inputs["source"],
        "phase3_gate_naxsoftware_head": gate_inputs["heads"]["naxsoftware"],
        "phase3_gate_naxsoftware_source_sha256": gate_inputs["source"]["sha256"],
        "phase3_gate_naxsoftware_source_differs":
            gate_inputs["source"] != inputs["source"],
        "phase3_gate_reused_sources":
            closure_inputs.get("phase3_gate", {}).get("reused_sources", [])
            if closure_inputs else inputs.get("phase3_gate", {}).get("reused_sources", []),
        "phase2_artifacts": inputs["phase2"],
        "gate_inputs_sha256": sha256(gate_dir / "inputs.json"),
        "gate_manifest_sha256": sha256(gate_dir / "manifest.json"),
        "gate_results_sha256": sha256(gate_dir / "gate-results.json"),
        "campaign_inputs_sha256": sha256(campaign_dir / "inputs.json"),
        "campaign_manifest_sha256": sha256(campaign_dir / "campaign/manifest.json"),
        "campaign_results_sha256": sha256(campaign_dir / "results.json"),
        "campaign_raw_status": raw_results.get("status"),
        "campaign_raw_failure": raw_results.get("failure"),
        "campaign_analysis_status": results.get("status"),
        "campaign_validation_method": results.get("validation_method", "DIRECT_CAMPAIGN"),
        "corrected_closure_inputs_sha256":
            sha256(closure_dir / "inputs.json") if closure_dir else None,
        "corrected_closure_results_sha256":
            sha256(closure_dir / "results.json") if closure_dir else None,
        "corrected_closure_original_status":
            closure_inputs.get("original_campaign_status") if closure_inputs else None,
        "pair_closure_sha256": sha256(pair_closure_path),
        "reference_results_sha256": sha256(reference_results_path),
        "historical_final_results_sha256": sha256(historical_root / OLD_RESULTS),
        "historical_paired_samples_sha256": sha256(historical_root / OLD_PAIRED),
        "historical_comparison_inputs_sha256": sha256(historical_root / "comparison/inputs.json"),
        "historical_tested_heads": historical_inputs["tested_heads"],
        "historical_gitlinks": historical_inputs["gitlinks"],
        "historical_provenance": historical_results,
        "output_root": str(root),
        "campaign_path": str(campaign_dir),
        "corrected_closure_path": str(closure_dir) if closure_dir else None,
        "gate_path": str(gate_dir),
        "host_elapsed_time_comparison": "NOT_PERFORMED",
    }
    input_fingerprint = phase4.digest(input_doc)
    input_doc["input_fingerprint_sha256"] = input_fingerprint
    results_doc = {
        "schema": SCHEMA + "-results", "status": "PASS",
        "gate_processes": 12, "gate_raw_samples": 72,
        "gate_measured_samples": 60, "gate_mode_pairs": 6,
        "gate_backend_pairs": 6,
        "architecture_sources": 36, "architecture_raw_samples": 216,
        "architecture_measured_samples": 180, "backend_pairings": 90,
        "cross_profile_backend_samples": 180,
        "reference_sources": 9, "reference_raw_samples": 54,
        "reference_measured_samples": 45,
        "reference_only_pairings": len(reference_rows),
        "reference_profile_pairings": len(reference_profile_rows),
        "reused_gate_sources": results.get(
            "reused_gate_architecture_sources",
            results.get("reused_phase3_epoch_sources", 0)),
        "new_architecture_processes": results.get(
            "new_architecture_processes",
            results.get("phase4_fresh_epoch_sources", 0)),
        "reused_gate_provenance_differs":
            tlb_prov["reused_gate_provenance_differs"],
        "original_campaign_status": raw_results.get("status"),
        "original_campaign_failure_preserved": raw_results.get("failure"),
        "closure_validation_method": results.get("validation_method", "DIRECT_CAMPAIGN"),
        "simulations_executed_for_revalidation": results.get("simulations_executed", None),
        "rvls_mismatches": gate_result["rvls_mismatches"],
        "attribution_errors": gate_result["attribution_errors"],
        "open_lifecycles": gate_result["open_lifecycles"],
        "final_drain_residue": gate_result["final_drain_residue"],
        "ptw_tlb_cycles": None,
        "ptw_tlb_cycles_status": "NOT_COLLECTED",
        "tested_source_fingerprint": input_fingerprint,
        "next_stop": "H1_RANDOM_SHADOW_PTW_TLB_ANALYSIS_COMPLETE",
    }
    if output.exists():
        raise TlbAnalysisError(f"refusing to overwrite {output}")
    output.mkdir(parents=True)
    phase4.atomic_json(output / "inputs.json", input_doc)
    phase4.atomic_json(output / "ptw-tlb-paired-samples.json", within_rows)
    _serialize_csv(output / "ptw-tlb-paired-samples.csv", within_rows)
    phase4.atomic_json(output / "ptw-tlb-backend-samples.json", backend_rows)
    phase4.atomic_json(output / "ptw-tlb-reference-only.json", reference_rows)
    phase4.atomic_json(output / "ptw-tlb-no-tracking-reference-comparison.json",
                       reference_profile_rows)
    phase4.atomic_json(output / "ptw-tlb-summary.json", summary)
    report_path = output / "PTW_TLB_H1_RANDOM_PERFORMANCE_REPORT.md"
    _write_report(report_path, input_doc, summary, gate_result, results_doc)
    results_doc["output_sha256"] = {
        path.name: sha256(path) for path in sorted(output.iterdir()) if path.is_file()}
    phase4.atomic_json(output / "results.json", results_doc)
    return results_doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--root", type=Path,
                        help="PTW-TLB campaign root (defaults to the frozen plan path)")
    parser.add_argument("--campaign", type=Path,
                        help="explicit raw campaign directory (for alternate run IDs)")
    parser.add_argument("--closure", type=Path,
                        help="offline corrected-closure directory for a preserved validator failure")
    parser.add_argument("--gate", type=Path,
                        help="explicit matching Phase-3 functional gate directory")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    repo = args.repo.resolve()
    bench = repo / "ext/NaxSoftware/benchmarks/dirtygen"
    root = args.root or bench / TLB_ROOT
    output = args.output or root / "comparison"
    def resolve_input(path: Path | None) -> Path | None:
        if path is None:
            return None
        return (path if path.is_absolute() else repo / path).resolve()
    try:
        print(json.dumps(analyze(repo, root, output,
                                 resolve_input(args.campaign),
                                 resolve_input(args.closure),
                                 resolve_input(args.gate)),
                         indent=2, sort_keys=True))
        return 0
    except (TlbAnalysisError, phase4.Phase4Error,
            phase5.Phase5Error, random_report.RandomReportError,
            OSError, KeyError, ValueError, json.JSONDecodeError) as error:
        print(f"H1 random shadow PTW-TLB analysis: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

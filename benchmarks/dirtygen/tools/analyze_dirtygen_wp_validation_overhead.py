#!/usr/bin/env python3
"""Compare frozen validated and validation-separated WP/SHDLT results."""

from __future__ import annotations

import argparse
import csv
import json
import math
import subprocess
import sys
from pathlib import Path
from typing import Any

import analyze_dirtygen_wp_cost_attribution as phase_a
import analyze_dirtygen_wp_runtime_attribution as phase_d
import dirtygen_wp_epoch_compare as compare
import dirtygen_wp_measurement_report as measurement_report
import run_dirtygen_wp_epoch_gate as gate
import run_dirtygen_wp_validation_overhead as campaign


SCHEMA = "shdlt-dirtygen-wp-validation-overhead-comparison-v1"
INPUT_SCHEMA = "shdlt-dirtygen-wp-validation-overhead-inputs-v1"
SUMMARY_SCHEMA = "shdlt-dirtygen-wp-validation-overhead-summary-v1"
RESULT_SCHEMA = "shdlt-dirtygen-wp-validation-overhead-results-v1"
VALUES = (1, 8, 32, 128)
BLOCKS = ("E0", "E1")
BACKENDS = ("wp-dirty", "shdlt")
PROFILES = ("validated", "measurement")
CYCLE_PHASES = (
    "workload", "quiesce", "discover", "normalize", "harvest", "rearm",
    "hfence", "backend_reset", "resume", "pause", "epoch",
)
COMPARE_PHASES = (
    "workload", "discover", "normalize", "harvest", "rearm", "hfence",
    "pause", "epoch",
)
NOT_COLLECTED = tuple(measurement_report.NOT_COLLECTED_FIELDS)
COMMAND_VALUE_FLAGS = phase_d.VALUE_FLAGS
COMMAND_BOOLEAN_FLAGS = phase_d.BOOLEAN_FLAGS


class ValidationOverheadError(RuntimeError):
    pass


def _load(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise ValidationOverheadError(f"cannot load {path}: {error}") from error
    if not isinstance(value, dict):
        raise ValidationOverheadError(f"{path} is not a JSON object")
    return value


def _hash(path: Path) -> str:
    if not path.is_file():
        raise ValidationOverheadError(f"input does not exist: {path}")
    return gate.sha256(path)


def _resolve(repo: Path, value: Any, context: str) -> Path:
    if not isinstance(value, str) or not value:
        raise ValidationOverheadError(f"{context} path is absent")
    path = Path(value)
    return path if path.is_absolute() else repo / path


def _equal(actual: Any, expected: Any, message: str) -> None:
    if isinstance(actual, float) or isinstance(expected, float):
        if not math.isclose(actual, expected, rel_tol=0.0, abs_tol=1e-12):
            raise ValidationOverheadError(message)
    elif actual != expected:
        raise ValidationOverheadError(message)


def _ratio(numerator: int | float | None,
           denominator: int | float | None) -> float | None:
    if numerator is None or denominator in (None, 0):
        return None
    return numerator / denominator


def _verify_artifacts(directory: Path, result_name: str) -> dict[str, Any]:
    results = _load(directory / result_name)
    if results.get("status") != "PASS":
        raise ValidationOverheadError(f"{result_name} did not pass")
    artifacts = results.get("artifacts", results.get("artifact_sha256", {}))
    if not isinstance(artifacts, dict):
        raise ValidationOverheadError(f"{result_name} artifacts are invalid")
    for name, expected in artifacts.items():
        if isinstance(expected, dict):
            expected = expected.get("sha256")
            name = expected and artifacts[name].get("path", name)
        if not isinstance(expected, str) or _hash(directory / name) != expected:
            raise ValidationOverheadError(f"artifact hash differs: {name}")
    return results


def _verify_file_list(repo: Path, records: Any, context: str) -> None:
    if not isinstance(records, list) or not records:
        raise ValidationOverheadError(f"{context} file list is absent")
    seen = set()
    for record in records:
        if not isinstance(record, dict):
            raise ValidationOverheadError(f"{context} file record is invalid")
        path = _resolve(repo, record.get("path"), context)
        key = str(path.resolve())
        if key in seen:
            raise ValidationOverheadError(f"{context} file is duplicated")
        seen.add(key)
        if _hash(path) != record.get("sha256"):
            raise ValidationOverheadError(f"{context} file hash differs: {path}")


def verify_historical_artifacts(repo: Path) -> dict[str, Any]:
    """Recheck the Phase-1 protected files without rebuilding any artifact."""
    top = repo.parents[1]
    freeze = repo / ("benchmarks/dirtygen/build/wp-dirty/"
                     "freeze-v1-20260917")
    protected_path = freeze / "protected.json"
    legacy_path = freeze / "legacy-artifacts.json"
    protected, legacy = _load(protected_path), _load(legacy_path)
    if protected.get("status") != "PASS" or legacy.get("status") != "PASS":
        raise ValidationOverheadError("historical artifact freeze is not passing")
    records = protected.get("files", [])
    if len(records) != 61:
        raise ValidationOverheadError("protected file count differs")
    for record in records:
        path = _resolve(top, record.get("path"), "protected file")
        expected = record.get("expected_sha256")
        if record.get("actual_sha256") != expected or _hash(path) != expected:
            raise ValidationOverheadError(f"protected file drift: {path}")
    snapshot = protected.get("snapshot", {})
    snapshot_path = _resolve(repo / "benchmarks/dirtygen",
                             snapshot.get("path"),
                             "protected snapshot")
    if snapshot.get("files") != 61 or _hash(snapshot_path) != \
            snapshot.get("sha256"):
        raise ValidationOverheadError("protected snapshot hash differs")

    manifest = protected.get("legacy_manifest", {})
    manifest_path = _resolve(repo, manifest.get("path"), "legacy manifest")
    artifacts = manifest.get("artifacts", [])
    if manifest.get("entries") != 43 or len(artifacts) != 43 or \
            _hash(manifest_path) != manifest.get("sha256"):
        raise ValidationOverheadError("43-entry legacy manifest differs")
    for artifact in artifacts:
        path = _resolve(top, artifact.get("path"), "legacy artifact")
        if _hash(path) != artifact.get("sha256"):
            raise ValidationOverheadError(f"legacy artifact drift: {path}")

    performance = legacy.get("old_performance_elfs", {})
    performance_records = performance.get("artifacts", [])
    rebuild_root = _resolve(
        top, performance.get("source_record", {}).get("rebuild_root"),
        "old performance rebuild root")
    if performance.get("count") != 54 or len(performance_records) != 54:
        raise ValidationOverheadError("old performance ELF count differs")
    for artifact in performance_records:
        path = rebuild_root / artifact["path"]
        if _hash(path) != artifact.get("sha256"):
            raise ValidationOverheadError(f"old performance ELF drift: {path}")

    old_epoch = legacy.get("old_epoch_artifacts", {})
    epoch_records = old_epoch.get("artifacts", [])
    if old_epoch.get("count") != 34 or len(epoch_records) != 34:
        raise ValidationOverheadError("old epoch ELF count differs")
    for artifact in epoch_records:
        path = _resolve(repo, artifact.get("elf"), "old epoch ELF")
        if _hash(path) != artifact.get("elf_sha256"):
            raise ValidationOverheadError(f"old epoch ELF drift: {path}")
    return {
        "status": "PASS", "protected_files": 61,
        "legacy_manifest_entries": 43, "old_epoch_elfs": 34,
        "old_performance_elfs": 54,
        "protected_freeze_sha256": _hash(protected_path),
        "legacy_artifacts_sha256": _hash(legacy_path),
    }


def _command_contract(command: Any) -> dict[str, Any]:
    if not isinstance(command, list) or not all(isinstance(x, str)
                                                for x in command):
        raise ValidationOverheadError("invalid TestBench command")
    contract: dict[str, Any] = {}
    for flag in COMMAND_VALUE_FLAGS:
        if command.count(flag) != 1:
            raise ValidationOverheadError(f"command requires one {flag}")
        index = command.index(flag)
        if index + 1 >= len(command):
            raise ValidationOverheadError(f"command value missing after {flag}")
        contract[flag] = command[index + 1]
    for flag in COMMAND_BOOLEAN_FLAGS:
        contract[flag] = command.count(flag) == 1
    return contract


def _sample_key(block: str, value: int, repetition: int) \
        -> tuple[str, int, int]:
    return block, value, repetition


def _checked_timing(cycles: dict[str, int], context: str) -> None:
    if cycles["harvest"] != cycles["discover"] + cycles["normalize"]:
        raise ValidationOverheadError(f"{context} harvest identity differs")
    pause = sum(cycles[name] for name in (
        "quiesce", "harvest", "rearm", "hfence", "backend_reset", "resume"))
    if cycles["pause"] != pause:
        raise ValidationOverheadError(f"{context} pause identity differs")
    if cycles["epoch"] != cycles["workload"] + cycles["pause"]:
        raise ValidationOverheadError(f"{context} epoch identity differs")


def _profile_metrics(wp: dict[str, Any], shdlt: dict[str, Any]) \
        -> dict[str, Any]:
    wc, sc = wp["cycles"], shdlt["cycles"]
    runtime_gain = wc["workload"] - sc["workload"]
    pause_penalty = sc["pause"] - wc["pause"]
    epoch_gain = wc["epoch"] - sc["epoch"]
    if epoch_gain != runtime_gain - pause_penalty:
        raise ValidationOverheadError("paired epoch-gain identity differs")
    return {
        "runtime_gain": runtime_gain,
        "pause_penalty": pause_penalty,
        "epoch_gain": epoch_gain,
        "runtime_speedup": _ratio(wc["workload"], sc["workload"]),
        "epoch_speedup": _ratio(wc["epoch"], sc["epoch"]),
        "wp_minus_shdlt_workload_instret":
            wp["workload_instret"] - shdlt["workload_instret"],
        "wp_minus_shdlt_instret_per_dirty_page": _ratio(
            wp["workload_instret"] - shdlt["workload_instret"],
            wp["canonical_dirty_pages"]),
    }


def _cross_metrics(validated: dict[str, Any],
                   measurement: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    fields = [f"{phase}_cycles" for phase in COMPARE_PHASES]
    fields.append("workload_instret")
    for field in fields:
        if field == "workload_instret":
            old, new = validated[field], measurement[field]
        else:
            phase = field.removesuffix("_cycles")
            old, new = validated["cycles"][phase], measurement["cycles"][phase]
        result[field] = {
            "validated": old, "measurement": new,
            "removed": old - new,
            "profile_speedup": _ratio(old, new),
            "remaining_fraction": _ratio(new, old),
        }
    return result


def _validated_backend(row: dict[str, Any], runtime: dict[str, Any],
                       backend: str) -> dict[str, Any]:
    cycles = {phase: row[backend]["cycles"][phase] for phase in CYCLE_PHASES}
    _checked_timing(cycles, f"validated {row['key']} {backend}")
    name = "wp-dirty" if backend == "wp-dirty" else "shdlt"
    if runtime["cycles"][name] != cycles["workload"]:
        raise ValidationOverheadError("Phase A/Phase D workload differs")
    return {
        "cycles": cycles,
        "workload_instret": runtime["instret"][name],
        "canonical_dirty_pages": row[backend]["counts"][
            "canonical_dirty_pages"],
        "counts": row[backend]["counts"],
    }


def _measurement_backend(row: dict[str, Any], backend: str) -> dict[str, Any]:
    item = row[backend]
    cycles = {phase: item[f"{phase}_cycles"] for phase in CYCLE_PHASES}
    _checked_timing(cycles, f"measurement {row['block']}/{row['value']} {backend}")
    return {
        "cycles": cycles,
        "workload_instret": item["workload_instret"],
        "canonical_dirty_pages": item["canonical_dirty_pages"],
    }


def _validated_rows(phase_a_dir: Path, phase_d_dir: Path) \
        -> dict[tuple[str, int, int], dict[str, Any]]:
    a_results = _verify_artifacts(phase_a_dir, "phase-a-results.json")
    d_results = _verify_artifacts(phase_d_dir, "phase-d-results.json")
    if a_results.get("counts") != {
            "sources": 16, "pair_groups": 8, "raw_samples": 96,
            "warmup_samples": 16, "measured_samples": 80,
            "formal_pairings": 40}:
        raise ValidationOverheadError("validated Phase A counts differ")
    if d_results.get("counts", {}).get("formal_pairings") != 40 or \
            d_results.get("counts", {}).get("independent_no_tracking_samples") != 20:
        raise ValidationOverheadError("validated Phase D counts differ")
    paired = _load(phase_a_dir / "paired-samples.json")
    runtime = _load(phase_d_dir / "runtime-attribution.json")
    a_rows = paired.get("rows", [])
    d_rows = runtime.get("rows", [])
    d_map = {_sample_key(row["block"], row["value"], row["repetition"]): row
             for row in d_rows}
    if len(a_rows) != 40 or len(d_map) != 40:
        raise ValidationOverheadError("validated rows do not close at 40")
    result = {}
    for row in a_rows:
        key = _sample_key(row["block"], row["value"], row["repetition"])
        if key in result or key not in d_map:
            raise ValidationOverheadError("validated key is duplicate/missing")
        reference = d_map[key]
        backends = {backend: _validated_backend(row, reference, backend)
                    for backend in BACKENDS}
        metrics = _profile_metrics(backends["wp-dirty"], backends["shdlt"])
        for field in ("runtime_gain", "pause_penalty", "epoch_gain",
                      "runtime_speedup", "epoch_speedup"):
            _equal(metrics[field], row["metrics"][field],
                   f"validated formal metric differs: {field}")
        result[key] = {
            "block": row["block"], "value": row["value"],
            "repetition": row["repetition"], "seed": row["seed"],
            "backends": backends, "metrics": metrics,
            "no_tracking": {
                "scope": reference["reference_scope"],
                "workload_cycles": reference["cycles"]["no-tracking"],
                "workload_instret": reference["instret"]["no-tracking"],
            },
        }
    if set(result) != {(block, value, repetition) for block in BLOCKS
                       for value in VALUES for repetition in range(5)}:
        raise ValidationOverheadError("validated logical key set differs")
    return result


def _measurement_rows(directory: Path) \
        -> tuple[dict[tuple[str, int, int], dict[str, Any]], dict[str, Any],
                 dict[tuple[str, int, str], dict[str, Any]]]:
    manifest_path = directory / "manifest.json"
    manifest = _load(manifest_path)
    results = _load(directory / "campaign-results.json")
    pairing = _load(directory / "pairing-index.json")
    artifacts = _load(directory / "artifact-manifest.json")
    if manifest.get("schema") != campaign.H1_SCHEMA or \
            manifest.get("status") != "PASS" or \
            manifest.get("suite") != campaign.H1_SUITE:
        raise ValidationOverheadError("measurement campaign is not passing")
    expected_counts = {
        "processes": 16, "raw_samples": 96, "measured_samples": 80,
        "pair_groups": 8, "formal_pairings": 40,
        "trace_sources": 0, "not_collected_trace_sources": 16,
    }
    if any(results.get(field) != value for field, value in expected_counts.items()):
        raise ValidationOverheadError("measurement result counts differ")
    for field, filename in (
            ("artifact_manifest_sha256", "artifact-manifest.json"),
            ("static_audit_sha256", "static-audit.json"),
            ("pairing_index_sha256", "pairing-index.json"),
            ("campaign_results_sha256", "campaign-results.json")):
        if manifest.get(field) != _hash(directory / filename):
            raise ValidationOverheadError(f"measurement {filename} hash differs")
    if pairing.get("status") != "PASS" or \
            pairing.get("formal_pairing_count") != 40 or \
            len(pairing.get("pairings", [])) != 40:
        raise ValidationOverheadError("measurement pairings do not close")
    if artifacts.get("status") != "PASS" or \
            artifacts.get("artifact_count") != 8:
        raise ValidationOverheadError("measurement artifact manifest differs")
    rows = {}
    for row in pairing["pairings"]:
        if row.get("validation_profile") != "measurement" or \
                row.get("mode") != "architecture" or \
                row.get("profile") != "single" or \
                row.get("workload") != "unique" or \
                row.get("hart_count") != 1 or row.get("seed") != 2:
            raise ValidationOverheadError("measurement pairing identity differs")
        key = _sample_key(row["block"], row["value"], row["repetition"])
        if key in rows:
            raise ValidationOverheadError("duplicate measurement pairing")
        backends = {backend: _measurement_backend(row, backend)
                    for backend in BACKENDS}
        rows[key] = {
            "block": row["block"], "value": row["value"],
            "repetition": row["repetition"], "seed": row["seed"],
            "backends": backends,
            "metrics": _profile_metrics(backends["wp-dirty"],
                                        backends["shdlt"]),
        }
    expected_keys = {(block, value, repetition) for block in BLOCKS
                     for value in VALUES for repetition in range(5)}
    if set(rows) != expected_keys:
        raise ValidationOverheadError("measurement logical key set differs")
    source_map: dict[tuple[str, int, str], dict[str, Any]] = {}
    artifact_map = artifacts["artifacts"]
    for source in manifest.get("sources", []):
        if source.get("role") != "primary":
            raise ValidationOverheadError("measurement includes non-primary source")
        source_key = (source.get("block"), source.get("value"),
                      source.get("backend"))
        if source_key in source_map:
            raise ValidationOverheadError("duplicate measurement source")
        report_path = _resolve(directory.parents[3], source.get("report"),
                               "measurement report")
        elf_path = _resolve(directory.parents[3], source.get("elf"),
                            "measurement ELF")
        console_path = _resolve(directory.parents[3], source.get("console"),
                                "measurement console")
        for path, field in ((report_path, "report_sha256"),
                            (elf_path, "elf_sha256"),
                            (console_path, "console_sha256")):
            if _hash(path) != source.get(field):
                raise ValidationOverheadError(
                    f"measurement source {field} differs")
        report = _load(report_path)
        artifact = artifact_map[source["configuration"]]
        selection = campaign.Selection(
            campaign.Configuration(source["configuration"], "single",
                                   "unique", source["value"], 1),
            source["backend"])
        item = {"metadata": source, "report": report}
        campaign.h1_validate_source_identity(
            item, artifact, selection, source["block"])
        source_map[source_key] = item
    if len(source_map) != 16:
        raise ValidationOverheadError("measurement source count differs")
    return rows, manifest, source_map


def _validated_sources(repo: Path, freeze: Path) \
        -> tuple[dict[tuple[str, int, str], dict[str, Any]], dict[str, Any]]:
    inputs, subset = phase_a.load_freeze(freeze)
    item = inputs.get("inputs", {}).get("formal_campaign_manifest", {})
    campaign_path = _resolve(repo, item.get("path"), "formal campaign")
    if _hash(campaign_path) != item.get("sha256"):
        raise ValidationOverheadError("formal campaign hash differs")
    manifest = _load(campaign_path)
    pairs = phase_a._allowlisted_pairs(manifest, subset, repo)
    sources: dict[tuple[str, int, str], dict[str, Any]] = {}
    for pair in pairs:
        for source in pair["sources"]:
            try:
                loaded = compare.load_source(source, reparse=False)
            except compare.ComparisonError as error:
                raise ValidationOverheadError(str(error)) from error
            key = (pair["block"], pair["value"], source["backend"])
            if key in sources:
                raise ValidationOverheadError("duplicate validated source")
            sources[key] = loaded
    if len(sources) != 16:
        raise ValidationOverheadError("validated source count differs")
    return sources, manifest


def _mapped_value(sample: dict[str, Any], field: str,
                  profile: str) -> Any:
    if field == "fault_pte_state_errors":
        return sample.get("fault_pte_state_errors" if profile == "measurement"
                          else "fault_pte_errors")
    if field == "rearm_function_errors":
        return sample.get("rearm_function_errors" if profile == "measurement"
                          else "rearm_errors")
    return sample.get(field)


FUNCTION_FIELDS = (
    "sample", "warmup", "repetition", "pattern", "tracked_pages",
    "dirty_pages", "operations", "hart_count", "canonical_bitmap0",
    "canonical_bitmap1", "expected_bitmap0", "expected_bitmap1",
    "canonical_dirty_pages", "missing", "extra", "actual_cause",
    "initial_pte_errors", "pte_errors", "data_errors", "control_errors",
    "timing_errors", "invalid_log_entries", "reserved_bit_errors",
    "index_errors", "rearm_pages", "reprotect_pages", "hfence_acks",
    "reset_acks", "status", "fault_gpa_errors", "fault_pte_state_errors",
    "rearm_function_errors", "logger_event_errors", "wp_faults",
    "unique_faults", "duplicate_faults", "pte_transitions", "fault_hfences",
    "retry_count", "raw_log_entries", "committed_log_entries", "duplicates",
    "idx_before", "idx_after", "idx_reset", "d_transitions",
    "committed_appends", "pte_cas_attempts", "cas_retries",
)


def functional_signature(sample: dict[str, Any], profile: str) \
        -> dict[str, Any]:
    if profile not in PROFILES:
        raise ValidationOverheadError("unknown validation profile")
    if profile == "measurement":
        status = sample.get("collection_status")
        if not isinstance(status, dict):
            raise ValidationOverheadError("measurement collection status absent")
        for field in NOT_COLLECTED:
            if sample.get(field) is not None or \
                    status.get(field) != "NOT_COLLECTED":
                raise ValidationOverheadError(
                    f"measurement {field} is not explicitly NOT_COLLECTED")
    return {field: _mapped_value(sample, field, profile)
            for field in FUNCTION_FIELDS}


def _measured_samples(item: dict[str, Any], profile: str) \
        -> dict[int, dict[str, Any]]:
    samples = item["report"]["samples"]["samples"]
    warmups = [row for row in samples if row.get("warmup")]
    measured = {row.get("repetition"): row for row in samples
                if not row.get("warmup")}
    if len(samples) != 6 or len(warmups) != 1 or len(measured) != 5 or \
            set(measured) != set(range(5)):
        raise ValidationOverheadError(f"{profile} sample sequence differs")
    return measured


def validate_cross_profile_sources(
        validated: dict[tuple[str, int, str], dict[str, Any]],
        measurement: dict[tuple[str, int, str], dict[str, Any]]) \
        -> dict[str, Any]:
    if set(validated) != set(measurement):
        raise ValidationOverheadError("cross-profile source keys differ")
    checks = 0
    heads: dict[str, Any] = {}
    for key in sorted(validated):
        old, new = validated[key], measurement[key]
        om, nm = old["metadata"], new["metadata"]
        if om.get("heads", {}).get("naxsoftware") == \
                nm.get("heads", {}).get("naxsoftware"):
            raise ValidationOverheadError("profile NaxSoftware HEADs must differ")
        for repository in ("vexiiriscv", "spike", "rvls"):
            if om.get("heads", {}).get(repository) != \
                    nm.get("heads", {}).get(repository):
                raise ValidationOverheadError(
                    f"cross-profile {repository} HEAD differs")
        for field in ("gitlinks", "workload_sha256", "timed_window_sha256",
                      "address_layout", "cpu_configuration", "seed"):
            if om.get(field) != nm.get(field):
                raise ValidationOverheadError(
                    f"cross-profile source differs in {field}")
        if _command_contract(om.get("command")) != \
                _command_contract(nm.get("command")):
            raise ValidationOverheadError("cross-profile TestBench contract differs")
        old_rows = _measured_samples(old, "validated")
        new_rows = _measured_samples(new, "measurement")
        for repetition in range(5):
            if functional_signature(old_rows[repetition], "validated") != \
                    functional_signature(new_rows[repetition], "measurement"):
                raise ValidationOverheadError(
                    f"cross-profile functional signature differs: {key}/r{repetition}")
            checks += 1
        heads.setdefault("validated", om["heads"])
        heads.setdefault("measurement", nm["heads"])
    return {"status": "PASS", "source_pairs": len(validated),
            "sample_signatures": checks, "heads": heads}


def _summary(values: list[int | float | None]) -> dict[str, Any]:
    return compare.summarize(values)


def _get(row: dict[str, Any], path: tuple[str, ...]) -> Any:
    value: Any = row
    for part in path:
        value = value[part]
    return value


def build_rows(validated: dict[tuple[str, int, int], dict[str, Any]],
               measurement: dict[tuple[str, int, int], dict[str, Any]]) \
        -> list[dict[str, Any]]:
    if set(validated) != set(measurement):
        raise ValidationOverheadError("cross-profile logical keys differ")
    rows = []
    for key in sorted(validated):
        old, new = validated[key], measurement[key]
        if old["seed"] != new["seed"]:
            raise ValidationOverheadError("cross-profile seed differs")
        for backend in BACKENDS:
            if old["backends"][backend]["canonical_dirty_pages"] != \
                    new["backends"][backend]["canonical_dirty_pages"]:
                raise ValidationOverheadError("canonical page count differs")
        reference = old["no_tracking"]
        if reference.get("scope") != "REFERENCE_ONLY":
            raise ValidationOverheadError("NO_TRACKING is not REFERENCE_ONLY")
        references = {}
        for profile, profile_row in (("validated", old),
                                     ("measurement", new)):
            references[profile] = {}
            for backend in BACKENDS:
                item = profile_row["backends"][backend]
                pages = item["canonical_dirty_pages"]
                references[profile][backend] = {
                    "scope": "REFERENCE_ONLY",
                    "workload_cycles_delta":
                        item["cycles"]["workload"] -
                        reference["workload_cycles"],
                    "workload_cycles_ratio": _ratio(
                        item["cycles"]["workload"],
                        reference["workload_cycles"]),
                    "workload_cycles_delta_per_dirty_page": _ratio(
                        item["cycles"]["workload"] -
                        reference["workload_cycles"], pages),
                    "workload_instret_delta":
                        item["workload_instret"] -
                        reference["workload_instret"],
                    "workload_instret_ratio": _ratio(
                        item["workload_instret"],
                        reference["workload_instret"]),
                    "workload_instret_delta_per_dirty_page": _ratio(
                        item["workload_instret"] -
                        reference["workload_instret"], pages),
                }
        rows.append({
            "key": f"{key[0]}/unique/h1/{key[1]}/s2/r{key[2]}",
            "block": key[0], "value": key[1], "repetition": key[2],
            "seed": 2,
            "validated": old,
            "measurement": new,
            "cross_profile": {
                backend: _cross_metrics(old["backends"][backend],
                                        new["backends"][backend])
                for backend in BACKENDS
            },
            "no_tracking": reference,
            "no_tracking_reference": references,
        })
    return rows


def summarize_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    groups = []
    within_paths = {
        "runtime_gain": ("metrics", "runtime_gain"),
        "pause_penalty": ("metrics", "pause_penalty"),
        "epoch_gain": ("metrics", "epoch_gain"),
        "runtime_speedup": ("metrics", "runtime_speedup"),
        "epoch_speedup": ("metrics", "epoch_speedup"),
        "wp_minus_shdlt_workload_instret":
            ("metrics", "wp_minus_shdlt_workload_instret"),
        "wp_minus_shdlt_instret_per_dirty_page":
            ("metrics", "wp_minus_shdlt_instret_per_dirty_page"),
    }
    for value in VALUES:
        for block in (*BLOCKS, "combined"):
            selected = [row for row in rows if row["value"] == value and
                        (block == "combined" or row["block"] == block)]
            expected = 10 if block == "combined" else 5
            if len(selected) != expected:
                raise ValidationOverheadError("summary cardinality differs")
            within = {}
            for profile in PROFILES:
                within[profile] = {
                    name: _summary([_get(row[profile], path)
                                    for row in selected])
                    for name, path in within_paths.items()
                }
                for backend in BACKENDS:
                    for phase in CYCLE_PHASES:
                        within[profile][f"{backend}.{phase}_cycles"] = _summary([
                            row[profile]["backends"][backend]["cycles"][phase]
                            for row in selected])
                    within[profile][f"{backend}.workload_instret"] = _summary([
                        row[profile]["backends"][backend]["workload_instret"]
                        for row in selected])
            cross = {}
            for backend in BACKENDS:
                cross[backend] = {}
                for metric in (*[f"{phase}_cycles" for phase in COMPARE_PHASES],
                               "workload_instret"):
                    cross[backend][metric] = {
                        name: _summary([
                            row["cross_profile"][backend][metric][name]
                            for row in selected])
                        for name in ("validated", "measurement", "removed",
                                     "profile_speedup", "remaining_fraction")
                    }
            reference = {}
            for profile in PROFILES:
                reference[profile] = {}
                for backend in BACKENDS:
                    reference[profile][backend] = {
                        metric: _summary([
                            row["no_tracking_reference"][profile][backend][metric]
                            for row in selected])
                        for metric in (
                            "workload_cycles_delta", "workload_cycles_ratio",
                            "workload_cycles_delta_per_dirty_page",
                            "workload_instret_delta", "workload_instret_ratio",
                            "workload_instret_delta_per_dirty_page")
                    }
            groups.append({
                "value": value, "block": block,
                "pairing_count": expected, "within_profile": within,
                "cross_profile": cross,
                "no_tracking_reference": {
                    "scope": "REFERENCE_ONLY", "profiles": reference,
                },
            })
    return {"schema": SUMMARY_SCHEMA, "status": "PASS", "groups": groups}


def _combined(summary: dict[str, Any], value: int) -> dict[str, Any]:
    selected = [item for item in summary["groups"]
                if item["value"] == value and item["block"] == "combined"]
    if len(selected) != 1:
        raise ValidationOverheadError("combined summary is absent/duplicate")
    return selected[0]


def _fmt(value: Any, digits: int = 2) -> str:
    if value is None:
        return "null"
    if isinstance(value, int) or float(value).is_integer():
        return f"{int(value):,}"
    return f"{value:,.{digits}f}"


def make_report(summary: dict[str, Any], separation: dict[str, Any],
                cross_check: dict[str, Any], gate_result: dict[str, Any]) -> str:
    lines = [
        "# WP/SHDLT validation-overhead comparison",
        "",
        "Status: **PASS**. This report compares frozen validated data with the independently collected measurement profile. It does not subtract estimated cycles and did not run simulation.",
        "",
        "## Paired results",
        "",
        "All entries are medians of ten matched E0/E1 repetitions. Ratios are computed per repetition before aggregation.",
        "",
        "| pages | profile | WP runtime | SHDLT runtime | runtime speedup | WP pause | SHDLT pause | WP epoch | SHDLT epoch | epoch speedup |",
        "|---:|:---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for value in VALUES:
        group = _combined(summary, value)
        for profile in PROFILES:
            metrics = group["within_profile"][profile]
            lines.append("| {value} | {profile} | {wpr} | {shr} | {rs}× | {wpp} | {shp} | {wpe} | {she} | {es}× |".format(
                value=value, profile=profile,
                wpr=_fmt(metrics["wp-dirty.workload_cycles"]["median"]),
                shr=_fmt(metrics["shdlt.workload_cycles"]["median"]),
                rs=_fmt(metrics["runtime_speedup"]["median"]),
                wpp=_fmt(metrics["wp-dirty.pause_cycles"]["median"]),
                shp=_fmt(metrics["shdlt.pause_cycles"]["median"]),
                wpe=_fmt(metrics["wp-dirty.epoch_cycles"]["median"]),
                she=_fmt(metrics["shdlt.epoch_cycles"]["median"]),
                es=_fmt(metrics["epoch_speedup"]["median"])))
    lines += ["", "## Validation cost removed", "",
              "Positive `removed` values mean the measurement profile used fewer cycles/instructions.", "",
              "| pages | backend | workload removed | instret removed | harvest removed | rearm removed | pause removed | epoch removed | remaining rearm |",
              "|---:|:---|---:|---:|---:|---:|---:|---:|---:|"]
    for value in VALUES:
        group = _combined(summary, value)
        for backend in BACKENDS:
            cross = group["cross_profile"][backend]
            lines.append("| {value} | {backend} | {work} | {inst} | {harvest} | {rearm} | {pause} | {epoch} | {remain} |".format(
                value=value, backend=backend,
                work=_fmt(cross["workload_cycles"]["removed"]["median"]),
                inst=_fmt(cross["workload_instret"]["removed"]["median"]),
                harvest=_fmt(cross["harvest_cycles"]["removed"]["median"]),
                rearm=_fmt(cross["rearm_cycles"]["removed"]["median"]),
                pause=_fmt(cross["pause_cycles"]["removed"]["median"]),
                epoch=_fmt(cross["epoch_cycles"]["removed"]["median"]),
                remain=_fmt(cross["rearm_cycles"]["measurement"]["median"])))
    m128 = _combined(summary, 128)
    validated_instret = m128["within_profile"]["validated"][
        "wp_minus_shdlt_instret_per_dirty_page"]["median"]
    measurement_instret = m128["within_profile"]["measurement"][
        "wp_minus_shdlt_instret_per_dirty_page"]["median"]
    wp_rearm = m128["cross_profile"]["wp-dirty"]["rearm_cycles"]
    sh_rearm = m128["cross_profile"]["shdlt"]["rearm_cycles"]
    harvest_penalty = (m128["within_profile"]["measurement"][
        "shdlt.harvest_cycles"]["median"] -
        m128["within_profile"]["measurement"][
            "wp-dirty.harvest_cycles"]["median"])
    removed = [item for item in separation.get("checks", [])
               if str(item.get("measurement_action", "")).startswith(
                   ("DO_NOT_EXECUTE", "MOVE_AFTER"))]
    retained = [item for item in separation.get("checks", [])
                if item not in removed]
    lines += [
        "", "## Required questions", "",
        f"- The frozen separation map contains {len(removed)} moved/disabled test checks and {len(retained)} retained functional/interface/oracle operations. Removed hot-path checks include the register sentinel, exact test-store PC, full-PTE template comparisons, transient fault mirrors, the second single-hart accounting pass, and rearm pre-state/readback validation. Real cause/GPA recovery, W/D classification, bitmap/PTE atomics, logger prefix validation, canonicalization, synchronization, retry, and final oracle remain.",
        f"- WP extra retired instructions per dirty page changed from {_fmt(validated_instret)} to {_fmt(measurement_instret)} relative to SHDLT.",
        f"- At 128 pages, WP rearm changed from {_fmt(wp_rearm['validated']['median'])} to {_fmt(wp_rearm['measurement']['median'])} cycles (removed {_fmt(wp_rearm['removed']['median'])}); SHDLT changed from {_fmt(sh_rearm['validated']['median'])} to {_fmt(sh_rearm['measurement']['median'])} cycles (removed {_fmt(sh_rearm['removed']['median'])}).",
        f"- With the two-pass logger consumer retained, the 128-page measurement SHDLT-minus-WP harvest penalty is {_fmt(harvest_penalty)} cycles. It includes the retained INDEX-bounded copy, decode, validation, deduplication, and bitmap construction interface.",
        f"- Cross-profile functional equality passed for {cross_check['sample_signatures']} backend samples. Phase-4 gate remains {gate_result['status']} with {gate_result['mode_pairs']} architecture/RVLS mode pairs, zero mismatches, zero attribution errors, zero open lifecycles, and zero final-drain residue.",
        "- Mechanism/interface work that remains measured includes WP trap/restore, bitmap and PTE AMOs, targeted HFENCE, retry; SHDLT hardware tracking plus the retained two-pass software harvest; and real PTE read-modify-write, publication, epoch HFENCE/reset/resume. Existing phase counters cannot isolate individual trap, AMO, HFENCE, CAS, logger-store, cache, or pipeline latency.",
        "- NO_TRACKING is used only as a compatible `GUEST_WORKLOAD_ONLY / REFERENCE_ONLY` baseline. It is not a third backend, has no epoch metrics, and does not affect PASS.",
        "- Historical ELF, reports, manifests and gitlinks were hash-checked in place. Validated and measurement NaxSoftware HEADs intentionally differ; VexiiRiscv, Spike, RVLS and top-level gitlinks match.",
        "", "## Evidence boundary", "",
        "The measurement profile intentionally does not collect five validation-only fields. They remain JSON `null` with explicit `NOT_COLLECTED` status and are covered by the validated profile, static ELF audits, final out-of-window oracle, and the Phase-4 RVLS trace gate as documented by the separation map. No absent diagnostic is represented as zero.",
        "",
    ]
    return "\n".join(lines)


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    fields = [
        "block", "value", "repetition", "profile", "backend",
        *[f"{phase}_cycles" for phase in CYCLE_PHASES],
        "workload_instret", "runtime_speedup", "epoch_speedup",
        "validation_workload_removed", "validation_instret_removed",
        "validation_harvest_removed", "validation_rearm_removed",
        "validation_pause_removed", "validation_epoch_removed",
        "no_tracking_scope", "no_tracking_workload_delta",
    ]
    with path.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            for profile in PROFILES:
                for backend in BACKENDS:
                    item = row[profile]["backends"][backend]
                    cross = row["cross_profile"][backend]
                    reference = row["no_tracking_reference"][profile][backend]
                    writer.writerow({
                        "block": row["block"], "value": row["value"],
                        "repetition": row["repetition"], "profile": profile,
                        "backend": backend,
                        **{f"{phase}_cycles": item["cycles"][phase]
                           for phase in CYCLE_PHASES},
                        "workload_instret": item["workload_instret"],
                        "runtime_speedup": row[profile]["metrics"][
                            "runtime_speedup"],
                        "epoch_speedup": row[profile]["metrics"][
                            "epoch_speedup"],
                        "validation_workload_removed": cross[
                            "workload_cycles"]["removed"],
                        "validation_instret_removed": cross[
                            "workload_instret"]["removed"],
                        "validation_harvest_removed": cross[
                            "harvest_cycles"]["removed"],
                        "validation_rearm_removed": cross[
                            "rearm_cycles"]["removed"],
                        "validation_pause_removed": cross[
                            "pause_cycles"]["removed"],
                        "validation_epoch_removed": cross[
                            "epoch_cycles"]["removed"],
                        "no_tracking_scope": reference["scope"],
                        "no_tracking_workload_delta": reference[
                            "workload_cycles_delta"],
                    })


def _git_head(path: Path) -> str:
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=path,
                          check=True, text=True,
                          stdout=subprocess.PIPE).stdout.strip()


def analyze(repo: Path, phase0: Path, phase1: Path, phase2: Path,
            phase3: Path, phase4: Path, phase5: Path, phase_a_dir: Path,
            phase_c_dir: Path, phase_d_dir: Path) \
        -> tuple[dict[str, Any], dict[str, Any], str, dict[str, Any]]:
    p1 = _verify_artifacts(phase1, "phase1-results.json")
    p2 = _verify_artifacts(phase2, "phase2-results.json")
    p3 = _load(phase3 / "phase3-results.json")
    if p3.get("status") != "PASS" or p3.get("measurement_artifacts") != 34:
        raise ValidationOverheadError("Phase 3 implementation evidence differs")
    p4 = _load(phase4 / "gate-results.json")
    expected_gate = {
        "status": "PASS", "processes": 16, "raw_samples": 96,
        "measured_samples": 80, "mode_pairs": 8, "backend_pairs": 8,
        "trace_sources": 16, "rvls_mismatches": 0,
        "attribution_errors": 0, "open_lifecycles": 0,
        "final_drain_residue": 0,
    }
    if any(p4.get(field) != value for field, value in expected_gate.items()):
        raise ValidationOverheadError("Phase 4 RVLS gate evidence differs")
    phase4_manifest = _load(phase4 / "manifest.json")
    phase5_manifest = _load(phase5 / "manifest.json")
    if phase5_manifest.get("provenance", {}).get("phase4", {}).get(
            "gate_results", {}) != p4:
        raise ValidationOverheadError("Phase 5 does not preserve Phase 4 gate")
    phase_c_results = _verify_artifacts(
        phase_c_dir, "phase-c-results.json")
    if phase_c_results.get("next_phase") != "PHASE_D_READY":
        raise ValidationOverheadError("Phase C is not ready")
    classification = _load(phase_c_dir / "cost-classification.json")
    if classification.get("status") != "PASS":
        raise ValidationOverheadError("Phase C classification is not passing")
    separation = _load(phase2 / "check-separation-map.json")
    if separation.get("schema") != \
            "shdlt-dirtygen-validation-overhead-check-separation-map-v1" or \
            len(separation.get("checks", [])) != 24:
        raise ValidationOverheadError("check-separation map differs")

    validated = _validated_rows(phase_a_dir, phase_d_dir)
    measurement, measurement_manifest, measurement_sources = \
        _measurement_rows(phase5)
    _verify_file_list(repo, measurement_manifest.get("provenance", {}).get(
        "phase3", {}).get("files"), "Phase 3 evidence")
    _verify_file_list(repo, measurement_manifest.get("provenance", {}).get(
        "phase4", {}).get("files"), "Phase 4 evidence")
    validated_sources, validated_manifest = _validated_sources(repo, phase0)
    source_check = validate_cross_profile_sources(
        validated_sources, measurement_sources)
    historical = verify_historical_artifacts(repo)
    rows = build_rows(validated, measurement)
    summary = summarize_rows(rows)
    report = make_report(summary, separation, source_check, p4)
    top = repo.parents[1]
    inputs = {
        "schema": INPUT_SCHEMA, "status": "PASS",
        "analysis_naxsoftware_head": _git_head(repo),
        "tested_heads": {
            "validated": validated_manifest["provenance"]["heads"],
            "measurement": measurement_manifest["provenance"]["heads"],
        },
        "tested_source_fingerprints": {
            "validated": validated_manifest["provenance"]["source"]["digest"],
            "measurement": measurement_manifest["provenance"]["source"][
                "digest"],
        },
        "current_work_heads": {
            "vexiiriscv": _git_head(top),
            "naxsoftware": _git_head(repo),
            "spike": _git_head(top / "ext/riscv-isa-sim"),
            "rvls": _git_head(top / "ext/rvls"),
        },
        "current_gitlinks": {
            name: campaign.gitlink(top, name)
            for name in campaign.EXPECTED_GITLINKS
        },
        "inputs": {
            name: {"path": str(path), "sha256": _hash(path)}
            for name, path in {
                "phase1_results": phase1 / "phase1-results.json",
                "phase2_results": phase2 / "phase2-results.json",
                "phase2_separation": phase2 / "check-separation-map.json",
                "phase3_results": phase3 / "phase3-results.json",
                "phase4_results": phase4 / "gate-results.json",
                "phase4_manifest": phase4 / "manifest.json",
                "phase5_results": phase5 / "campaign-results.json",
                "phase5_manifest": phase5 / "manifest.json",
                "phase5_pairing_index": phase5 / "pairing-index.json",
                "phase_a_results": phase_a_dir / "phase-a-results.json",
                "phase_c_classification": phase_c_dir /
                    "cost-classification.json",
                "phase_d_results": phase_d_dir / "phase-d-results.json",
                "phase_d_attribution": phase_d_dir / "runtime-attribution.json",
            }.items()
        },
        "historical_tool_hash_policy": {
            "measurement_source_fingerprint":
                measurement_manifest["provenance"]["source"]["digest"],
            "runner_sha256": next(
                item["sha256"] for item in
                measurement_manifest["provenance"]["source"]["files"]
                if item["path"].endswith(
                    "tools/run_dirtygen_wp_validation_overhead.py")),
            "current_runner_match_not_required": True,
        },
        "profile_contract": p1.get("checks"),
        "phase2_contract": p2.get("checks"),
        "phase4_manifest_sha256": _hash(phase4 / "manifest.json"),
        "historical_artifacts": historical,
    }
    document = {
        "schema": SCHEMA, "status": "PASS",
        "scope": "H1 UNIQUE/1,8,32,128 validated-vs-measurement",
        "counts": {
            "logical_pairing_keys": 40,
            "validated_sources": 16, "validated_raw_samples": 96,
            "validated_measured_samples": 80,
            "validated_formal_backend_pairings": 40,
            "measurement_sources": 16, "measurement_raw_samples": 96,
            "measurement_measured_samples": 80,
            "measurement_formal_backend_pairings": 40,
            "within_profile_pairings": 80,
            "same_backend_cross_profile_pairings": 80,
            "cross_profile_functional_signatures":
                source_check["sample_signatures"],
            "independent_no_tracking_samples": 20,
            "no_tracking_reference_joins": 160,
            "phase4_architecture_rvls_mode_pairs": 8,
            "protected_files": historical["protected_files"],
            "legacy_manifest_entries": historical["legacy_manifest_entries"],
            "old_epoch_elfs": historical["old_epoch_elfs"],
            "old_performance_elfs": historical["old_performance_elfs"],
        },
        "compatibility": {
            "cross_profile": source_check,
            "naxsoftware_head_may_differ": True,
            "full_elf_sha_may_differ": True,
            "vexiiriscv_spike_rvls_heads_match": True,
            "gitlinks_match": True,
            "guest_timed_layout_cpu_seed_contract_match": True,
            "not_collected_fields": list(NOT_COLLECTED),
        },
        "phase4_gate": p4,
        "rows": rows,
    }
    results = {
        "schema": RESULT_SCHEMA, "status": "PASS",
        "next_stop": "VALIDATION_OVERHEAD_ANALYSIS_COMPLETE",
        "counts": document["counts"],
        "checks": {
            "phase1_2_3_evidence": "PASS",
            "phase4_rvls_gate": "8/8 PASS",
            "validated_source_and_report_hashes": "16/16 PASS",
            "measurement_source_and_report_hashes": "16/16 PASS",
            "profile_within_backend_pairings": "80/80 PASS",
            "same_backend_cross_profile_pairings": "80/80 PASS",
            "cross_profile_functional_signatures": "80/80 PASS",
            "timing_contract_v2": "160/160 backend samples PASS",
            "no_tracking_contract": "20 independent samples / REFERENCE_ONLY",
            "historical_tested_source_distinguished_from_analysis_head": "PASS",
            "historical_artifacts": "61/61 protected, 43/43 manifest, 34/34 old epoch, 54/54 old performance PASS",
            "testbench_started": False,
            "console_reparsed": False,
            "elf_rebuilt": False,
            "original_results_modified": False,
        },
    }
    return inputs, document, report, {"summary": summary, "results": results}


def write_outputs(output: Path, inputs: dict[str, Any],
                  document: dict[str, Any], report: str,
                  extra: dict[str, Any]) -> None:
    if output.exists():
        raise ValidationOverheadError(f"refusing to overwrite output {output}")
    output.mkdir(parents=True)
    gate.atomic_json(output / "validation-overhead-inputs.json", inputs)
    gate.atomic_json(output / "validation-overhead-paired-samples.json",
                     document)
    _write_csv(output / "validation-overhead-paired-samples.csv",
               document["rows"])
    gate.atomic_json(output / "validation-overhead-summary.json",
                     extra["summary"])
    (output / "WP_SHDLT_VALIDATION_OVERHEAD_REPORT.md").write_text(report)
    results = extra["results"]
    results["artifacts"] = {
        name: _hash(output / name) for name in (
            "validation-overhead-inputs.json",
            "validation-overhead-paired-samples.json",
            "validation-overhead-paired-samples.csv",
            "validation-overhead-summary.json",
            "WP_SHDLT_VALIDATION_OVERHEAD_REPORT.md",
        )
    }
    gate.atomic_json(output / "validation-overhead-results.json", results)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    repo_default = Path(__file__).resolve().parents[3]
    build = repo_default / "benchmarks/dirtygen/build/wp-dirty"
    parser.add_argument("--repo", type=Path, default=repo_default)
    parser.add_argument("--phase0", type=Path, default=build /
                        "cost-attribution-phase0-freeze-v1-20260922")
    parser.add_argument("--phase1", type=Path, default=build /
                        "validation-overhead-phase1-config-v1-20260923")
    parser.add_argument("--phase2", type=Path, default=build /
                        "validation-overhead-phase2-separation-v1-20260923")
    parser.add_argument("--phase3", type=Path, default=build /
                        "validation-overhead-phase3-implementation-v1-20260923")
    parser.add_argument("--phase4", type=Path, default=build /
                        "validation-overhead-phase4-gate-v1-20260923-rerun1")
    parser.add_argument("--phase5", type=Path, default=build /
                        "validation-overhead-h1-unique-v1-20260923")
    parser.add_argument("--phase-a", type=Path, default=build /
                        "cost-attribution-phase-a-v1-20260922")
    parser.add_argument("--phase-c", type=Path, default=build /
                        "cost-attribution-phase-c-v1-20260922")
    parser.add_argument("--phase-d", type=Path, default=build /
                        "cost-attribution-phase-d-v1-20260922")
    parser.add_argument("--output", type=Path, default=build /
                        "validation-overhead-phase6-comparison-v1-20260924")
    args = parser.parse_args(argv)
    try:
        inputs, document, report, extra = analyze(
            args.repo.resolve(), args.phase0.resolve(), args.phase1.resolve(),
            args.phase2.resolve(), args.phase3.resolve(), args.phase4.resolve(),
            args.phase5.resolve(), args.phase_a.resolve(),
            args.phase_c.resolve(), args.phase_d.resolve())
        write_outputs(args.output.resolve(), inputs, document, report, extra)
        print("WP/SHDLT validation overhead: PASS (40 logical pairings)")
        return 0
    except (ValidationOverheadError, OSError, KeyError, TypeError, ValueError,
            subprocess.CalledProcessError) as error:
        print(f"WP/SHDLT validation overhead: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

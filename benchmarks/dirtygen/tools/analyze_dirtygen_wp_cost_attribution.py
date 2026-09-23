#!/usr/bin/env python3
"""Extract paired H1 UNIQUE WP/SHDLT cost-attribution data."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import sys
from pathlib import Path
from typing import Any

import dirtygen_wp_epoch_compare as compare
import run_dirtygen_wp_epoch_gate as gate


INPUT_SCHEMA = "shdlt-wp-cost-attribution-phase0-inputs-v1"
SUBSET_SCHEMA = "shdlt-wp-cost-attribution-phase0-source-subset-v1"
FREEZE_SCHEMA = "shdlt-wp-cost-attribution-phase0-freeze-results-v1"
PAIRED_SCHEMA = "shdlt-wp-cost-attribution-paired-samples-v1"
SUMMARY_SCHEMA = "shdlt-wp-cost-attribution-summary-v1"
RESULT_SCHEMA = "shdlt-wp-cost-attribution-phase-a-results-v1"
VALUES = (1, 8, 32, 128)
PHASES = ("workload", "pause", "epoch", "quiesce", "discover",
          "normalize", "harvest", "rearm", "hfence", "backend_reset",
          "resume")


class AttributionError(RuntimeError):
    pass


def _load(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise AttributionError(f"cannot load {path}: {error}") from error
    if not isinstance(value, dict):
        raise AttributionError(f"{path} is not a JSON object")
    return value


def _hash(path: Path) -> str:
    if not path.is_file():
        raise AttributionError(f"input does not exist: {path}")
    return gate.sha256(path)


def _ratio(numerator: int | float | None,
           denominator: int | float | None) -> float | None:
    if numerator is None or denominator in (None, 0):
        return None
    return numerator / denominator


def _integer(sample: dict[str, Any], field: str,
             unavailable: list[str], prefix: str) -> int | None:
    if field not in sample:
        unavailable.append(f"{prefix}.{field}")
        return None
    value = sample[field]
    if not isinstance(value, int) or isinstance(value, bool):
        raise AttributionError(f"{prefix}.{field} is not an integer")
    return value


def _equal(actual: Any, expected: Any, message: str) -> None:
    if isinstance(actual, float) or isinstance(expected, float):
        if not math.isclose(actual, expected, rel_tol=0.0, abs_tol=1e-12):
            raise AttributionError(message)
    elif actual != expected:
        raise AttributionError(message)


def _check_sum(total: int | None, parts: list[int | None],
               message: str) -> bool:
    if total is None or any(value is None for value in parts):
        return False
    if total != sum(value for value in parts if value is not None):
        raise AttributionError(message)
    return True


def load_freeze(freeze: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    inputs_path = freeze / "inputs.json"
    subset_path = freeze / "source-subset.json"
    results_path = freeze / "freeze-results.json"
    inputs, subset, results = map(
        _load, (inputs_path, subset_path, results_path))
    if inputs.get("schema") != INPUT_SCHEMA or inputs.get("status") != "PASS":
        raise AttributionError("Phase-0 inputs are not passing")
    if subset.get("schema") != SUBSET_SCHEMA or subset.get("status") != "PASS":
        raise AttributionError("Phase-0 source subset is not passing")
    if results.get("schema") != FREEZE_SCHEMA or \
            results.get("status") != "PASS" or \
            results.get("next_phase") != "PHASE_A_READY":
        raise AttributionError("Phase-0 freeze is not ready for Phase A")
    artifacts = results.get("artifacts", {})
    if artifacts.get("inputs", {}).get("sha256") != _hash(inputs_path) or \
            artifacts.get("source_subset", {}).get("sha256") != \
            _hash(subset_path):
        raise AttributionError("Phase-0 freeze artifact hash differs")
    return inputs, subset


def _resolve(repo: Path, value: Any, context: str) -> Path:
    if not isinstance(value, str) or not value:
        raise AttributionError(f"{context} path is absent")
    path = Path(value)
    return path if path.is_absolute() else repo / path


def _allowlisted_pairs(manifest: dict[str, Any],
                       subset: dict[str, Any], repo: Path) \
        -> list[dict[str, Any]]:
    if manifest.get("schema") != compare.CAMPAIGN_SCHEMA or \
            manifest.get("status") != "passed" or \
            manifest.get("selection_set") != "full-architecture":
        raise AttributionError("formal campaign manifest is not complete")
    frozen = subset.get("pairs")
    if not isinstance(frozen, list) or len(frozen) != 8:
        raise AttributionError("Phase-0 allowlist does not contain eight pairs")
    allow = {item.get("pair_key"): item for item in frozen}
    if len(allow) != 8 or None in allow:
        raise AttributionError("Phase-0 allowlist has duplicate pair keys")
    selected = [item for item in manifest.get("pairs", [])
                if item.get("key") in allow]
    if len(selected) != 8 or {item.get("key") for item in selected} != set(allow):
        raise AttributionError("campaign does not contain the frozen pair set")
    for pair in selected:
        expected = allow[pair["key"]]
        for field in ("block", "value", "launch_order", "status"):
            if pair.get(field) != expected.get(field):
                raise AttributionError(
                    f"allowlisted pair {pair['key']} {field} differs")
        records = pair.get("sources")
        allowed_sources = expected.get("sources")
        if not isinstance(records, list) or not isinstance(
                allowed_sources, list) or len(records) != 2 or \
                len(allowed_sources) != 2:
            raise AttributionError("allowlisted pair source count differs")
        by_backend = {item.get("backend"): item for item in allowed_sources}
        if set(by_backend) != {"wp-dirty", "shdlt"}:
            raise AttributionError("allowlist lacks exactly two backends")
        for source in records:
            frozen_source = by_backend.get(source.get("backend"))
            if frozen_source is None:
                raise AttributionError("manifest contains an unlisted backend")
            for field in ("report_sha256", "console_sha256", "elf_sha256",
                          "source_fingerprint", "configuration_fingerprint",
                          "workload_sha256", "timed_window_sha256"):
                if source.get(field) != frozen_source.get(field):
                    raise AttributionError(
                        f"allowlisted source {pair['key']} {field} differs")
            for field in ("report", "console", "elf"):
                manifest_path = Path(source[field]).resolve()
                frozen_path = _resolve(repo, frozen_source[field], field).resolve()
                if manifest_path != frozen_path:
                    raise AttributionError(
                        f"allowlisted source {pair['key']} {field} path differs")
    return sorted(selected, key=lambda item: (item["block"], item["value"]))


def _official_groups(document: dict[str, Any]) \
        -> dict[tuple[str, int], list[dict[str, Any]]]:
    if document.get("schema") != compare.COMPARISON_SCHEMA or \
            document.get("status") != "PASS":
        raise AttributionError("formal comparison is not passing")
    groups: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for group in document.get("groups", []):
        if group.get("mode") == "architecture" and \
                group.get("profile") == "single" and \
                group.get("hart_count") == 1 and \
                group.get("workload") == "unique" and \
                group.get("value") in VALUES:
            key = (group["block"], int(group["value"]))
            if key in groups:
                raise AttributionError("duplicate formal comparison group")
            rows = group.get("formal_pairings")
            if not isinstance(rows, list) or len(rows) != 5:
                raise AttributionError("formal comparison group is incomplete")
            groups[key] = rows
    if set(groups) != {(block, value) for block in ("E0", "E1")
                       for value in VALUES}:
        raise AttributionError("formal comparison lacks the frozen groups")
    return groups


def _measured(samples: list[dict[str, Any]], backend: str) \
        -> dict[int, dict[str, Any]]:
    if len(samples) != 6 or sum(bool(item.get("warmup"))
                                for item in samples) != 1:
        raise AttributionError(f"{backend} does not contain 1+5 samples")
    rows: dict[int, dict[str, Any]] = {}
    for sample in samples:
        if sample.get("warmup"):
            continue
        repetition = sample.get("repetition")
        if not isinstance(repetition, int) or isinstance(repetition, bool) or \
                repetition in rows:
            raise AttributionError(f"{backend} repetition is invalid/duplicate")
        rows[repetition] = sample
    if set(rows) != set(range(5)):
        raise AttributionError(f"{backend} measured repetitions differ")
    return rows


def _backend_data(sample: dict[str, Any], backend: str) -> dict[str, Any]:
    unavailable: list[str] = []
    cycles = {phase: _integer(sample, f"{phase}_cycles", unavailable,
                              backend) for phase in PHASES}
    checks = {
        "epoch_equals_workload_plus_pause": _check_sum(
            cycles["epoch"], [cycles["workload"], cycles["pause"]],
            f"{backend} epoch timing identity differs"),
        "harvest_equals_discover_plus_normalize": _check_sum(
            cycles["harvest"], [cycles["discover"], cycles["normalize"]],
            f"{backend} harvest timing identity differs"),
        "pause_equals_phase_sum": _check_sum(
            cycles["pause"], [cycles[name] for name in
                              ("quiesce", "harvest", "rearm", "hfence",
                               "backend_reset", "resume")],
            f"{backend} pause timing identity differs"),
    }
    canonical = _integer(sample, "canonical_dirty_pages", unavailable,
                         backend)
    counts = {
        "canonical_dirty_pages": canonical,
        "wp_fault_count": _integer(sample, "wp_faults", unavailable, backend)
        if backend == "wp-dirty" else None,
        "wp_unique_dirty_pages": _integer(
            sample, "unique_faults", unavailable, backend)
        if backend == "wp-dirty" else None,
        "wp_duplicate_faults": _integer(
            sample, "duplicate_faults", unavailable, backend)
        if backend == "wp-dirty" else None,
        "shdlt_valid_log_entries": _integer(
            sample, "committed_log_entries", unavailable, backend)
        if backend == "shdlt" else None,
    }
    return {
        "cycles": cycles, "counts": counts, "timing_checks": checks,
        "unavailable_fields": sorted(unavailable),
        "uncollected_diagnostics": {
            "status": "NOT_COLLECTED", "physical_attempts": None,
            "cas_stall_cycles": None,
        },
    }


def pair_cost_rows(pair: dict[str, dict[str, Any]],
                   official_rows: list[dict[str, Any]]) \
        -> list[dict[str, Any]]:
    if set(pair) != {"wp-dirty", "shdlt"}:
        raise AttributionError("pair does not contain exactly two backends")
    try:
        computed = compare.compare_pair(pair)
    except compare.ComparisonError as error:
        raise AttributionError(str(error)) from error
    official = {row.get("repetition"): row for row in official_rows}
    if len(official) != 5:
        raise AttributionError("official repetitions are duplicate/incomplete")
    computed_map = {row["repetition"]: row for row in computed}
    wp_samples = _measured(
        pair["wp-dirty"]["report"]["samples"]["samples"], "wp-dirty")
    sh_samples = _measured(
        pair["shdlt"]["report"]["samples"]["samples"], "shdlt")
    metadata = pair["wp-dirty"]["metadata"]
    rows = []
    for repetition in range(5):
        old = official.get(repetition)
        if old is None:
            raise AttributionError("official repetition is missing")
        wp = _backend_data(wp_samples[repetition], "wp-dirty")
        shdlt = _backend_data(sh_samples[repetition], "shdlt")
        wp_cycles, sh_cycles = wp["cycles"], shdlt["cycles"]
        runtime_gain = (None if wp_cycles["workload"] is None or
                        sh_cycles["workload"] is None else
                        wp_cycles["workload"] - sh_cycles["workload"])
        pause_penalty = (None if wp_cycles["pause"] is None or
                         sh_cycles["pause"] is None else
                         sh_cycles["pause"] - wp_cycles["pause"])
        epoch_gain = (None if wp_cycles["epoch"] is None or
                      sh_cycles["epoch"] is None else
                      wp_cycles["epoch"] - sh_cycles["epoch"])
        if runtime_gain is not None and pause_penalty is not None and \
                epoch_gain != runtime_gain - pause_penalty:
            raise AttributionError("paired epoch-gain identity differs")
        metrics = {
            "runtime_speedup": _ratio(wp_cycles["workload"],
                                      sh_cycles["workload"]),
            "epoch_speedup": _ratio(wp_cycles["epoch"], sh_cycles["epoch"]),
            "runtime_gain": runtime_gain,
            "pause_penalty": pause_penalty,
            "epoch_gain": epoch_gain,
        }
        generated = computed_map[repetition]
        for actual, expected, message in (
                (metrics["runtime_gain"], old["runtime_gain"],
                 "runtime gain differs from formal comparison"),
                (metrics["epoch_gain"], old["epoch_gain"],
                 "epoch gain differs from formal comparison"),
                (metrics["pause_penalty"], -old["pause_gain"],
                 "pause penalty differs from formal comparison"),
                (metrics["epoch_speedup"], old["speedup"],
                 "epoch speedup differs from formal comparison"),
                (metrics["runtime_gain"], generated["runtime_gain"],
                 "runtime gain differs from current comparison code")):
            _equal(actual, expected, message)
        rows.append({
            "key": (f"{metadata['mode']}/{metadata['block']}/single/unique/"
                    f"h1/{metadata['value']}/s{metadata['seed']}/r{repetition}"),
            "mode": metadata["mode"], "block": metadata["block"],
            "profile": "single", "workload": "unique", "hart_count": 1,
            "value": int(metadata["value"]), "seed": int(metadata["seed"]),
            "repetition": repetition, "wp-dirty": wp, "shdlt": shdlt,
            "metrics": metrics,
        })
    return rows


def _dig(row: dict[str, Any], path: str) -> Any:
    value: Any = row
    for part in path.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def _summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    fields = [f"{backend}.cycles.{phase}"
              for backend in ("wp-dirty", "shdlt") for phase in PHASES]
    fields += [f"metrics.{name}" for name in
               ("runtime_speedup", "epoch_speedup", "runtime_gain",
                "pause_penalty", "epoch_gain")]
    fields += [
        "wp-dirty.counts.canonical_dirty_pages",
        "wp-dirty.counts.wp_fault_count",
        "wp-dirty.counts.wp_unique_dirty_pages",
        "wp-dirty.counts.wp_duplicate_faults",
        "shdlt.counts.canonical_dirty_pages",
        "shdlt.counts.shdlt_valid_log_entries",
    ]
    unavailable = sorted({field for row in rows for backend in
                          ("wp-dirty", "shdlt") for field in
                          row[backend]["unavailable_fields"]})
    return {
        "pairing_count": len(rows),
        "metrics": {field: compare.summarize([_dig(row, field)
                                                for row in rows])
                    for field in fields},
        "unavailable_sample_fields": unavailable,
        "physical_diagnostics": "NOT_COLLECTED",
    }


def summarize_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    groups = []
    for value in VALUES:
        for block in ("E0", "E1", "combined"):
            selected = [row for row in rows if row["value"] == value and
                        (block == "combined" or row["block"] == block)]
            expected = 10 if block == "combined" else 5
            if len(selected) != expected:
                raise AttributionError("summary group cardinality differs")
            groups.append({"value": value, "block": block,
                           **_summary(selected)})
    return {"schema": SUMMARY_SCHEMA, "status": "PASS",
            "group_count": len(groups), "groups": groups}


def _format(value: Any, ratio: bool = False) -> str:
    if value is None:
        return "N/A"
    if ratio:
        return f"{value:.3f}x"
    return f"{value:g}" if isinstance(value, float) else str(value)


def make_table(summary: dict[str, Any]) -> str:
    combined = {item["value"]: item for item in summary["groups"]
                if item["block"] == "combined"}
    header = (
        "| Pages | WP runtime | SHDLT runtime | Runtime speedup | WP pause | "
        "SHDLT pause | Pause penalty | WP epoch | SHDLT epoch | Epoch speedup "
        "| Runtime gain | Epoch gain | WP faults (unique/duplicate) | "
        "SHDLT valid logs | Canonical pages |\n"
        "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
        "---:|---:|---:|\n")
    lines = ["# Phase A paired H1 UNIQUE cycle table", "", (
        "Each value is the median of ten E0+E1 measured pairings. Speedups "
        "and gains are computed per repetition before aggregation; they are "
        "not ratios or differences reconstructed from independent medians."),
        "", header.rstrip("\n")]
    for value in VALUES:
        metrics = combined[value]["metrics"]
        median = lambda name: metrics[name]["median"]
        faults = (f"{_format(median('wp-dirty.counts.wp_fault_count'))} ("
                  f"{_format(median('wp-dirty.counts.wp_unique_dirty_pages'))}/"
                  f"{_format(median('wp-dirty.counts.wp_duplicate_faults'))})")
        lines.append(
            f"| {value} | {_format(median('wp-dirty.cycles.workload'))} | "
            f"{_format(median('shdlt.cycles.workload'))} | "
            f"{_format(median('metrics.runtime_speedup'), True)} | "
            f"{_format(median('wp-dirty.cycles.pause'))} | "
            f"{_format(median('shdlt.cycles.pause'))} | "
            f"{_format(median('metrics.pause_penalty'))} | "
            f"{_format(median('wp-dirty.cycles.epoch'))} | "
            f"{_format(median('shdlt.cycles.epoch'))} | "
            f"{_format(median('metrics.epoch_speedup'), True)} | "
            f"{_format(median('metrics.runtime_gain'))} | "
            f"{_format(median('metrics.epoch_gain'))} | {faults} | "
            f"{_format(median('shdlt.counts.shdlt_valid_log_entries'))} | "
            f"{_format(median('wp-dirty.counts.canonical_dirty_pages'))} |")
    lines.extend(["", "Physical logger attempts and CAS-stall diagnostics were "
                  "not collected by the primary architecture campaign and "
                  "are represented as `null`/`NOT_COLLECTED`, never as zero.", ""])
    return "\n".join(lines)


def _write_text(path: Path, value: str) -> None:
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(value)
    temporary.replace(path)


def _write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    identity = ("key", "mode", "block", "profile", "workload", "hart_count",
                "value", "seed", "repetition")
    cycle_fields = tuple(f"{backend}_{phase}_cycles"
                         for backend in ("wp", "shdlt") for phase in PHASES)
    fields = identity + cycle_fields + (
        "runtime_speedup", "epoch_speedup", "runtime_gain", "pause_penalty",
        "epoch_gain", "wp_fault_count", "wp_unique_dirty_pages",
        "wp_duplicate_faults", "shdlt_valid_log_entries",
        "canonical_dirty_pages", "physical_diagnostics")
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            flat = {field: row[field] for field in identity}
            for label, backend in (("wp", "wp-dirty"), ("shdlt", "shdlt")):
                for phase in PHASES:
                    flat[f"{label}_{phase}_cycles"] = \
                        row[backend]["cycles"][phase]
            flat.update(row["metrics"])
            flat.update({
                "wp_fault_count": row["wp-dirty"]["counts"]["wp_fault_count"],
                "wp_unique_dirty_pages": row["wp-dirty"]["counts"][
                    "wp_unique_dirty_pages"],
                "wp_duplicate_faults": row["wp-dirty"]["counts"][
                    "wp_duplicate_faults"],
                "shdlt_valid_log_entries": row["shdlt"]["counts"][
                    "shdlt_valid_log_entries"],
                "canonical_dirty_pages": row["wp-dirty"]["counts"][
                    "canonical_dirty_pages"],
                "physical_diagnostics": "NOT_COLLECTED",
            })
            writer.writerow(flat)
    temporary.replace(path)


def analyze(repo: Path, freeze: Path, campaign_path: Path) \
        -> tuple[dict[str, Any], dict[str, Any], str]:
    inputs, subset = load_freeze(freeze)
    recorded_manifest = inputs.get("inputs", {}).get(
        "formal_campaign_manifest", {})
    if _hash(campaign_path) != recorded_manifest.get("sha256") or \
            _hash(campaign_path) != subset.get("campaign_manifest_sha256"):
        raise AttributionError("formal campaign manifest hash differs")
    manifest = _load(campaign_path)
    selected = _allowlisted_pairs(manifest, subset, repo)
    formal_record = inputs.get("inputs", {}).get("formal_comparison", {})
    formal_path = _resolve(repo, formal_record.get("path"),
                           "formal comparison")
    if _hash(formal_path) != formal_record.get("sha256"):
        raise AttributionError("formal comparison hash differs")
    official = _official_groups(_load(formal_path))
    rows = []
    for pair_record in selected:
        try:
            loaded = [compare.load_source(source, reparse=False)
                      for source in pair_record["sources"]]
        except compare.ComparisonError as error:
            raise AttributionError(str(error)) from error
        pair = {item["metadata"]["backend"]: item for item in loaded}
        rows.extend(pair_cost_rows(
            pair, official[(pair_record["block"], pair_record["value"])]))
    if len(rows) != 40:
        raise AttributionError("paired sample count differs")
    summary = summarize_rows(rows)
    paired = {
        "schema": PAIRED_SCHEMA, "status": "PASS",
        "input_policy": "REPORT_JSON_ONLY_NO_CONSOLE_REPLAY",
        "counts": {"pair_groups": 8, "sources": 16, "raw_samples": 96,
                   "warmup_samples": 16, "measured_samples": 80,
                   "formal_pairings": len(rows)},
        "diagnostic_policy": {
            "trace_status": "NOT_COLLECTED",
            "physical_attempts": None, "cas_stall_cycles": None,
        },
        "rows": rows,
    }
    return paired, summary, make_table(summary)


def write_outputs(output: Path, paired: dict[str, Any],
                  summary: dict[str, Any], table: str,
                  freeze: Path, campaign: Path) -> None:
    if output.exists():
        raise AttributionError(f"refusing to overwrite output {output}")
    output.mkdir(parents=True)
    gate.atomic_json(output / "paired-samples.json", paired)
    _write_csv(output / "paired-samples.csv", paired["rows"])
    gate.atomic_json(output / "summary.json", summary)
    _write_text(output / "phase-a-table.md", table)
    unavailable = sorted({field for group in summary["groups"]
                          for field in group["unavailable_sample_fields"]})
    results = {
        "schema": RESULT_SCHEMA, "status": "PASS",
        "next_phase": "PHASE_B_READY",
        "counts": paired["counts"],
        "checks": {
            "pairing_cardinality": "40/40 PASS",
            "backend_epoch_identities": "80/80 PASS",
            "backend_harvest_identities": "80/80 PASS",
            "backend_pause_identities": "80/80 PASS",
            "paired_gain_identities": "40/40 PASS",
            "formal_comparison_cross_checks": "40/40 PASS",
            "unavailable_requested_sample_fields": unavailable,
            "physical_diagnostics": "NOT_COLLECTED",
        },
        "inputs": {
            "freeze": str(freeze), "campaign_manifest": str(campaign),
            "campaign_manifest_sha256": _hash(campaign),
        },
        "artifacts": {name: _hash(output / name) for name in
                      ("paired-samples.json", "paired-samples.csv",
                       "summary.json", "phase-a-table.md")},
        "mutations": {
            "console_replayed": False, "testbench_started": False,
            "parser_modified": False, "comparison_modified": False,
            "original_results_modified": False,
        },
    }
    if unavailable:
        results["status"] = "INCOMPLETE"
        results["next_phase"] = "STOP_MISSING_FIELDS"
    gate.atomic_json(output / "phase-a-results.json", results)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[3])
    parser.add_argument("--freeze", type=Path, required=True)
    parser.add_argument("--campaign-manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        repo = args.repo.resolve()
        freeze = args.freeze.resolve()
        campaign = args.campaign_manifest.resolve()
        paired, summary, table = analyze(repo, freeze, campaign)
        write_outputs(args.output.resolve(), paired, summary, table,
                      freeze, campaign)
        return 0
    except (AttributionError, OSError) as error:
        print(f"WP/SHDLT cost attribution: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

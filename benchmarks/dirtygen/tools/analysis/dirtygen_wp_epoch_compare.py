#!/usr/bin/env python3
"""Load and compare complete WP_DIRTY/SHDLT timing-v2 campaigns."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import csv
import datetime
import hashlib
import json
import statistics
import sys
from pathlib import Path
from typing import Any

from tools.reporting import dirtygen_no_tracking_report as no_tracking
from tools.reporting import dirtygen_wp_epoch_timing_report as timing
from tools.campaigns import run_dirtygen_wp_epoch_gate as gate
from tools.campaigns import run_dirtygen_wp_epoch_phase8 as phase8
from tools.campaigns import run_dirtygen_no_tracking_phase9 as phase9


CAMPAIGN_SCHEMA = "shdlt-dirtygen-wp-paired-campaign-v1"
SOURCE_SCHEMA = "shdlt-dirtygen-wp-paired-source-v1"
COMPARISON_SCHEMA = "shdlt-dirtygen-wp-paired-comparison-v1"
RUNS = 6
MEASURED = 5


class ComparisonError(RuntimeError):
    pass


def _wall_timestamp(source: dict[str, Any], field: str) -> datetime.datetime:
    value = source.get(field)
    if not isinstance(value, str):
        raise ComparisonError(f"source has invalid {field}")
    try:
        parsed = datetime.datetime.fromisoformat(value)
    except ValueError as error:
        raise ComparisonError(f"source has invalid {field}") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ComparisonError(f"source has non-RFC3339 {field}")
    return parsed


def _cross_source_order(first: list[dict[str, Any]],
                        second: list[dict[str, Any]], message: str) -> None:
    """Check ordering across processes which may span a host reboot.

    CLOCK_MONOTONIC values are comparable only within one Linux boot.  The
    wall timestamps provide the cross-boot ordering proof; when a recorded
    boot id is shared, retain the stronger monotonic check as well.
    """
    if not first or not second:
        raise ComparisonError(message)
    first_finished = max(_wall_timestamp(item, "finished_at")
                         for item in first)
    second_started = min(_wall_timestamp(item, "started_at")
                         for item in second)
    if first_finished > second_started:
        raise ComparisonError(message)
    clock_ids = {
        item.get("monotonic_clock_id") for item in (*first, *second)
        if isinstance(item.get("monotonic_clock_id"), str) and
        item["monotonic_clock_id"]
    }
    for clock_id in clock_ids:
        finishes = [item["finished_monotonic_ns"] for item in first
                    if item.get("monotonic_clock_id") == clock_id]
        starts = [item["started_monotonic_ns"] for item in second
                  if item.get("monotonic_clock_id") == clock_id]
        if finishes and starts and max(finishes) > min(starts):
            raise ComparisonError(message)


def _load(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise ComparisonError(f"cannot load {path}: {error}") from error
    if not isinstance(value, dict):
        raise ComparisonError(f"{path} is not a JSON object")
    return value


def _path(value: Any, context: str) -> Path:
    if not isinstance(value, str) or not value:
        raise ComparisonError(f"{context} path is absent")
    return Path(value)


def _hash(path: Path, expected: Any, context: str) -> None:
    if not path.is_file() or not isinstance(expected, str) or \
            gate.sha256(path) != expected:
        raise ComparisonError(f"{context} hash differs: {path}")


def _ratio(numerator: int | float, denominator: int | float) -> float | None:
    return None if denominator == 0 else numerator / denominator


def summarize(values: list[int | float | None]) -> dict[str, Any]:
    present = [value for value in values if value is not None]
    if not present:
        return {"count": len(values), "non_null_count": 0, "min": None,
                "median": None, "max": None, "mad": None,
                "q1_inclusive": None, "q3_inclusive": None,
                "iqr_inclusive": None}
    median = statistics.median(present)
    if len(present) == 1:
        q1 = q3 = present[0]
    else:
        q1, _, q3 = statistics.quantiles(
            present, n=4, method="inclusive")
    return {"count": len(values), "non_null_count": len(present),
            "min": min(present), "median": median, "max": max(present),
            "mad": statistics.median(abs(value - median)
                                     for value in present),
            "q1_inclusive": q1, "q3_inclusive": q3,
            "iqr_inclusive": q3 - q1}


def source_key(source: dict[str, Any], include_backend: bool = True) -> str:
    value = "none" if source.get("value") is None else str(source["value"])
    base = (f"{source.get('mode')}:{source.get('block')}:"
            f"{source.get('profile')}:h{source.get('hart_count')}:"
            f"{source.get('workload')}:{value}:s{source.get('seed')}")
    return f"{base}:{source.get('backend')}" if include_backend else base


def _validate_trace(source: dict[str, Any], report: dict[str, Any]) -> None:
    trace = report.get("trace")
    if not isinstance(trace, dict):
        raise ComparisonError("source report has no trace result")
    mode, policy = source.get("mode"), source.get("trace_mode")
    if mode == "architecture" and policy == "disabled":
        if trace.get("status") != "NOT_COLLECTED" or \
                trace.get("requested") is not False or \
                source.get("trace_requested") is not False or \
                source.get("trace_generated") is not False:
            raise ComparisonError("architecture no-trace state is inconsistent")
    elif mode == "rvls" and policy == "required":
        if trace.get("status") != "PASS" or \
                source.get("trace_requested") is not True or \
                source.get("trace_generated") is not True:
            raise ComparisonError("RVLS requires a passing collected trace")
        tracer = _path(source.get("tracer"), "trace")
        _hash(tracer, source.get("trace_sha256"), "trace")
    else:
        raise ComparisonError("mode and trace policy are incompatible")


def load_source(source: dict[str, Any], reparse: bool = True) \
        -> dict[str, Any]:
    if source.get("schema") != SOURCE_SCHEMA or \
            source.get("status") != "passed" or \
            source.get("role") != "primary" or source.get("seed") != 2:
        raise ComparisonError("invalid paired source schema/status")
    if source.get("backend") not in ("wp-dirty", "shdlt") or \
            source.get("block") not in ("E0", "E1") or \
            source.get("mode") not in ("architecture", "rvls"):
        raise ComparisonError("invalid paired source identity")
    profile, workload = source.get("profile"), source.get("workload")
    harts, value = source.get("hart_count"), source.get("value")
    valid_single = (profile == "single" and harts == 1 and
                    workload in ("unique", "repeat") and
                    value in (1, 8, 32, 128, 4096) and
                    not (workload == "unique" and value == 4096) and
                    not (workload == "repeat" and value == 32))
    valid_mc = (profile == "mc" and harts in (1, 2, 4) and value is None and
                workload in ("private-strong", "private-weak", "same-pte"))
    if not (valid_single or valid_mc):
        raise ComparisonError("invalid paired source profile/workload shape")
    for name in ("launch_ordinal", "pair_ordinal", "started_monotonic_ns",
                 "finished_monotonic_ns", "host_timeout_seconds"):
        if not isinstance(source.get(name), int) or isinstance(
                source.get(name), bool) or source[name] < 0:
            raise ComparisonError(f"source has invalid {name}")
    if source["finished_monotonic_ns"] < source["started_monotonic_ns"]:
        raise ComparisonError("source finish precedes its start")
    started_wall = _wall_timestamp(source, "started_at")
    finished_wall = _wall_timestamp(source, "finished_at")
    if finished_wall < started_wall:
        raise ComparisonError("source wall-clock finish precedes its start")
    clock_id = source.get("monotonic_clock_id")
    if clock_id is not None and (not isinstance(clock_id, str) or not clock_id):
        raise ComparisonError("source has invalid monotonic_clock_id")
    report_path = _path(source.get("report"), "report")
    _hash(report_path, source.get("report_sha256"), "report")
    elf = _path(source.get("elf"), "ELF")
    _hash(elf, source.get("elf_sha256"), "ELF")
    selection = (phase8.single_selection(
        source["workload"], int(source["value"]), source["backend"])
        if source["profile"] == "single" else phase8.mc_selection(
            source["workload"], source["hart_count"], source["backend"]))
    expected_configuration = phase8.configuration_fingerprint(
        selection, source["mode"], source["trace_mode"],
        source.get("host_timeout_seconds"))
    if source.get("configuration_fingerprint") != expected_configuration:
        raise ComparisonError("source configuration fingerprint differs")
    command = source.get("command")
    if not isinstance(command, list) or not all(isinstance(item, str)
                                                for item in command) or \
            source.get("command_sha256") != hashlib.sha256(
                json.dumps(command, separators=(",", ":")).encode()).hexdigest():
        raise ComparisonError("source command fingerprint differs")
    saved = _load(report_path)
    if saved.get("schema") != "shdlt-dirtygen-wp-timing-phase8-report-v2" or \
            saved.get("status") != "PASS":
        raise ComparisonError("source is not a passing timing-v2 report")
    _validate_trace(source, saved)
    if reparse:
        console = _path(source.get("console"), "console")
        _hash(console, source.get("console_sha256"), "console")
        try:
            with console.open(errors="replace") as stream:
                parsed = timing.parse_console(stream, source["profile"])
            samples = timing.validate_console(
                parsed, source["profile"], source["workload"],
                source.get("value"), source["hart_count"], source["backend"])
            if source["trace_mode"] == "required":
                with _path(source["tracer"], "trace").open(
                        errors="replace") as stream:
                    trace = timing.check_trace(stream, samples, elf)
            else:
                trace = timing.trace_not_collected(samples)
        except (OSError, timing.ReportError) as error:
            raise ComparisonError(f"source reparse failed: {error}") from error
        if saved != {"schema": "shdlt-dirtygen-wp-timing-phase8-report-v2",
                     "status": "PASS", "samples": samples, "trace": trace}:
            raise ComparisonError("saved report differs from strict v2 reparse")
    return {"metadata": source, "report": saved}


def _functional_signature(samples: dict[str, Any]) -> dict[str, Any]:
    return phase8.canonical_signature(samples)


def _compatibility(pair: dict[str, dict[str, Any]]) -> None:
    wp, shdlt = pair["wp-dirty"], pair["shdlt"]
    wm, sm = wp["metadata"], shdlt["metadata"]
    for field in ("mode", "block", "profile", "workload", "value",
                  "hart_count", "seed", "heads", "gitlinks",
                  "source_fingerprint", "configuration_fingerprint",
                  "workload_sha256", "timed_window_sha256",
                  "address_layout", "cpu_configuration", "trace_mode"):
        if wm.get(field) != sm.get(field):
            raise ComparisonError(f"backend pair {field} differs")
    wrong_order = (wm.get("launch_ordinal", -1) >=
                   sm.get("launch_ordinal", -1)) if wm["block"] == "E0" else (
                       sm.get("launch_ordinal", -1) >=
                       wm.get("launch_ordinal", -1))
    if wrong_order:
        raise ComparisonError("backend launch order differs from block")
    first, second = ((wm, sm) if wm["block"] == "E0" else (sm, wm))
    if first.get("finished_monotonic_ns", 0) > \
            second.get("started_monotonic_ns", -1):
        raise ComparisonError("backend processes overlap")
    if _functional_signature(wp["report"]["samples"]) != \
            _functional_signature(shdlt["report"]["samples"]):
        raise ComparisonError("backend functional signatures differ")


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


def compare_pair(pair: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    if set(pair) != {"wp-dirty", "shdlt"}:
        raise ComparisonError("pair does not contain exactly WP and SHDLT")
    _compatibility(pair)
    wp, shdlt = pair["wp-dirty"], pair["shdlt"]
    wp_samples = wp["report"]["samples"]["samples"]
    sh_samples = shdlt["report"]["samples"]["samples"]
    if len(wp_samples) != RUNS or len(sh_samples) != RUNS:
        raise ComparisonError("pair does not contain six samples per backend")
    results = []
    for left, right in zip(wp_samples, sh_samples):
        if left["sample"] != right["sample"] or \
                left["warmup"] != right["warmup"] or \
                left["repetition"] != right["repetition"]:
            raise ComparisonError("sample order differs across backend pair")
        if left["warmup"]:
            continue
        dirty = int(left["canonical_dirty_pages"])
        if dirty <= 0 or dirty != int(right["canonical_dirty_pages"]):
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
    if len(results) != MEASURED:
        raise ComparisonError("pair does not contain five measured repetitions")
    return results


def compare_mode_pair(architecture: dict[str, dict[str, Any]],
                      rvls: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Validate one configuration's architecture/RVLS backend pairs."""
    if set(architecture) != {"wp-dirty", "shdlt"} or \
            set(rvls) != {"wp-dirty", "shdlt"}:
        raise ComparisonError(
            "mode pair does not contain both WP and SHDLT backends")
    architecture_sources = [item["metadata"]
                            for item in architecture.values()]
    rvls_sources = [item["metadata"] for item in rvls.values()]
    _cross_source_order(
        architecture_sources, rvls_sources,
        "RVLS started before architecture completed")
    architecture_finished = max(
        item["finished_monotonic_ns"] for item in architecture_sources)
    rvls_started = min(item["started_monotonic_ns"]
                       for item in rvls_sources)
    results = []
    for backend in ("wp-dirty", "shdlt"):
        left, right = architecture[backend], rvls[backend]
        lm, rm = left["metadata"], right["metadata"]
        if lm.get("mode") != "architecture" or rm.get("mode") != "rvls":
            raise ComparisonError("mode pair identities are invalid")
        for field in (
                "block", "profile", "workload", "value", "hart_count",
                "backend", "seed", "heads", "gitlinks",
                "source_fingerprint", "elf_sha256", "workload_sha256",
                "timed_window_sha256", "address_layout",
                "cpu_configuration", "host_timeout_seconds"):
            if lm.get(field) != rm.get(field):
                raise ComparisonError(
                    f"{field} differs across architecture/RVLS mode pair")
        if phase8.backend_signature(left["report"]["samples"], backend) != \
                phase8.backend_signature(right["report"]["samples"], backend):
            raise ComparisonError(
                "functional signature differs across architecture/RVLS "
                f"mode pair for {backend}")
        value = "none" if lm.get("value") is None else str(lm["value"])
        results.append({
            "key": (f"{lm['profile']}:h{lm['hart_count']}:"
                    f"{lm['workload']}:{value}:s{lm['seed']}:{backend}"),
            "backend": backend, "status": "PASS",
            "block": lm["block"], "profile": lm["profile"],
            "workload": lm["workload"], "value": lm.get("value"),
            "hart_count": lm["hart_count"], "seed": lm["seed"],
            "architecture_pair": lm.get("pair_key"),
            "rvls_pair": rm.get("pair_key"),
            "architecture_finished_monotonic_ns": architecture_finished,
            "rvls_started_monotonic_ns": rvls_started,
            "architecture_finished_at": max(
                item["finished_at"] for item in architecture_sources),
            "rvls_started_at": min(
                item["started_at"] for item in rvls_sources),
            "ordering_clock": "rfc3339-wall-plus-per-boot-monotonic",
            "elf_sha256": lm["elf_sha256"],
            "workload_sha256": lm["workload_sha256"],
            "timed_window_sha256": lm["timed_window_sha256"],
        })
    return results


def _selection_key(profile: str, harts: int, workload: str,
                   value: int | None) -> str:
    return (f"{profile}:h{harts}:{workload}:"
            f"{'none' if value is None else value}")


def load_no_tracking(manifest_path: Path) -> dict[str, dict[str, Any]]:
    manifest = _load(manifest_path)
    if manifest.get("schema") != \
            "shdlt-dirtygen-no-tracking-phase9-campaign-v1" or \
            manifest.get("status") != "passed" or \
            manifest.get("processes") != 17 or \
            manifest.get("raw_samples") != 102 or \
            manifest.get("measured_samples") != 85:
        raise ComparisonError("NO_TRACKING campaign is incomplete")
    results_path = _path(manifest.get("results"), "NO_TRACKING results")
    _hash(results_path, manifest.get("results_sha256"), "NO_TRACKING results")
    results = _load(results_path)
    if results.get("schema") != \
            "shdlt-dirtygen-no-tracking-phase9-results-v1" or \
            results.get("status") != "PASS" or results.get("source_count") != 17:
        raise ComparisonError("NO_TRACKING aggregate is incomplete")
    aggregate = {row["key"]: row for row in results.get("sources", [])}
    if len(aggregate) != 17:
        raise ComparisonError("NO_TRACKING aggregate has duplicate selections")
    loaded: dict[str, dict[str, Any]] = {}
    for record in manifest.get("selections", []):
        if record.get("status") != "passed" or not isinstance(
                record.get("source"), dict):
            raise ComparisonError("NO_TRACKING source is not passed")
        source = record["source"]
        report_path = _path(source.get("report"), "NO_TRACKING report")
        _hash(report_path, source.get("report_sha256"), "NO_TRACKING report")
        wrapped = _load(report_path)
        if wrapped.get("schema") != no_tracking.SCHEMA or \
                wrapped.get("status") != "PASS":
            raise ComparisonError("NO_TRACKING report wrapper differs")
        reference = wrapped.get("reference")
        try:
            no_tracking.validate_reference(reference)
        except no_tracking.ReferenceError as error:
            raise ComparisonError(str(error)) from error
        if wrapped.get("trace", {}).get("status") != "NOT_COLLECTED" or \
                source.get("seed") != 2 or source.get("mode") != "architecture":
            raise ComparisonError("NO_TRACKING source contract differs")
        selection = next((row for row in phase9.selections()
                          if row.key == record.get("key")), None)
        if selection is None or source.get("configuration_fingerprint") != \
                phase9.configuration_fingerprint(
                    selection, "disabled", source.get("host_timeout_seconds")):
            raise ComparisonError("NO_TRACKING configuration fingerprint differs")
        key = _selection_key(source["profile"], source["hart_count"],
                             source["workload"], source.get("value"))
        if key in loaded or record.get("key") != key or key not in aggregate:
            raise ComparisonError("NO_TRACKING selection set differs")
        if aggregate[key].get("elf_sha256") != source.get("elf_sha256") or \
                aggregate[key].get("workload_sha256") != \
                source.get("workload_sha256") or \
                aggregate[key].get("timed_window_sha256") != \
                source.get("timed_window_sha256") or \
                aggregate[key].get("summary") != wrapped.get("summary"):
            raise ComparisonError("NO_TRACKING aggregate/source differs")
        loaded[key] = {"metadata": source, "reference": reference}
    if len(loaded) != 17:
        raise ComparisonError("NO_TRACKING manifest does not contain 17 sources")
    return loaded


def _check_no_tracking_compatibility(source: dict[str, Any],
                                     reference: dict[str, Any]) -> None:
    meta, nt = source["metadata"], reference["metadata"]
    for repo in ("vexiiriscv", "spike", "rvls"):
        if meta.get("heads", {}).get(repo) != nt.get("heads", {}).get(repo):
            raise ComparisonError(f"NO_TRACKING {repo} HEAD differs")
    if meta.get("gitlinks") != nt.get("gitlinks"):
        raise ComparisonError("NO_TRACKING gitlinks differ")
    for field in ("seed", "profile", "workload", "value", "hart_count",
                  "workload_sha256", "timed_window_sha256", "address_layout"):
        if meta.get(field) != nt.get(field):
            raise ComparisonError(f"NO_TRACKING {field} differs")
    expected_cpu = {
        "xlen": 64, "cpu_count": meta["hart_count"], "physical_width": 32,
        "reset_vector": "0x80000000", "isa": "h,m,a,c,svadu,shdlt,zicntr",
        "fetch_l1": True, "lsu_l1": True,
        "coherency": meta["hart_count"] > 1,
        "performance_counters": 4 if meta["profile"] == "mc" else 0,
        "dbus_ready_factor": "1.01", "memory_latency": 0,
        "fail_after_cycles": 2_000_000_000,
    }
    if meta.get("cpu_configuration") != expected_cpu:
        raise ComparisonError("paired source CPU configuration differs")


def _reference_metrics(pair: dict[str, dict[str, Any]],
                       reference: dict[str, Any]) -> list[dict[str, Any]]:
    if pair["wp-dirty"]["metadata"]["mode"] != "architecture":
        return []
    _check_no_tracking_compatibility(pair["wp-dirty"], reference)
    wp = pair["wp-dirty"]["report"]["samples"]["samples"]
    sh = pair["shdlt"]["report"]["samples"]["samples"]
    nt = reference["reference"]["samples"]
    rows = []
    for left, right, baseline in zip(wp, sh, nt):
        if left["warmup"]:
            continue
        if not (left["repetition"] == right["repetition"] ==
                baseline["repetition"]):
            raise ComparisonError("NO_TRACKING repetition differs")
        runtime = int(baseline["workload_cycles"])
        rows.append({
            "scope": "REFERENCE_ONLY", "pass_criterion": False,
            "repetition": int(left["repetition"]),
            "no_tracking_workload_cycles": runtime,
            "wp_workload_delta": int(left["workload_cycles"]) - runtime,
            "shdlt_workload_delta": int(right["workload_cycles"]) - runtime,
            "wp_workload_ratio": _ratio(int(left["workload_cycles"]), runtime),
            "shdlt_workload_ratio": _ratio(
                int(right["workload_cycles"]), runtime),
        })
    return rows


def _group_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    scalar = ("runtime_gain", "pause_gain", "epoch_gain", "speedup",
              "wp_faults_per_dirty_page", "wp_duplicate_ratio")
    result = {name: summarize([row[name] for row in rows]) for name in scalar}
    for backend in ("wp-dirty", "shdlt"):
        for phase in ("workload", "pause", "epoch"):
            name = f"{backend}_{phase}_cycles_per_dirty_page"
            result[name] = summarize([
                row["cycles_per_dirty_page"][backend][phase] for row in rows])
    return result


def compare_campaign(manifest_path: Path,
                     no_tracking_manifest: Path | None = None,
                     reparse: bool = True) -> dict[str, Any]:
    manifest = _load(manifest_path)
    if manifest.get("schema") != CAMPAIGN_SCHEMA or \
            manifest.get("status") != "passed":
        raise ComparisonError("campaign manifest is not complete and passed")
    expected = manifest.get("expected", {})
    pairs = manifest.get("pairs")
    if not isinstance(pairs, list) or len(pairs) != expected.get("pair_count"):
        raise ComparisonError("campaign pair cardinality differs")
    nt = load_no_tracking(no_tracking_manifest) if no_tracking_manifest else {}
    groups = []
    source_count = raw = measured = 0
    seen: set[str] = set()
    smoke_modes: dict[str, dict[str, dict[str, dict[str, Any]]]] = {}
    block_rows: dict[str, list[dict[str, Any]]] = {"E0": [], "E1": []}
    for pair_record in pairs:
        if pair_record.get("status") != "passed" or \
                pair_record.get("launch_order") != (
                    ["wp-dirty", "shdlt"] if pair_record.get("block") == "E0"
                    else ["shdlt", "wp-dirty"]):
            raise ComparisonError("pair state/order differs")
        records = pair_record.get("sources")
        if not isinstance(records, list) or len(records) != 2:
            raise ComparisonError("pair does not contain exactly two sources")
        loaded = [load_source(record, reparse) for record in records]
        for item in loaded:
            metadata = item["metadata"]
            for field in ("mode", "block", "profile", "workload", "value",
                          "hart_count"):
                if metadata.get(field) != pair_record.get(field):
                    raise ComparisonError(
                        f"pair record/source {field} differs")
            if metadata.get("pair_key") != pair_record.get("key") or \
                    metadata.get("pair_ordinal") != pair_record.get("ordinal"):
                raise ComparisonError("pair record/source identity differs")
        pair = {item["metadata"]["backend"]: item for item in loaded}
        key = source_key(loaded[0]["metadata"], include_backend=False)
        if key in seen:
            raise ComparisonError("duplicate formal pair key")
        seen.add(key)
        if manifest.get("selection_set") == "rvls-smoke":
            selection = _selection_key(
                pair_record["profile"], pair_record["hart_count"],
                pair_record["workload"], pair_record.get("value"))
            modes = smoke_modes.setdefault(selection, {})
            if pair_record["mode"] in modes:
                raise ComparisonError("duplicate architecture/RVLS mode pair")
            modes[pair_record["mode"]] = pair
        rows = compare_pair(pair)
        block_rows[pair_record["block"]].extend(rows)
        selection = _selection_key(
            pair_record["profile"], pair_record["hart_count"],
            pair_record["workload"], pair_record.get("value"))
        references = _reference_metrics(pair, nt[selection]) if nt else []
        groups.append({
            "key": key, "mode": pair_record["mode"],
            "block": pair_record["block"], "profile": pair_record["profile"],
            "workload": pair_record["workload"],
            "value": pair_record.get("value"),
            "hart_count": pair_record["hart_count"],
            "formal_pairings": rows, "summary": _group_summary(rows),
            "no_tracking_reference": references,
        })
        source_count += 2; raw += 2 * RUNS; measured += len(rows) * 2
    expected_keys: set[str]
    selection_set = manifest.get("selection_set")
    if selection_set == "canary":
        expected_keys = {"architecture:E0:single:h1:unique:1:s2"}
    elif selection_set == "rvls-smoke":
        configs = (("single", 1, "unique", 128),
                   ("single", 1, "repeat", 4096),
                   ("mc", 2, "private-weak", None),
                   ("mc", 4, "private-weak", None),
                   ("mc", 2, "same-pte", None),
                   ("mc", 4, "same-pte", None))
        expected_keys = {
            f"{mode}:E0:{profile}:h{harts}:{workload}:"
            f"{'none' if value is None else value}:s2"
            for profile, harts, workload, value in configs
            for mode in ("architecture", "rvls")}
    elif selection_set == "full-architecture":
        configs = (("single", 1, workload, value)
                   for workload, values in (("unique", (1, 8, 32, 128)),
                                            ("repeat", (1, 8, 128, 4096)))
                   for value in values)
        config_rows = list(configs) + [
            ("mc", harts, workload, None) for harts in (1, 2, 4)
            for workload in ("private-strong", "private-weak", "same-pte")]
        expected_keys = {
            f"architecture:{block}:{profile}:h{harts}:{workload}:"
            f"{'none' if value is None else value}:s2"
            for profile, harts, workload, value in config_rows
            for block in ("E0", "E1")}
    else:
        raise ComparisonError("unknown campaign selection set")
    if seen != expected_keys:
        raise ComparisonError("campaign matrix identities are incomplete")
    mode_pairs: list[dict[str, Any]] = []
    if selection_set == "rvls-smoke":
        if len(smoke_modes) != 6:
            raise ComparisonError("RVLS smoke mode-pair cardinality differs")
        for selection, modes in sorted(smoke_modes.items()):
            if set(modes) != {"architecture", "rvls"}:
                raise ComparisonError(
                    f"incomplete architecture/RVLS mode pair: {selection}")
            mode_pairs.extend(compare_mode_pair(
                modes["architecture"], modes["rvls"]))
    expected_mode_pairs = expected.get("mode_pair_count", 0)
    if len(mode_pairs) != expected_mode_pairs:
        raise ComparisonError("architecture/RVLS mode-pair count differs")
    e0_sources = [source for pair in pairs if pair["block"] == "E0"
                  for source in pair["sources"]]
    e1_sources = [source for pair in pairs if pair["block"] == "E1"
                  for source in pair["sources"]]
    if e1_sources:
        _cross_source_order(e0_sources, e1_sources,
                            "E1 started before the global E0 barrier")
    if source_count != expected.get("source_count") or \
            raw != expected.get("raw_sample_count") or \
            measured != expected.get("measured_sample_count"):
        raise ComparisonError("campaign source/sample cardinality differs")
    formal = sum(len(group["formal_pairings"]) for group in groups)
    if formal != expected.get("formal_pairing_count"):
        raise ComparisonError("formal pairing cardinality differs")
    if nt and sum(len(group["no_tracking_reference"]) for group in groups
                  if group["mode"] == "architecture") != \
            expected.get("architecture_pair_count", 0) * MEASURED:
        raise ComparisonError("NO_TRACKING reference cardinality differs")
    summaries = {block: _group_summary(rows) for block, rows in block_rows.items()
                 if rows}
    combined: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for group in groups:
        identity = (group["mode"], group["profile"], group["workload"],
                    group["hart_count"], group["value"])
        combined.setdefault(identity, []).extend(group["formal_pairings"])
    combined_summaries = []
    for identity, rows in combined.items():
        blocks = {group["block"] for group in groups if
                  (group["mode"], group["profile"], group["workload"],
                   group["hart_count"], group["value"]) == identity}
        combined_summaries.append({
            "mode": identity[0], "profile": identity[1],
            "workload": identity[2], "hart_count": identity[3],
            "value": identity[4], "blocks": sorted(blocks),
            "measured_pairings": len(rows), "summary": _group_summary(rows)})
    return {
        "schema": COMPARISON_SCHEMA, "status": "PASS",
        "campaign_manifest": str(manifest_path),
        "campaign_manifest_sha256": gate.sha256(manifest_path),
        "no_tracking_manifest": str(no_tracking_manifest)
        if no_tracking_manifest else None,
        "no_tracking_manifest_sha256": gate.sha256(no_tracking_manifest)
        if no_tracking_manifest else None,
        "source_count": source_count, "raw_sample_count": raw,
        "measured_sample_count": measured,
        "formal_pairing_count": formal, "group_count": len(groups),
        "mode_pair_count": len(mode_pairs), "mode_pairs": mode_pairs,
        "groups": groups, "block_summaries": summaries,
        "combined_summaries": combined_summaries,
    }


def write_comparison(document: dict[str, Any], output: Path) -> None:
    if output.exists():
        raise ComparisonError(f"refusing to overwrite comparison output {output}")
    output.mkdir(parents=True)
    gate.atomic_json(output / "comparison.json", document)
    fields = ("key", "mode", "block", "profile", "workload", "value",
              "hart_count", "repetition", "runtime_gain", "pause_gain",
              "epoch_gain", "speedup", "canonical_dirty_pages",
              "wp_workload_cycles_per_dirty_page",
              "wp_pause_cycles_per_dirty_page",
              "wp_epoch_cycles_per_dirty_page",
              "shdlt_workload_cycles_per_dirty_page",
              "shdlt_pause_cycles_per_dirty_page",
              "shdlt_epoch_cycles_per_dirty_page",
              "wp_faults_per_dirty_page", "wp_duplicate_ratio",
              "wp_faults_per_hart", "wp_instret", "shdlt_instret",
              "instret_delta", "wp_instret_per_hart",
              "shdlt_instret_per_hart", "instret_delta_per_hart",
              "reference_scope", "no_tracking_workload_cycles",
              "wp_workload_delta_vs_no_tracking",
              "shdlt_workload_delta_vs_no_tracking",
              "wp_workload_ratio_vs_no_tracking",
              "shdlt_workload_ratio_vs_no_tracking")
    path = output / "comparison.csv"
    temporary = path.with_suffix(".csv.tmp")
    with temporary.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for group in document["groups"]:
            identity = {name: group[name] for name in fields[:7]}
            references = {row["repetition"]: row for row in
                          group["no_tracking_reference"]}
            for row in group["formal_pairings"]:
                reference = references.get(row["repetition"], {})
                writer.writerow(identity | {
                    "repetition": row["repetition"],
                    "runtime_gain": row["runtime_gain"],
                    "pause_gain": row["pause_gain"],
                    "epoch_gain": row["epoch_gain"],
                    "speedup": row["speedup"],
                    "canonical_dirty_pages": row["canonical_dirty_pages"],
                    "wp_workload_cycles_per_dirty_page":
                        row["cycles_per_dirty_page"]["wp-dirty"]["workload"],
                    "wp_pause_cycles_per_dirty_page":
                        row["cycles_per_dirty_page"]["wp-dirty"]["pause"],
                    "wp_epoch_cycles_per_dirty_page":
                        row["cycles_per_dirty_page"]["wp-dirty"]["epoch"],
                    "shdlt_workload_cycles_per_dirty_page":
                        row["cycles_per_dirty_page"]["shdlt"]["workload"],
                    "shdlt_pause_cycles_per_dirty_page":
                        row["cycles_per_dirty_page"]["shdlt"]["pause"],
                    "shdlt_epoch_cycles_per_dirty_page":
                        row["cycles_per_dirty_page"]["shdlt"]["epoch"],
                    "wp_faults_per_dirty_page": row["wp_faults_per_dirty_page"],
                    "wp_duplicate_ratio": row["wp_duplicate_ratio"],
                    "wp_faults_per_hart": json.dumps(row["wp_faults_per_hart"]),
                    "wp_instret": row["instret"]["wp"],
                    "shdlt_instret": row["instret"]["shdlt"],
                    "instret_delta": row["instret"]["scalar_delta"],
                    "wp_instret_per_hart": json.dumps(
                        row["instret"]["wp_per_hart"]),
                    "shdlt_instret_per_hart": json.dumps(
                        row["instret"]["shdlt_per_hart"]),
                    "instret_delta_per_hart": json.dumps(
                        row["instret"]["per_hart_delta"]),
                    "reference_scope": reference.get("scope"),
                    "no_tracking_workload_cycles": reference.get(
                        "no_tracking_workload_cycles"),
                    "wp_workload_delta_vs_no_tracking": reference.get(
                        "wp_workload_delta"),
                    "shdlt_workload_delta_vs_no_tracking": reference.get(
                        "shdlt_workload_delta"),
                    "wp_workload_ratio_vs_no_tracking": reference.get(
                        "wp_workload_ratio"),
                    "shdlt_workload_ratio_vs_no_tracking": reference.get(
                        "shdlt_workload_ratio"),
                })
    temporary.replace(path)


def audit_phase8(manifest_path: Path) -> dict[str, Any]:
    manifest = _load(manifest_path)
    if manifest.get("schema") != "shdlt-dirtygen-wp-timing-phase8-gate-v2" or \
            manifest.get("status") != "passed" or \
            manifest.get("processes") != 16 or manifest.get("raw_samples") != 96:
        raise ComparisonError("Phase-8 gate manifest is incomplete")
    sources = manifest.get("sources", [])
    if len(sources) != 16:
        raise ComparisonError("Phase-8 gate source count differs")
    for source in sources:
        report_path = _path(source.get("report"), "Phase-8 report")
        _hash(report_path, source.get("report_sha256"), "Phase-8 report")
        saved = _load(report_path)
        console = _path(source.get("console"), "Phase-8 console")
        with console.open(errors="replace") as stream:
            parsed = timing.parse_console(stream, source["profile"])
        samples = timing.validate_console(
            parsed, source["profile"], source["workload"], source.get("value"),
            source["hart_count"], source["backend"])
        if source["trace_mode"] == "required":
            tracer = _path(source.get("tracer"), "Phase-8 trace")
            _hash(tracer, source.get("trace_sha256"), "Phase-8 trace")
            with tracer.open(errors="replace") as stream:
                trace = timing.check_trace(stream, samples,
                                           _path(source["elf"], "Phase-8 ELF"))
        else:
            trace = timing.trace_not_collected(samples)
        if saved != {"schema": "shdlt-dirtygen-wp-timing-phase8-report-v2",
                     "status": "PASS", "samples": samples, "trace": trace}:
            raise ComparisonError("Phase-8 saved report differs from reparse")
    return {"schema": "shdlt-dirtygen-wp-phase8-compatibility-audit-v1",
            "status": "PASS", "performance_input": False,
            "metadata_policy": "NO_E0_E1_FABRICATION",
            "source_count": 16, "raw_sample_count": 96,
            "manifest": str(manifest_path),
            "manifest_sha256": gate.sha256(manifest_path)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--campaign-manifest", type=Path)
    mode.add_argument("--phase8-compat-manifest", type=Path)
    parser.add_argument("--no-tracking-manifest", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.phase8_compat_manifest:
            if args.no_tracking_manifest:
                raise ComparisonError(
                    "NO_TRACKING is not valid for Phase-8 compatibility audit")
            gate.atomic_json(args.output, audit_phase8(
                args.phase8_compat_manifest.resolve()))
        else:
            document = compare_campaign(
                args.campaign_manifest.resolve(),
                args.no_tracking_manifest.resolve()
                if args.no_tracking_manifest else None)
            write_comparison(document, args.output.resolve())
        return 0
    except (ComparisonError, OSError, timing.ReportError) as error:
        print(f"WP/SHDLT comparison: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

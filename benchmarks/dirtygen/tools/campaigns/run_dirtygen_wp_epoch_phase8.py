#!/usr/bin/env python3
"""Build and run the WP/SHDLT timing-contract v2 gate."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tools.audits import audit_dirtygen_wp_epoch_timing as static_audit
from tools.reporting import dirtygen_wp_epoch_timing_report as report
from tools.campaigns import run_dirtygen_wp_epoch_gate as gate
from tools.shared import provenance as phase4


SCHEMA = "shdlt-dirtygen-wp-timing-phase8-gate-v2"
RUNS = 6


@dataclass(frozen=True)
class Configuration:
    key: str
    selections: tuple[gate.Selection, gate.Selection]


class PairError(gate.GateError):
    def __init__(self, message: str, configuration: str, backend: str):
        super().__init__(message)
        self.configuration = configuration
        self.backend = backend


def single_selection(workload: str, value: int,
                     backend: str) -> gate.Selection:
    marker = "p" if workload == "unique" else "o"
    return gate.Selection(
        "single", workload, value, 1, backend,
        f"perf-wp-epoch-v2-{workload}-{marker}{value}-{backend}",
        "dirtygen_perf_wp_epoch_v2.elf")


def mc_selection(workload: str, harts: int,
                 backend: str) -> gate.Selection:
    return gate.Selection(
        "mc", workload, None, harts, backend,
        f"perf-mc-wp-epoch-v2-h{harts}-{workload}-{backend}",
        "dirtygen_perf_mc_wp_epoch_v2.elf")


def all_build_pairs() -> list[tuple[str, gate.Selection, gate.Selection]]:
    result = []
    for workload, values in (("unique", (1, 8, 32, 128)),
                             ("repeat", (1, 8, 128, 4096))):
        for value in values:
            pair = tuple(single_selection(workload, value, backend)
                         for backend in ("wp-dirty", "shdlt"))
            result.append((f"single:h1:{workload}:{value}", *pair))
    for harts in (1, 2, 4):
        for workload in ("private-strong", "private-weak", "same-pte"):
            pair = tuple(mc_selection(workload, harts, backend)
                         for backend in ("wp-dirty", "shdlt"))
            result.append((f"mc:h{harts}:{workload}", *pair))
    return result


def configurations() -> tuple[Configuration, ...]:
    definitions = (("single:h1:unique:128", "single", "unique", 128, 1),
                   ("single:h1:repeat:4096", "single", "repeat", 4096, 1),
                   ("mc:h2:same-pte", "mc", "same-pte", None, 2),
                   ("mc:h4:private-weak", "mc", "private-weak", None, 4))
    result = []
    for key, profile, workload, value, harts in definitions:
        pair = tuple(
            single_selection(workload, value, backend)
            if profile == "single" else mc_selection(workload, harts, backend)
            for backend in ("wp-dirty", "shdlt"))
        result.append(Configuration(key, pair))
    return tuple(result)


def schedule() -> list[tuple[Configuration, gate.Selection, str, str]]:
    result = []
    for configuration in configurations():
        for mode in ("architecture", "rvls"):
            trace = "disabled" if mode == "architecture" else "required"
            result.extend((configuration, selection, mode, trace)
                          for selection in configuration.selections)
    return result


def make_arguments(selection: gate.Selection) -> list[str]:
    if selection.profile == "single":
        return ["perf-wp-epoch-v2",
                f"PERF_EPOCH_PATTERN={selection.workload}",
                f"PERF_EPOCH_VALUE={selection.value}",
                f"PERF_WP_BACKEND={selection.backend}"]
    return ["perf-mc-wp-epoch-v2", f"PERF_MC_HARTS={selection.harts}",
            f"PERF_MC_WORKLOAD={selection.workload}",
            f"PERF_WP_BACKEND={selection.backend}"]


def build_matrix(dirty: Path) -> None:
    ordinal = 0
    for _, wp, shdlt in all_build_pairs():
        for selection in (wp, shdlt):
            ordinal += 1
            print(f"[build {ordinal}/34] "
                  f"{selection.profile} h{selection.harts} "
                  f"{selection.workload} {selection.backend}", flush=True)
            try:
                subprocess.run(["make", "-C", str(dirty),
                                *make_arguments(selection)], check=True)
            except (OSError, subprocess.CalledProcessError) as error:
                raise gate.GateError(f"v2 ELF build failed: {error}") from error


def artifact_key(configuration: Configuration) -> str:
    return configuration.key


def freeze_artifacts(repo: Path) -> dict[str, Any]:
    dirty = repo / "ext/NaxSoftware/benchmarks/dirtygen"
    audited = static_audit.audit_matrix(dirty / "build")
    artifacts = {}
    pairs = all_build_pairs()
    if len(audited) != len(pairs):
        raise gate.GateError("static audit/build matrix cardinality differs")
    for (key, wp, shdlt), audit in zip(pairs, audited):
        wp_elf = phase4.elf_path(dirty, wp)
        shdlt_elf = phase4.elf_path(dirty, shdlt)
        wp_layout = phase4.layout_symbols(wp_elf, wp.profile)
        shdlt_layout = phase4.layout_symbols(shdlt_elf, shdlt.profile)
        if wp_layout != shdlt_layout:
            raise gate.GateError(f"backend address layout differs for {key}")
        rows = {row["backend"]: row for row in audit["artifacts"]}
        artifacts[key] = {
            "status": "PASS", "profile": wp.profile,
            "workload": wp.workload, "hart_count": wp.harts,
            "value": wp.value, "layout": wp_layout,
            "workload_sha256": rows["wp-dirty"]["workload_sha256"],
            "timed_window_sha256": rows["wp-dirty"]["timed_window_sha256"],
            "wp-dirty": {"elf": str(wp_elf), "sha256": gate.sha256(wp_elf)},
            "shdlt": {"elf": str(shdlt_elf), "sha256": gate.sha256(shdlt_elf)},
        }
    return artifacts


def configuration_fingerprint(selection: gate.Selection, mode: str,
                              trace_mode: str, timeout: int) -> str:
    payload = {
        "mode": mode, "seed": 2, "xlen": 64,
        "cpu_count": selection.harts, "physical_width": 32,
        "reset_vector": "0x80000000",
        "isa": "h,m,a,c,svadu,shdlt,zicntr", "fetch_l1": True,
        "lsu_l1": True, "coherency": selection.harts > 1,
        "performance_counters": 4 if selection.profile == "mc" else 0,
        "dbus_ready_factor": "1.01", "memory_latency": 0,
        "fail_after_cycles": 2_000_000_000, "trace_mode": trace_mode,
        "host_timeout_seconds": timeout,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def canonical_signature(samples: dict[str, Any]) -> dict[str, Any]:
    sample_keys = (
        "sample", "warmup", "repetition", "hart_count", "tracked_pages",
        "canonical_dirty_pages", "expected_bitmap0", "expected_bitmap1",
        "canonical_bitmap0", "canonical_bitmap1", "missing", "extra",
        "initial_pte_errors", "pte_errors", "data_errors", "hfence_acks",
        "reset_acks", "rearm_pages", "rearm_errors", "reprotect_pages",
        "status",
    )
    return {"samples": [{name: row[name] for name in sample_keys}
                         for row in samples["samples"]],
            "end": samples["end"]}


def backend_signature(samples: dict[str, Any], backend: str) -> dict[str, Any]:
    common = canonical_signature(samples)
    fields = (("wp_faults", "unique_faults", "duplicate_faults",
               "pte_transitions", "fault_hfences", "retry_count",
               "logger_event_errors") if backend == "wp-dirty" else
              ("raw_log_entries", "committed_log_entries", "duplicates",
               "idx_before", "idx_after", "idx_reset")
              if samples["profile"] == "single" else
              ("raw_log_entries", "committed_log_entries", "duplicates",
               "idx_before_total", "idx_after_total", "idx_reset_total"))
    common["backend"] = [{name: row[name] for name in fields}
                         for row in samples["samples"]]
    return common


def run_one(repo: Path, output: Path, configuration: Configuration,
            selection: gate.Selection, mode: str, trace_mode: str,
            timeout: int, ordinal: int, provenance: dict[str, Any],
            artifact: dict[str, Any], diagnostic: bool = False) -> dict[str, Any]:
    dirty = repo / "ext/NaxSoftware/benchmarks/dirtygen"
    elf = phase4.elf_path(dirty, selection)
    expected_sha = artifact[selection.backend]["sha256"]
    if gate.sha256(elf) != expected_sha:
        raise gate.GateError(f"ELF hash drift before launch: {elf}")
    role = "diagnostic" if diagnostic else "primary"
    key = (f"{ordinal:02d}-{role}-{mode}-{selection.profile}-h"
           f"{selection.harts}-{selection.workload}-{selection.backend}")
    folder = output / ("diagnostics" if diagnostic else "runs") / key
    if folder.exists():
        raise gate.GateError(f"refusing to overwrite {folder}")
    folder.mkdir(parents=True)
    name = "shdlt_wp_phase8_" + key.replace("_", "-").replace(":", "-")
    argv = gate.command(repo, selection, mode, name, elf, trace_mode)
    console = folder / "console.log"
    environment = os.environ.copy()
    environment["MILL_OUTPUT_DIR"] = str(output / "mill-out")
    environment["SPINALSIM_WORKSPACE"] = str(output / "workspace")
    started = time.time()
    with console.open("wb") as stream:
        try:
            completed = subprocess.run(
                argv, cwd=repo, env=environment, stdout=stream,
                stderr=subprocess.STDOUT, timeout=timeout, check=False)
            exit_code, timed_out = completed.returncode, False
        except subprocess.TimeoutExpired:
            exit_code, timed_out = 124, True
    raw_trace = output / "workspace/TestBenchDut" / name / "tracer.log"
    archived_trace = (gate.archive_trace(raw_trace, folder)
                      if trace_mode == "required" else None)
    metadata = {
        "schema": "shdlt-dirtygen-wp-timing-phase8-source-v2",
        "status": "failed", "ordinal": ordinal, "role": role,
        "configuration": configuration.key, "mode": mode,
        "profile": selection.profile, "workload": selection.workload,
        "value": selection.value, "hart_count": selection.harts,
        "backend": selection.backend, "seed": 2,
        "trace_mode": trace_mode, "trace_requested": trace_mode == "required",
        "trace_generated": archived_trace is not None,
        "heads": provenance["heads"], "gitlinks": provenance["gitlinks"],
        "source_fingerprint": provenance["source"]["digest"],
        "elf": str(elf), "elf_sha256": expected_sha,
        "workload_sha256": artifact["workload_sha256"],
        "timed_window_sha256": artifact["timed_window_sha256"],
        "address_layout": artifact["layout"],
        "configuration_fingerprint": configuration_fingerprint(
            selection, mode, trace_mode, timeout),
        "command": argv,
        "command_sha256": hashlib.sha256(json.dumps(argv).encode()).hexdigest(),
        "console": str(console),
        "tracer": str(archived_trace) if archived_trace else None,
        "host_timeout_seconds": timeout, "exit_code": exit_code,
        "timed_out": timed_out, "duration_seconds": time.time() - started,
    }
    gate.atomic_json(folder / "metadata.json", metadata)
    if exit_code != 0:
        raise gate.GateError(f"{key} simulation exited {exit_code}")
    with console.open(errors="replace") as stream:
        parsed = report.parse_console(stream, selection.profile)
    samples = report.validate_console(
        parsed, selection.profile, selection.workload, selection.value,
        selection.harts, selection.backend)
    if trace_mode == "required":
        if archived_trace is None:
            raise gate.GateError(f"{key} did not produce requested trace")
        with archived_trace.open(errors="replace") as stream:
            trace = report.check_trace(stream, samples, elf)
    else:
        if raw_trace.is_file():
            raise gate.GateError(f"{key} unexpectedly generated a disabled trace")
        trace = report.trace_not_collected(samples)
    result = {"schema": "shdlt-dirtygen-wp-timing-phase8-report-v2",
              "status": "PASS", "samples": samples, "trace": trace}
    gate.atomic_json(folder / "report.json", result)
    metadata["status"] = "passed"
    metadata["report"] = str(folder / "report.json")
    metadata["report_sha256"] = gate.sha256(folder / "report.json")
    if archived_trace is not None:
        metadata["trace_sha256"] = gate.sha256(archived_trace)
    gate.atomic_json(folder / "metadata.json", metadata)
    return {"metadata": metadata, "report": result}


def validate_pairs(results: list[dict[str, Any]]) -> dict[str, int]:
    modes: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
    backends: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
    for item in results:
        meta = item["metadata"]
        modes.setdefault((meta["configuration"], meta["backend"]), {})[
            meta["mode"]] = item
        backends.setdefault((meta["configuration"], meta["mode"]), {})[
            meta["backend"]] = item
    if len(modes) != 8 or len(backends) != 8:
        raise gate.GateError("Phase-8 pairing cardinality differs")
    for key, pair in modes.items():
        if set(pair) != {"architecture", "rvls"}:
            raise PairError(f"incomplete mode pair {key}", *key)
        left, right = pair["architecture"], pair["rvls"]
        if left["metadata"]["elf_sha256"] != right["metadata"]["elf_sha256"]:
            raise PairError(f"ELF drift across mode pair {key}", *key)
        for field in ("seed", "workload_sha256", "timed_window_sha256",
                      "address_layout"):
            if left["metadata"][field] != right["metadata"][field]:
                raise PairError(f"{field} differs across mode pair {key}", *key)
        backend = key[1]
        if backend_signature(left["report"]["samples"], backend) != \
                backend_signature(right["report"]["samples"], backend):
            raise PairError(
                f"functional signature differs across mode {key}", *key)
    for key, pair in backends.items():
        if set(pair) != {"wp-dirty", "shdlt"}:
            raise PairError(f"incomplete backend pair {key}", key[0], "shdlt")
        for field in ("seed", "configuration_fingerprint",
                      "workload_sha256", "timed_window_sha256",
                      "address_layout"):
            if pair["wp-dirty"]["metadata"][field] != \
                    pair["shdlt"]["metadata"][field]:
                raise PairError(
                    f"{field} differs across backend pair {key}", key[0],
                    "shdlt")
        if canonical_signature(pair["wp-dirty"]["report"]["samples"]) != \
                canonical_signature(pair["shdlt"]["report"]["samples"]):
            raise PairError(
                f"canonical signature differs across backend {key}", key[0],
                "shdlt")
    return {"mode_pairs": len(modes), "backend_pairs": len(backends)}


def validate_completed_configuration(items: list[dict[str, Any]],
                                     complete: bool) -> None:
    configuration = items[0]["metadata"]["configuration"]
    groups = (items[:2], items[2:]) if complete else (items[:2],)
    for group in groups:
        mode = group[0]["metadata"]["mode"]
        if any(item["metadata"]["configuration"] != configuration or
               item["metadata"]["mode"] != mode for item in group):
            raise PairError("configuration launch grouping differs",
                            configuration, "shdlt")
        pair = {item["metadata"]["backend"]: item for item in group}
        if set(pair) != {"wp-dirty", "shdlt"}:
            raise PairError("backend launch pair is incomplete", configuration,
                            "shdlt")
        for field in ("seed", "configuration_fingerprint",
                      "workload_sha256", "timed_window_sha256",
                      "address_layout"):
            if pair["wp-dirty"]["metadata"][field] != \
                    pair["shdlt"]["metadata"][field]:
                raise PairError(f"{field} differs across backend pair",
                                configuration, "shdlt")
        if canonical_signature(pair["wp-dirty"]["report"]["samples"]) != \
                canonical_signature(pair["shdlt"]["report"]["samples"]):
            raise PairError("canonical signature differs across backend pair",
                            configuration, "shdlt")
    if not complete:
        return
    if len(items) != 4:
        raise PairError("mode launch group is incomplete", configuration,
                        "shdlt")
    for backend in ("wp-dirty", "shdlt"):
        modes = {item["metadata"]["mode"]: item for item in items
                 if item["metadata"]["backend"] == backend}
        if set(modes) != {"architecture", "rvls"}:
            raise PairError("mode launch pair is incomplete", configuration,
                            backend)
        for field in ("elf_sha256", "seed", "workload_sha256",
                      "timed_window_sha256", "address_layout"):
            if modes["architecture"]["metadata"][field] != \
                    modes["rvls"]["metadata"][field]:
                raise PairError(f"{field} differs across mode pair",
                                configuration, backend)
        if backend_signature(modes["architecture"]["report"]["samples"],
                             backend) != \
                backend_signature(modes["rvls"]["report"]["samples"],
                                  backend):
            raise PairError("functional signature differs across mode pair",
                            configuration, backend)


def dry_run_document() -> dict[str, Any]:
    entries = schedule()
    return {"schema": SCHEMA, "build_pairs": len(all_build_pairs()),
            "build_elf_count": len(all_build_pairs()) * 2,
            "process_count": len(entries),
            "raw_sample_count": len(entries) * RUNS,
            "order": [{"configuration": configuration.key, "mode": mode,
                       "trace_mode": trace, "profile": selection.profile,
                       "hart_count": selection.harts,
                       "workload": selection.workload,
                       "backend": selection.backend}
                      for configuration, selection, mode, trace in entries]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path)
    parser.add_argument("--host-timeout-seconds", type=int, default=7200)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args(argv)
    if args.dry_run:
        print(json.dumps(dry_run_document(), indent=2))
        return 0
    if args.output is None:
        parser.error("--output is required unless --dry-run is used")
    if args.host_timeout_seconds <= 0:
        parser.error("--host-timeout-seconds must be positive")
    repo, output = args.repo.resolve(), args.output.resolve()
    if output.exists():
        print(f"WP timing Phase 8: FAIL: refusing to overwrite {output}",
              file=sys.stderr)
        return 1
    output.mkdir(parents=True)
    entries = schedule()
    manifest: dict[str, Any] = {
        "schema": SCHEMA, "status": "initializing", "seed": 2,
        "host_timeout_seconds": args.host_timeout_seconds,
        "fail_after_cycles": 2_000_000_000,
        "dbus_ready_factor": "1.01", "memory_latency": 0,
        "expected_processes": len(entries), "sources": [],
    }
    gate.atomic_json(output / "manifest.json", manifest)
    current: tuple[Configuration, gate.Selection, str, str] | None = None
    launched = False
    diagnostic_target: tuple[Configuration, gate.Selection] | None = None
    try:
        provenance = phase4.worktree_provenance(repo)
        if not args.skip_build:
            build_matrix(repo / "ext/NaxSoftware/benchmarks/dirtygen")
        artifacts = freeze_artifacts(repo)
        manifest.update({"status": "running", "provenance": provenance,
                         "artifacts": artifacts})
        gate.atomic_json(output / "manifest.json", manifest)
        results = []
        for ordinal, current in enumerate(entries):
            configuration, selection, mode, trace_mode = current
            print(f"[{ordinal + 1}/{len(entries)}] {mode} "
                  f"{configuration.key} {selection.backend}", flush=True)
            launched = True
            item = run_one(repo, output, configuration, selection, mode,
                           trace_mode, args.host_timeout_seconds, ordinal,
                           provenance, artifacts[artifact_key(configuration)])
            launched = False
            results.append(item)
            manifest["sources"].append(item["metadata"])
            gate.atomic_json(output / "manifest.json", manifest)
            offset = ordinal % 4
            if offset == 1:
                validate_completed_configuration(results[-2:], False)
            elif offset == 3:
                validate_completed_configuration(results[-4:], True)
        pairing = validate_pairs(results)
        manifest.update({"status": "passed", "processes": len(results),
                         "raw_samples": len(results) * RUNS, **pairing})
        gate.atomic_json(output / "manifest.json", manifest)
        print(f"WP timing Phase-8 gate: PASS ({len(results)} processes, "
              f"{len(results) * RUNS} samples)")
        return 0
    except (gate.GateError, phase4.ProvenanceError, static_audit.AuditError,
            report.ReportError, OSError) as error:
        manifest["status"] = "failed"
        manifest["failure"] = str(error)
        if isinstance(error, PairError):
            configuration = next(item for item in configurations()
                                 if item.key == error.configuration)
            selection = next(item for item in configuration.selections
                             if item.backend == error.backend)
            diagnostic_target = (configuration, selection)
        elif current is not None and launched and \
                current[2] == "architecture" and current[3] == "disabled":
            diagnostic_target = (current[0], current[1])
        if diagnostic_target is not None:
            configuration, selection = diagnostic_target
            try:
                diagnostic = run_one(
                    repo, output, configuration, selection, "architecture",
                    "required",
                    args.host_timeout_seconds, len(manifest["sources"]),
                    manifest["provenance"],
                    manifest["artifacts"][artifact_key(configuration)],
                    diagnostic=True)
                manifest["diagnostic"] = diagnostic["metadata"]
            except (gate.GateError, report.ReportError, OSError) as diag_error:
                manifest["diagnostic_failure"] = str(diag_error)
        gate.atomic_json(output / "manifest.json", manifest)
        print(f"WP timing Phase 8: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

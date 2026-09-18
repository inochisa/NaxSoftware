#!/usr/bin/env python3
"""Run the focused common dirty-page rearm validation gate."""

from __future__ import annotations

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

import dirtygen_wp_epoch_report as report
import run_dirtygen_wp_epoch_gate as gate
import run_dirtygen_wp_epoch_phase4 as phase4


SCHEMA = "shdlt-dirtygen-wp-phase6-rearm-gate-v1"
RUNS = 6


@dataclass(frozen=True)
class Configuration:
    key: str
    selections: tuple[gate.Selection, gate.Selection]


def configurations() -> tuple[Configuration, ...]:
    single = tuple(gate.Selection(
        "single", "unique", 128, 1, backend,
        f"perf-wp-epoch-v1-unique-p128-{backend}",
        "dirtygen_perf_wp_epoch.elf")
        for backend in ("wp-dirty", "shdlt"))
    h2 = tuple(gate.Selection(
        "mc", "same-pte", None, 2, backend,
        f"perf-mc-wp-epoch-v1-h2-same-pte-{backend}",
        "dirtygen_perf_mc_wp_epoch.elf")
        for backend in ("wp-dirty", "shdlt"))
    h4 = tuple(gate.Selection(
        "mc", "private-weak", None, 4, backend,
        f"perf-mc-wp-epoch-v1-h4-private-weak-{backend}",
        "dirtygen_perf_mc_wp_epoch.elf")
        for backend in ("wp-dirty", "shdlt"))
    return (Configuration("single:h1:unique:128", single),
            Configuration("mc:h2:same-pte", h2),
            Configuration("mc:h4:private-weak", h4))


def schedule() -> list[tuple[Configuration, gate.Selection, str, str]]:
    result = []
    for configuration in configurations():
        for mode in ("architecture", "rvls"):
            trace_mode = "disabled" if mode == "architecture" else "required"
            result.extend((configuration, selection, mode, trace_mode)
                          for selection in configuration.selections)
    return result


def artifact_key(configuration: Configuration) -> str:
    selection = configuration.selections[0]
    if selection.profile == "single":
        return "E0:single:h1:unique:128"
    return f"build:mc:h{selection.harts}:{selection.workload}"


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
    begin_keys = ("hart_count", "tracked_pages", "samples")
    sample_keys = (
        "sample", "warmup", "repetition", "hart_count", "tracked_pages",
        "canonical_dirty_pages", "expected_bitmap0", "expected_bitmap1",
        "canonical_bitmap0", "canonical_bitmap1", "missing", "extra",
        "initial_pte_errors", "pte_errors", "data_errors", "hfence_acks",
        "reset_acks", "rearm_pages", "rearm_errors", "reprotect_pages",
        "status",
    )
    return {
        "begin": {name: samples["begin"][name] for name in begin_keys},
        "samples": [
            {name: row[name] for name in sample_keys}
            for row in samples["samples"]
        ],
        "end": samples["end"],
    }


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
    name = "shdlt_wp_phase6_" + key.replace("_", "-").replace(":", "-")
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
        "schema": "shdlt-dirtygen-wp-phase6-source-v1",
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
    result = {"schema": "shdlt-dirtygen-wp-phase6-report-v1",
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
    mode_groups: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
    backend_groups: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
    for item in results:
        meta = item["metadata"]
        mode_groups.setdefault(
            (meta["configuration"], meta["backend"]), {})[meta["mode"]] = item
        backend_groups.setdefault(
            (meta["configuration"], meta["mode"]), {})[meta["backend"]] = item
    if len(mode_groups) != 6 or len(backend_groups) != 6:
        raise gate.GateError("Phase-6 gate pairing cardinality differs")
    for key, modes in mode_groups.items():
        if set(modes) != {"architecture", "rvls"}:
            raise gate.GateError(f"incomplete architecture/RVLS pair {key}")
        left, right = modes["architecture"], modes["rvls"]
        if left["metadata"]["elf_sha256"] != right["metadata"]["elf_sha256"]:
            raise gate.GateError(f"ELF drift across mode pair {key}")
        if gate.functional_signature(left["report"]["samples"]) != \
                gate.functional_signature(right["report"]["samples"]):
            raise gate.GateError(f"firmware result differs across mode pair {key}")
    for key, backends in backend_groups.items():
        if set(backends) != {"wp-dirty", "shdlt"}:
            raise gate.GateError(f"incomplete WP/SHDLT pair {key}")
        if canonical_signature(backends["wp-dirty"]["report"]["samples"]) != \
                canonical_signature(backends["shdlt"]["report"]["samples"]):
            raise gate.GateError(f"functional result differs across backends {key}")
    return {"mode_pairs": len(mode_groups),
            "backend_pairs": len(backend_groups)}


def dry_run_document() -> dict[str, Any]:
    entries = schedule()
    return {
        "schema": SCHEMA, "process_count": len(entries),
        "raw_sample_count": len(entries) * RUNS,
        "order": [{
            "configuration": configuration.key, "mode": mode,
            "trace_mode": trace_mode, "profile": selection.profile,
            "hart_count": selection.harts, "workload": selection.workload,
            "backend": selection.backend,
        } for configuration, selection, mode, trace_mode in entries],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path)
    parser.add_argument("--host-timeout-seconds", type=int, default=7200)
    parser.add_argument("--dry-run", action="store_true")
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
        print(f"WP epoch Phase 6: FAIL: refusing to overwrite {output}",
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
    try:
        provenance = phase4.worktree_provenance(repo)
        artifacts = phase4.freeze_artifacts(repo)
        manifest.update({"status": "running", "provenance": provenance,
                         "artifacts": artifacts})
        gate.atomic_json(output / "manifest.json", manifest)
        results = []
        for ordinal, current in enumerate(entries):
            configuration, selection, mode, trace_mode = current
            artifact = artifacts[artifact_key(configuration)]
            print(f"[{ordinal + 1}/{len(entries)}] {mode} "
                  f"{configuration.key} {selection.backend}", flush=True)
            launched = True
            item = run_one(repo, output, configuration, selection, mode,
                           trace_mode, args.host_timeout_seconds, ordinal,
                           provenance, artifact)
            launched = False
            results.append(item)
            manifest["sources"].append(item["metadata"])
            gate.atomic_json(output / "manifest.json", manifest)
        pairing = validate_pairs(results)
        manifest.update({
            "status": "passed", "processes": len(results),
            "raw_samples": len(results) * RUNS,
            "mode_pairs": pairing["mode_pairs"],
            "backend_pairs": pairing["backend_pairs"],
        })
        gate.atomic_json(output / "manifest.json", manifest)
        print(f"WP epoch Phase-6 rearm gate: PASS ({len(results)} processes, "
              f"{len(results) * RUNS} samples)")
        return 0
    except (gate.GateError, phase4.Phase4Error,
            phase4.static_audit.AuditError, report.ReportError,
            OSError) as error:
        manifest["status"] = "failed"
        manifest["failure"] = str(error)
        if current is not None and launched and current[2] == "architecture" \
                and current[3] == "disabled":
            configuration, selection, mode, _ = current
            try:
                diagnostic = run_one(
                    repo, output, configuration, selection, mode, "required",
                    args.host_timeout_seconds, len(manifest["sources"]),
                    manifest["provenance"],
                    manifest["artifacts"][artifact_key(configuration)],
                    diagnostic=True)
                manifest["diagnostic"] = diagnostic["metadata"]
            except (gate.GateError, report.ReportError, OSError) as diag_error:
                manifest["diagnostic_failure"] = str(diag_error)
        gate.atomic_json(output / "manifest.json", manifest)
        print(f"WP epoch Phase 6: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

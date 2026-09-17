#!/usr/bin/env python3
"""Run the Stage-4 single-hart WP_DIRTY/SHDLT E0 architecture sweep."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import audit_dirtygen_wp_epoch as static_audit
import dirtygen_wp_epoch_report as report
import run_dirtygen_wp_epoch_gate as gate


SCHEMA = "shdlt-dirtygen-wp-epoch-phase4-v1"
RUNS = 6
MEASURED = 5


@dataclass(frozen=True)
class Pair:
    key: str
    workload: str
    value: int
    selections: tuple[gate.Selection, gate.Selection]


class Phase4Error(RuntimeError):
    pass


def single_selection(workload: str, value: int, backend: str) -> gate.Selection:
    marker = "p" if workload == "unique" else "o"
    return gate.Selection(
        "single", workload, value, 1, backend,
        f"perf-wp-epoch-v1-{workload}-{marker}{value}-{backend}",
        "dirtygen_perf_wp_epoch.elf")


def sweep_pairs() -> list[Pair]:
    result = []
    for workload, values in (("unique", (1, 8, 32, 128)),
                             ("repeat", (1, 8, 128, 4096))):
        for value in values:
            selections = tuple(single_selection(workload, value, backend)
                               for backend in ("wp-dirty", "shdlt"))
            result.append(Pair(f"E0:single:h1:{workload}:{value}",
                               workload, value, selections))
    return result


def all_build_pairs() -> list[tuple[str, gate.Selection, gate.Selection]]:
    result = [(pair.key, *pair.selections) for pair in sweep_pairs()]
    for harts in (1, 2, 4):
        for workload in ("private-strong", "private-weak", "same-pte"):
            selections = []
            for backend in ("wp-dirty", "shdlt"):
                selections.append(gate.Selection(
                    "mc", workload, None, harts, backend,
                    f"perf-mc-wp-epoch-v1-h{harts}-{workload}-{backend}",
                    "dirtygen_perf_mc_wp_epoch.elf"))
            result.append((f"build:mc:h{harts}:{workload}", *selections))
    return result


def checked_output(*argv: str, cwd: Path | None = None) -> str:
    try:
        return subprocess.check_output(argv, cwd=cwd, text=True).strip()
    except (OSError, subprocess.CalledProcessError) as error:
        raise Phase4Error(f"command failed: {' '.join(argv)}: {error}") from error


def git_head(repo: Path) -> str:
    return checked_output("git", "rev-parse", "HEAD", cwd=repo)


def source_fingerprint(nax: Path) -> dict[str, Any]:
    status = checked_output("git", "status", "--porcelain",
                            "--untracked-files=no", cwd=nax)
    if status:
        raise Phase4Error("NaxSoftware has tracked modifications")
    names = checked_output("git", "ls-files", "benchmarks/dirtygen", cwd=nax)
    entries = []
    for name in names.splitlines():
        path = nax / name
        if not path.is_file():
            raise Phase4Error(f"tracked source is missing: {name}")
        entries.append({"path": name, "sha256": gate.sha256(path)})
    encoded = json.dumps(entries, separators=(",", ":"),
                         sort_keys=True).encode()
    return {"digest": hashlib.sha256(encoded).hexdigest(),
            "file_count": len(entries), "files": entries}


def gitlink(repo: Path, path: str) -> str:
    record = checked_output("git", "ls-tree", "HEAD", path, cwd=repo)
    fields = record.split()
    if len(fields) < 3 or fields[1] != "commit":
        raise Phase4Error(f"missing gitlink {path}")
    return fields[2]


def worktree_provenance(repo: Path) -> dict[str, Any]:
    nax = repo / "ext/NaxSoftware"
    return {
        "heads": {
            "vexiiriscv": git_head(repo),
            "naxsoftware": git_head(nax),
            "spike": git_head(repo / "ext/riscv-isa-sim"),
            "rvls": git_head(repo / "ext/rvls"),
        },
        "gitlinks": {
            path: gitlink(repo, path)
            for path in ("ext/NaxSoftware", "ext/riscv-isa-sim", "ext/rvls")
        },
        "source": source_fingerprint(nax),
        "host": {"platform": platform.platform(),
                 "machine": platform.machine(),
                 "python": platform.python_version()},
    }


def elf_path(dirty: Path, selection: gate.Selection) -> Path:
    return dirty / "build" / selection.elf_dir / selection.elf_name


def layout_symbols(elf: Path, profile: str) -> dict[str, int]:
    table = static_audit.symbols(elf)
    names = (("dirtygen_perf_guest_entry", "dirtygen_perf_guest_unique_store",
              "dirtygen_perf_guest_repeat_store", "dirtygen_perf_guest_complete",
              "tracked_data", "guest_slat") if profile == "single" else
             ("dirtygen_perf_mc_guest_start", "dirtygen_perf_mc_wp_guest_store",
              "dirtygen_perf_mc_guest_end"))
    missing = [name for name in names if name not in table]
    if missing:
        raise Phase4Error(f"ELF lacks layout symbols {missing}: {elf}")
    return {name: table[name] for name in names}


def freeze_artifacts(repo: Path) -> dict[str, Any]:
    dirty = repo / "ext/NaxSoftware/benchmarks/dirtygen"
    artifacts: dict[str, Any] = {}
    for key, wp, shdlt in all_build_pairs():
        wp_elf, shdlt_elf = elf_path(dirty, wp), elf_path(dirty, shdlt)
        if not wp_elf.is_file() or not shdlt_elf.is_file():
            raise Phase4Error(f"missing prebuilt backend pair {key}")
        audited = static_audit.audit_pair(wp_elf, shdlt_elf, wp.profile,
                                          wp.workload)
        wp_layout = layout_symbols(wp_elf, wp.profile)
        shdlt_layout = layout_symbols(shdlt_elf, shdlt.profile)
        if wp_layout != shdlt_layout:
            raise Phase4Error(f"backend address layout differs for {key}")
        artifacts[key] = {
            "status": "PASS", "profile": wp.profile,
            "workload": wp.workload, "hart_count": wp.harts,
            "value": wp.value, "workload_sha256": audited["workload_sha256"],
            "timed_window_sha256": audited["timed_window_sha256"],
            "layout": wp_layout,
            "wp-dirty": {"elf": str(wp_elf),
                         "sha256": audited["wp_elf_sha256"]},
            "shdlt": {"elf": str(shdlt_elf),
                      "sha256": audited["shdlt_elf_sha256"]},
        }
    if len(artifacts) != 17:
        raise Phase4Error("the frozen build matrix is incomplete")
    return artifacts


def configuration_fingerprint(trace_mode: str, timeout: int) -> str:
    configuration = {
        "mode": "architecture", "block": "E0", "seed": 2,
        "xlen": 64, "cpu_count": 1, "physical_width": 32,
        "reset_vector": "0x80000000", "isa": "h,m,a,c,svadu,shdlt,zicntr",
        "fetch_l1": True, "lsu_l1": True, "dbus_ready_factor": "1.01",
        "memory_latency": 0, "fail_after_cycles": 2_000_000_000,
        "trace_mode": trace_mode, "host_timeout_seconds": timeout,
    }
    return hashlib.sha256(json.dumps(configuration, sort_keys=True).encode()).hexdigest()


def sample_signature(samples: dict[str, Any]) -> dict[str, Any]:
    keys = ("sample", "warmup", "repetition", "pattern", "hart_count",
            "tracked_pages", "dirty_pages", "operations",
            "canonical_dirty_pages", "expected_bitmap0", "expected_bitmap1",
            "canonical_bitmap0", "canonical_bitmap1")
    return {"begin": {name: samples["begin"][name]
                      for name in ("pattern", "hart_count", "tracked_pages",
                                   "dirty_pages", "operations", "samples")},
            "samples": [{name: row[name] for name in keys}
                        for row in samples["samples"]],
            "end": samples["end"]}


def validate_pair(left: dict[str, Any], right: dict[str, Any],
                  artifact: dict[str, Any]) -> None:
    metas = (left["metadata"], right["metadata"])
    if tuple(meta["backend"] for meta in metas) != ("wp-dirty", "shdlt"):
        raise Phase4Error("E0 backend order is not WP_DIRTY then SHDLT")
    for field in ("source_fingerprint", "configuration_fingerprint",
                  "workload_sha256", "timed_window_sha256"):
        if metas[0][field] != metas[1][field]:
            raise Phase4Error(f"backend pair differs in {field}")
    if metas[0]["workload_sha256"] != artifact["workload_sha256"] or \
            metas[0]["timed_window_sha256"] != artifact["timed_window_sha256"]:
        raise Phase4Error("runtime metadata differs from frozen code windows")
    if sample_signature(left["report"]["samples"]) != \
            sample_signature(right["report"]["samples"]):
        raise Phase4Error("backend functional signatures differ")
    if any((item["report"]["trace"].get("status") != "NOT_COLLECTED" or
            item["report"]["trace"].get("requested") is not False or
            item["report"]["trace"].get("generated") is not False)
           for item in (left, right)):
        raise Phase4Error("architecture primary pair has mixed trace policy")


def run_one(repo: Path, output: Path, selection: gate.Selection,
            timeout: int, ordinal: int, provenance: dict[str, Any],
            artifact: dict[str, Any], trace_mode: str = "disabled",
            diagnostic: bool = False) -> dict[str, Any]:
    dirty = repo / "ext/NaxSoftware/benchmarks/dirtygen"
    elf = elf_path(dirty, selection)
    expected_sha = artifact[selection.backend]["sha256"]
    if gate.sha256(elf) != expected_sha:
        raise Phase4Error(f"ELF hash drift before launch: {elf}")
    role = "diagnostic" if diagnostic else "primary"
    key = (f"{ordinal:02d}-{role}-E0-single-h1-{selection.workload}-"
           f"{selection.value}-{selection.backend}")
    folder = output / ("diagnostics" if diagnostic else "runs") / key
    if folder.exists():
        raise Phase4Error(f"refusing to overwrite {folder}")
    folder.mkdir(parents=True)
    name = "shdlt_wp_phase4_" + key.replace("_", "-").replace(":", "-")
    argv = gate.command(repo, selection, "architecture", name, elf, trace_mode)
    command_sha = hashlib.sha256(json.dumps(argv).encode()).hexdigest()
    console = folder / "console.log"
    environment = os.environ.copy()
    environment["MILL_OUTPUT_DIR"] = str(output / "mill-out")
    environment["SPINALSIM_WORKSPACE"] = str(output / "workspace")
    started = time.time()
    with console.open("wb") as stream:
        try:
            completed = subprocess.run(argv, cwd=repo, env=environment,
                                       stdout=stream, stderr=subprocess.STDOUT,
                                       timeout=timeout, check=False)
            exit_code, timed_out = completed.returncode, False
        except subprocess.TimeoutExpired:
            exit_code, timed_out = 124, True
    tracer = output / "workspace/TestBenchDut" / name / "tracer.log"
    metadata = {
        "schema": "shdlt-dirtygen-wp-phase4-source-v1", "status": "failed",
        "ordinal": ordinal, "role": role, "block": "E0",
        "mode": "architecture", "profile": "single",
        "workload": selection.workload, "value": selection.value,
        "hart_count": 1, "backend": selection.backend, "seed": 2,
        "trace_mode": trace_mode, "trace_requested": trace_mode == "required",
        "heads": provenance["heads"], "gitlinks": provenance["gitlinks"],
        "source_fingerprint": provenance["source"]["digest"],
        "elf": str(elf), "elf_sha256": expected_sha,
        "workload_sha256": artifact["workload_sha256"],
        "timed_window_sha256": artifact["timed_window_sha256"],
        "address_layout": artifact["layout"],
        "configuration_fingerprint": configuration_fingerprint(trace_mode,
                                                                 timeout),
        "command": argv, "command_sha256": command_sha,
        "console": str(console), "tracer": str(tracer) if trace_mode == "required" else None,
        "host_timeout_seconds": timeout, "exit_code": exit_code,
        "timed_out": timed_out,
        "duration_seconds": time.time() - started,
    }
    metadata["trace_generated"] = tracer.is_file()
    gate.atomic_json(folder / "metadata.json", metadata)
    if exit_code != 0:
        raise Phase4Error(f"{key} simulation exited {exit_code}")
    with console.open(errors="replace") as stream:
        parsed = report.parse_console(stream, "single")
    samples = report.validate_console(parsed, "single", selection.workload,
                                      selection.value, 1, selection.backend)
    if trace_mode == "required":
        if not tracer.is_file():
            raise Phase4Error(f"{key} did not produce requested trace")
        with tracer.open(errors="replace") as stream:
            trace = report.check_trace(stream, samples, elf)
    else:
        if metadata["trace_generated"]:
            raise Phase4Error(f"{key} unexpectedly generated a disabled trace")
        trace = report.trace_not_collected(samples)
    result = {"schema": "shdlt-dirtygen-wp-phase4-report-v1",
              "status": "PASS", "samples": samples, "trace": trace}
    gate.atomic_json(folder / "report.json", result)
    metadata["status"] = "passed"
    metadata["report"] = str(folder / "report.json")
    metadata["report_sha256"] = gate.sha256(folder / "report.json")
    if trace_mode == "required":
        metadata["trace_sha256"] = gate.sha256(tracer)
    gate.atomic_json(folder / "metadata.json", metadata)
    return {"metadata": metadata, "report": result}


def dry_run_document() -> dict[str, Any]:
    pairs = sweep_pairs()
    return {"schema": SCHEMA, "block": "E0", "mode": "architecture",
            "trace_mode": "disabled", "pair_count": len(pairs),
            "process_count": len(pairs) * 2,
            "raw_sample_count": len(pairs) * 2 * RUNS,
            "measured_sample_count": len(pairs) * 2 * MEASURED,
            "order": [{"key": pair.key,
                       "backends": [row.backend for row in pair.selections]}
                      for pair in pairs]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path)
    parser.add_argument("--host-timeout-seconds", type=int, default=1800)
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
        print(f"WP epoch Phase 4: FAIL: refusing to overwrite {output}",
              file=sys.stderr)
        return 1
    output.mkdir(parents=True)
    manifest: dict[str, Any] = {
        "schema": SCHEMA, "status": "initializing", "block": "E0",
        "mode": "architecture", "trace_mode": "disabled", "seed": 2,
        "host_timeout_seconds": args.host_timeout_seconds,
        "fail_after_cycles": 2_000_000_000, "dbus_ready_factor": "1.01",
        "memory_latency": 0, "expected_pairs": 8,
        "expected_processes": 16, "sources": [], "pairs": [],
    }
    gate.atomic_json(output / "manifest.json", manifest)
    current: gate.Selection | None = None
    try:
        provenance = worktree_provenance(repo)
        artifacts = freeze_artifacts(repo)
        manifest.update({"status": "running", "provenance": provenance,
                         "artifacts": artifacts})
        gate.atomic_json(output / "manifest.json", manifest)
        ordinal = 0
        for pair in sweep_pairs():
            results = []
            artifact = artifacts[pair.key]
            for current in pair.selections:
                print(f"[{ordinal + 1}/16] E0 architecture single "
                      f"{current.workload}/{current.value} {current.backend}",
                      flush=True)
                item = run_one(repo, output, current,
                               args.host_timeout_seconds, ordinal,
                               provenance, artifact)
                results.append(item)
                manifest["sources"].append(item["metadata"])
                gate.atomic_json(output / "manifest.json", manifest)
                ordinal += 1
            validate_pair(results[0], results[1], artifact)
            manifest["pairs"].append({
                "key": pair.key, "status": "PASS",
                "source_ordinals": [item["metadata"]["ordinal"]
                                    for item in results]})
            gate.atomic_json(output / "manifest.json", manifest)
        manifest.update({"status": "passed", "processes": 16, "pair_count": 8,
                         "raw_samples": 96, "measured_samples": 80})
        gate.atomic_json(output / "manifest.json", manifest)
        print("WP epoch Phase-4 single sweep: PASS "
              "(16 processes, 96 samples, 80 measured)")
        return 0
    except (Phase4Error, gate.GateError, report.ReportError,
            static_audit.AuditError, OSError) as error:
        manifest["status"] = "failed"
        manifest["failure"] = str(error)
        if current is not None:
            manifest["failure_selection"] = {
                "profile": current.profile, "hart_count": current.harts,
                "workload": current.workload, "value": current.value,
                "backend": current.backend,
            }
        if current is not None and "provenance" in manifest and \
                "artifacts" in manifest:
            pair_key = f"E0:single:h1:{current.workload}:{current.value}"
            try:
                diagnostic = run_one(
                    repo, output, current, args.host_timeout_seconds,
                    len(manifest["sources"]), manifest["provenance"],
                    manifest["artifacts"][pair_key], trace_mode="required",
                    diagnostic=True)
                manifest["diagnostic"] = diagnostic["metadata"]
            except (Phase4Error, gate.GateError, report.ReportError,
                    static_audit.AuditError, OSError) as diagnostic_error:
                manifest["diagnostic"] = {
                    "status": "failed", "trace_requested": True,
                    "failure": str(diagnostic_error)}
        gate.atomic_json(output / "manifest.json", manifest)
        print(f"WP epoch Phase 4: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

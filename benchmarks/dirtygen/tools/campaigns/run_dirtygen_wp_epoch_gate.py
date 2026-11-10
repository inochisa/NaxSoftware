#!/usr/bin/env python3
"""Run the WP_DIRTY/SHDLT architecture and RVLS gate."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tools.reporting import dirtygen_wp_epoch_report as report

RUNS = 6


@dataclass(frozen=True)
class Selection:
    profile: str
    workload: str
    value: int | None
    harts: int
    backend: str
    elf_dir: str
    elf_name: str


SELECTIONS = (
    Selection("single", "repeat", 8, 1, "wp-dirty",
              "perf-wp-epoch-v1-repeat-o8-wp-dirty",
              "dirtygen_perf_wp_epoch.elf"),
    Selection("single", "repeat", 8, 1, "shdlt",
              "perf-wp-epoch-v1-repeat-o8-shdlt",
              "dirtygen_perf_wp_epoch.elf"),
    Selection("mc", "same-pte", None, 1, "wp-dirty",
              "perf-mc-wp-epoch-v1-h1-same-pte-wp-dirty",
              "dirtygen_perf_mc_wp_epoch.elf"),
    Selection("mc", "same-pte", None, 1, "shdlt",
              "perf-mc-wp-epoch-v1-h1-same-pte-shdlt",
              "dirtygen_perf_mc_wp_epoch.elf"),
)


class GateError(RuntimeError):
    pass


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_json(path: Path, document: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp-" + uuid.uuid4().hex)
    temporary.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def command(root: Path, selection: Selection, mode: str, name: str,
            elf: Path, trace_mode: str = "required") -> list[str]:
    if trace_mode not in ("required", "disabled"):
        raise GateError(f"invalid trace mode {trace_mode}")
    if mode == "rvls" and trace_mode != "required":
        raise GateError("RVLS runs require trace collection")
    mill = shutil.which("mill")
    if mill is None:
        raise GateError("mill was not found")
    argv = ["/bin/sh", mill, "--no-server", "Test[2.13.12].runMain",
            "vexiiriscv.tester.TestBench", "--xlen", "64",
            "--cpu-count", str(selection.harts), "--physical-width", "32",
            "--reset-vector", "0x80000000", "--with-isa",
            "h,m,a,c,svadu,shdlt,zicntr", "--with-fetch-l1",
            "--with-lsu-l1"]
    if selection.harts > 1:
        argv.append("--lsu-l1-coherency")
    if selection.profile == "mc":
        argv += ["--performance-counters", "4"]
    argv += ["--load-elf", str(elf), "--pass-symbol", "pass",
             "--fail-symbol", "fail", "--pass-policy", "all",
             "--fail-policy", "any", "--fail-after", "2000000000",
             "--dbus-ready-factor", "1.01", "--memory-latency", "0",
             "--seed", "2", "--name", name]
    if trace_mode == "required":
        argv.append("--with-rvls-log")
    if mode == "architecture":
        argv.append("--no-rvls-check")
    argv.append("--no-stdin")
    return argv


def functional_signature(document: dict[str, Any]) -> dict[str, Any]:
    return {"begin": document["begin"], "samples": document["samples"],
            "end": document["end"]}


def archive_trace(raw: Path, folder: Path) -> Path | None:
    """Preserve a trace before the next SpinalSim elaboration clears it."""
    if not raw.is_file():
        return None
    archived = folder / "tracer.log"
    shutil.copy2(raw, archived)
    return archived


def run_one(repo: Path, output: Path, selection: Selection, mode: str,
            timeout: int, ordinal: int) -> dict[str, Any]:
    dirty = repo / "ext/NaxSoftware/benchmarks/dirtygen"
    elf = dirty / "build" / selection.elf_dir / selection.elf_name
    if not elf.is_file():
        raise GateError(f"missing prebuilt ELF {elf}")
    key = (f"{ordinal:02d}-{mode}-{selection.profile}-h{selection.harts}-"
           f"{selection.workload}-{selection.backend}")
    folder = output / "runs" / key
    if folder.exists():
        raise GateError(f"refusing to overwrite {folder}")
    folder.mkdir(parents=True)
    name = "shdlt_wp_stage2_" + key.replace("_", "-")
    argv = command(repo, selection, mode, name, elf)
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
            exit_code = completed.returncode
            timed_out = False
        except subprocess.TimeoutExpired:
            exit_code = 124
            timed_out = True
    raw_tracer = output / "workspace/TestBenchDut" / name / "tracer.log"
    tracer = archive_trace(raw_tracer, folder)
    metadata = {"schema": "shdlt-dirtygen-wp-gate-source-v1",
                "status": "failed", "ordinal": ordinal, "mode": mode,
                "profile": selection.profile, "workload": selection.workload,
                "value": selection.value, "hart_count": selection.harts,
                "backend": selection.backend, "seed": 2,
                "elf": str(elf), "elf_sha256": sha256(elf),
                "console": str(console),
                "tracer": str(folder / "tracer.log") if tracer else None,
                "command": argv, "exit_code": exit_code,
                "timed_out": timed_out, "duration_seconds": time.time() - started}
    atomic_json(folder / "metadata.json", metadata)
    if exit_code != 0:
        raise GateError(f"{key} simulation exited {exit_code}")
    if tracer is None:
        raise GateError(f"{key} did not produce trace")
    with console.open(errors="replace") as stream:
        parsed = report.parse_console(stream, selection.profile)
    samples = report.validate_console(parsed, selection.profile,
                                      selection.workload, selection.value,
                                      selection.harts, selection.backend)
    with tracer.open(errors="replace") as stream:
        trace = report.check_trace(stream, samples, elf)
    result = {"schema": "shdlt-dirtygen-wp-gate-report-v1",
              "status": "PASS", "samples": samples, "trace": trace}
    atomic_json(folder / "report.json", result)
    metadata["status"] = "passed"
    metadata["trace_sha256"] = sha256(tracer)
    metadata["report"] = str(folder / "report.json")
    atomic_json(folder / "metadata.json", metadata)
    return {"metadata": metadata, "report": result}


def validate_pairs(results: list[dict[str, Any]]) -> None:
    grouped: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
    for item in results:
        meta = item["metadata"]
        key = (meta["profile"], meta["backend"])
        grouped.setdefault(key, {})[meta["mode"]] = item
    if len(grouped) != 4:
        raise GateError("gate did not produce four architecture/RVLS pairs")
    for key, modes in grouped.items():
        if set(modes) != {"architecture", "rvls"}:
            raise GateError(f"incomplete mode pair {key}")
        left, right = modes["architecture"], modes["rvls"]
        if left["metadata"]["elf_sha256"] != right["metadata"]["elf_sha256"]:
            raise GateError(f"ELF drift across mode pair {key}")
        if functional_signature(left["report"]["samples"]) != \
                functional_signature(right["report"]["samples"]):
            raise GateError(f"firmware result differs across mode pair {key}")


def schedule() -> list[tuple[Selection, str]]:
    result = []
    for profile in ("single", "mc"):
        selected = [item for item in SELECTIONS if item.profile == profile]
        result.extend((item, "architecture") for item in selected)
        result.extend((item, "rvls") for item in selected)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--host-timeout-seconds", type=int, default=1800)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    repo, output = args.repo.resolve(), args.output.resolve()
    entries = schedule()
    if args.dry_run:
        print(json.dumps([{"profile": item.profile, "workload": item.workload,
                           "backend": item.backend, "mode": mode}
                          for item, mode in entries], indent=2))
        return 0
    if output.exists():
        print(f"WP epoch gate: FAIL: refusing to overwrite {output}", file=sys.stderr)
        return 1
    output.mkdir(parents=True)
    manifest: dict[str, Any] = {
        "schema": "shdlt-dirtygen-wp-stage2-gate-v1", "status": "running",
        "seed": 2, "host_timeout_seconds": args.host_timeout_seconds,
        "fail_after_cycles": 2_000_000_000, "dbus_ready_factor": "1.01",
        "memory_latency": 0, "expected_processes": 8, "sources": []}
    atomic_json(output / "manifest.json", manifest)
    results = []
    try:
        for ordinal, (selection, mode) in enumerate(entries):
            print(f"[{ordinal + 1}/8] {mode} {selection.profile} "
                  f"{selection.workload} {selection.backend}", flush=True)
            result = run_one(repo, output, selection, mode,
                             args.host_timeout_seconds, ordinal)
            results.append(result)
            manifest["sources"].append(result["metadata"])
            atomic_json(output / "manifest.json", manifest)
        validate_pairs(results)
        manifest["status"] = "passed"
        manifest["processes"] = len(results)
        manifest["raw_samples"] = len(results) * RUNS
        manifest["mode_pairs"] = 4
        atomic_json(output / "manifest.json", manifest)
        print("WP epoch Stage-2 gate: PASS (8 processes, 48 samples)")
        return 0
    except (GateError, report.ReportError, OSError) as error:
        manifest["status"] = "failed"
        manifest["failure"] = str(error)
        atomic_json(output / "manifest.json", manifest)
        print(f"WP epoch gate: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

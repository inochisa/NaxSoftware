#!/usr/bin/env python3
"""Serial H1 random-page architecture/RVLS functional gate."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from tools.audits import audit_dirtygen_h1_random_elf as static
from tools.reporting import dirtygen_h1_random_report as report
from tools.trace import dirtygen_h1_random_trace as trace_check
from tools.inputs import prepare_dirtygen_h1_random_phase2 as phase2
from tools.campaigns import run_dirtygen_wp_epoch_gate as old_gate

PATTERNS = phase2.PATTERNS
BACKENDS = phase2.BACKENDS
MODES = ("architecture", "rvls")
SUITE = "h1-random-functional-gate"
PTW_TLB_SUITE = "h1-random-functional-gate-implicit-ptw-tlb"
PTW_TLB_FAIL_AFTER_SIM_STEPS = 20_000_000_000
TESTBENCH_CLOCK_PERIOD_SIM_STEPS = 10
PTW_TLB_EFFECTIVE_CYCLE_LIMIT = (
    PTW_TLB_FAIL_AFTER_SIM_STEPS // TESTBENCH_CLOCK_PERIOD_SIM_STEPS)
RUNS = 6
PHASE2_NAMES = ("phase2-results.json", "phase2-artifacts.json",
                "phase2-inputs.json", "phase2-static-audit.json")


class GateError(RuntimeError):
    pass


def sha256(path: Path) -> str:
    return old_gate.sha256(path)


def digest(document: Any) -> str:
    return hashlib.sha256(json.dumps(document, sort_keys=True,
                    separators=(",", ":")).encode()).hexdigest()


def schedule() -> list[dict[str, Any]]:
    return [{"pattern": pattern, "workload_seed": 2,
             "mode": mode, "backend": backend,
             "block": "E0" if mode == "architecture" else None,
             "trace_mode": "disabled" if mode == "architecture" else "required"}
            for pattern in PATTERNS for mode in MODES for backend in BACKENDS]


def dry_run(with_implicit_ptw_tlb: bool = False) -> dict[str, Any]:
    suite = PTW_TLB_SUITE if with_implicit_ptw_tlb else SUITE
    result = {"schema": "shdlt-h1-random-functional-gate-schedule-v1",
            "suite": suite, "processes": 12, "raw_samples": 72,
            "measured_samples": 60, "mode_pairs": 6,
            "backend_pairs": 6, "serial": True,
            "selections": schedule()}
    if with_implicit_ptw_tlb:
        result["with_implicit_ptw_tlb"] = True
        result["cpu_option"] = "--with-implicit-ptw-tlb"
        result["fail_after_simulation_steps"] = PTW_TLB_FAIL_AFTER_SIM_STEPS
        result["clock_period_simulation_steps"] = TESTBENCH_CLOCK_PERIOD_SIM_STEPS
        result["effective_dut_cycle_limit"] = PTW_TLB_EFFECTIVE_CYCLE_LIMIT
    return result


def git(path: Path, *args: str) -> str:
    return subprocess.check_output(("git", *args), cwd=path,
                                   text=True).strip()


def source_fingerprint(nax: Path) -> dict[str, Any]:
    if git(nax, "status", "--porcelain", "--untracked-files=no"):
        raise GateError("NaxSoftware tracked/index state is not clean")
    paths = git(nax, "ls-files", "benchmarks/dirtygen").splitlines()
    rows = [{"path": path, "sha256": sha256(nax / path)} for path in paths]
    return {"sha256": digest(rows), "files": len(rows)}


def indexed_gitlinks(repo: Path) -> dict[str, str]:
    paths = ("ext/NaxSoftware", "ext/riscv-isa-sim", "ext/rvls")
    result = {}
    for line in git(repo, "ls-files", "-s", *paths).splitlines():
        mode, commit, stage_path = line.split(maxsplit=2)
        stage, path = stage_path.split("\t", 1)
        if mode != "160000" or stage != "0":
            raise GateError("top-level gitlink index is malformed")
        result[path] = commit
    if set(result) != set(paths):
        raise GateError("top-level gitlink is missing")
    return result


def freeze_inputs(repo: Path, output: Path, phase2_dir: Path,
                  with_implicit_ptw_tlb: bool = False) -> tuple[dict, dict]:
    bench = repo / "ext/NaxSoftware/benchmarks/dirtygen"
    phase2_files = {}
    for name in PHASE2_NAMES:
        path = phase2_dir / name
        if not path.is_file():
            raise GateError(f"Phase 2 evidence missing: {path}")
        phase2_files[name] = sha256(path)
    phase2_result = json.loads((phase2_dir / "phase2-results.json").read_text())
    if phase2_result.get("status") != "PASS" or \
            phase2_result.get("next_stop") != "H1_RANDOM_FUNCTIONAL_GATE_READY":
        raise GateError("Phase 2 is not a passing gate input")
    for name, expected in phase2_result["output_sha256"].items():
        if sha256(phase2_dir / name) != expected:
            raise GateError(f"Phase 2 recorded output drift: {name}")
    protected = phase2.verify_protected(bench)
    if protected["gitlinks_index"] != indexed_gitlinks(repo):
        raise GateError("Phase 2 protected gitlink drift")
    phase2_artifacts = json.loads(
        (phase2_dir / "phase2-artifacts.json").read_text())
    indexed = {(row["pattern"].lower(), row["workload_seed"], row["backend"]): row
               for row in phase2_artifacts}
    artifacts = {}
    input_root = bench / "build/wp-dirty/h1-random-burst-v1-20261010/phase1-sequences"
    for pattern in PATTERNS:
        frozen = report.load_input(input_root / f"{pattern}-ws2")
        for backend in BACKENDS:
            reference = indexed[(pattern, 2, backend)]
            source = Path(reference["elf"])
            if sha256(source) != reference["elf_sha256"]:
                raise GateError(f"Phase 2 ELF drift: {source}")
            target = output / "artifacts" / f"{pattern}-{backend}.elf"
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
            audited = static.audit_elf(target, frozen, backend)
            for field in ("elf_sha256", "guest_sha256", "timed_window_sha256",
                          "sequence_sha256", "selection", "addresses"):
                if audited[field] != reference[field]:
                    raise GateError(f"Phase 2 artifact {field} drift: {source}")
            artifacts[f"{pattern}:{backend}"] = audited
    heads = {"vexiiriscv": git(repo, "rev-parse", "HEAD"),
             "naxsoftware": git(repo / "ext/NaxSoftware", "rev-parse", "HEAD"),
             "spike": git(repo / "ext/riscv-isa-sim", "rev-parse", "HEAD"),
             "rvls": git(repo / "ext/rvls", "rev-parse", "HEAD")}
    spinal_flags = os.environ.get("SPINAL_VERILATOR_FLAGS")
    makeflags = os.environ.get("MAKEFLAGS")
    provenance = {"schema": "shdlt-h1-random-gate-inputs-v1",
                  "suite": (PTW_TLB_SUITE if with_implicit_ptw_tlb else SUITE),
                  "phase2_files": phase2_files,
                  "protected": protected,
                  "heads": heads, "gitlinks": indexed_gitlinks(repo),
                  "source": source_fingerprint(repo / "ext/NaxSoftware"),
                  "host": {"platform": platform.platform(),
                           "python": platform.python_version()},
                  "phase2_dry_run_trace_policy": "required for both modes",
                  "phase3_trace_policy": {
                      "architecture": "disabled; predeclared E0 primary source",
                      "rvls": "required; archived before next TestBench"},
                  "policy_change_reason": (
                      "Phase 2 was simulation-free. Phase 3 architecture sources "
                      "use the final E0 trace-disabled contract so they may be "
                      "reused only if every later source fingerprint agrees."),
                  "parameters": {"simulation_seed": 2, "workload_seed": 2,
                                 "dbus_ready_factor": "1.01",
                                 "memory_latency": 0,
                                 "cycle_limit": 2_000_000_000,
                                 "warmup": 1, "measured": 5},
                  "artifacts": artifacts}
    if with_implicit_ptw_tlb:
        provenance["parameters"].update(
            fail_after_simulation_steps=PTW_TLB_FAIL_AFTER_SIM_STEPS,
            clock_period_simulation_steps=TESTBENCH_CLOCK_PERIOD_SIM_STEPS,
            effective_dut_cycle_limit=PTW_TLB_EFFECTIVE_CYCLE_LIMIT)
        provenance.update(with_implicit_ptw_tlb=True,
                          cpu_option="--with-implicit-ptw-tlb",
                          spinal_verilator_flags=spinal_flags,
                          makeflags=makeflags)
    old_gate.atomic_json(output / "inputs.json", provenance)
    old_gate.atomic_json(output / "artifact-manifest.json", artifacts)
    return provenance, artifacts


def assert_unchanged(repo: Path, inputs: dict[str, Any], artifact: dict[str, Any]) -> None:
    current = {"vexiiriscv": git(repo, "rev-parse", "HEAD"),
               "naxsoftware": git(repo / "ext/NaxSoftware", "rev-parse", "HEAD"),
               "spike": git(repo / "ext/riscv-isa-sim", "rev-parse", "HEAD"),
               "rvls": git(repo / "ext/rvls", "rev-parse", "HEAD")}
    if current != inputs["heads"] or indexed_gitlinks(repo) != inputs["gitlinks"]:
        raise GateError("HEAD/gitlink drift before simulation")
    if source_fingerprint(repo / "ext/NaxSoftware") != inputs["source"]:
        raise GateError("dirtygen source drift before simulation")
    if sha256(Path(artifact["elf"])) != artifact["elf_sha256"]:
        raise GateError("frozen ELF drift before simulation")


def command(repo: Path, artifact: dict[str, Any], mode: str,
            name: str, with_implicit_ptw_tlb: bool = False,
            trace_mode: str | None = None) -> list[str]:
    compatible = old_gate.Selection("single", "unique", 128, 1,
                                     artifact["backend"], "", "")
    argv = old_gate.command(
        repo, compatible, mode, name, Path(artifact["elf"]),
        trace_mode or ("disabled" if mode == "architecture" else "required"))
    if with_implicit_ptw_tlb:
        if "--with-implicit-ptw-tlb" in argv:
            raise GateError("PTW TLB option is duplicated")
        argv.insert(argv.index("--load-elf"), "--with-implicit-ptw-tlb")
        if argv.count("--fail-after") != 1:
            raise GateError("PTW-TLB command must have exactly one fail-after")
        argv[argv.index("--fail-after") + 1] = str(
            PTW_TLB_FAIL_AFTER_SIM_STEPS)
    return argv


def shared_signature(document: dict[str, Any]) -> list[dict[str, Any]]:
    fields = ("sample", "warmup", "repetition", "pattern", "operations",
              "dirty_pages", "canonical_dirty_pages", "expected_bitmap0",
              "expected_bitmap1", "canonical_bitmap0", "canonical_bitmap1",
              "missing", "extra", "duplicates", "rearm_pages",
              "hfence_acks", "reset_acks", "pte_errors", "data_errors",
              "control_errors", "status")
    return [{field: sample[field] for field in fields}
            for sample in document["samples"]]


def backend_signature(document: dict[str, Any]) -> list[dict[str, Any]]:
    # Same backend across modes must reproduce both function and DUT counters.
    return document["samples"]


def check_pair(left: dict, right: dict, *, same_backend: bool) -> None:
    for field in ("pattern", "workload_seed", "sequence_sha256",
                  "guest_sha256", "timed_window_sha256", "heads",
                  "gitlinks", "source_sha256", "cpu_config_sha256"):
        if left["metadata"][field] != right["metadata"][field]:
            raise GateError(f"paired source differs in {field}")
    if same_backend:
        if left["metadata"]["backend"] != right["metadata"]["backend"] or \
                left["metadata"]["elf_sha256"] != right["metadata"]["elf_sha256"]:
            raise GateError("cross-mode backend/ELF mismatch")
        if backend_signature(left["report"]["samples"]) != \
                backend_signature(right["report"]["samples"]):
            raise GateError("architecture/RVLS DUT result differs")
    else:
        if (left["metadata"]["mode"] != right["metadata"]["mode"] or
                left["metadata"]["backend"] != "wp-dirty" or
                right["metadata"]["backend"] != "shdlt"):
            raise GateError("WP/SHDLT pair order or mode differs")
        if left["metadata"]["finished_monotonic_ns"] > \
                right["metadata"]["started_monotonic_ns"]:
            raise GateError("WP/SHDLT gate processes overlap")
        if shared_signature(left["report"]["samples"]) != \
                shared_signature(right["report"]["samples"]):
            raise GateError("WP/SHDLT common function differs")


def run_one(repo: Path, output: Path, item: dict, artifact: dict,
            inputs: dict, ordinal: int, timeout: int) -> dict:
    assert_unchanged(repo, inputs, artifact)
    pattern, mode, backend = item["pattern"], item["mode"], item["backend"]
    key = f"{ordinal:02d}-{pattern}-{mode}-{backend}"
    folder = output / "runs" / key
    if folder.exists():
        raise GateError(f"refusing to overwrite {folder}")
    folder.mkdir(parents=True)
    name = f"h1-random-gate-{key}"
    with_ptw_tlb = inputs.get("with_implicit_ptw_tlb") is True
    if with_ptw_tlb and (
            os.environ.get("SPINAL_VERILATOR_FLAGS") !=
            inputs.get("spinal_verilator_flags") or
            os.environ.get("MAKEFLAGS") != inputs.get("makeflags")):
        raise GateError("Verilator/compiler parallelism environment drift")
    argv = command(repo, artifact, mode, name, with_ptw_tlb)
    env = dict(os.environ)
    env["MILL_OUTPUT_DIR"] = str(output / "mill-out")
    env["SPINALSIM_WORKSPACE"] = str(output / "workspace")
    console = folder / "console.log"
    metadata = {"schema": "shdlt-h1-random-gate-source-v1",
                "status": "running", "suite": inputs["suite"], "ordinal": ordinal,
                **item, "name": name, "elf": artifact["elf"],
                "elf_sha256": artifact["elf_sha256"],
                "guest_sha256": artifact["guest_sha256"],
                "timed_window_sha256": artifact["timed_window_sha256"],
                "sequence_sha256": artifact["sequence_sha256"],
                "heads": inputs["heads"], "gitlinks": inputs["gitlinks"],
                "source_sha256": inputs["source"]["sha256"],
                "cpu_config_sha256": digest({"cmd": argv[4:argv.index("--load-elf")],
                                              "ready": "1.01", "latency": 0,
                                              "seed": 2}),
                "trace_requested": mode == "rvls", "trace_generated": False,
                "command": argv, "command_sha256": digest(argv),
                "host_timeout_seconds": timeout,
                "started_at": datetime.now(timezone.utc).isoformat(),
                "started_monotonic_ns": time.monotonic_ns()}
    if with_ptw_tlb:
        metadata.update(with_implicit_ptw_tlb=True,
                        fail_after_simulation_steps=PTW_TLB_FAIL_AFTER_SIM_STEPS,
                        clock_period_simulation_steps=TESTBENCH_CLOCK_PERIOD_SIM_STEPS,
                        effective_dut_cycle_limit=PTW_TLB_EFFECTIVE_CYCLE_LIMIT,
                        spinal_verilator_flags=inputs.get(
                            "spinal_verilator_flags"),
                        makeflags=inputs.get("makeflags"))
    old_gate.atomic_json(folder / "metadata.json", metadata)
    try:
        with console.open("wb") as stream:
            try:
                proc = subprocess.run(argv, cwd=repo, env=env, stdout=stream,
                                      stderr=subprocess.STDOUT, timeout=timeout,
                                      check=False)
                exit_code, timed_out = proc.returncode, False
            except subprocess.TimeoutExpired:
                exit_code, timed_out = 124, True
        raw = output / "workspace/TestBenchDut" / name / "tracer.log"
        tracer = old_gate.archive_trace(raw, folder) if mode == "rvls" else None
        metadata.update(exit_code=exit_code, timed_out=timed_out,
                        finished_at=datetime.now(timezone.utc).isoformat(),
                        finished_monotonic_ns=time.monotonic_ns(),
                        console_sha256=sha256(console),
                        trace_generated=tracer is not None,
                        tracer=str(tracer) if tracer else None)
        if exit_code != 0:
            raise GateError(f"{key} TestBench exit={exit_code}")
        if mode == "rvls" and tracer is None:
            raise GateError(f"{key} required trace missing")
        if mode == "architecture" and raw.exists():
            raise GateError(f"{key} unexpectedly produced primary trace")
        bench = repo / "ext/NaxSoftware/benchmarks/dirtygen"
        frozen = report.load_input(bench / "build/wp-dirty/h1-random-burst-v1-20261010/"
                                   f"phase1-sequences/{pattern}-ws2")
        with console.open(errors="replace") as stream:
            document = report.parse_console(stream, reference=False)
        samples = report.validate_console(document, frozen,
                                          backend=backend.upper().replace("-", "_"))
        if mode == "rvls":
            assert tracer is not None
            with tracer.open(errors="replace") as stream:
                trace = trace_check.check_trace(
                    stream, samples, Path(artifact["elf"]),
                    backend.upper().replace("-", "_"))
        else:
            trace = {"status": "NOT_COLLECTED", "requested": False,
                     "generated": False, "lifecycles": None}
        result = {"schema": "shdlt-h1-random-gate-report-v1",
                  "status": "PASS", "samples": samples, "trace": trace}
        path = folder / "report.json"
        old_gate.atomic_json(path, result)
        metadata.update(status="passed", report=str(path),
                        report_sha256=sha256(path))
        if tracer is not None:
            metadata["trace_sha256"] = sha256(tracer)
        old_gate.atomic_json(folder / "metadata.json", metadata)
        return {"metadata": metadata, "report": result}
    except Exception as error:
        metadata.update(status="failed", failure=str(error),
                        finished_at=datetime.now(timezone.utc).isoformat())
        old_gate.atomic_json(folder / "metadata.json", metadata)
        raise


def run(args: argparse.Namespace) -> int:
    repo = args.repo.resolve()
    output = args.output.resolve()
    if output.exists():
        raise GateError(f"refusing to overwrite {output}")
    if args.host_timeout_seconds <= 0:
        raise GateError("host timeout must be positive")
    output.mkdir(parents=True)
    manifest = {**dry_run(args.with_implicit_ptw_tlb), "status": "initializing", "sources": [],
                "host_timeout_seconds": args.host_timeout_seconds}
    old_gate.atomic_json(output / "manifest.json", manifest)
    try:
        inputs, artifacts = freeze_inputs(repo, output, args.phase2.resolve(),
                                          args.with_implicit_ptw_tlb)
        manifest.update(status="running", inputs_sha256=sha256(output / "inputs.json"),
                        artifact_manifest_sha256=sha256(output / "artifact-manifest.json"))
        old_gate.atomic_json(output / "manifest.json", manifest)
        by_pattern: dict[str, dict[str, dict[str, dict]]] = {}
        for ordinal, item in enumerate(schedule()):
            manifest["current_selection"] = item
            old_gate.atomic_json(output / "manifest.json", manifest)
            artifact = artifacts[f"{item['pattern']}:{item['backend']}"]
            print(f"[{ordinal + 1}/12] {item['pattern']} {item['mode']} "
                  f"{item['backend']}", flush=True)
            result = run_one(repo, output, item, artifact, inputs, ordinal,
                             args.host_timeout_seconds)
            manifest["sources"].append(result["metadata"])
            old_gate.atomic_json(output / "manifest.json", manifest)
            modes = by_pattern.setdefault(item["pattern"], {})
            backends = modes.setdefault(item["mode"], {})
            backends[item["backend"]] = result
            if item["backend"] == "shdlt":
                check_pair(backends["wp-dirty"], result, same_backend=False)
                if item["mode"] == "rvls":
                    for backend in BACKENDS:
                        check_pair(modes["architecture"][backend],
                                   modes["rvls"][backend], same_backend=True)
        if len(manifest["sources"]) != 12:
            raise GateError("gate did not close all 12 sources")
        verdict = {"schema": "shdlt-h1-random-gate-results-v1",
                   "status": "PASS", "processes": 12, "raw_samples": 72,
                   "measured_samples": 60, "mode_pairs": 6,
                   "backend_pairs": 6, "rvls_mismatches": 0,
                   "attribution_errors": 0, "open_lifecycles": 0,
                   "final_drain_residue": 0,
                   "next_stop": "H1_RANDOM_CAMPAIGN_READY"}
        if args.with_implicit_ptw_tlb:
            verdict.update(suite=inputs["suite"], with_implicit_ptw_tlb=True)
        old_gate.atomic_json(output / "gate-results.json", verdict)
        manifest.update(status="PASS", gate_results_sha256=sha256(
            output / "gate-results.json"))
        manifest.pop("current_selection", None)
        old_gate.atomic_json(output / "manifest.json", manifest)
        return 0
    except Exception as error:
        manifest.update(status="FAIL", failure=str(error),
                        completed_processes=len(manifest["sources"]))
        manifest["failed_selection"] = manifest.pop("current_selection", None)
        old_gate.atomic_json(output / "manifest.json", manifest)
        old_gate.atomic_json(output / "gate-results.json", {
            "schema": "shdlt-h1-random-gate-results-v1", "status": "FAIL",
            "completed_processes": len(manifest["sources"]),
            "failure": str(error), "next_stop": "STOPPED_AT_FIRST_FAILURE"})
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--phase2", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--host-timeout-seconds", type=int, default=14400)
    parser.add_argument("--with-implicit-ptw-tlb", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if args.dry_run:
        print(json.dumps(dry_run(args.with_implicit_ptw_tlb), indent=2, sort_keys=True))
        return 0
    try:
        return run(args)
    except (GateError, static.AuditError, report.RandomReportError,
            trace_check.RandomTraceError, OSError, subprocess.CalledProcessError,
            ValueError) as error:
        print(f"random gate: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

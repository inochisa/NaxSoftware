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

from tools.audits import h1_random_elf as static
from tools.reporting import h1_random as report
from tools.trace import h1_random as trace_check
from tools.inputs import h1_random_preflight as phase2
from tools.campaigns import wp_epoch_gate as old_gate
from tools.shared import input_files as files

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
    input_root = files.path("random.phase1", bench)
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
            audited["elf_sha256"] = sha256(target)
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


if __name__ == "__main__":
    raise SystemExit("Retired execution entrypoint; supply commands to python3 -m tools.campaigns.execute --stage STAGE --plan PLAN --root ROOT --output STATE --control CONTROL")

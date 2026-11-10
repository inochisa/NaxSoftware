#!/usr/bin/env python3
"""Run the serial, paired SHDLT Phase-4 buffer stress campaign."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import dataclasses
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

from tools.campaigns.buffer_boundary import (
    artifact_fingerprint, normative_fingerprints,
)
from tools.campaigns.perf import (
    command_record, find_repo_root, now, repository_states,
    toolchain_information, top_level_gitlinks,
)
from tools.shared import input_files as files


SCHEMA = "shdlt-buffer-boundary-phase4-stress-campaign-v1"
RESULT_SCHEMA = "shdlt-buffer-boundary-phase4-stress-results-v1"
PROFILE = 3
HOST_TIMEOUT = 1800
FAIL_AFTER = 2_000_000_000
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")


@dataclasses.dataclass(frozen=True)
class LoadProfile:
    name: str
    ready: str
    latency: int
    seed: int


@dataclasses.dataclass(frozen=True)
class Selection:
    harts: int
    load: LoadProfile
    mode: str

    @property
    def key(self) -> str:
        return f"h{self.harts}:{self.load.name}:{self.mode}"

    @property
    def slug(self) -> str:
        return f"h{self.harts}-{self.load.name}-{self.mode}"

    def record(self) -> dict[str, Any]:
        return {
            "key": self.key, "hart_count": self.harts,
            "load_profile": self.load.name,
            "dbus_ready_factor": self.load.ready,
            "memory_latency": self.load.latency,
            "seed": self.load.seed, "mode": self.mode,
        }


LOADS = (
    LoadProfile("p0-ready1p01-lat0-seed2", "1.01", 0, 2),
    LoadProfile("p1-ready0p70-lat17-seed3", "0.70", 17, 3),
    LoadProfile("p2-ready0p35-lat53-seed7", "0.35", 53, 7),
)


def campaign_schedule() -> list[Selection]:
    return [
        Selection(harts, load, mode)
        for harts in (1, 2, 4)
        for load in LOADS
        for mode in ("architecture", "rvls")
    ]


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path: Path, document: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{uuid.uuid4().hex}")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(document, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def load_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as stream:
        document = json.load(stream)
    if not isinstance(document, dict):
        raise RuntimeError(f"{path} is not a JSON object")
    return document


def dirtygen_dir(root: Path) -> Path:
    return root / "ext" / "NaxSoftware" / "benchmarks" / "dirtygen"


def elf_path(root: Path, harts: int) -> Path:
    return (dirtygen_dir(root) / "build" /
            f"buffer-boundary-stress-v2-h{harts}" /
            files.value("elf.buffer_boundary_mc"))


def build_command(root: Path, harts: int) -> list[str]:
    return ["make", "-C", str(dirtygen_dir(root)),
            "buffer-boundary-stress", f"BOUNDARY_MC_HARTS={harts}"]


def source_paths() -> tuple[str, ...]:
    return files.value("buffer_stress.sources")


def file_fingerprints(root: Path, paths: tuple[str, ...]) -> list[dict[str, Any]]:
    return [{"path": path, "sha256": sha256_file(root / path)} for path in paths]


def protected_paths() -> tuple[str, ...]:
    return files.value("buffer_stress.protected")


def input_fingerprint(root: Path, artifacts: dict[int, dict[str, Any]],
                      schedule: list[Selection]) -> dict[str, Any]:
    repositories = repository_states(root)
    document = {
        "repositories": repositories,
        "top_level_gitlinks": top_level_gitlinks(root, repositories),
        "sources": file_fingerprints(root, source_paths()),
        "protected": file_fingerprints(root, protected_paths()),
        "artifacts": {str(key): value for key, value in artifacts.items()},
        "schedule": [row.record() for row in schedule],
        "normative": normative_fingerprints(),
    }
    document["digest"] = sha256_bytes(
        json.dumps(document, sort_keys=True).encode())
    return document


def simulation_name(experiment: str, selection: Selection,
                    run_id: str) -> str:
    return f"shdlt_buffer_stress_{experiment}_{selection.slug}_{run_id}"


def cpu_config(selection: Selection) -> dict[str, Any]:
    return {
        "xlen": 64, "cpu_count": selection.harts, "physical_width": 32,
        "pmp_size": 2, "reset_vector": "0x80000000",
        "isa": "h,m,a,c,svadu,shdlt,zicntr", "fetch_l1": True,
        "lsu_l1": True, "lsu_l1_coherency": selection.harts != 1,
        "performance_counters": 4, "pass_policy": "all",
        "fail_policy": "any", "fail_after": FAIL_AFTER,
        "dbus_ready_factor": selection.load.ready,
        "memory_latency": selection.load.latency,
        "seed": selection.load.seed, "stdin": False,
        "raw_physical_trace": True,
    }


def simulation_command(root: Path, experiment: str, selection: Selection,
                       run_id: str) -> tuple[list[str], str]:
    mill = shutil.which("mill")
    if mill is None:
        raise RuntimeError("mill was not found in PATH")
    name = simulation_name(experiment, selection, run_id)
    config = cpu_config(selection)
    command = [
        "/bin/sh", mill, "--no-server", "Test[2.13.12].runMain",
        "vexiiriscv.tester.TestBench", "--xlen", "64",
        "--cpu-count", str(selection.harts), "--physical-width", "32",
        "--pmp-size", "2", "--reset-vector", "0x80000000",
        "--with-isa", config["isa"], "--with-fetch-l1", "--with-lsu-l1",
    ]
    if selection.harts != 1:
        command.append("--lsu-l1-coherency")
    command.extend([
        "--performance-counters", "4", "--load-elf",
        str(elf_path(root, selection.harts)), "--pass-symbol", "pass",
        "--fail-symbol", "fail", "--pass-policy", "all", "--fail-policy", "any",
        "--fail-after", str(FAIL_AFTER), "--dbus-ready-factor",
        selection.load.ready, "--memory-latency", str(selection.load.latency),
        "--seed", str(selection.load.seed), "--name", name, "--with-rvls-log",
    ])
    if selection.mode == "architecture":
        command.append("--no-rvls-check")
    command.append("--no-stdin")
    return command, name


def raw_trace_path(root: Path, name: str) -> Path:
    workspace = Path(os.environ.get("SPINALSIM_WORKSPACE", "simWorkspace"))
    if not workspace.is_absolute():
        workspace = root / workspace
    return workspace / "TestBenchDut" / name / "tracer.log"


def generated_rtl_path(root: Path) -> Path:
    workspace = Path(os.environ.get("SPINALSIM_WORKSPACE", "simWorkspace"))
    if not workspace.is_absolute():
        workspace = root / workspace
    return workspace / "TestBenchDut" / "rtl" / "TestBenchDut.v"


def report_command(root: Path, run: Path, selection: Selection) -> list[str]:
    return [
        sys.executable,
        str(dirtygen_dir(root) / "tools" /
            "buffer_boundary.py"),
        str(run / "console.log"), "--output-dir", str(run / "report"),
        "--hart-count", str(selection.harts), "--profile", str(PROFILE),
        "--tracer", str(run / "tracer.log"), "--elf",
        str(elf_path(root, selection.harts)),
    ]


def validate_passed_run(run: Path, selection: Selection,
                        artifact: dict[str, Any]) -> None:
    metadata = load_json(run / "metadata.json")
    if metadata.get("status") != "passed" or metadata.get("exit_code") != 0:
        raise RuntimeError(f"run is not passed: {run}")
    if metadata.get("selection") != selection.record():
        raise RuntimeError(f"selection metadata changed: {run}")
    if metadata.get("artifact") != artifact:
        raise RuntimeError(f"ELF fingerprint changed: {run}")
    verdict = load_json(run / "report" / "verdict.json")
    if verdict.get("status") != "PASS" or verdict.get("trace_status") != "PASS":
        raise RuntimeError(f"firmware/trace verdict is not PASS: {run}")
    samples = load_json(run / "report" / "samples.json")
    expected = 18 if selection.harts == 1 else 24
    if len(samples.get("samples", [])) != expected:
        raise RuntimeError(f"wrong raw sample count in {run}")
    performance = load_json(run / "report" / "performance.json")
    if len(performance.get("samples", [])) != expected:
        raise RuntimeError(f"wrong performance sample count in {run}")
    for required in ("console.log", "tracer.log", "TestBenchDut.generated.v"):
        if not (run / required).is_file():
            raise RuntimeError(f"missing {required} in {run}")


def pair_document(architecture: Path, rvls: Path,
                  selection: Selection) -> dict[str, Any]:
    arch_meta = load_json(architecture / "metadata.json")
    rvls_meta = load_json(rvls / "metadata.json")
    if arch_meta["artifact"] != rvls_meta["artifact"]:
        raise RuntimeError(f"pair ELF mismatch: {selection.key}")
    if arch_meta["cpu_config"] != rvls_meta["cpu_config"]:
        raise RuntimeError(f"pair CPU configuration mismatch: {selection.key}")
    compared = ("samples.json", "trace-report.json", "performance.json")
    hashes: dict[str, str] = {}
    for name in compared:
        arch_file = architecture / "report" / name
        rvls_file = rvls / "report" / name
        if arch_file.read_bytes() != rvls_file.read_bytes():
            raise RuntimeError(f"pair {name} mismatch: {selection.key}")
        hashes[name] = sha256_file(arch_file)
    for name in ("tracer.log", "TestBenchDut.generated.v"):
        if (architecture / name).read_bytes() != (rvls / name).read_bytes():
            raise RuntimeError(f"pair {name} mismatch: {selection.key}")
        hashes[name] = sha256_file(architecture / name)
    raw_samples = len(load_json(architecture / "report" / "samples.json")["samples"])
    return {
        "status": "PASS", "hart_count": selection.harts,
        "load_profile": selection.load.name,
        "architecture": str(architecture), "rvls": str(rvls),
        "raw_samples_per_mode": raw_samples,
        "hashes": hashes,
    }


def collect_results(campaign: Path, rows: dict[str, dict[str, Any]]) -> dict[str, Any]:
    pairs = []
    architecture_results = []
    for harts in (1, 2, 4):
        for load in LOADS:
            arch_selection = Selection(harts, load, "architecture")
            rvls_selection = Selection(harts, load, "rvls")
            architecture = campaign / rows[arch_selection.key]["run_path"]
            rvls = campaign / rows[rvls_selection.key]["run_path"]
            pair = pair_document(architecture, rvls, arch_selection)
            pairs.append(pair)
            architecture_results.append({
                "hart_count": harts, "load_profile": load.name,
                "dbus_ready_factor": load.ready, "memory_latency": load.latency,
                "seed": load.seed,
                "summary": load_json(
                    architecture / "report" / "performance.json")["summary"],
            })
    raw_samples = sum(pair["raw_samples_per_mode"] * 2 for pair in pairs)
    if len(pairs) != 9 or raw_samples != 396:
        raise RuntimeError(
            f"campaign cardinality mismatch pairs={len(pairs)} samples={raw_samples}")
    return {
        "schema": RESULT_SCHEMA, "status": "PASS",
        "process_count": 18, "pair_count": 9,
        "raw_sample_count": raw_samples,
        "absolute_cycle_threshold_applied": False,
        "pairs": pairs, "architecture_performance": architecture_results,
    }


if __name__ == "__main__":
    raise SystemExit("Retired execution entrypoint; supply commands to python3 -m tools.campaigns.execute --stage STAGE --plan PLAN --root ROOT --output STATE --control CONTROL")

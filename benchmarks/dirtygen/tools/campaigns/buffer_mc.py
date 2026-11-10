#!/usr/bin/env python3
"""Run one H2/H4 SIZE=0 Phase-4 stale-D/full gate process."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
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

from tools.campaigns.perf import (command_record, find_repo_root, finish_metadata,
                               now, repository_states, toolchain_information,
                               top_level_gitlinks, trace_signature,
                               write_metadata)
from tools.shared import input_files as files


IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
SCHEMA = "shdlt-buffer-boundary-phase4-run-v1"


class RunFailure(RuntimeError):
    def __init__(self, stage: str, message: str, code: int = 1):
        super().__init__(message)
        self.stage = stage
        self.code = code or 1


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def dirtygen_dir(root: Path) -> Path:
    return root / "ext" / "NaxSoftware" / "benchmarks" / "dirtygen"


def elf_path(root: Path, harts: int) -> Path:
    return (dirtygen_dir(root) / "build" /
            f"buffer-mc-v1-h{harts}-stale-d-full" /
            files.value("elf.buffer_mc"))


def build_command(root: Path, harts: int) -> list[str]:
    return ["make", "-C", str(dirtygen_dir(root)), "buffer-mc",
            f"BUFFER_MC_HARTS={harts}"]


def cpu_config(harts: int, mode: str) -> dict[str, Any]:
    return {
        "xlen": 64, "cpu_count": harts, "physical_width": 32,
        "reset_vector": "0x80000000",
        "isa": "h,m,a,c,svadu,shdlt,zicntr", "fetch_l1": True,
        "lsu_l1": True, "lsu_l1_coherency": True,
        "performance_counters": 4, "pass_policy": "all",
        "fail_policy": "any", "fail_after": 2_000_000_000,
        "dbus_ready_factor": "1.01", "memory_latency": 0, "seed": 2,
        "stdin": False, "rvls_check": mode == "rvls", "raw_physical_trace": True,
    }


def simulation_name(experiment: str, harts: int, mode: str,
                    run_id: str) -> str:
    return (f"shdlt_buffer_phase4_{experiment}_h{harts}_size0_{mode}_"
            f"seed2_{run_id}")


def mill_command(root: Path, experiment: str, harts: int, mode: str,
                 run_id: str) -> list[str]:
    mill = shutil.which("mill")
    if mill is None:
        raise RuntimeError("mill was not found in PATH")
    config = cpu_config(harts, mode)
    command = [
        "/bin/sh", mill, "--no-server", "Test[2.13.12].runMain",
        "vexiiriscv.tester.TestBench", "--xlen", "64", "--cpu-count", str(harts),
        "--physical-width", "32", "--reset-vector", "0x80000000",
        "--with-isa", config["isa"], "--with-fetch-l1", "--with-lsu-l1",
        "--lsu-l1-coherency", "--performance-counters", "4", "--load-elf",
        str(elf_path(root, harts)), "--pass-symbol", "pass", "--fail-symbol", "fail",
        "--pass-policy", "all", "--fail-policy", "any", "--fail-after",
        str(config["fail_after"]), "--dbus-ready-factor",
        str(config["dbus_ready_factor"]), "--memory-latency", "0", "--seed", "2",
        "--name", simulation_name(experiment, harts, mode, run_id),
        "--with-rvls-log",
    ]
    if mode == "architecture":
        command.append("--no-rvls-check")
    command.append("--no-stdin")
    return command


def report_command(root: Path, console: Path, tracer: Path | None,
                   output: Path, harts: int) -> list[str]:
    command = [
        sys.executable,
        str(dirtygen_dir(root) / "tools" / "reporting" / "buffer_mc.py"),
        str(console), "--output-dir", str(output), "--hart-count", str(harts),
    ]
    if tracer is not None:
        command.extend(("--tracer", str(tracer), "--elf", str(elf_path(root, harts))))
    return command


def trace_path(root: Path, name: str) -> Path:
    workspace = Path(os.environ.get("SPINALSIM_WORKSPACE", "simWorkspace"))
    if not workspace.is_absolute():
        workspace = root / workspace
    return workspace / "TestBenchDut" / name / "tracer.log"


def section_bytes(elf: Path, section: str) -> bytes:
    try:
        return subprocess.check_output([
            "riscv64-elf-objcopy", "-O", "binary", f"--only-section={section}",
            str(elf), "/dev/stdout",
        ])
    except (OSError, subprocess.CalledProcessError) as error:
        raise RunFailure("artifact", f"cannot read ELF section {section}: {error}") from error


def symbols(elf: Path) -> dict[str, int]:
    wanted = {
        "dirtygen_buffer_mc_guest_start", "dirtygen_buffer_mc_guest_end",
        "dirtygen_buffer_mc_observer_store", "dirtygen_buffer_mc_producer_store",
        "dirtygen_buffer_mc_epoch_start", "dirtygen_buffer_mc_epoch_end",
        "pass", "fail",
    }
    try:
        output = subprocess.check_output(["riscv64-elf-nm", "-n", str(elf)], text=True)
    except (OSError, subprocess.CalledProcessError) as error:
        raise RunFailure("artifact", f"cannot inspect ELF symbols: {error}") from error
    result: dict[str, int] = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] in wanted:
            result[parts[2]] = int(parts[0], 16)
    if set(result) != wanted:
        raise RunFailure("artifact", f"ELF lacks symbols {sorted(wanted - set(result))}")
    return result


def artifact_fingerprint(elf: Path) -> dict[str, Any]:
    symbol_map = symbols(elf)
    guest = section_bytes(elf, ".text.guest")
    start = symbol_map["dirtygen_buffer_mc_guest_start"]
    end = symbol_map["dirtygen_buffer_mc_guest_end"]
    payload_size = end - start
    # The linker may pad the input section to its requested alignment after
    # guest_end.  Only the symbol-delimited payload is copied at run time.
    if payload_size <= 0 or payload_size > len(guest) or len(guest) > 4096:
        raise RunFailure("artifact", "guest payload is outside one-page .text.guest")
    observer = symbol_map["dirtygen_buffer_mc_observer_store"] - start
    producer = symbol_map["dirtygen_buffer_mc_producer_store"] - start
    if (observer < 0 or producer < 0 or
            max(observer, producer) + 4 > payload_size):
        raise RunFailure("artifact", "guest store symbols lie outside payload")
    return {
        "elf": str(elf), "elf_sha256": sha256_file(elf),
        "text_init_sha256": sha256_bytes(section_bytes(elf, ".text.init")),
        "text_sha256": sha256_bytes(section_bytes(elf, ".text")),
        "guest_section_sha256": sha256_bytes(guest),
        "guest_section_size": len(guest),
        "guest_payload_sha256": sha256_bytes(guest[:payload_size]),
        "guest_payload_size": payload_size,
        "guest_trailing_padding_size": len(guest) - payload_size,
        "symbols": {name: f"0x{value:016x}"
                    for name, value in sorted(symbol_map.items())},
        "guest_runtime_pc": {
            "observer_store": f"0x{observer:x}", "producer_store": f"0x{producer:x}",
        },
    }


def file_fingerprints(root: Path) -> list[dict[str, str]]:
    paths = files.value("buffer_mc.sources")
    return [{"path": path, "sha256": sha256_file(root / path)} for path in paths]


def protected_fingerprints(root: Path) -> list[dict[str, str]]:
    paths = files.value("protected.buffer_reports")
    return [{"path": path, "sha256": sha256_file(root / path)} for path in paths]


def normative_fingerprints() -> dict[str, Any]:
    paths = files.paths("normative.documents", Path("/"))
    return {
        "isa_head": "e5c0c60fa1fbfcc1d343e314299d15693485f678",
        "sbi_head": "8a545effe9b50484ff897d9815d7d9015cdef203",
        "shdlt_version": "RFC v6",
        "files": [{"path": str(path), "sha256": sha256_file(path)} for path in paths],
    }


def load_verdict(path: Path) -> dict[str, Any] | None:
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None


if __name__ == "__main__":
    raise SystemExit("Retired execution entrypoint; supply commands to python3 -m tools.campaigns.execute --stage STAGE --plan PLAN --root ROOT --output STATE --control CONTROL")

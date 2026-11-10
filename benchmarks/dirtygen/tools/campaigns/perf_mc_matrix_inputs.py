#!/usr/bin/env python3
"""Build/hash phase-3 inputs before simulation; verify them after it."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import os
import shutil
import sys
from pathlib import Path
from typing import Any

from tools.campaigns import perf_mc as leaf
from tools.campaigns import perf_mc_matrix as phase3
from tools.shared import input_files as files


SCHEMA = "shdlt-dirtygen-perf-mc-phase3-prepared-v1"
ENVIRONMENT = ("RISCV_PATH", "RISCV_NAME", "MARCH", "MABI",
               "SPINAL_VERILATOR_FLAGS")
TESTBENCH = files.value("perf_mc_matrix.testbench_source")


def artifact_key(selection: phase3.Selection) -> str:
    return f"h{selection.harts}:{selection.workload}:{selection.baseline}"


def prepared_source_fingerprint(repo: Path) -> dict[str, Any]:
    path = repo / TESTBENCH
    if not path.is_file():
        raise RuntimeError(f"missing simulator source: {path}")
    return phase3.source_fingerprint(repo, include_testbench=True)


def inputs(repo: Path, phase: str, experiment_id: str, seed: int,
           jobs: int, host_timeout: int) -> dict[str, Any]:
    return {
        "schema": SCHEMA, "status": "preparing",
        "phase": phase, "experiment_id": experiment_id, "seed": seed,
        "jobs": jobs, "host_timeout_seconds": host_timeout,
        "schedule": [row.record() for row in phase3.selected_schedule(phase)],
        "source_fingerprint": prepared_source_fingerprint(repo),
        "top_level_gitlinks": leaf.top_level_gitlinks(
            repo, leaf.repository_states(repo)),
        "legacy_h1_input": (phase3.legacy_h1_input(repo)
                            if phase in ("architecture", "all") else None),
        "environment": {name: os.environ.get(name) for name in ENVIRONMENT},
        "artifacts": {},
    }


if __name__ == "__main__":
    raise SystemExit("Retired execution entrypoint; supply commands to python3 -m tools.campaigns.execute --stage STAGE --plan PLAN --root ROOT --output STATE --control CONTROL")

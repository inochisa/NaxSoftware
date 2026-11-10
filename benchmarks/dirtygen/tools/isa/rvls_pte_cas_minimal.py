#!/usr/bin/env python3
"""Build and run the RVLS PTE-CAS callback minimum reproducer."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import json
import subprocess
from pathlib import Path


def repo_root(path: Path) -> Path:
    for parent in path.resolve().parents:
        if (parent / "ext" / "rvls" / "Makefile").is_file():
            return parent
    raise RuntimeError("VexiiRiscv repository root was not found")


def commands(root: Path, output: Path) -> tuple[list[str], list[str]]:
    rvls = root / "ext" / "rvls"
    spike = root / "ext" / "riscv-isa-sim"
    source = (root / "ext" / "NaxSoftware" / "benchmarks" / "dirtygen" /
              "tests" / "rvls" / "pte_cas_callbacks.cpp")
    library = rvls / "build" / "apps" / "rvls.so"
    compile_command = [
        "c++", "-std=c++20", "-Wall", "-Wextra", "-Werror",
        "-Wno-unused-parameter", "-Wno-unused-variable",
        "-Wno-unused-function",
        f"-I{rvls / 'src'}", f"-I{spike / 'riscv'}",
        f"-I{spike / 'fesvr'}", f"-I{spike / 'softfloat'}",
        f"-I{spike / 'build'}", str(source), str(library),
        f"-Wl,-rpath,{library.parent}", "-lpthread", "-ldl",
        "-lboost_regex", "-o", str(output),
    ]
    return compile_command, [str(output)]


if __name__ == "__main__":
    raise SystemExit("Retired execution entrypoint; supply commands to python3 -m tools.campaigns.execute --stage STAGE --plan PLAN --root ROOT --output STATE --control CONTROL")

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

from tools.reporting import wp_epoch as report
from tools.shared import input_files as files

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


def elf_location(key: str) -> tuple[str, str]:
    target = Path(files.value(key))
    return str(target.parent), target.name


SELECTIONS = (
    Selection("single", "repeat", 8, 1, "wp-dirty",
              *elf_location("wp_gate.single_repeat8_wp")),
    Selection("single", "repeat", 8, 1, "shdlt",
              *elf_location("wp_gate.single_repeat8_shdlt")),
    Selection("mc", "same-pte", None, 1, "wp-dirty",
              *elf_location("wp_gate.mc_same_pte_h1_wp")),
    Selection("mc", "same-pte", None, 1, "shdlt",
              *elf_location("wp_gate.mc_same_pte_h1_shdlt")),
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


if __name__ == "__main__":
    raise SystemExit("Retired execution entrypoint; supply commands to python3 -m tools.campaigns.execute --stage STAGE --plan PLAN --root ROOT --output STATE --control CONTROL")

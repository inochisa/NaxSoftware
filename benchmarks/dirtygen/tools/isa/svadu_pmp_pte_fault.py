#!/usr/bin/env python3
"""Run the G-stage Svadu PTE-write PMP denial fixture in architecture/RVLS."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from tools.shared import input_files as files


SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parents[6]
APP = files.path("isa.pmp_fixture", ROOT)
EXPECTED_SPIKE = "5df977d98bc2e1bff1269b59c616fef5e8d87eeb"
EXPECTED_RVLS = "8948950fd1a0f544eeee5dbd4752c4dd493e88e3"
SYMBOLS = (
    "_start", "guest_code_page", "guest_data_page", "gpt_l0",
    "control_store", "control_done", "faulting_load", "faulting_store",
    "pass", "fail",
)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git_head(path: Path) -> str:
    return subprocess.check_output(
        ["git", "-C", str(path), "rev-parse", "HEAD"], text=True
    ).strip()


def parse_symbols(output: str) -> dict[str, int]:
    found: dict[str, int] = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2] in SYMBOLS:
            found[fields[2]] = int(fields[0], 16)
    if set(found) != set(SYMBOLS):
        raise ValueError(f"missing ELF symbols: {sorted(set(SYMBOLS) - set(found))}")
    if found["_start"] != 0x80000000:
        raise ValueError("unexpected reset entry")
    if any(found[name] & 0xfff for name in ("guest_code_page", "guest_data_page", "gpt_l0")):
        raise ValueError("code, data and protected PTE page must be 4 KiB aligned")
    if len({found[name] for name in ("guest_code_page", "guest_data_page", "gpt_l0")}) != 3:
        raise ValueError("code, data and protected PTE page must be distinct")
    return found


def validate_trace(trace: str, symbols: dict[str, int]) -> dict[str, object]:
    pte_addr = symbols["gpt_l0"] + 8
    commits: dict[str, int] = {name: 0 for name in ("control_store", "pass", "fail")}
    cas_count = 0
    error_cas_count = 0
    error_store_count = 0
    for line in trace.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[:2] == ["rv", "commit"]:
            hart = int(fields[2])
            pc = int(fields[3], 16)
            if hart != 0:
                raise ValueError("unexpected hart in H1 fixture")
            for name in commits:
                target = (symbols[name] - symbols["guest_code_page"]
                          if name == "control_store" else symbols[name])
                if pc == target:
                    commits[name] += 1
            if pc in (symbols["faulting_load"] - symbols["guest_code_page"],
                      symbols["faulting_store"] - symbols["guest_code_page"]):
                raise ValueError("PMP-denied guest access retired")
        elif len(fields) == 14 and fields[:3] == ["rv", "mmu", "pte-cas"]:
            if int(fields[7], 16) != pte_addr:
                continue
            cas_count += 1
            if int(fields[8]) != 8:
                raise ValueError("wrong implicit PTE CAS width")
            error = int(fields[12])
            updated = int(fields[13])
            if not error and updated:
                raise ValueError("PMP-denied PTE CAS succeeded")
            error_cas_count += error
        elif len(fields) == 8 and fields[:3] == ["rv", "mmu", "store"]:
            if int(fields[4], 16) != pte_addr:
                continue
            if int(fields[5]) != 8 or int(fields[7]) != 1:
                raise ValueError("PMP-denied PTE produced a successful implicit store")
            error_store_count += 1
    if commits != {"control_store": 1, "pass": 1, "fail": 0}:
        raise ValueError(f"unexpected control/pass/fail commits: {commits}")
    return {
        "control_guest_store_committed": True,
        "faulting_guest_access_retired": False,
        "firmware_pte_and_data_oracle": "VERIFIED_BY_PASS",
        "pte_address": f"0x{pte_addr:x}",
        "pte_cas_attempts": cas_count,
        "pte_cas_error_attempts": error_cas_count,
        "implicit_store_errors": error_store_count,
        "successful_implicit_pte_stores": 0,
    }


if __name__ == "__main__":
    raise SystemExit("Retired execution entrypoint; supply commands to python3 -m tools.campaigns.execute --plan PLAN --root ROOT --output STATE")

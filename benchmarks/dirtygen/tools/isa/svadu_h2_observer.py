#!/usr/bin/env python3
"""Build and run the independent-Svadu H2 shared-PTE observer fixture."""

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
DIRTYGEN = SCRIPT.parents[2]
ROOT = SCRIPT.parents[6]
SOURCE = files.path("isa.h2_observer_source", DIRTYGEN)
EXPECTED_SPIKE = "5df977d98bc2e1bff1269b59c616fef5e8d87eeb"
EXPECTED_RVLS = "8948950fd1a0f544eeee5dbd4752c4dd493e88e3"
SYMBOLS = (
    "_start", "guest_code_page", "guest_data_page", "sync_page", "gpt_l0",
    "observer_initial_load", "writer_store", "observer_readback_load",
    "observer_store", "pass", "fail",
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


def symbols_from_nm(output: str) -> dict[str, int]:
    symbols: dict[str, int] = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[2] in SYMBOLS:
            symbols[fields[2]] = int(fields[0], 16)
    if set(symbols) != set(SYMBOLS):
        raise ValueError(f"missing ELF symbols: {sorted(set(SYMBOLS) - set(symbols))}")
    if symbols["_start"] != 0x80000000:
        raise ValueError("unexpected reset entry")
    if symbols["guest_code_page"] & 0xFFF:
        raise ValueError("guest code is not page-aligned")
    if symbols["guest_data_page"] & 0xFFF or symbols["sync_page"] & 0xFFF:
        raise ValueError("guest data/sync are not page-aligned")
    if symbols["gpt_l0"] & 0xFFF:
        raise ValueError("G-stage leaf table is not page-aligned")
    if symbols["guest_data_page"] == symbols["sync_page"]:
        raise ValueError("guest data and synchronization share a physical page")
    return symbols


def validate_trace(trace: str, symbols: dict[str, int]) -> dict[str, object]:
    guest_base = symbols["guest_code_page"]
    critical = {
        "observer_initial_load": (0, symbols["observer_initial_load"] - guest_base),
        "writer_store": (1, symbols["writer_store"] - guest_base),
        "observer_readback_load": (0, symbols["observer_readback_load"] - guest_base),
        "observer_store": (0, symbols["observer_store"] - guest_base),
    }
    seen: dict[str, list[int]] = {name: [] for name in critical}
    passes: set[int] = set()
    failures: set[int] = set()
    pte_address = symbols["gpt_l0"] + 8
    cas: list[dict[str, int]] = []
    pte_stores: list[dict[str, int]] = []
    for index, line in enumerate(trace.splitlines()):
        fields = line.split()
        if len(fields) >= 4 and fields[:2] == ["rv", "commit"]:
            hart = int(fields[2])
            pc = int(fields[3], 16)
            for name, target in critical.items():
                if (hart, pc) == target:
                    seen[name].append(index)
            if pc == symbols["pass"]:
                passes.add(hart)
            if pc == symbols["fail"]:
                failures.add(hart)
        elif len(fields) == 14 and fields[:3] == ["rv", "mmu", "pte-cas"]:
            if int(fields[7], 16) == pte_address:
                cas.append({
                    "hart": int(fields[3]), "source": int(fields[4]),
                    "attempt": int(fields[5]), "width": int(fields[8]),
                    "expected": int(fields[9], 16),
                    "desired": int(fields[10], 16),
                    "observed": int(fields[11], 16),
                    "error": int(fields[12]), "updated": int(fields[13]),
                })
        elif len(fields) == 8 and fields[:3] == ["rv", "mmu", "store"]:
            if int(fields[4], 16) == pte_address:
                pte_stores.append({
                    "hart": int(fields[3]), "width": int(fields[5]),
                    "value": int(fields[6], 16),
                    "error": int(fields[7]),
                })

    if any(len(points) != 1 for points in seen.values()):
        raise ValueError(f"guest access commits missing or repeated: {seen}")
    ordered = [seen[name][0] for name in critical]
    if ordered != sorted(ordered) or len(set(ordered)) != len(ordered):
        raise ValueError(f"guest access order is wrong: {seen}")
    if passes != {0, 1} or failures:
        raise ValueError(f"all-hart terminal verdict is wrong: pass={passes}, fail={failures}")
    if not cas:
        raise ValueError("no shared-PTE A/D update was observed")
    if any(event["width"] != 8 or event["error"] for event in cas):
        raise ValueError("shared-PTE CAS width or error is wrong")
    successes = [event for event in cas if event["updated"] == 1]
    mismatches = [event for event in cas if event["updated"] == 0]
    if any(event["expected"] != event["observed"] for event in successes):
        raise ValueError("successful CAS did not match the complete observed PTE")
    if any(event["expected"] == event["observed"] for event in mismatches):
        raise ValueError("non-updating CAS lacks an observed mismatch")
    if [(event["hart"], event["desired"]) for event in successes] != [
        (event["hart"], event["value"]) for event in pte_stores
    ]:
        raise ValueError("successful CAS and architectural PTE stores differ")
    if any(event["width"] != 8 or event["error"] for event in pte_stores):
        raise ValueError("architectural PTE store width is wrong")
    expected_final = ((symbols["guest_data_page"] >> 12) << 10) | 0xD7
    if not successes or successes[-1]["desired"] != expected_final:
        raise ValueError("last successful PTE update lost A/D or another PTE bit")
    return {
        "guest_commit_order": list(critical),
        "both_harts_committed_pass": True,
        "shared_pte_address": f"0x{pte_address:x}",
        "pte_cas_success": len(successes),
        "pte_cas_mismatch": len(mismatches),
        "pte_cas_mismatch_status": "OBSERVED" if mismatches else "NOT_OBSERVED",
        "architectural_pte_stores": len(pte_stores),
        "expected_final_pte": f"0x{expected_final:x}",
        "final_pte_and_data": "VERIFIED_BY_FIRMWARE",
    }


if __name__ == "__main__":
    raise SystemExit("Retired execution entrypoint; supply commands to python3 -m tools.campaigns.execute --plan PLAN --root ROOT --output STATE")

#!/usr/bin/env python3
"""Audit the frozen-input H1 random ELF contract without simulation."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

from tools.audits import wp_epoch as elf_audit
from tools.shared.input_files import read

SELECTION = struct.Struct("<Q8I3Q")
DESCRIPTOR = struct.Struct("<Q8I32s")
EPOCH_MAGIC = 0x534852414E444F4D
REFERENCE_MAGIC = 0x534852414E445246


class AuditError(ValueError):
    pass


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def audit_elf(elf: Path, frozen: dict[str, Any],
              backend: str, contract: dict | None = None) -> dict[str, Any]:
    if backend not in ("wp-dirty", "shdlt", "no-tracking"):
        raise AuditError("invalid backend")
    if contract is None:
        contract = read(Path(__file__).resolve().parents[2] / "experiments/h1-random-layout.yaml")
    meta = frozen["meta"]
    symbols = elf_audit.symbols(elf)
    required = ("_start", "dirtygen_perf_guest_entry",
                "dirtygen_perf_random_timed_start",
                "dirtygen_perf_guest_random_loop",
                "dirtygen_perf_guest_random_store",
                "dirtygen_perf_timed_end", "dirtygen_perf_guest_complete",
                "dirtygen_random_page_ids", "dirtygen_random_input",
                "data_start", "dirty_log_buffers", "tracked_data", "gpt")
    if any(name not in symbols for name in required):
        raise AuditError("random ELF symbol set incomplete")
    addresses = {name: symbols[name] for name in required}
    if any(addresses[name] != value for name, value in contract["addresses"].items()):
        raise AuditError("random physical/GPA backing layout differs")
    if addresses["dirtygen_random_page_ids"] != addresses["data_start"]:
        raise AuditError("page IDs are not in the guest data alias")
    if not (0 <= addresses["dirtygen_perf_guest_entry"] - addresses["_start"] <
            addresses["dirtygen_perf_timed_end"] - addresses["_start"] < contract["code_page_bytes"]):
        raise AuditError("guest execution escaped the mapped code page")
    input_bytes = elf_audit.byte_range(
        elf, addresses["dirtygen_random_page_ids"],
        addresses["dirtygen_random_page_ids"] + meta["operations"] * 2)
    if sha256(input_bytes) != frozen["sequence_sha256"]:
        raise AuditError("ELF page sequence differs from frozen input")
    descriptor_bytes = elf_audit.byte_range(
        elf, addresses["dirtygen_random_input"],
        addresses["dirtygen_random_input"] + DESCRIPTOR.size)
    descriptor = DESCRIPTOR.unpack(descriptor_bytes)
    expected_magic = (REFERENCE_MAGIC if backend == "no-tracking" else EPOCH_MAGIC)
    if descriptor != (expected_magic, 1, meta["pattern_id"],
                      meta["workload_seed"], meta["simulation_seed"],
                      meta["tracked_pages"], meta["operations"],
                      *meta["burst_x_uniform_integer"],
                      bytes.fromhex(frozen["sequence_sha256"])):
        raise AuditError("ELF input descriptor differs")
    selection = None
    if backend != "no-tracking":
        start = symbols.get("dirtygen_perf_epoch_selection")
        if start is None:
            raise AuditError("epoch selection missing")
        fields = SELECTION.unpack(elf_audit.byte_range(elf, start, start + 64))
        if fields != (EPOCH_MAGIC, 2, 0 if backend == "wp-dirty" else 1,
                      meta["pattern_id"], 1, meta["tracked_pages"],
                      meta["operations"], meta["tracked_pages"], 6,
                      1, 1, meta["workload_seed"]):
            raise AuditError("epoch selection/magic/rearm implementation differs")
        selection = {"magic": f"0x{fields[0]:016x}", "abi": fields[1],
                     "backend": fields[2], "validation_profile": fields[9],
                     "rearm_impl": fields[10], "workload_seed": fields[11]}
    else:
        if "dirtygen_perf_epoch_selection" in symbols:
            raise AuditError("NO_TRACKING has an epoch selection")
        config = symbols.get("dirtygen_perf_isolated_config")
        if config is None or int.from_bytes(
                elf_audit.byte_range(elf, config, config + 4), "little") != 0:
            raise AuditError("reference is not the logger-off, D=1 B0 selection")

    entry = addresses["dirtygen_perf_guest_entry"]
    timed_start = addresses["dirtygen_perf_random_timed_start"]
    timed_end = addresses["dirtygen_perf_timed_end"]
    store = addresses["dirtygen_perf_guest_random_store"]
    if not (entry < timed_start < store < timed_end <
            addresses["dirtygen_perf_guest_complete"] + 16):
        raise AuditError("guest counter/store boundaries are not ordered")
    guest = elf_audit.byte_range(elf, entry, timed_end)
    window = elf_audit.byte_range(elf, timed_start, timed_end)
    store_bytes = elf_audit.byte_range(elf, store, store + 4)
    disassembly = elf_audit.disassembly(elf)
    loop = elf_audit.symbol_block(disassembly, "dirtygen_perf_guest_random_loop")
    if "lhu" not in loop or "sd" not in disassembly or "bltu" not in disassembly:
        raise AuditError("random guest loop lacks array load/store/backedge")
    store_insn = int.from_bytes(store_bytes, "little")
    if (store_insn & 0x7f) != 0x23 or ((store_insn >> 12) & 7) != 3:
        raise AuditError("random store symbol does not identify an SD")
    if backend == "wp-dirty":
        dispatcher = elf_audit.function_disassembly(
            elf, "dirtygen_perf_wp_trap_dispatch")
        if ("dirtygen_perf_guest_random_store" not in dispatcher or
                "amoor.d.aqrl" not in dispatcher or
                "dirtygen_wp_bitmap_record_atomic" not in dispatcher or
                "0x620" not in dispatcher):
            raise AuditError("WP fault/store identity or mechanism is absent")
    elif backend == "no-tracking":
        if "dirtygen_perf_wp_trap_dispatch" in symbols or \
                "dirtygen_wp_rearm_from_bitmap" in symbols:
            raise AuditError("reference contains WP epoch mechanism")
    return {"status": "PASS", "elf": str(elf),
            "backend": backend,
            "pattern": meta["pattern"], "workload_seed": meta["workload_seed"],
            "sequence_sha256": frozen["sequence_sha256"],
            "guest_sha256": sha256(guest), "timed_window_sha256": sha256(window),
            "store_instruction": store_bytes.hex(), "selection": selection,
            "addresses": addresses}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--elf", type=Path, required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--contract", type=Path, required=True)
    parser.add_argument("--backend", required=True,
                        choices=("wp-dirty", "shdlt", "no-tracking"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("output exists; refusing to overwrite")
    result = audit_elf(args.elf, read(args.input), args.backend, read(args.contract))
    with args.output.open("x") as stream:
        stream.write(json.dumps(result, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()

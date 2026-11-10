#!/usr/bin/env python3
"""Static audit for the monotonic-word WP/SHDLT rearm implementation."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

from tools.audits import wp_epoch as functional
from tools.audits import wp_epoch_timing as timing
from tools.audits import wp_measurement as measurement
from tools.shared import input_files as files


class AuditError(RuntimeError):
    pass


VALUES = (1, 8, 32, 128)
BACKENDS = ("wp-dirty", "shdlt")
UNSUPPORTED_BITMANIP = {
    "clz", "clzw", "ctz", "ctzw", "cpop", "cpopw", "max", "maxu",
    "min", "minu", "orc.b", "rev8", "rol", "rolw", "ror", "rori",
    "roriw", "rorw", "sext.b", "sext.h", "zext.h",
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit_optimized_selection_bytes(data: bytes, profile: str,
                                    backend: str) -> dict[str, Any]:
    if len(data) != 64:
        raise AuditError(f"{profile} optimized selection is not 64 bytes")
    magic = int.from_bytes(data[:8], "little")
    expected_magic = measurement.SELECTION_MAGIC[profile]
    abi = int.from_bytes(data[8:12] if profile == "single" else data[8:16],
                         "little")
    expected_backend = 0 if backend == "wp-dirty" else 1
    if magic != expected_magic or abi != 2:
        raise AuditError("optimized selection magic/ABI differs")
    if profile == "single":
        encoded_backend = int.from_bytes(data[12:16], "little")
        encoded_profile = int.from_bytes(data[40:48], "little")
        rearm_impl = int.from_bytes(data[48:56], "little")
        tail_reserved = int.from_bytes(data[56:64], "little")
    elif profile == "mc":
        # The optimized-only MC view divides the existing 16-byte reserved
        # tail into four uint32_t slots.  Legacy retains uint64_t reserved[2].
        encoded_backend = int.from_bytes(data[48:52], "little")
        encoded_profile = int.from_bytes(data[52:56], "little")
        rearm_impl = int.from_bytes(data[56:60], "little")
        tail_reserved = int.from_bytes(data[60:64], "little")
    else:
        raise AuditError(f"unknown profile {profile}")
    if encoded_backend != expected_backend or encoded_profile != 1:
        raise AuditError("optimized selection backend/profile differs")
    if rearm_impl != 1 or tail_reserved != 0:
        raise AuditError("optimized selection implementation identity differs")
    return {
        "status": "PASS", "bytes": len(data), "backend": backend,
        "validation_profile": 1, "rearm_impl": 1,
        "rearm_impl_name": "MONOTONIC_WORD",
    }


def audit_optimized_selection(elf: Path, profile: str,
                              backend: str) -> dict[str, Any]:
    symbol = ("dirtygen_perf_epoch_selection" if profile == "single" else
              "dirtygen_perf_mc_selection")
    table = functional.symbols(elf)
    if symbol not in table:
        raise AuditError(f"optimized ELF lacks {symbol}")
    data = functional.byte_range(elf, table[symbol], table[symbol] + 64)
    return audit_optimized_selection_bytes(data, profile, backend)


def _instructions(block: str) -> list[tuple[str, str]]:
    rows = []
    for line in block.splitlines():
        match = functional.INSTRUCTION_RE.match(line)
        if match:
            rows.append((match.group(2), match.group(3) or ""))
    return rows


def audit_monotonic_rearm_block(block: str) -> dict[str, Any]:
    rows = _instructions(block)
    mnemonics = [mnemonic for mnemonic, _ in rows]
    if any(mnemonic in UNSUPPORTED_BITMANIP for mnemonic in mnemonics):
        raise AuditError("optimized rearm uses an unsupported bitmanip instruction")
    if any(mnemonic in ("jal", "jalr", "call") for mnemonic in mnemonics):
        raise AuditError("optimized rearm contains a helper call")
    if "sll" in mnemonics:
        raise AuditError("optimized rearm still rebuilds a per-page bit mask")
    if mnemonics.count("srli") != 1:
        raise AuditError("optimized rearm lacks one monotonic pending-word shift")
    normalized = "\n".join(
        f"{mnemonic} {operands}".rstrip() for mnemonic, operands in rows)
    cursor = re.search(
        r"andi\s+(\w+),(\w+),1\n"
        r"mv\s+(\w+),(\w+)\n"
        r"srli\s+\2,\2,(?:0x)?1\n"
        r"addi\s+\4,\4,1\n"
        r"beqz\s+\1,", normalized)
    if cursor is None:
        raise AuditError("optimized rearm lacks the monotonic cursor CFG")
    if "__ctzdi2" in block or "first_set_bit" in block:
        raise AuditError("optimized rearm retains the restarting/helper path")
    try:
        rmw = measurement.audit_measurement_rearm_block(block)
    except measurement.AuditError as error:
        raise AuditError(str(error)) from error
    metric_page_stores = sum(
        1 for mnemonic, operands in rows
        if mnemonic == "sd" and re.search(r",0\(\w+\)$", operands))
    if metric_page_stores < 2:
        raise AuditError("optimized rearm lacks per-page PTE/metrics stores")
    if any(mnemonic.startswith("fence") or mnemonic == ".insn"
           for mnemonic in mnemonics):
        raise AuditError("optimized rearm unexpectedly owns synchronization")
    return {
        "status": "PASS", "instruction_count": len(rows),
        "helper_calls": 0, "unsupported_bitmanip": 0,
        "pending_shifts_static": 1, "dynamic_bit_mask_builds": 0,
        "input_bitmap_stores": 0, "real_pte_rmw": rmw,
        "work_model": {
            "N": "set pages", "B": "advanced bit positions through each word's last set bit",
            "backend_common_loop_instructions": "13 + 14*N + 5*B",
            "wp_total_instructions": "18 + 14*N + 5*B",
            "shdlt_total_instructions": "21 + 14*N + 5*B",
            "dense_128": {"N": 128, "B": 128,
                          "wp_instructions": 2450,
                          "shdlt_instructions": 2453},
        },
    }


def _elf(root: Path, value: int, backend: str, optimized: bool) -> Path:
    marker = "-rearm-opt" if optimized else ""
    folder = root / files.template("elf.wp_measurement_single_dir", suffix=marker,
                                   workload="unique", marker="p", value=value,
                                   backend=backend)
    return folder / files.value("elf.wp_optimized_single" if optimized else
                                "elf.wp_measurement_single")


def audit_mc_smoke(elf: Path, legacy_root: Path) -> dict[str, Any]:
    legacy = (legacy_root /
              files.template("elf.wp_measurement_mc_dir", suffix="", harts=1,
                             workload="private-strong", backend="wp-dirty") /
              files.value("elf.wp_measurement_mc"))
    if not elf.is_file() or not legacy.is_file():
        raise AuditError("missing optimized/legacy MC smoke ELF")
    if any("ctz" in name for name in functional.symbols(elf)):
        raise AuditError("optimized MC smoke contains a ctz helper")
    ranges = timing.paired_range_hash(elf, "mc", "private-strong")
    if ranges != timing.paired_range_hash(legacy, "mc", "private-strong"):
        raise AuditError("optimized MC smoke changes the guest/timed window")
    return {
        "status": "PASS", "elf": str(elf), "elf_sha256": sha256(elf),
        "selection": audit_optimized_selection(elf, "mc", "wp-dirty"),
        "ranges": ranges,
        "rearm": audit_monotonic_rearm_block(functional.function_disassembly(
            elf, "dirtygen_wp_rearm_from_bitmap")),
    }


def audit_matrix(optimized_root: Path, legacy_root: Path,
                 mc_smoke: Path | None = None) -> dict[str, Any]:
    artifacts = []
    reference_rearm = None
    for value in VALUES:
        pair_ranges = []
        pair_layouts = []
        for backend in BACKENDS:
            optimized = _elf(optimized_root, value, backend, True)
            legacy = _elf(legacy_root, value, backend, False)
            if not optimized.is_file() or not legacy.is_file():
                raise AuditError(f"missing optimized/legacy ELF for {value}/{backend}")
            symbols = functional.symbols(optimized)
            forbidden = sorted(name for name in symbols if "ctz" in name)
            if forbidden:
                raise AuditError(f"optimized ELF contains ctz helpers: {forbidden}")
            ranges = timing.paired_range_hash(optimized, "single", "unique")
            legacy_ranges = timing.paired_range_hash(legacy, "single", "unique")
            if ranges != legacy_ranges:
                raise AuditError(f"guest/timed window differs for {value}/{backend}")
            layout = measurement._layout(optimized, "single")
            legacy_layout = measurement._layout(legacy, "single")
            if layout != legacy_layout:
                raise AuditError(f"address layout differs for {value}/{backend}")
            for unchanged in ("dirtygen_perf_collect", "read_cycle_ordered",
                              "dirtygen_epoch_copy_log",
                              "dirtygen_epoch_normalize_log"):
                if measurement._normalized_function(optimized, unchanged) != \
                        measurement._normalized_function(legacy, unchanged):
                    raise AuditError(f"timing/harvest symbol differs: {unchanged}")
            block = functional.function_disassembly(
                optimized, "dirtygen_wp_rearm_from_bitmap")
            rearm = audit_monotonic_rearm_block(block)
            normalized_rearm = measurement._normalized_function(
                optimized, "dirtygen_wp_rearm_from_bitmap")
            signature = hashlib.sha256(normalized_rearm.encode()).hexdigest()
            if reference_rearm is None:
                reference_rearm = signature
            elif signature != reference_rearm:
                raise AuditError("optimized rearm machine code differs across H1 ELFs")
            artifacts.append({
                "status": "PASS", "profile": "single", "workload": "unique",
                "value": value, "backend": backend, "elf": str(optimized),
                "elf_sha256": sha256(optimized), "legacy_elf": str(legacy),
                "legacy_elf_sha256": sha256(legacy), "selection":
                audit_optimized_selection(optimized, "single", backend),
                "ranges": ranges, "layout": layout, "rearm": rearm,
                "rearm_disassembly_sha256": signature,
            })
            pair_ranges.append(ranges)
            pair_layouts.append(layout)
        if pair_ranges[0] != pair_ranges[1] or pair_layouts[0] != pair_layouts[1]:
            raise AuditError(f"optimized backend contract differs for UNIQUE/{value}")
    result = {
        "schema": "shdlt-dirtygen-wp-rearm-optimized-static-audit-v1",
        "status": "PASS", "artifact_count": len(artifacts),
        "rearm_impl": "MONOTONIC_WORD", "artifacts": artifacts,
    }
    if mc_smoke is not None:
        result["mc_target_smoke"] = audit_mc_smoke(mc_smoke, legacy_root)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--optimized-root", type=Path, required=True)
    parser.add_argument("--legacy-root", type=Path, required=True)
    parser.add_argument("--mc-smoke", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        result = audit_matrix(args.optimized_root, args.legacy_root,
                              args.mc_smoke)
        payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(payload)
        else:
            sys.stdout.write(payload)
        return 0
    except (OSError, AuditError, functional.AuditError,
            timing.AuditError) as error:
        print(f"dirtygen optimized rearm static audit: FAIL: {error}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

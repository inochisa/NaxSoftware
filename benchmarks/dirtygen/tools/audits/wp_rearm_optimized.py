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


UNSUPPORTED_BITMANIP = {
    "clz", "clzw", "ctz", "ctzw", "cpop", "cpopw", "max", "maxu",
    "min", "minu", "orc.b", "rev8", "rol", "rolw", "ror", "rori",
    "roriw", "rorw", "sext.b", "sext.h", "zext.h",
}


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


def audit_monotonic_rearm_block(block: str, *, mc_access=False) -> dict[str, Any]:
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
    result = {
        "status": "PASS", "instruction_count": len(rows),
        "helper_calls": 0, "unsupported_bitmanip": 0,
        "pending_shifts_static": 1, "dynamic_bit_mask_builds": 0,
        "input_bitmap_stores": 0, "real_pte_rmw": rmw,
    }
    if mc_access:
        from tools.shared.mc_access import CAPACITY
        # a0..a6 = PTE base, limit, bitmap, hart, workers, backend, local metrics.
        # Follow the three nested loops by their branch destinations, not ELF PCs.
        if any(op.startswith(("div", "rem", "mul", "amo")) for op in mnemonics):
            raise AuditError("MC ACCESS stripe uses unexpected arithmetic or atomic instruction")
        if not re.match(
                r"bgeu a3,a4,[^\n]+\naddi (\w+),a4,-1\nsltiu \1,\1,2\nbnez \1,[^\n]+\n"
                r"addi \1,a4,-4\nbeqz \1,[^\n]+\nld a5,8\(a6\)\naddi a5,a5,1\n"
                r"sd a5,8\(a6\)\nret\nbeqz a5,[^\n]+\nli \1,1\nbne a5,\1,[^\n]+\nli a5,128\n",
                normalized):
            raise AuditError("MC ACCESS worker bounds or backend dispatch differs")
        pending, position = cursor[2], cursor[4]
        traversal = re.search(
            rf"li (\w+),{CAPACITY}\nld (\w+),0\(a2\)\nslli (\w+),a3,0x3\n"
            r"bnez \2,[^\n]+\naddi (\w+),\4,64\naddi a2,a2,8\nbne \4,\1,", normalized)
        if not traversal:
            raise AuditError("MC ACCESS rearm bitmap word traversal differs")
        _, bits, shift, base = traversal.groups()
        if ("slli a4,a4,0x3" not in normalized or not re.search(
                rf"srl {pending},{bits},{shift}\n(?:zext.b {pending},{pending}|andi {pending},{pending},255)\n"
                rf"mv {position},{shift}\nbnez {pending},[^\n]+\nadd {shift},{shift},a4\n"
                rf"bgeu (\w+),{shift},", normalized)):
            raise AuditError("MC ACCESS stripe start, byte selection or stride differs")
        if mnemonics.count("srl") != 1 or rows.count(("li", "a5,132")) != 1:
            raise AuditError("MC ACCESS stripe extraction or WP mask differs")
        scan = normalized[:cursor.start()].count("\n")
        word = next(i for i, row in enumerate(rows) if row == ("ld", f"{bits},0(a2)"))
        group = mnemonics.index("srl")
        pcs = [m[1] for line in block.splitlines() if (m := functional.INSTRUCTION_RE.match(line))]
        wp_mask = rows.index(("li", "a5,132"))
        edges = ((0, 6), (3, 10), (5, 10), (10, wp_mask), (12, 6), (wp_mask+1, 14),
                 (word+2, group+5), (word+5, word), (group+3, scan),
                 (group+5, group), (group+6, word+3), (scan+4, scan),
                 (scan+17, group+3))
        if any(i >= len(rows) or target >= len(rows) or
               rows[i][1].split(",")[-1].split()[:1] != [pcs[target]] for i, target in edges):
            raise AuditError("MC ACCESS stripe loop target differs")
        if not re.search(
                rf"li a5,128\n.+?li (\w+),63\nnot (\w+),a5\n.+?li a5,132\n.+?"
                rf"add (\w+),\3,{base}\nsltiu (\w+),\3,{CAPACITY}\nbeqz \4,[^\n]+\n"
                r"bgeu \3,a1,[^\n]+\nslli \3,\3,0x3\nadd \3,a0,\3\n"
                r"ld (\w+),0\(\3\)\nand \5,\2,\5\nsd \5,0\(\3\)", normalized, re.S):
            raise AuditError("MC ACCESS rearm PTE address, bound or clear mask differs")
        if not re.search(r"ld (\w+),0\(a6\)\naddi \1,\1,1\nsd \1,0\(a6\)", normalized):
            raise AuditError("MC ACCESS rearm lacks per-page metrics increment")
        if metric_page_stores != 2 or sum(op == "ld" and ",0(" in arg for op, arg in rows) != 3:
            raise AuditError("MC ACCESS rearm has extra memory accesses")
        return {**result, "bitmap_words": CAPACITY // 64, "ptes_per_line": 8,
                "owner": "(page >> 3) % workers"}
    result["work_model"] = {
        "N": "set pages", "B": "advanced bit positions through each word's last set bit",
        "backend_common_loop_instructions": "13 + 14*N + 5*B",
        "wp_total_instructions": "18 + 14*N + 5*B",
        "shdlt_total_instructions": "21 + 14*N + 5*B",
        "dense_128": {"N": 128, "B": 128,
                      "wp_instructions": 2450,
                      "shdlt_instructions": 2453},
    }
    return result


def audit_mc_smoke(elf: Path, legacy: Path, workload: str, backend: str) -> dict[str, Any]:
    if not elf.is_file() or not legacy.is_file():
        raise AuditError("missing optimized/legacy MC smoke ELF")
    if any("ctz" in name for name in functional.symbols(elf)):
        raise AuditError("optimized MC smoke contains a ctz helper")
    ranges = timing.paired_range_hash(elf, "mc", workload)
    if ranges != timing.paired_range_hash(legacy, "mc", workload):
        raise AuditError("optimized MC smoke changes the guest/timed window")
    return {
        "status": "PASS", "elf": str(elf),
        "selection": audit_optimized_selection(elf, "mc", backend),
        "ranges": ranges,
        "rearm": audit_monotonic_rearm_block(functional.function_disassembly(
            elf, "dirtygen_wp_rearm_from_bitmap")),
    }


def audit_matrix(root: Path, configurations: list[dict],
                 mc_smoke: dict | None = None) -> dict[str, Any]:
    artifacts = []
    reference_rearm = None
    for config in configurations:
        value = config["value"]
        pair_ranges = []
        pair_layouts = []
        for backend in ("wp-dirty", "shdlt"):
            optimized = root / config["optimized"][backend]
            legacy = root / config["legacy"][backend]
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
                "legacy_elf": str(legacy),
                "selection":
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
        result["mc_target_smoke"] = audit_mc_smoke(
            root / mc_smoke["optimized"], root / mc_smoke["legacy"],
            mc_smoke["workload"], mc_smoke["backend"])
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        plan = files.read(args.inputs)
        result = audit_matrix(args.root, plan["configurations"], plan.get("mc_smoke"))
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

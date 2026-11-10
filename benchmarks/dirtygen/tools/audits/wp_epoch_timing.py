#!/usr/bin/env python3
"""Static instruction and compatibility audit for WP timing ABI v2."""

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

from tools.audits import wp_epoch as v1_audit
from tools.shared import input_files as files


class AuditError(RuntimeError):
    pass


SELECTION_MAGIC = {
    "single": 0x5348575045503032,
    "mc": 0x534857504D433032,
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit_selection_bytes(data: bytes, profile: str) -> dict[str, Any]:
    if len(data) != 64:
        raise AuditError(f"{profile} selection is not 64 bytes")
    magic = int.from_bytes(data[:8], "little")
    abi = int.from_bytes(data[8:12] if profile == "single" else data[8:16],
                         "little")
    if magic != SELECTION_MAGIC[profile] or abi != 2:
        raise AuditError(
            f"{profile} selection magic/ABI differs: {magic:#x}/{abi}")
    return {"status": "PASS", "bytes": len(data),
            "magic": f"0x{magic:016x}", "abi": abi}


def audit_selection(elf: Path, profile: str) -> dict[str, Any]:
    name = ("dirtygen_perf_epoch_selection" if profile == "single" else
            "dirtygen_perf_mc_selection")
    table = v1_audit.symbols(elf)
    if name not in table:
        raise AuditError(f"missing v2 selection symbol {name}")
    return audit_selection_bytes(
        v1_audit.byte_range(elf, table[name], table[name] + 64), profile)


def audit_ordered_cycle_reader(block: str) -> dict[str, Any]:
    try:
        v1_audit.require_order(
            block, ["fence\trw,i", "rdcycle", "fence\ti,rw", "ret"],
            "ordered cycle reader")
    except v1_audit.AuditError as error:
        raise AuditError(str(error)) from error
    if len(re.findall(r"\brdcycle\b", block)) != 1:
        raise AuditError("ordered cycle reader must contain exactly one rdcycle")
    return {"status": "PASS", "sequence": "fence rw,i; rdcycle; fence i,rw"}


def call_offsets(block: str, symbol: str) -> list[int]:
    return [matched.start() for matched in re.finditer(f"<{re.escape(symbol)}>",
                                                       block)]


def audit_phase_block(block: str, profile: str) -> dict[str, Any]:
    reads = call_offsets(block, "read_cycle_ordered")
    if len(reads) != 7:
        raise AuditError(f"{profile} phase must contain seven ordered cycle reads")
    timing = call_offsets(block, "dirtygen_wp_timing_calculate")
    if len(timing) != 1 or timing[0] <= reads[-1]:
        raise AuditError(f"{profile} timing helper call is absent or early")
    rearm = call_offsets(block, "dirtygen_wp_rearm_from_bitmap")
    if len(rearm) != 1 or not reads[2] < rearm[0] < reads[3]:
        raise AuditError(f"{profile} rearm boundary does not enclose rearm")
    hfence = block.find(".insn\t4, 0x620", reads[3])
    if hfence < 0 or not reads[3] < hfence < reads[4]:
        raise AuditError(f"{profile} HFENCE boundary does not enclose HFENCE")
    reset = block.find("csrw\t0x682", reads[4])
    if reset < 0 or not reads[4] < reset < reads[5]:
        raise AuditError(f"{profile} reset boundary does not enclose INDEX reset")
    release = block.find("fence\trw,w", rearm[0])
    if release < 0 or not rearm[0] < release < hfence:
        raise AuditError(f"{profile} PTE publication is not before HFENCE")
    return {"status": "PASS", "ordered_cycle_reads": len(reads),
            "boundaries": ["quiesce", "discover", "harvest", "rearm",
                           "hfence", "backend_reset", "resume"],
            "common_timing_helper_calls": 1,
            "rearm_release_hfence_order": "PASS"}


def audit_no_fault_cycle_reads(disassembly: str, profile: str) -> dict[str, Any]:
    names = (["dirtygen_perf_wp_trap_entry", "dirtygen_perf_wp_trap_resume",
              "dirtygen_perf_wp_trap_dispatch"] if profile == "single" else
             ["dirtygen_perf_mc_wp_trap_entry",
              "dirtygen_perf_mc_wp_trap_dispatch"])
    for name in names:
        block = v1_audit.symbol_block(disassembly, name)
        if "rdcycle" in block or "<read_cycle_ordered>" in block:
            raise AuditError(f"per-fault cycle read found in {name}")
    return {"status": "PASS", "audited_symbols": names,
            "per_fault_cycle_reads": 0}


def audit_mc_hart0_cycle_reads(block: str) -> dict[str, Any]:
    instructions = []
    for line in block.splitlines():
        matched = v1_audit.INSTRUCTION_RE.match(line)
        if matched:
            instructions.append((int(matched.group(1), 16), matched.group(2),
                                 matched.group(3) or "", line))
    if not instructions or not any(
            re.search(r"\bmv\s+s9,a0\b", line) for _, _, _, line in instructions):
        raise AuditError("MC completion does not preserve hart ID in s9")
    addresses = {address for address, _, _, _ in instructions}
    graph: dict[int, set[int]] = {address: set() for address in addresses}
    read_sites = set()
    for index, (address, mnemonic, operands, line) in enumerate(instructions):
        following = instructions[index + 1][0] if index + 1 < len(instructions) \
            else None
        target_match = re.search(r"([0-9a-f]+)\s+<", operands)
        target = int(target_match.group(1), 16) if target_match else None
        if "<read_cycle_ordered>" in line:
            read_sites.add(address)
        if mnemonic in {"bnez", "c.bnez"} and operands.startswith("s9,"):
            if target in addresses:
                graph[address].add(target)
        elif mnemonic in {"beqz", "c.beqz"} and operands.startswith("s9,"):
            if following is not None:
                graph[address].add(following)
        elif mnemonic in v1_audit.CONDITIONAL_BRANCHES:
            if following is not None:
                graph[address].add(following)
            if target in addresses:
                graph[address].add(target)
        elif mnemonic in v1_audit.UNCONDITIONAL_BRANCHES:
            if target in addresses:
                graph[address].add(target)
        elif mnemonic not in {"ret", "jr", "c.jr", "tail"} and \
                following is not None:
            graph[address].add(following)
    pending = [instructions[0][0]]
    reachable = set()
    while pending:
        address = pending.pop()
        if address in reachable:
            continue
        reachable.add(address)
        pending.extend(graph[address] - reachable)
    escaped = sorted(read_sites & reachable)
    if escaped:
        raise AuditError(
            f"nonzero MC hart can reach global cycle reads {escaped}")
    if len(read_sites) != 7:
        raise AuditError("MC hart0 cycle audit did not find seven read sites")
    return {"status": "PASS", "hart_register": "s9",
            "hart0_only_cycle_reads": len(read_sites),
            "nonzero_hart_reachable_cycle_reads": 0}


def paired_range_hash(elf: Path, profile: str, workload: str) -> dict[str, str]:
    table = v1_audit.symbols(elf)
    if profile == "single":
        workload_names = ("dirtygen_perf_guest_entry",
                          "dirtygen_perf_trap_handler")
        timed_names = (("dirtygen_perf_unique_timed_start" if workload == "unique"
                        else "dirtygen_perf_repeat_timed_start"),
                       "dirtygen_perf_timed_end")
    else:
        workload_names = ("dirtygen_perf_mc_guest_start",
                          "dirtygen_perf_mc_guest_end")
        timed_names = ("dirtygen_perf_mc_timed_start",
                       "dirtygen_perf_mc_timed_end")
    result = {}
    for key, names in (("workload_sha256", workload_names),
                       ("timed_window_sha256", timed_names)):
        if any(name not in table for name in names):
            raise AuditError(f"missing code range {names} in {elf}")
        data = v1_audit.byte_range(elf, table[names[0]], table[names[1]])
        result[key] = hashlib.sha256(data).hexdigest()
    return result


def audit_pair(wp: Path, shdlt: Path, v1_wp: Path, v1_shdlt: Path,
               profile: str, workload: str) -> dict[str, Any]:
    for path in (wp, shdlt, v1_wp, v1_shdlt):
        if not path.is_file():
            raise AuditError(f"missing audit ELF {path}")
    try:
        functional = v1_audit.audit_pair(wp, shdlt, profile, workload)
    except v1_audit.AuditError as error:
        raise AuditError(str(error)) from error
    per_elf = []
    for backend, elf, old in (("wp-dirty", wp, v1_wp),
                              ("shdlt", shdlt, v1_shdlt)):
        text = v1_audit.disassembly(elf)
        reader = audit_ordered_cycle_reader(
            v1_audit.symbol_block(text, "read_cycle_ordered"))
        caller = ("dirtygen_perf_collect" if profile == "single" else
                  "dirtygen_perf_mc_complete")
        phase = audit_phase_block(v1_audit.function_disassembly(elf, caller),
                                  profile)
        if profile == "mc":
            phase["hart0_ownership"] = audit_mc_hart0_cycle_reads(
                v1_audit.function_disassembly(elf, caller))
        fault = audit_no_fault_cycle_reads(text, profile)
        current_ranges = paired_range_hash(elf, profile, workload)
        old_ranges = paired_range_hash(old, profile, workload)
        if current_ranges != old_ranges:
            raise AuditError(f"v2 changes v1 code windows: {elf}")
        per_elf.append({"backend": backend, "elf": str(elf),
                        "elf_sha256": sha256(elf),
                        "v1_elf": str(old), "v1_elf_sha256": sha256(old),
                        **current_ranges, "ordered_reader": reader,
                        "selection": audit_selection(elf, profile),
                        "phase": phase, "fault_path": fault})
    return {"status": "PASS", "profile": profile, "workload": workload,
            "functional_static_audit": functional,
            "artifacts": per_elf}


def matrix_paths(root: Path) -> list[tuple[str, str, Path, Path, Path, Path]]:
    result = []
    for workload, values, marker in (("unique", (1, 8, 32, 128), "p"),
                                     ("repeat", (1, 8, 128, 4096), "o")):
        for value in values:
            result.append((
                "single", workload,
                root / files.template("elf.wp_single_dir", version="v2", workload=workload,
                                      marker=marker, value=value, backend="wp-dirty") /
                files.value("elf.wp_v2_single"),
                root / files.template("elf.wp_single_dir", version="v2", workload=workload,
                                      marker=marker, value=value, backend="shdlt") /
                files.value("elf.wp_v2_single"),
                root / files.template("elf.wp_single_dir", version="v1", workload=workload,
                                      marker=marker, value=value, backend="wp-dirty") /
                files.value("elf.wp_v1_single"),
                root / files.template("elf.wp_single_dir", version="v1", workload=workload,
                                      marker=marker, value=value, backend="shdlt") /
                files.value("elf.wp_v1_single")))
    for harts in (1, 2, 4):
        for workload in ("private-strong", "private-weak", "same-pte"):
            result.append((
                "mc", workload,
                root / files.template("elf.wp_mc_dir", version="v2", harts=harts,
                                      workload=workload, backend="wp-dirty") /
                files.value("elf.wp_v2_mc"),
                root / files.template("elf.wp_mc_dir", version="v2", harts=harts,
                                      workload=workload, backend="shdlt") /
                files.value("elf.wp_v2_mc"),
                root / files.template("elf.wp_mc_dir", version="v1", harts=harts,
                                      workload=workload, backend="wp-dirty") /
                files.value("elf.wp_v1_mc"),
                root / files.template("elf.wp_mc_dir", version="v1", harts=harts,
                                      workload=workload, backend="shdlt") /
                files.value("elf.wp_v1_mc")))
    return result


def audit_matrix(root: Path) -> list[dict[str, Any]]:
    result = [audit_pair(wp, shdlt, old_wp, old_shdlt, profile, workload)
              for profile, workload, wp, shdlt, old_wp, old_shdlt
              in matrix_paths(root)]
    if len(result) != 17:
        raise AuditError("v2 audit matrix is incomplete")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--matrix-root", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        matrix = audit_matrix(args.matrix_root)
        result = {"schema": "shdlt-dirtygen-wp-timing-static-audit-v2",
                  "status": "PASS", "matrix_pairs": len(matrix),
                  "elf_count": len(matrix) * 2, "matrix": matrix}
        payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(payload)
        else:
            sys.stdout.write(payload)
        return 0
    except (OSError, AuditError) as error:
        print(f"dirtygen WP timing static audit: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

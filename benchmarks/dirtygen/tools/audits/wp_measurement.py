#!/usr/bin/env python3
"""Static compatibility audit for validation-separated measurement ELFs."""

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
from tools.shared import input_files as files


class AuditError(RuntimeError):
    pass


SELECTION_MAGIC = {
    "single": 0x53485750454D3031,
    "mc": 0x534857504D4D3031,
}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit_selection_bytes(data: bytes, profile: str,
                          backend: str) -> dict[str, Any]:
    if len(data) != 64:
        raise AuditError(f"{profile} measurement selection is not 64 bytes")
    magic = int.from_bytes(data[:8], "little")
    abi = int.from_bytes(data[8:12] if profile == "single" else data[8:16],
                         "little")
    if magic != SELECTION_MAGIC[profile] or abi != 2:
        raise AuditError(
            f"{profile} measurement magic/ABI differs: {magic:#x}/{abi}")
    expected_backend = 0 if backend == "wp-dirty" else 1
    if profile == "single":
        encoded_backend = int.from_bytes(data[12:16], "little")
        encoded_profile = int.from_bytes(data[40:48], "little")
    else:
        encoded_backend = int.from_bytes(data[48:56], "little")
        encoded_profile = int.from_bytes(data[56:64], "little")
    if encoded_backend != expected_backend or encoded_profile != 1:
        raise AuditError(
            f"{profile} selection backend/profile differs: "
            f"{encoded_backend}/{encoded_profile}")
    return {"status": "PASS", "bytes": 64,
            "magic": f"0x{magic:016x}", "abi": abi,
            "backend": backend, "validation_profile": 1}


def audit_selection(elf: Path, profile: str,
                    backend: str) -> dict[str, Any]:
    symbol = ("dirtygen_perf_epoch_selection" if profile == "single" else
              "dirtygen_perf_mc_selection")
    table = functional.symbols(elf)
    if symbol not in table:
        raise AuditError(f"measurement ELF lacks {symbol}")
    return audit_selection_bytes(
        functional.byte_range(elf, table[symbol], table[symbol] + 64),
        profile, backend)


def _normalized_function(elf: Path, symbol: str) -> str:
    text = functional.function_disassembly(elf, symbol)
    rows = []
    for line in text.splitlines():
        matched = functional.INSTRUCTION_RE.match(line)
        if not matched:
            continue
        mnemonic = matched.group(2)
        operands = matched.group(3) or ""
        operands = re.sub(r"\b[0-9a-f]+\s+<([^>]+)>", r"<\1>", operands)
        operands = re.sub(r"\s+#\s+[0-9a-f]+\s+<([^>]+)>", r" # <\1>",
                          operands)
        rows.append(f"{mnemonic} {operands}".rstrip())
    return "\n".join(rows)


def audit_measurement_dispatch_block(block: str) -> dict[str, Any]:
    if "amoor.d.aqrl" not in block:
        raise AuditError("measurement dispatcher lacks PTE AMO")
    if "<dirtygen_wp_classify_wd_state>" not in block:
        raise AuditError("measurement dispatcher lacks W/D-only classifier")
    if "<dirtygen_wp_classify_pte>" in block:
        raise AuditError("measurement dispatcher retains full-template classifier")
    if "<wp_clean_ptes" in block:
        raise AuditError("measurement dispatcher reads the frozen PTE template")
    if any(name in block for name in
           ("<dirtygen_perf_guest_unique_store>",
            "<dirtygen_perf_guest_repeat_store>",
            "<dirtygen_perf_mc_wp_guest_store>")):
        raise AuditError("measurement dispatcher retains precise store-PC check")
    cause = re.search(r"\bli\s+(\w+),23\b", block)
    if cause is None or re.search(
            rf"\bbne\s+a1,{re.escape(cause.group(1))},",
            block[cause.end():]) is None:
        raise AuditError("measurement dispatcher lacks the cause-23 gate")
    try:
        functional.require_no_sepc_write(block, "measurement dispatcher")
        functional.require_order(
            block, ["amoor.d.aqrl", "<dirtygen_wp_classify_wd_state>",
                    "<dirtygen_wp_bitmap_record_atomic>", "fence\trw,w",
                    ".insn\t4, 0x620", "fence\tr,rw"],
            "measurement PTE/publish/HFENCE")
        hfence = functional.audit_targeted_hfence(block)
    except functional.AuditError as error:
        raise AuditError(str(error)) from error
    return {"status": "PASS", "fault_cause": 23,
            "pte_amo": "amoor.d.aqrl", "full_template_checks": 0,
            "precise_store_pc_checks": 0, "targeted_hfence": hfence}


def audit_measurement_rearm_block(block: str) -> dict[str, Any]:
    load = None
    store = None
    store_end = None
    for candidate in re.finditer(r"\bld\s+(\w+),0\((\w+)\)", block):
        value, address = candidate.group(1), candidate.group(2)
        tail = block[candidate.end():]
        and_insn = re.search(rf"\band\s+{value},\w+,{value}\b", tail)
        if and_insn is None:
            continue
        candidate_store = re.search(
            rf"\bsd\s+{value},0\({address}\)", tail[and_insn.end():])
        if candidate_store is None:
            continue
        load = candidate
        store = candidate_store
        store_end = and_insn.end() + candidate_store.end()
        break
    if load is None or store is None or store_end is None:
        raise AuditError("measurement rearm does not perform real load/AND/store")
    value, address = load.group(1), load.group(2)
    tail = block[load.end():]
    if re.search(rf"\bld\s+\w+,0\({address}\)", tail[store_end:]):
        raise AuditError("measurement rearm retains immediate PTE readback")
    if "<clean_ptes" in block:
        raise AuditError("measurement rearm references the frozen template")
    return {"status": "PASS", "real_pte_loads": 1,
            "real_pte_stores": 1, "template_reads": 0,
            "immediate_readbacks": 0}


def _layout(elf: Path, profile: str) -> dict[str, int]:
    table = functional.symbols(elf)
    names = (("dirtygen_perf_guest_entry", "dirtygen_perf_guest_unique_store",
              "dirtygen_perf_guest_repeat_store",
              "dirtygen_perf_guest_complete", "tracked_data", "guest_slat")
             if profile == "single" else
             ("dirtygen_perf_mc_guest_start",
              "dirtygen_perf_mc_wp_guest_store",
              "dirtygen_perf_mc_guest_end"))
    missing = [name for name in names if name not in table]
    if missing:
        raise AuditError(f"missing measurement layout symbols {missing}")
    return {name: table[name] for name in names}


def _guest_store_contract(elf: Path, profile: str) -> dict[str, Any]:
    text = functional.disassembly(elf)
    table = functional.symbols(elf)
    stores = (("dirtygen_perf_guest_unique_store",
               "dirtygen_perf_guest_repeat_store") if profile == "single"
              else ("dirtygen_perf_mc_wp_guest_store",))
    bounds = (("dirtygen_perf_guest_entry", "dirtygen_perf_trap_handler")
              if profile == "single" else
              ("dirtygen_perf_mc_guest_start", "dirtygen_perf_mc_guest_end"))
    start, end = table[bounds[0]], table[bounds[1]]
    for name in stores:
        if not start <= table[name] < end:
            raise AuditError(f"measurement guest store {name} is out of range")
        try:
            functional.require_store_instruction(text, table[name], name)
        except functional.AuditError as error:
            raise AuditError(str(error)) from error
    return {"status": "PASS", "stores": list(stores),
            "precise_dispatch_pc_comparison": False}


def _paths(root: Path) -> list[tuple[str, str, int | None, str, Path]]:
    rows = []
    for workload, values, marker in (("unique", (1, 8, 32, 128), "p"),
                                     ("repeat", (1, 8, 128, 4096), "o")):
        for value in values:
            for backend in ("wp-dirty", "shdlt"):
                folder = root / files.template("elf.wp_single_dir", version="v2",
                                               workload=workload, marker=marker,
                                               value=value, backend=backend)
                rows.append(("single", workload, value, backend,
                             folder / files.value("elf.wp_v2_single")))
    for harts in (1, 2, 4):
        for workload in ("private-strong", "private-weak", "same-pte"):
            for backend in ("wp-dirty", "shdlt"):
                folder = root / files.template("elf.wp_mc_dir", version="v2",
                                               harts=harts, workload=workload,
                                               backend=backend)
                rows.append(("mc", workload, harts, backend,
                             folder / files.value("elf.wp_v2_mc")))
    return rows


def _measurement_paths(root: Path) \
        -> list[tuple[str, str, int | None, str, Path]]:
    result = []
    for profile, workload, value, backend, validated in _paths(root):
        marker = "p" if workload == "unique" else "o"
        name = files.template("elf.wp_measurement_single_dir", suffix="",
                              workload=workload, marker=marker, value=value,
                              backend=backend) if profile == "single" else \
            files.template("elf.wp_measurement_mc_dir", suffix="", harts=value,
                           workload=workload, backend=backend)
        elf = (root / name /
               (files.value("elf.wp_measurement_single")
                if profile == "single" else
                files.value("elf.wp_measurement_mc")))
        result.append((profile, workload, value, backend, elf))
    return result


def audit_matrix(root: Path) -> list[dict[str, Any]]:
    validated_rows = _paths(root)
    measurement_rows = _measurement_paths(root)
    validated = {(p, w, v, b): elf for p, w, v, b, elf in validated_rows}
    measured = {(p, w, v, b): elf for p, w, v, b, elf in measurement_rows}
    if len(validated) != 34 or len(measured) != 34:
        raise AuditError("measurement static matrix is incomplete")
    results = []
    configurations = sorted({(p, w, v) for p, w, v, _ in validated},
                            key=str)
    for profile, workload, value in configurations:
        artifacts = []
        ranges = []
        layouts = []
        for backend in ("wp-dirty", "shdlt"):
            key = (profile, workload, value, backend)
            current, old = measured[key], validated[key]
            if not current.is_file() or not old.is_file():
                raise AuditError(f"missing measurement/validated ELF for {key}")
            current_ranges = timing.paired_range_hash(current, profile,
                                                       workload)
            old_ranges = timing.paired_range_hash(old, profile, workload)
            if current_ranges != old_ranges:
                raise AuditError(f"measurement changes guest window for {key}")
            current_layout, old_layout = _layout(current, profile), _layout(old,
                                                                           profile)
            if current_layout != old_layout:
                raise AuditError(f"measurement changes address layout for {key}")
            text = functional.disassembly(current)
            prefix = ("dirtygen_perf_wp" if profile == "single" else
                      "dirtygen_perf_mc_wp")
            try:
                trap = functional.audit_trap(text, prefix)
                trap_stack = functional.audit_trap_stack(current, text, profile)
                no_cycles = timing.audit_no_fault_cycle_reads(text, profile)
                shdlt = functional.audit_shdlt_epoch(current, profile)
            except (functional.AuditError, timing.AuditError) as error:
                raise AuditError(str(error)) from error
            dispatch_name = ("dirtygen_perf_wp_trap_dispatch" if
                             profile == "single" else
                             "dirtygen_perf_mc_wp_trap_dispatch")
            dispatch = audit_measurement_dispatch_block(
                functional.function_disassembly(current, dispatch_name))
            rearm = audit_measurement_rearm_block(
                functional.function_disassembly(
                    current, "dirtygen_wp_rearm_from_bitmap"))
            for unchanged in ("dirtygen_epoch_copy_log",
                              "dirtygen_epoch_normalize_log",
                              "read_cycle_ordered"):
                if _normalized_function(current, unchanged) != \
                        _normalized_function(old, unchanged):
                    raise AuditError(
                        f"unexpected normalized symbol drift {unchanged}: {key}")
            artifacts.append({"backend": backend, "elf": str(current),
                              "elf_sha256": sha256(current),
                              "validated_elf": str(old),
                              "validated_elf_sha256": sha256(old),
                              **current_ranges,
                              "selection": audit_selection(current, profile,
                                                           backend),
                              "trap": trap, "trap_stack": trap_stack,
                              "fault_path": dispatch,
                              "guest_store": _guest_store_contract(current,
                                                                    profile),
                              "rearm": rearm, "shdlt_epoch": shdlt,
                              "no_fault_cycle_reads": no_cycles})
            ranges.append(current_ranges)
            layouts.append(current_layout)
        if ranges[0] != ranges[1] or layouts[0] != layouts[1]:
            raise AuditError(
                f"measurement backend contract differs for {profile}/{workload}/{value}")
        results.append({"status": "PASS", "profile": profile,
                        "workload": workload, "value": value,
                        "artifacts": artifacts})
    if len(results) != 17:
        raise AuditError("measurement configuration count differs")
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--matrix-root", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        matrix = audit_matrix(args.matrix_root)
        result = {"schema": "shdlt-dirtygen-wp-measurement-static-audit-v1",
                  "status": "PASS", "configuration_count": len(matrix),
                  "measurement_elf_count": len(matrix) * 2,
                  "matrix": matrix}
        payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(payload)
        else:
            sys.stdout.write(payload)
        return 0
    except (OSError, AuditError) as error:
        print(f"dirtygen WP measurement static audit: FAIL: {error}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

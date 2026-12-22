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
import struct
import sys
from pathlib import Path
from typing import Any

from tools.audits import wp_epoch as functional
from tools.audits import wp_epoch_timing as timing
from tools.shared import mc_access, input_files as files
from tools.inputs import mc_random
from tools.shared.report_output import write_report


class AuditError(RuntimeError):
    pass


SELECTION_MAGIC = {
    "single": 0x53485750454D3031,
    "mc": 0x534857504D4D3031,
}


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


def audit_repeat_selection(elf: Path, expected: dict) -> dict:
    """Bind the MC REPEAT YAML selection to the legacy measurement ELF."""
    table = functional.symbols(elf)
    selection = table["dirtygen_perf_mc_selection"]
    address = table["dirtygen_perf_mc_repeat_operations"]
    data = functional.byte_range(elf, selection, selection + 64)
    count = functional.byte_range(elf, address, address + 8)
    result = audit_repeat_selection_bytes(data, count, expected)
    return {**result, **timing.paired_range_hash(elf, "mc", expected["workload"]),
            "layout": _layout(elf, "mc"), "repeat_symbol": address}


def audit_repeat_selection_bytes(data: bytes, count: bytes, expected: dict) -> dict:
    result = audit_selection_bytes(data, "mc", expected["backend"])
    _, _, harts, workload, baseline, runs, _, _ = struct.unpack("<8Q", data)
    workload_ids = {"repeat-private": 4, "repeat-shared": 5}
    if len(count) != 8 or (harts, workload, baseline, runs) != (
            expected["hart_count"], workload_ids[expected["workload"]],
            0 if expected["backend"] == "wp-dirty" else 3, 6):
        raise AuditError("MC REPEAT ELF selection differs from YAML")
    operations = int.from_bytes(count, "little")
    if operations not in (1, 8, 128, 4096) or operations != expected["value"]:
        raise AuditError("MC REPEAT ELF repeat_operations differs from YAML")
    return {**result, "hart_count": harts, "workload": expected["workload"],
            "repeat_operations": operations, "rearm_impl": "LEGACY_SHIFT_RESTART"}


def audit_access_selection_bytes(data: bytes, expected: dict) -> dict:
    workload, harts, n = (expected[k] for k in ("workload", "hart_count", "value"))
    dims = mc_access.dimensions(workload, harts, n)
    backend = expected["backend"]
    code = {"wp-dirty": 0, "shdlt": 1}[backend]
    wanted = (mc_access.MAGIC, 2, harts, mc_access.WORKLOAD_IDS[workload],
              3 * code, 6, code, 1, n, mc_access.CAPACITY)
    if len(data) != 64 or struct.unpack("<6Q4I", data) != wanted:
        raise AuditError("MC ACCESS ELF selection differs from plan")
    return dict(status="PASS", magic=hex(mc_access.MAGIC), bytes=len(data), abi=2,
                selection_sha256=hashlib.sha256(data).hexdigest(), validation_profile=1,
                workload=workload, hart_count=harts, backend=backend, **dims)


def audit_random_selection(elf: Path, table: dict, data: bytes, expected: dict) -> dict:
    workload, harts, pages, seed, backend = (expected[k] for k in
        ("workload", "hart_count", "value", "workload_seed", "backend"))
    stream, dims, _, _ = mc_random.inputs(workload, harts, pages, seed)
    code = {"wp-dirty": 0, "shdlt": 1, "no-tracking": 2}[backend]
    wanted = (mc_random.MAGIC, 2, harts, mc_random.WORKLOAD_IDS[workload],
              3 if code == 1 else 0, 6, code, int(code != 2), pages, seed or 0)
    if len(data) != 64 or struct.unpack("<6Q4I", data) != wanted:
        raise AuditError("MC RANDOM selection differs from plan")
    controls = {"dirtygen_perf_mc_selection": 0x80008240, "hart_state": 0x800082c0}
    if code != 2:
        controls["epoch_sync"] = 0x800083c0
    for name, address in controls.items():
        if table.get(name) != address:
            raise AuditError(f"MC RANDOM {name} moved from {address:#x}")
    base = table["mc_random_ids"]
    if (base != 0x80040000 or dims["sequence_sha256"] != expected["sequence_sha256"] or
            functional.byte_range(elf, base, base + 4096) != stream.ljust(4096, b"\0")):
        raise AuditError("MC RANDOM input bytes, address or digest differ")
    if code == 2 and any(s in table for s in ("dirtygen_perf_mc_wp_trap_dispatch",
                                               "dirtygen_wp_rearm_stripe", "harvest_local_log")):
        raise AuditError("NO_TRACKING contains an epoch path")
    return dict(status="PASS", magic=hex(mc_random.MAGIC), bytes=len(data), abi=2,
                selection_sha256=hashlib.sha256(data).hexdigest(), validation_profile=int(code != 2),
                workload=workload, hart_count=harts, backend=backend, input_address=base,
                control_addresses=controls, **dims)


def audit_access_selection(elf: Path, expected: dict) -> dict:
    from tools.audits import wp_rearm_optimized as optimized
    random = expected["workload"] in mc_random.WORKLOAD_IDS
    reference = random and expected["backend"] == "no-tracking"
    if not reference and expected.get("rearm_impl") != mc_access.REARM:
        raise AuditError("MC ACCESS rearm selection differs from plan")
    table = functional.symbols(elf)
    start = table["dirtygen_perf_mc_selection"]
    data = functional.byte_range(elf, start, start + 64)
    result = (audit_random_selection(elf, table, data, expected) if random else
              audit_access_selection_bytes(data, expected))
    # Check the implementation itself in addition to the wire identity.
    try:
        if not reference:
            result["enumeration"] = optimized.audit_monotonic_rearm_block(
                functional.function_disassembly(elf, "dirtygen_wp_rearm_stripe"),
                mc_access=True)
    except optimized.AuditError as error:
        raise AuditError(f"{elf}: {error}") from error
    if not reference:
        result["rearm_impl"] = mc_access.REARM
    return {**result, "elf_sha256": hashlib.sha256(elf.read_bytes()).hexdigest(),
            **timing.paired_range_hash(elf, "mc", expected["workload"]), "layout": _layout(elf, "mc"),
            "access_layout": result["layout"]}


def audit_repeat_selections(root: Path, selections: list[dict], *, access=False, random=False,
                            references=False) -> list[dict]:
    rows = []
    for spec in selections:
        elf, expected = root / spec["elf"], spec["expected"]
        result = (audit_access_selection(elf, expected) if access else
                  audit_repeat_selection(elf, expected))
        if random != (result["workload"] in mc_random.WORKLOAD_IDS):
            raise AuditError("mixed MC plan protocols")
        rows.append({"elf": spec["elf"], **result})
    groups = {}
    for row in rows:
        key = (row["workload"], row["hart_count"], row["stores_per_hart" if access else "repeat_operations"],
               row.get("pages_per_hart"), row.get("workload_seed"))
        groups.setdefault(key, []).append(row)
    for key, pair in groups.items():
        required = {"wp-dirty", "shdlt"} | ({"no-tracking"} if references else set())
        if len(pair) != len(required) or {row["backend"] for row in pair} != required:
            raise AuditError(f"MC REPEAT backend pair incomplete: {key}")
        for field in ("workload_sha256", "timed_window_sha256", "layout"):
            if any(pair[0][field] != peer[field] for peer in pair[1:]):
                raise AuditError(f"MC REPEAT backend {field} differs: {key}")
    for row in rows:
        elf = root / row["elf"]
        if row["backend"] == "no-tracking":
            row["static_checks"] = {"guest": audit_repeat_guest(functional.disassembly(elf),
                                                                  functional.symbols(elf), random=True)}
            continue
        row["static_checks"] = audit_repeat_static(elf, access=access, random=random)
        if access and not random:
            row["static_checks"]["guest"]["shdlt_instret_contract"] = "5*N+5"
    if random and len({row["workload_sha256"] for row in rows}) != 1:
        raise AuditError("the random matrix must share one guest executor")
    if access and len({row["static_checks"]["publication"]["code_sha256"] for row in rows
                       if row["backend"] != "no-tracking"}) != 1:
        raise AuditError("MC ACCESS ELFs do not share the same rearm function")
    return rows


def audit_repeat_guest(text: str, table: dict[str, int], *, random=False) -> dict:
    start, end = (table[name] for name in
                  ("dirtygen_perf_mc_timed_start", "dirtygen_perf_mc_timed_end"))
    instructions = {}
    for line in text.splitlines():
        match = functional.INSTRUCTION_RE.match(line)
        if match:
            instructions[int(match[1], 16)] = (match[2], (match[3] or "").split("#")[0].strip())
    loop = start + 16
    expected = [
        ("rdcycle", "s0"), ("rdinstret", "s1"), ("fence", "i,rw"),
        ("li", "t0,0"), ("xor", "t1,a3,t0"), ("sd", "t1,0(a0)"),
        ("add", "a0,a0,a2"), ("addi", "t0,t0,1"),
        ("bltu", f"t0,a1,{loop:x} <dirtygen_perf_mc_store_loop>"),
        ("fence", "rw,irw"), ("rdcycle", "t2"), ("rdinstret", "t3")]
    store = loop + 4
    if random:
        expected[4:7] = [("slli", "t1,t0,0x1"), ("add", "t1,a2,t1"), ("lhu", "t2,0(t1)"),
                          ("slli", "t2,t2,0xc"), ("add", "t3,a0,t2"), ("addi", "t4,t0,1"),
                          ("sd", "t4,0(t3)")]
        store = loop + 24
        if table.get("dirtygen_perf_mc_random_store") != store:
            raise AuditError("MC RANDOM store PC differs")
    actual = [instructions.get(pc) for pc in range(start, end, 4)]
    if actual != expected or table["dirtygen_perf_mc_wp_guest_store"] != store:
        raise AuditError("MC store loop/counter contract changed")
    if (instructions.get(start - 4) != ("fence", "rw,i") or
            instructions.get(end) != ("fence", "i,rw")):
        raise AuditError("MC REPEAT counter boundary fence changed")
    ecalls = [pc for pc, (op, _) in instructions.items() if op == "ecall" and
              table["dirtygen_perf_mc_guest_start"] <= pc < table["dirtygen_perf_mc_guest_end"]]
    if len(ecalls) != 1 or ecalls[0] <= end:
        raise AuditError("MC REPEAT terminal ECALL is not outside the timed window")
    return {"status": "PASS", "store_pc": store,
            "timed_start": start, "timed_end": end, "terminal_ecall": ecalls[0],
            "loop_instructions": 9 if random else 5, "shdlt_instret_contract": "9*N+5" if random else "5*R+5"}


def audit_access_workers(text: str, complete: str) -> dict:
    selector = functional.symbol_block(text, "dirtygen_wp_rearm_workers")
    functional.require_order(selector, [
        "beq\ta1,", "ld\t", "bnez\t", "li\ta0,1", "ret", "zext.b\t",
        "beqz\t", "bnez\t", "srli\t", ",0x8",
    ], "MC ACCESS second active PTE line")
    worker = functional.symbol_block(text, "rearm_workers")
    functional.require_order(worker, [
        "slli\ts1,a1,0x1", "addi\ts1,s1,1", "<epoch_sync>", "bnez\ta0,",
        "<epoch_sync+0x30>", "<dirtygen_wp_rearm_workers>", "bgeu\t",
        "fence\trw,w", "sd\ts1,0(s3)", "<local_stamp>", "li\ta1,512",
        "<dirtygen_wp_rearm_stripe>", "<local_stamp>", "bgeu\t",
        "<epoch_sync+0x30>", "amoadd.d.aqrl", "bnez\t", "ld\ta5,48(s3)",
        "fence\tr,rw", "bltu\ta5,s0,", "ld\ta5,0(s3)", "fence\tr,rw",
        "bltu\ta5,s1,", "beq\ts1,a5,",
    ], "MC ACCESS stripe publication and completion")
    graph, lines = functional.instruction_graph(worker)
    update = functional.unique_call_site(lines, "dirtygen_wp_rearm_stripe")
    peer = next(pc for pc, line in lines.items() if "ld\ta5,0(s3)" in line)
    ack = next(pc for pc, line in lines.items() if "ld\ta5,48(s3)" in line)
    if (worker.count("<local_stamp>") != 2 or worker.count("amoadd.d.aqrl") != 1 or
            peer not in graph.get(peer + 8, ()) or ack not in graph.get(ack + 8, ()) or
            not functional.graph_reaches(graph, peer, update) or
            functional.graph_reaches(graph, peer + 16, update)):
        raise AuditError("MC ACCESS worker wait, rearm or serial bypass differs")

    # Both paths must reach the same HFENCE after the even generation.
    tail = complete.split("<rearm_workers>", 1)[-1]
    before, _, after = tail.partition(".insn\t4, 0x620")
    store = re.search(r"sd\s+(\w+),0\((\w+)\)", before)
    branch = re.search(r"bnez\s+\w+,([0-9a-f]+) <", before)
    if not store or not branch or "fence\trw,w" not in before:
        raise AuditError("MC ACCESS missing even PTE publication")
    generation, base = store.groups()
    functional.require_order(before, [
        f"slli\t{generation},", ",0x1", "<epoch_sync>", branch[0],
        "<read_cycle_ordered>", "fence\trw,w", store[0], "<local_stamp>",
    ], "MC ACCESS even generation")
    if not re.search(
            rf"{branch[1]}:\s+\w+\s+ld\s+(\w+),0\({base}\)\n[^\n]+fence\s+r,rw\n"
            rf"[^\n]+bne\s+{generation},\1,{branch[1]} ", after):
        raise AuditError("MC ACCESS peer does not acquire the completed generation")
    return {"status": "PASS", "local_rearm_boundaries": 2,
            "parallel_ack": "amoadd.d.aqrl", "serial_peer": "BYPASS"}


def audit_access_timing(text: str, complete: str) -> dict:
    trap = functional.symbol_block(text, "dirtygen_perf_mc_wp_trap_entry")
    dispatch = functional.symbol_block(text, "dirtygen_perf_mc_wp_trap_dispatch")
    functional.require_order(trap, [
        "sd\ts0,64(sp)", "csrr\ts0,scause", "addi\ts0,s0,-23", "bnez\ts0,",
        "fence\trw,i", "rdcycle\ts0", "fence\ti,rw",
        "<dirtygen_perf_mc_wp_trap_dispatch>", "li\tt0,1", "bne\ta0,t0,",
        "<dirtygen_perf_mc_wp_trap_terminal>", "ld\tt1,0(sp)",
        "fence\trw,i", "rdcycle\tt0", "fence\ti,rw", "sd\ts0,0(t1)", "sd\tt0,8(t1)",
        "ld\ts0,64(sp)", "ld\tt0,40(sp)", "ld\tt1,48(sp)", "sret"
    ], "MC ACCESS HS fault interval")
    skip = re.search(r"\bbnez\s+s0,([0-9a-f]+)\b", trap)
    resume = re.search(r"^\s*([0-9a-f]+):.*\bsd\s+ra,8\(sp\)", trap, re.M)
    if not skip or not resume or skip[1] != resume[1]:
        raise AuditError("non-fault entry does not skip the start timestamp")
    if (trap.count("rdcycle") != 2 or "rdcycle" in dispatch or "<read_cycle_ordered>" in dispatch or
            "<fault_records" not in dispatch or "<wp_live_bitmap>" not in dispatch):
        raise AuditError("unexpected fault timing or result destination")
    stamp = functional.symbol_block(text, "local_stamp")
    if stamp.count("<read_cycle_ordered>") != 1 or complete.count("<local_stamp>") != 7:
        raise AuditError("missing local ordered cycle boundary")
    functional.require_order(complete, [
        "<harvest_local_log>", "<local_stamp>", "<hs_barrier>", "<local_stamp>",
        "<dirtygen_wp_bitmap_snapshot>", "<dirtygen_wp_bitmap_count>",
        "<rearm_workers>", "fence\trw,w",
        "<local_stamp>", ".insn\t4, 0x620", "<local_stamp>", "amoadd.d.aqrl",
        "<local_stamp>", "csrw\t0x682", "<local_stamp>", "amoadd.d.aqrl",
        "<dirtygen_wp_bitmap_reset_atomic>", "amoadd.d.aqrl", "<local_stamp>",
        "<read_cycle_ordered>", "<hs_barrier>"
    ], "MC ACCESS local timing and reset")
    return {"status": "PASS", "per_fault_cycle_reads": 2, "scope": "HS_ENTRY_TO_PRE_SRET",
            "local_boundaries": 7, "local_log_boundaries": 1,
            "rearm": audit_access_workers(text, complete)}


def audit_repeat_static(elf: Path, *, access=False, random=False) -> dict:
    """Reuse the measurement path audits for each new MC REPEAT selection."""
    text = functional.disassembly(elf)
    complete = functional.function_disassembly(elf, "dirtygen_perf_mc_complete")
    dispatch = functional.function_disassembly(elf, "dirtygen_perf_mc_wp_trap_dispatch")
    if random and re.search(r"\bjalr?\b.*<(?:mc_random_result_slot|result)(?:\.|>)", dispatch):
        raise AuditError("MC RANDOM fault path calls a result address helper")
    try:
        return {
            "guest": audit_repeat_guest(text, functional.symbols(elf), random=random),
            "trap": functional.audit_trap(text, "dirtygen_perf_mc_wp", fault_timing=access),
            "trap_stack": functional.audit_trap_stack(elf, text, "mc"),
            "fault_path": audit_measurement_dispatch_block(dispatch),
            **({"access_timing": audit_access_timing(text, complete)} if access else
               {"no_fault_cycle_reads": timing.audit_no_fault_cycle_reads(text, "mc")}),
            "cycle_reader": timing.audit_ordered_cycle_reader(
                functional.symbol_block(text, "read_cycle_ordered")),
            "phase_order": timing.audit_phase_block(complete, "mc", local=access),
            "hart0_timing": timing.audit_mc_hart0_cycle_reads(complete, local=access),
            "rearm": audit_measurement_rearm_block(
                functional.function_disassembly(elf, "dirtygen_wp_rearm_stripe" if access
                                                else "dirtygen_wp_rearm_from_bitmap")),
            "publication": functional.audit_rearm(elf, "mc", local=access),
            "logger_epoch": functional.audit_shdlt_epoch(elf, "mc", local=access),
        }
    except (functional.AuditError, timing.AuditError) as error:
        raise AuditError(str(error)) from error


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


def audit_matrix(root: Path, configurations: list[dict]) -> list[dict[str, Any]]:
    results = []
    for config in configurations:
        profile, workload, value = config["profile"], config["workload"], config["value"]
        artifacts = []
        ranges = []
        layouts = []
        for backend in ("wp-dirty", "shdlt"):
            key = (profile, workload, value, backend)
            current = root / config["measurement"][backend]
            old = root / config["validated"][backend]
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
                              "validated_elf": str(old),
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
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args(argv)
    try:
        plan = files.read(args.inputs)
        if "selections" in plan:
            protocol = plan.get("protocol")
            if protocol not in (None, mc_access.PREFIX, mc_random.PREFIX):
                raise AuditError(f"unsupported ELF plan protocol: {protocol}")
            random = protocol == mc_random.PREFIX
            access = protocol == mc_access.PREFIX or random
            rows = audit_repeat_selections(args.root, plan["selections"], access=access,
                                           random=random, references=plan.get("references", False))
            scope = "MC_RANDOM" if random else "MC_ACCESS" if access else "MC_REPEAT"
            result = {"status": "PASS", "scope": scope + "_STATIC_AUDIT", "artifacts": rows}
        else:
            matrix = audit_matrix(args.root, plan["configurations"])
            result = {"schema": "shdlt-dirtygen-wp-measurement-static-audit-v1",
                      "status": "PASS", "configuration_count": len(matrix),
                      "measurement_elf_count": len(matrix) * 2,
                      "matrix": matrix}
        payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            if "selections" in plan:
                write_report(args.output, result, overwrite=args.overwrite)
            else:
                args.output.write_text(payload)
        else:
            sys.stdout.write(payload)
        return 0
    except (OSError, KeyError, ValueError, AuditError) as error:
        print(f"dirtygen WP measurement static audit: FAIL: {error}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

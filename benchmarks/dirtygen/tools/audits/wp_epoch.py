#!/usr/bin/env python3
"""Static instruction audit for the WP epoch profile."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any
from tools.shared import input_files as files


class AuditError(RuntimeError):
    pass


LABEL_RE = re.compile(r"^[0-9a-f]+ <([^>]+)>:$")
ADDRESS_RE = re.compile(r"^\s*([0-9a-f]+):")
INSTRUCTION_RE = re.compile(
    r"^\s*([0-9a-f]+):\s+[0-9a-f]+\s+([.a-z0-9_]+)(?:\s+(.*))?$")
CONDITIONAL_BRANCHES = {
    "beq", "bne", "blt", "bge", "bltu", "bgeu", "beqz", "bnez",
    "blez", "bgez", "bltz", "bgtz", "bgt", "ble", "bgtu", "bleu",
    "c.beqz", "c.bnez",
}
UNCONDITIONAL_BRANCHES = {"j", "c.j"}
FRAME_REGISTERS = {
    8: "ra", 16: "t0", 24: "gp", 32: "tp", 40: "t0", 48: "t1",
    56: "t2", 64: "s0", 72: "s1", 80: "a0", 88: "a1", 96: "a2",
    104: "a3", 112: "a4", 120: "a5", 128: "a6", 136: "a7",
    144: "s2", 152: "s3", 160: "s4", 168: "s5", 176: "s6",
    184: "s7", 192: "s8", 200: "s9", 208: "s10", 216: "s11",
    224: "t3", 232: "t4", 240: "t5", 248: "t6",
}
REGISTER_NUMBERS = {
    "zero": 0, "ra": 1, "sp": 2, "gp": 3, "tp": 4,
    "t0": 5, "t1": 6, "t2": 7, "s0": 8, "fp": 8, "s1": 9,
    "a0": 10, "a1": 11, "a2": 12, "a3": 13, "a4": 14, "a5": 15,
    "a6": 16, "a7": 17, "s2": 18, "s3": 19, "s4": 20, "s5": 21,
    "s6": 22, "s7": 23, "s8": 24, "s9": 25, "s10": 26,
    "s11": 27, "t3": 28, "t4": 29, "t5": 30, "t6": 31,
}


def command(*args: str) -> str:
    try:
        return subprocess.check_output(args, text=True)
    except (OSError, subprocess.CalledProcessError) as error:
        raise AuditError(f"command failed: {' '.join(args)}: {error}") from error


def symbols(elf: Path) -> dict[str, int]:
    result: dict[str, int] = {}
    for line in command("riscv64-elf-nm", "-n", str(elf)).splitlines():
        fields = line.split()
        if len(fields) >= 3:
            result[fields[2]] = int(fields[0], 16)
    return result


def disassembly(elf: Path) -> str:
    return command("riscv64-elf-objdump", "-d", str(elf))


def symbol_block(text: str, label: str) -> str:
    lines = text.splitlines()
    start = next((index for index, line in enumerate(lines)
                  if line.rstrip().endswith(f"<{label}>:")), None)
    if start is None:
        raise AuditError(f"missing symbol {label}")
    end = len(lines)
    for index in range(start + 1, len(lines)):
        if LABEL_RE.match(lines[index].strip()):
            end = index
            break
    return "\n".join(lines[start:end])


def require_order(text: str, needles: list[str], context: str) -> None:
    offset = 0
    for needle in needles:
        found = text.find(needle, offset)
        if found < 0:
            raise AuditError(f"{context} lacks ordered token {needle!r}")
        offset = found + len(needle)


def frame_registers(text: str, mnemonic: str) -> dict[int, str]:
    result: dict[int, str] = {}
    pattern = re.compile(rf"\b{mnemonic}\s+(\w+),([0-9]+)\(sp\)")
    for register, raw_offset in pattern.findall(text):
        offset = int(raw_offset)
        register = "s0" if register == "fp" else register
        if offset in result:
            raise AuditError(f"duplicate {mnemonic} at trap-frame offset {offset}")
        result[offset] = register
    return result


def require_frame_registers(actual: dict[int, str], expected: dict[int, str],
                            context: str) -> None:
    if actual != expected:
        wrong = {offset: (expected.get(offset), actual.get(offset))
                 for offset in sorted(set(expected) | set(actual))
                 if expected.get(offset) != actual.get(offset)}
        raise AuditError(f"{context} register/offset mapping differs: {wrong}")


def require_no_sepc_write(text: str, context: str) -> None:
    writers = ("csrw", "csrrw", "csrs", "csrrs", "csrc", "csrrc",
               "csrwi", "csrrwi", "csrsi", "csrrsi", "csrci", "csrrci")
    pattern = rf"\b(?:{'|'.join(writers)})\s+(?:\w+,)?sepc(?:,|\b)"
    if re.search(pattern, text):
        raise AuditError(f"{context} modifies sepc")


def audit_trap(text: str, prefix: str, *, fault_timing=False) -> dict[str, Any]:
    entry = symbol_block(text, prefix + "_trap_entry")
    resume = symbol_block(text, prefix + "_trap_resume") if \
        prefix == "dirtygen_perf_wp" else entry
    if "csrrw\tsp,sscratch,sp" not in entry:
        raise AuditError("trap entry does not switch through sscratch")
    if "addi\tsp,sp,-256" not in entry:
        raise AuditError("trap entry does not allocate the 256-byte frame")
    require_order(entry, ["csrr\tt0,sscratch", "sd\tt0,16(sp)"],
                  "guest-sp trap save")
    require_frame_registers(frame_registers(entry, "sd"), FRAME_REGISTERS,
                            "trap-frame save")
    restored = {offset: register for offset, register in FRAME_REGISTERS.items()
                if offset != 16}
    if prefix == "dirtygen_perf_wp":
        require_frame_registers(frame_registers(resume, "ld"), restored,
                                "trap-frame restore")
        if "csrrw\tsp,sscratch,sp" not in resume or "sret" not in resume:
            raise AuditError("single trap resume lacks sscratch restore/sret")
        require_order(resume, ["addi\tsp,sp,256",
                               "csrrw\tsp,sscratch,sp", "sret"],
                      "single trap-frame release")
    else:
        if "sret" not in entry:
            raise AuditError("MC trap resume lacks sret")
        if fault_timing:
            restored[0] = "t1"  # HS-only result pointer, never a guest register.
        require_frame_registers(frame_registers(entry, "ld"), restored,
                                "MC trap-frame restore")
        require_order(entry, ["addi\tsp,sp,256",
                              "csrrw\tsp,sscratch,sp", "sret"],
                      "MC trap-frame release")
    require_no_sepc_write(entry + "\n" + resume, "fault trap path")
    return {"frame_bytes": 256, "saved_registers": 31,
            "restored_registers": 31,
            "sscratch_switch": True, "sepc_unchanged": True,
            "sret_retry": True}


def register_number(name: str) -> int:
    if re.fullmatch(r"x(?:[12]?\d|3[01])", name):
        return int(name[1:])
    if name not in REGISTER_NUMBERS:
        raise AuditError(f"unknown register name {name}")
    return REGISTER_NUMBERS[name]


def audit_targeted_hfence(block: str) -> dict[str, Any]:
    encoded = []
    for matched in re.finditer(r"\.insn\s+4,\s*0x([0-9a-fA-F]+)", block):
        word = int(matched.group(1), 16)
        if word & 0xfe007fff == 0x62000073:
            encoded.append((matched.start(), word))
    if len(encoded) != 1:
        raise AuditError(
            f"fault dispatcher must contain one HFENCE.GVMA, got {len(encoded)}")
    offset, word = encoded[0]
    rs1, rs2 = (word >> 15) & 31, (word >> 20) & 31
    if rs1 == 0 or rs2 != 0:
        raise AuditError(
            f"fault HFENCE.GVMA is not GPA-targeted/current-VMID: "
            f"rs1=x{rs1} rs2=x{rs2}")
    amo = block.rfind("amoor.d.aqrl", 0, offset)
    if amo < 0:
        raise AuditError("fault HFENCE.GVMA has no preceding PTE AMO")
    producers = re.findall(
        r"\bsrli\s+(\w+),\w+,(?:0x)?2\b", block[amo:offset])
    if not any(register_number(register) == rs1 for register in producers):
        raise AuditError(
            "fault HFENCE.GVMA rs1 is not produced by GPA >> 2")
    return {"encoding": f"0x{word:08x}", "rs1": rs1, "rs2": rs2,
            "gpa_shift": 2}


def require_store_instruction(text: str, address: int, label: str) -> None:
    for line in text.splitlines():
        matched = INSTRUCTION_RE.match(line)
        if matched and int(matched.group(1), 16) == address:
            if matched.group(2) != "sd":
                raise AuditError(
                    f"{label} is not an RV64 store instruction")
            return
    raise AuditError(f"missing instruction at {label}")


def audit_guest_store_contract(elf: Path, text: str, profile: str,
                               dispatch: str) -> dict[str, Any]:
    table = symbols(elf)
    if profile == "single":
        start_name, end_name = ("dirtygen_perf_guest_entry",
                                "dirtygen_perf_trap_handler")
        stores = ("dirtygen_perf_guest_unique_store",
                  "dirtygen_perf_guest_repeat_store")
    else:
        start_name, end_name = ("dirtygen_perf_mc_guest_start",
                                "dirtygen_perf_mc_guest_end")
        stores = ("dirtygen_perf_mc_wp_guest_store",)
    required = (start_name, end_name) + stores
    missing = [name for name in required if name not in table]
    if missing:
        raise AuditError(f"missing guest store contract symbols {missing}")
    start, end = table[start_name], table[end_name]
    if end <= start:
        raise AuditError("invalid guest payload symbol range")
    for name in stores:
        address = table[name]
        if not start <= address < end:
            raise AuditError(f"{name} lies outside the guest payload")
        require_store_instruction(text, address, name)
        if f"<{name}>" not in dispatch:
            raise AuditError(f"fault dispatcher does not reference {name}")
    if profile == "mc" and f"<{start_name}>" not in dispatch:
        raise AuditError("MC fault dispatcher does not form the guest PC offset")
    return {"guest_start": f"0x{start:016x}",
            "guest_end": f"0x{end:016x}",
            "store_pcs": {name: f"0x{table[name]:016x}" for name in stores},
            "store_instruction": "sd"}


def audit_trap_stack(elf: Path, text: str, profile: str) -> dict[str, Any]:
    table = symbols(elf)
    if profile == "single":
        bottom_name = "dirtygen_perf_wp_trap_stack_bottom"
        top_name = "dirtygen_perf_wp_trap_stack_top"
        if bottom_name not in table or top_name not in table:
            raise AuditError("single trap-stack symbols are missing")
        bottom, top = table[bottom_name], table[top_name]
        if top - bottom != 4096 or bottom & 4095 or top & 4095:
            raise AuditError("single trap stack is not one aligned 4 KiB page")
        startup = symbol_block(text, "hs_entry")
        target = f"# {top:x} <"
        if target not in startup:
            raise AuditError("single sscratch does not load trap-stack top")
        require_order(startup, [target, "csrw\tsscratch",
                                "<dirtygen_perf_hs_start>"],
                      "single trap-stack setup")
        return {"stack_count": 1, "bytes_per_hart": 4096,
                "bottom": f"0x{bottom:016x}", "top": f"0x{top:016x}",
                "sscratch_before_guest": True}

    space_name = "dirtygen_perf_mc_trap_stack_space"
    end_name = "dirtygen_perf_mc_trap_stack_end"
    if space_name not in table or end_name not in table:
        raise AuditError("MC trap-stack symbols are missing")
    space, end = table[space_name], table[end_name]
    if end - space != 4 * 4096 or space & 4095 or end & 4095:
        raise AuditError("MC trap stacks are not four aligned 4 KiB pages")
    startup = symbol_block(text, "_start")
    base = f"# {space:x} <"
    require_order(startup, [base, "slli\tt1,tp,0xc", "add\tt0,t0,t1",
                            "lui\tt1,0x1", "add\tt0,t0,t1",
                            "csrw\tsscratch,t0",
                            "<dirtygen_perf_mc_boot>",
                            ".word\t0x0000100f", "mret"],
                  "MC per-hart trap-stack setup")
    return {"stack_count": 4, "bytes_per_hart": 4096,
            "bottom": f"0x{space:016x}", "top": f"0x{end:016x}",
            "hart_stride": 4096, "sscratch_before_guest": True}


def audit_dispatch(text: str, label: str) -> dict[str, Any]:
    block = symbol_block(text, label)
    if "amoor.d.aqrl" not in block:
        raise AuditError("fault dispatcher lacks PTE amoor.d.aqrl")
    cause = re.search(r"\bli\s+(\w+),23\b", block)
    if cause is None or re.search(
            rf"\bbne\s+a1,{re.escape(cause.group(1))},", block[cause.end():]) \
            is None:
        raise AuditError("fault dispatcher lacks the scause=23 gate")
    require_no_sepc_write(block, "fault dispatcher")
    require_order(block, ["dirtygen_wp_classify_pte", "amoor.d.aqrl",
                          "dirtygen_wp_classify_pte",
                          "dirtygen_wp_bitmap_record_atomic", "fence\trw,w",
                          ".insn\t4, 0x620", "fence\tr,rw"],
                  "PTE validation/publish/HFENCE")
    hfence = audit_targeted_hfence(block)
    return {"pte_amo": "amoor.d.aqrl", "release_before_hfence": True,
            "fault_cause": 23, "targeted_hfence": hfence}


def byte_range(elf: Path, start: int, end: int) -> bytes:
    if end <= start:
        raise AuditError("invalid symbol range")
    binary = command("riscv64-elf-objdump", "-s", "--start-address",
                     hex(start), "--stop-address", hex(end), str(elf))
    data = bytearray()
    for line in binary.splitlines():
        fields = line.split()
        if not fields or not re.fullmatch(r"[0-9a-f]+", fields[0]):
            continue
        for field in fields[1:5]:
            if re.fullmatch(r"[0-9a-f]{8}", field):
                data.extend(bytes.fromhex(field))
    return bytes(data[:end - start])


def function_range(elf: Path, label: str) -> tuple[int, int]:
    table = symbols(elf)
    if label not in table:
        raise AuditError(f"missing function {label}")
    start = table[label]
    later = [address for address in table.values() if address > start]
    if not later:
        raise AuditError(f"cannot determine end of function {label}")
    return start, min(later)


def function_disassembly(elf: Path, label: str) -> str:
    # epoch_end is an inline trace marker. GCC can place peer wait loops after it.
    if label == "dirtygen_perf_mc_complete":
        return command("riscv64-elf-objdump", "-d", f"--disassemble={label}", str(elf))
    start, end = function_range(elf, label)
    return command("riscv64-elf-objdump", "-d", "--start-address", hex(start),
                   "--stop-address", hex(end), str(elf))


def instruction_graph(text: str) -> tuple[dict[int, set[int]], dict[int, str]]:
    instructions: list[tuple[int, str, str, str]] = []
    for line in text.splitlines():
        matched = INSTRUCTION_RE.match(line)
        if matched:
            instructions.append((int(matched.group(1), 16), matched.group(2),
                                 matched.group(3) or "", line))
    if not instructions:
        raise AuditError("cannot parse instructions for control-flow audit")
    addresses = {address for address, _, _, _ in instructions}
    lines = {address: line for address, _, _, line in instructions}
    graph: dict[int, set[int]] = {address: set() for address in addresses}
    for index, (address, mnemonic, operands, _) in enumerate(instructions):
        following = instructions[index + 1][0] if index + 1 < len(instructions) \
            else None
        target_match = re.search(r"([0-9a-f]+)\s+<", operands)
        target = int(target_match.group(1), 16) if target_match else None
        if mnemonic in CONDITIONAL_BRANCHES:
            if following is not None:
                graph[address].add(following)
            if target in addresses:
                graph[address].add(target)
        elif mnemonic in UNCONDITIONAL_BRANCHES:
            if target in addresses:
                graph[address].add(target)
        elif mnemonic not in {"ret", "jr", "c.jr", "tail"} and \
                following is not None:
            # Calls are modeled as returning to the next instruction. Their
            # target functions are outside the audited caller CFG.
            graph[address].add(following)
    return graph, lines


def unique_call_site(lines: dict[int, str], symbol: str) -> int:
    matches = [address for address, line in lines.items()
               if f"<{symbol}>" in line and
               re.search(r"\bjalr?\b", line)]
    if len(matches) != 1:
        raise AuditError(
            f"expected one call to {symbol}, got {len(matches)}")
    return matches[0]


def graph_reaches(graph: dict[int, set[int]], start: int, target: int) -> bool:
    pending = [start]
    visited: set[int] = set()
    while pending:
        address = pending.pop()
        if address == target:
            return True
        if address in visited:
            continue
        visited.add(address)
        pending.extend(graph.get(address, set()) - visited)
    return False


def audit_shdlt_discovery_control_flow(text: str) -> dict[str, bool]:
    graph, lines = instruction_graph(text)
    copy_site = unique_call_site(lines, "dirtygen_epoch_copy_log")
    normalize_site = unique_call_site(lines, "dirtygen_epoch_normalize_log")
    rearm_site = unique_call_site(lines, "dirtygen_wp_rearm_from_bitmap")
    if not graph_reaches(graph, copy_site, normalize_site):
        raise AuditError("SHDLT copy_log cannot reach normalize_log")
    if not graph_reaches(graph, normalize_site, rearm_site):
        raise AuditError("SHDLT normalize_log cannot reach common rearm")
    return {"copy_reaches_normalize": True,
            "normalize_reaches_common_rearm": True}


def audit_rearm(elf: Path, profile: str, *, local=False) -> dict[str, Any]:
    helper = "rearm_workers" if local else "dirtygen_wp_rearm_from_bitmap"
    caller = ("dirtygen_perf_collect" if profile == "single" else
              "dirtygen_perf_mc_complete")
    text = function_disassembly(elf, caller)
    references = [line for line in text.splitlines()
                  if f"<{helper}>" in line]
    if len(references) != 1:
        raise AuditError(
            f"{caller} must call the common rearm exactly once, got "
            f"{len(references)}")
    if "<dirtygen_epoch_rearm_from_bitmap>" in text:
        raise AuditError(f"{caller} also calls the historical epoch rearm")
    tail = text[text.index(f"<{helper}>"):]
    ordered = [f"<{helper}>", "fence\trw,w", ".insn\t4, 0x620",
               "fence\tr,rw"]
    if profile == "mc":
        ordered.append("amoadd.d.aqrl")
    require_order(tail, ordered, f"{profile} rearm publication/HFENCE")
    if local:
        helper = "dirtygen_wp_rearm_stripe"
    start, end = function_range(elf, helper)
    helper_hash = hashlib.sha256(byte_range(elf, start, end)).hexdigest()
    return {"symbol": helper, "calls_from_epoch_path": 1,
            "historical_rearm_calls": 0, "release_before_hfence": True,
            "hfence_ack_after_hfence": profile == "mc",
            "code_sha256": helper_hash}


def audit_shdlt_freeze_blocks(dispatch: str, profile: str,
                              record: str | None = None) -> dict[str, Any]:
    require_order(dispatch, ["csrr\t", "0x681", "andi\t", "csrw\t0x681",
                             "fence\trw,rw"],
                  f"{profile} SHDLT terminal logger freeze")
    if profile == "mc":
        if record is None:
            raise AuditError("MC SHDLT audit lacks terminal record path")
        require_order(dispatch, ["csrw\t0x681", "fence\trw,rw",
                                 "<dirtygen_perf_mc_record_trap>"],
                      "MC SHDLT freeze/completion publication")
        require_order(record, ["csrr\t", "0x682", "fence\trw,w"],
                      "MC SHDLT INDEX capture/completion release")
    return {"logger_disabled_before_completion": True,
            "index_captured_after_freeze": True,
            "completion_release_after_index": profile == "mc"}


def audit_shdlt_reset_block(text: str, profile: str, *, local=False) -> dict[str, Any]:
    helper = "<rearm_workers>" if local else "<dirtygen_wp_rearm_from_bitmap>"
    if text.count(helper) != 1:
        raise AuditError("SHDLT epoch path must reference common rearm once")
    if local:
        require_order(text, ["<harvest_local_log>", "<hs_barrier>",
                             "<dirtygen_wp_bitmap_snapshot>",
                             "<dirtygen_wp_bitmap_count>", helper],
                      "MC ACCESS local consumption before join")
    elif text.count("<dirtygen_epoch_copy_log>") != 1 or \
            text.count("<dirtygen_epoch_normalize_log>") != 1:
        raise AuditError("SHDLT epoch path lacks one log copy/normalize site")
    tail = text[text.index(helper):]
    if profile == "single":
        require_order(
            tail,
            [helper, "fence\trw,w", ".insn\t4, 0x620", "fence\tr,rw",
             "csrw\t0x681", "csrw\t0x682", "csrw\t0x681",
             "csrr\t", "0x682", "fence\trw,rw"],
            "single SHDLT rearm/HFENCE/reset/resume")
    else:
        require_order(
            tail,
            [helper, "fence\trw,w", ".insn\t4, 0x620",
             "amoadd.d.aqrl", "fence\trw,w", "csrw\t0x681",
             "csrw\t0x682", "csrw\t0x681", "csrr\t", "0x682",
             "amoadd.d.aqrl", "fence\trw,w", "amoadd.d.aqrl"],
            "MC SHDLT rearm/HFENCE/reset/resume")
    return {"copy_log_sites": int(not local), "normalize_log_sites": int(not local),
            "common_rearm_calls": 1, "index_reset_after_hfence": True,
            "logger_restart_after_index_reset": True,
            "reset_ack_before_resume": profile == "mc"}


def audit_local_log(text: str) -> dict[str, Any]:
    caller = symbol_block(text, "harvest_local_log")
    consume = symbol_block(text, "dirtygen_epoch_consume_local_log")
    require_order(caller, [
        "mv\ts0,a0", "<local_stamp>", "slli\ta0,s0,0x17", "lui\ta7,0x8201",
        "ld\ta1,120(a1)", "li\ta4,512", "slli\ta7,a7,0x4", "<wp_live_bitmap>",
        "lui\ta3,0x10", "mv\ta2,a4", "add\ta0,a0,a7", "<dirtygen_epoch_consume_local_log>",
    ], "MC ACCESS owner log base, frozen INDEX and capacity")
    # The loop reads log[slot] once. All other loads/stores use the stack or metrics (a6).
    accesses = re.findall(r"\b([ls][bdhw]u?)\s+\w+,(-?\d+)\((\w+)\)", consume)
    if [a for a in accesses if a[2] not in ("sp", "a6")] != [("ld", "0", "a4")]:
        raise AuditError("MC ACCESS expected a single direct log load")
    require_order(consume, [
        "mv\ts0,a1", "mv\ts4,a0", "bgeu\ta2,s0,", "mv\ts0,a2", "li\ts3,0",
        "bne\ts3,s0,", "slli\ta4,s3,0x3", "add\ta4,s4,a4", "ld\ta1,0(a4)",
        "and\ta4,a1,", "beqz\ta4,", "addi\ts3,s3,1", "bltu\ta1,a3,",
        "bgeu\ta1,", "sub\ta1,a1,a3", "srli\ta1,a1,0xc", "<dirtygen_wp_bitmap_record_atomic>",
    ], "MC ACCESS bounded prefix, reserved bits and GPA")
    if (caller.count("<local_stamp>") != 1 or text.count("<harvest_local_log>") != 2 or
            text.count("<dirtygen_epoch_consume_local_log>") != 2 or
            consume.count("<dirtygen_wp_bitmap_record_atomic>") != 1 or
            "<dirtygen_epoch_zero_bitmap>" in consume or
            "amoor.d.aqrl" not in symbol_block(text, "dirtygen_wp_bitmap_record_atomic")):
        raise AuditError("MC ACCESS local consume or atomic bitmap differs")
    return {"harvest_impl": "DIRECT_PREFIX_ATOMIC_BITMAP", "log_load_sites": 1,
            "overlap_policy": "EXIT_BEFORE_GLOBAL_JOIN"}


def audit_shdlt_epoch(elf: Path, profile: str, *, local=False) -> dict[str, Any]:
    text = disassembly(elf)
    dispatch_name = ("dirtygen_perf_wp_trap_dispatch" if profile == "single"
                     else "dirtygen_perf_mc_wp_trap_dispatch")
    dispatch = symbol_block(text, dispatch_name)
    record = (symbol_block(text, "dirtygen_perf_mc_record_trap")
              if profile == "mc" else None)
    collect_name = ("dirtygen_perf_collect" if profile == "single" else
                    "dirtygen_perf_mc_complete")
    collect = function_disassembly(elf, collect_name)
    freeze = audit_shdlt_freeze_blocks(dispatch, profile, record)
    if profile == "single":
        require_order(collect, ["csrr\t", "0x681", "csrr\t", "0x682"],
                      "single SHDLT frozen control/INDEX capture")
    elif collect.count("<hs_barrier>") < 2:
        raise AuditError("MC SHDLT discovery lacks quiesce barriers")
    if local:
        if {"log_snapshot", "dirtygen_epoch_copy_log", "dirtygen_epoch_normalize_log",
                "dirtygen_epoch_normalize_local_log"}.intersection(symbols(elf)):
            raise AuditError("MC ACCESS retains a log snapshot or a second pass")
        discovery = audit_local_log(text)
    else:
        discovery = audit_shdlt_discovery_control_flow(collect)
    reset = audit_shdlt_reset_block(collect, profile, local=local)
    return {"status": "PASS", "freeze": freeze, "reset": reset,
            "discovery_control_flow": discovery,
            "quiesce_before_discovery": not local,
            "valid_log_range": "per-hart [0, INDEX)"}


def paired_hash(left: Path, right: Path, start_name: str,
                end_name: str) -> str:
    digests = []
    for elf in (left, right):
        table = symbols(elf)
        if start_name not in table or end_name not in table:
            raise AuditError(f"missing paired range {start_name}..{end_name}")
        digests.append(hashlib.sha256(byte_range(
            elf, table[start_name], table[end_name])).hexdigest())
    if digests[0] != digests[1]:
        raise AuditError(f"backend code range differs: {start_name}..{end_name}")
    return digests[0]


def audit_pair(wp: Path, shdlt: Path, profile: str,
               workload: str = "repeat") -> dict[str, Any]:
    wp_text, shdlt_text = disassembly(wp), disassembly(shdlt)
    if profile == "single":
        trap = audit_trap(wp_text, "dirtygen_perf_wp")
        dispatch = audit_dispatch(wp_text, "dirtygen_perf_wp_trap_dispatch")
        dispatch_block = symbol_block(
            wp_text, "dirtygen_perf_wp_trap_dispatch")
        workload_hash = paired_hash(wp, shdlt, "dirtygen_perf_guest_entry",
                                    "dirtygen_perf_trap_handler")
        timed_start = ("dirtygen_perf_unique_timed_start"
                       if workload == "unique"
                       else "dirtygen_perf_repeat_timed_start")
        timed = paired_hash(wp, shdlt, timed_start,
                            "dirtygen_perf_timed_end")
        fence_i = "NOT_APPLICABLE_NO_RUNTIME_GUEST_COPY"
    else:
        trap = audit_trap(wp_text, "dirtygen_perf_mc_wp")
        dispatch = audit_dispatch(wp_text,
                                  "dirtygen_perf_mc_wp_trap_dispatch")
        dispatch_block = symbol_block(
            wp_text, "dirtygen_perf_mc_wp_trap_dispatch")
        workload_hash = paired_hash(wp, shdlt,
                                    "dirtygen_perf_mc_guest_start",
                                    "dirtygen_perf_mc_guest_end")
        timed = paired_hash(wp, shdlt, "dirtygen_perf_mc_timed_start",
                            "dirtygen_perf_mc_timed_end")
        startup = symbol_block(wp_text, "_start")
        require_order(startup, ["dirtygen_perf_mc_boot", ".word\t0x0000100f"],
                      "MC boot/FENCE.I")
        fence_i = "PASS"
    trap_stack = audit_trap_stack(wp, wp_text, profile)
    guest_store = audit_guest_store_contract(
        wp, wp_text, profile, dispatch_block)
    if "amoor.d.aqrl" not in shdlt_text:
        # The shared binary contains the handler even though SHDLT does not use it.
        raise AuditError("SHDLT paired ELF lost shared WP handler")
    wp_rearm = audit_rearm(wp, profile)
    shdlt_rearm = audit_rearm(shdlt, profile)
    if wp_rearm["code_sha256"] != shdlt_rearm["code_sha256"]:
        raise AuditError("backend pair does not share identical rearm code")
    shdlt_epoch = audit_shdlt_epoch(shdlt, profile)
    return {"status": "PASS", "profile": profile,
            "workload": workload,
            "workload_sha256": workload_hash, "timed_window_sha256": timed,
            "trap": trap, "trap_stack": trap_stack,
            "dispatch": dispatch, "guest_store": guest_store,
            "rearm": wp_rearm,
            "shdlt_epoch": shdlt_epoch, "fence_i": fence_i}


def audit_matrix(root: Path, pairs: list[dict]) -> list[dict[str, Any]]:
    return [audit_pair(root / pair["wp"], root / pair["shdlt"],
                       pair["profile"], pair["workload"]) for pair in pairs]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        matrix = audit_matrix(args.root, files.read(args.inputs)["pairs"])
        result = {"schema": "shdlt-dirtygen-wp-static-audit-v1",
                  "status": "PASS", "matrix": matrix, "matrix_pairs": len(matrix)}
        payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(payload)
        else:
            sys.stdout.write(payload)
        return 0
    except (OSError, AuditError) as error:
        print(f"dirtygen WP static audit: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

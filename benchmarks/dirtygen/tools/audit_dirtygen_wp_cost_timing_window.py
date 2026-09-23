#!/usr/bin/env python3
"""Audit the real H1 UNIQUE WP/SHDLT workload timing window."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import analyze_dirtygen_wp_cost_attribution as phase_a
import audit_dirtygen_wp_epoch as wp_audit
import audit_dirtygen_wp_epoch_timing as timing_audit
import run_dirtygen_wp_epoch_gate as gate


SCHEMA = "shdlt-wp-cost-attribution-timing-window-audit-v1"
VALUES = (1, 8, 32, 128)
BACKENDS = ("wp-dirty", "shdlt")
CSR_WRITERS = {
    "csrw", "csrs", "csrc", "csrwi", "csrsi", "csrci",
    "csrrw", "csrrs", "csrrc", "csrrwi", "csrrsi", "csrrci",
}
FORBIDDEN_COUNTER_CSRS = {
    "mcountinhibit", "mcyclecfg", "minstretcfg", "mcyclecfgh",
    "minstretcfgh", "0x320", "0x321", "0x322", "0x721", "0x722",
}
COUNTER_READS = {"rdcycle", "rdinstret"}


class TimingWindowError(RuntimeError):
    pass


def _hash_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _hash(path: Path) -> str:
    if not path.is_file():
        raise TimingWindowError(f"input does not exist: {path}")
    return gate.sha256(path)


def _require_hash(path: Path, expected: str, context: str) -> str:
    actual = _hash(path)
    if actual != expected:
        raise TimingWindowError(f"{context} hash differs: {path}")
    return actual


def _load(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise TimingWindowError(f"cannot load {path}: {error}") from error
    if not isinstance(value, dict):
        raise TimingWindowError(f"{path} is not a JSON object")
    return value


def _command(*args: str, binary: bool = False) -> str | bytes:
    try:
        return subprocess.check_output(args, text=not binary)
    except (OSError, subprocess.CalledProcessError) as error:
        raise TimingWindowError(
            f"command failed: {' '.join(args)}: {error}") from error


def _git_blob(repo: Path, head: str, path: str) -> bytes:
    value = _command("git", "-C", str(repo), "show", f"{head}:{path}",
                     binary=True)
    assert isinstance(value, bytes)
    return value


def _address(value: int) -> str:
    return f"0x{value:016x}"


def _instructions(text: str) -> list[dict[str, Any]]:
    result = []
    for line in text.splitlines():
        match = wp_audit.INSTRUCTION_RE.match(line)
        if match:
            result.append({
                "address": int(match.group(1), 16),
                "mnemonic": match.group(2),
                "operands": match.group(3) or "",
                "line": line,
            })
    if not result:
        raise TimingWindowError("objdump contains no parseable instructions")
    return result


def _range(instructions: list[dict[str, Any]], start: int, end: int) \
        -> list[dict[str, Any]]:
    return [item for item in instructions if start <= item["address"] < end]


def _require_instruction(item: dict[str, Any] | None, mnemonic: str,
                         operands: str, context: str) -> None:
    if item is None or item["mnemonic"] != mnemonic or \
            operands not in item["operands"]:
        actual = None if item is None else (
            f"{item['mnemonic']} {item['operands']}")
        raise TimingWindowError(
            f"{context} differs: expected {mnemonic} {operands}, got {actual}")


def _unique(items: list[dict[str, Any]], predicate: Any,
            context: str) -> dict[str, Any]:
    selected = [item for item in items if predicate(item)]
    if len(selected) != 1:
        raise TimingWindowError(
            f"{context} expected one instruction, got {len(selected)}")
    return selected[0]


def audit_guest_window_text(text: str,
                            symbols: dict[str, int]) -> dict[str, Any]:
    required = (
        "dirtygen_perf_hs_start", "dirtygen_perf_guest_entry",
        "dirtygen_perf_unique_timed_start",
        "dirtygen_perf_guest_unique_store", "dirtygen_perf_guest_complete",
        "dirtygen_perf_timed_end", "dirtygen_perf_trap_handler",
    )
    missing = [name for name in required if name not in symbols]
    if missing:
        raise TimingWindowError(f"missing workload symbols: {missing}")
    insns = _instructions(text)
    by_address = {item["address"]: item for item in insns}
    start = symbols["dirtygen_perf_unique_timed_start"]
    store = symbols["dirtygen_perf_guest_unique_store"]
    complete = symbols["dirtygen_perf_guest_complete"]
    end = symbols["dirtygen_perf_timed_end"]
    trap_handler = symbols["dirtygen_perf_trap_handler"]
    if not (symbols["dirtygen_perf_guest_entry"] < start < store <
            complete < end < trap_handler):
        raise TimingWindowError("guest workload symbols are out of order")

    _require_instruction(by_address.get(start), "rdcycle", "s4",
                         "workload cycle start")
    _require_instruction(by_address.get(start + 4), "rdinstret", "s5",
                         "workload instret start")
    _require_instruction(by_address.get(store), "sd", "0(a0)",
                         "UNIQUE store")
    _require_instruction(by_address.get(end - 8), "rdcycle", "t3",
                         "workload cycle end")
    _require_instruction(by_address.get(end - 4), "rdinstret", "t4",
                         "workload instret end")
    _require_instruction(by_address.get(end - 12), "fence", "rw,rw",
                         "workload completion fence")
    _require_instruction(by_address.get(end), "sub", "a0,t3,s4",
                         "cycle delta")
    _require_instruction(by_address.get(end + 4), "sub", "a1,t4,s5",
                         "instret delta")

    post = _range(insns, end, trap_handler)
    ecall = _unique(post, lambda item: item["mnemonic"] == "ecall",
                    "terminal ECALL")
    if ecall["address"] <= end + 4:
        raise TimingWindowError("terminal ECALL lies inside timed interval")
    timed = _range(insns, start, end)
    if any(item["mnemonic"] == "ecall" for item in timed):
        raise TimingWindowError("timed interval contains terminal ECALL")

    entry = _range(insns, symbols["dirtygen_perf_hs_start"],
                   symbols["dirtygen_perf_guest_entry"])
    guest_sret = _unique(entry, lambda item: item["mnemonic"] == "sret",
                         "HS-to-VS entry")
    if not any(item["mnemonic"] == "csrs" and
               item["operands"].startswith("hstatus,") for item in entry):
        raise TimingWindowError("guest entry does not set HSTATUS.SPV")
    if guest_sret["address"] >= start:
        raise TimingWindowError("HS-to-VS entry lies inside workload window")
    return {
        "status": "PASS",
        "privilege_at_timestamps": "VS",
        "hart": 0,
        "guest_entry": _address(symbols["dirtygen_perf_guest_entry"]),
        "hs_to_vs_sret": _address(guest_sret["address"]),
        "timed_start_cycle": _address(start),
        "timed_start_instret": _address(start + 4),
        "unique_store": _address(store),
        "completion_fence": _address(end - 12),
        "timed_end_cycle": _address(end - 8),
        "timed_end_instret": _address(end - 4),
        "delta_calculation": _address(end),
        "terminal_ecall": _address(ecall["address"]),
        "terminal_ecall_inside_workload": False,
        "pre_guest_fixture_inside_workload": False,
    }


def _reachable(graph: dict[int, set[int]], start: int) -> set[int]:
    pending = [start]
    visited: set[int] = set()
    while pending:
        current = pending.pop()
        if current in visited:
            continue
        visited.add(current)
        pending.extend(graph.get(current, set()) - visited)
    return visited


def audit_hs_trap_control_flow(text: str,
                               symbols: dict[str, int]) -> dict[str, Any]:
    required = ("hs_trap", "dirtygen_perf_hs_start",
                "dirtygen_perf_wp_trap_entry")
    missing = [name for name in required if name not in symbols]
    if missing:
        raise TimingWindowError(f"missing HS trap symbols: {missing}")
    block_items = _range(_instructions(text), symbols["hs_trap"],
                         symbols["dirtygen_perf_hs_start"])
    block = "\n".join(item["line"] for item in block_items)
    graph, lines = wp_audit.instruction_graph(block)
    entry = symbols["hs_trap"]
    first = next(item for item in block_items if item["address"] == entry)
    if first["mnemonic"] not in wp_audit.UNCONDITIONAL_BRANCHES or \
            f"{symbols['dirtygen_perf_wp_trap_entry']:x}" not in \
            first["operands"]:
        raise TimingWindowError("hs_trap does not jump directly to WP entry")
    reachable = _reachable(graph, entry)
    reachable_reads = [address for address in reachable
                       if any(token in lines[address]
                              for token in COUNTER_READS)]
    if reachable_reads:
        raise TimingWindowError(
            f"counter read reachable from hs_trap: {reachable_reads}")
    all_reads = [item["address"] for item in block_items
                 if item["mnemonic"] in COUNTER_READS]
    dead = sorted(set(all_reads) - reachable)
    return {
        "status": "PASS", "entry": _address(entry),
        "direct_target": _address(symbols["dirtygen_perf_wp_trap_entry"]),
        "reachable_counter_reads": [],
        "unreachable_legacy_counter_reads": [_address(value)
                                               for value in dead],
    }


def audit_fault_instruction_order(dispatch_block: str,
                                  resume_block: str) -> dict[str, str]:
    try:
        wp_audit.require_no_sepc_write(
            dispatch_block + "\n" + resume_block, "fault success path")
    except wp_audit.AuditError as error:
        raise TimingWindowError(str(error)) from error
    dispatch_items = _instructions(dispatch_block)
    amo = _unique(dispatch_items,
                  lambda item: item["mnemonic"] == "amoor.d.aqrl",
                  "PTE AMO")
    hfence = _unique(dispatch_items,
                     lambda item: item["mnemonic"] == ".insn" and
                     "0x620" in item["operands"], "targeted HFENCE.GVMA")
    release = _unique(
        [item for item in dispatch_items if amo["address"] < item["address"] <
         hfence["address"]],
        lambda item: item["mnemonic"] == "fence" and
        item["operands"] == "rw,w", "fault release fence")
    acquire = _unique(
        [item for item in dispatch_items if item["address"] > hfence["address"]],
        lambda item: item["mnemonic"] == "fence" and
        item["operands"] == "r,rw", "fault acquire fence")
    resume_items = _instructions(resume_block)
    sret = _unique(resume_items,
                   lambda item: item["mnemonic"] == "sret", "fault SRET")
    return {
        "pte_amo": _address(amo["address"]),
        "release": _address(release["address"]),
        "targeted_hfence": _address(hfence["address"]),
        "acquire": _address(acquire["address"]),
        "sret": _address(sret["address"]),
    }


def audit_no_fault_counter_reads(blocks: dict[str, str]) -> dict[str, int]:
    audited = {}
    for name, block in blocks.items():
        items = _instructions(block)
        reads = [item for item in items if item["mnemonic"] in COUNTER_READS]
        if reads:
            raise TimingWindowError(f"fault path reads counters in {name}")
        audited[name] = len(items)
    return audited


def _elf_fault_blocks(elf: Path, text: str,
                      symbols: dict[str, int]) -> dict[str, Any]:
    try:
        trap = wp_audit.audit_trap(text, "dirtygen_perf_wp")
        dispatch = wp_audit.audit_dispatch(
            text, "dirtygen_perf_wp_trap_dispatch")
    except wp_audit.AuditError as error:
        raise TimingWindowError(str(error)) from error
    names = (
        "dirtygen_perf_wp_trap_entry", "dirtygen_perf_wp_trap_resume",
        "dirtygen_perf_wp_trap_dispatch", "dirtygen_wp_classify_pte",
        "dirtygen_wp_bitmap_record_atomic",
    )
    raw_blocks = {}
    for name in names:
        try:
            block = wp_audit.function_disassembly(elf, name)
        except wp_audit.AuditError as error:
            raise TimingWindowError(str(error)) from error
        raw_blocks[name] = block
    blocks = audit_no_fault_counter_reads(raw_blocks)
    ordered = audit_fault_instruction_order(
        wp_audit.function_disassembly(
            elf, "dirtygen_perf_wp_trap_dispatch"),
        wp_audit.function_disassembly(elf, "dirtygen_perf_wp_trap_resume"))
    return {
        "status": "PASS", "trap_frame": trap,
        "dispatcher": dispatch, "counter_reads": 0,
        "audited_blocks": blocks,
        **ordered,
        "sepc_modified": False,
        "software_handler_cycle_deduction": False,
    }


def audit_counter_configuration_text(text: str, symbols: dict[str, int],
                                     model_source: str,
                                     command: list[str]) -> dict[str, Any]:
    required = ("reset_vector", "park_hart")
    if any(name not in symbols for name in required):
        raise TimingWindowError("startup symbols are missing")
    startup = _range(_instructions(text), symbols["reset_vector"],
                     symbols["park_hart"])
    ordered = [(item["mnemonic"], item["operands"]) for item in startup]
    try:
        mhartid = next(index for index, item in enumerate(ordered)
                       if item == ("csrr", "t0,mhartid"))
        park = next(index for index, item in enumerate(ordered)
                    if index > mhartid and item[0] == "bnez" and
                    item[1].startswith("t0,"))
        load = next(index for index, item in enumerate(ordered)
                    if item == ("li", "t0,5"))
        machine = next(index for index, item in enumerate(ordered)
                       if index > load and item == ("csrs", "mcounteren,t0"))
        guest = next(index for index, item in enumerate(ordered)
                     if index > machine and item == ("csrs", "hcounteren,t0"))
    except StopIteration as error:
        raise TimingWindowError(
            "startup lacks ordered 0x5 mcounteren/hcounteren enable") from error
    if not mhartid < park < load < machine < guest:
        raise TimingWindowError("counter delegation sequence is reversed")

    forbidden = []
    for item in _instructions(text):
        if item["mnemonic"] not in CSR_WRITERS:
            continue
        operands = set(re.split(r"[,\s]+", item["operands"]))
        if operands & FORBIDDEN_COUNTER_CSRS:
            forbidden.append(_address(item["address"]))
    if forbidden:
        raise TimingWindowError(
            f"ELF writes counter inhibit/filter CSRs at {forbidden}")

    source_needles = (
        "csr.readWrite(RegInit(False), CSR.MCOUNTINHIBIT, counterId)",
        "val MINH    = RegInit(False)", "val SINH    = RegInit(False)",
        "val UINH    = RegInit(False)", "val VSINH   = RegInit(False)",
        "val VUINH   = RegInit(False)",
        "cycle.value := cycle.value + (!cycle.mcountinhibit).asUInt",
        "instret.value := instret.value +",
    )
    missing = [needle for needle in source_needles
               if needle not in model_source]
    if missing:
        raise TimingWindowError(
            f"counter model reset/counting evidence missing: {missing}")
    isa = None
    if "--with-isa" in command:
        index = command.index("--with-isa")
        if index + 1 < len(command):
            isa = command[index + 1]
    if isa is None or "zicntr" not in isa.split(","):
        raise TimingWindowError("tested command does not enable zicntr")
    if "--cpu-count" not in command or \
            command[command.index("--cpu-count") + 1] != "1":
        raise TimingWindowError("tested command is not H1")
    smcntrpmf = "smcntrpmf" in isa.split(",")
    return {
        "status": "PASS", "hart_count": 1,
        "nonzero_harts_parked": True, "enable_value": "0x5",
        "enabled_bits": ["CY", "IR"],
        "mcounteren_write": _address(startup[machine]["address"]),
        "hcounteren_write": _address(startup[guest]["address"]),
        "forbidden_counter_csr_writes": [],
        "mcountinhibit_reset": 0,
        "privilege_filter_reset": {
            "MINH": 0, "SINH": 0, "UINH": 0, "VSINH": 0, "VUINH": 0,
        },
        "tested_isa": isa,
        "smcntrpmf_advertised": smcntrpmf,
        "smcntrpmf_effect": ("filters reset clear" if smcntrpmf else
                              "not enabled; internal inhibit inputs remain clear"),
        "workload_cycle_scope": "VS_GUEST_PLUS_REACHABLE_HS_FAULT_PATH",
        "workload_instret_scope": "RETIRED_VS_AND_HS_INSTRUCTIONS",
    }


def _source_reference(blob: bytes, path: str,
                      checks: dict[int, str]) -> dict[str, Any]:
    lines = blob.decode().splitlines()
    evidence = []
    for line_number, expected in checks.items():
        if line_number > len(lines) or expected not in lines[line_number - 1]:
            raise TimingWindowError(
                f"tested source reference differs: {path}:{line_number}")
        evidence.append({"line": line_number, "text": lines[line_number - 1]})
    return {"path": path, "sha256": _hash_bytes(blob), "lines": evidence}


def source_evidence(repo: Path, workspace: Path, nax_head: str,
                    vexii_head: str, manifest: dict[str, Any]) \
        -> tuple[dict[str, Any], str]:
    nax_checks = {
        "benchmarks/dirtygen/src/startup.S": {
            30: "benchmark is single-hart", 31: "csrr t0, mhartid",
            32: "bnez t0, park_hart",
            87: "Permit VS cycle/instret", 88: "li t0, 0x5",
            89: "csrs mcounteren", 90: "csrs hcounteren",
            116: "dirtygen_perf_wp_trap_stack_top", 140: "wp_trap_entry",
        },
        "benchmarks/dirtygen/src/dirtygen_perf.inc.S": {
            100: "RVTEST_SRET_VS", 104: "dirtygen_perf_guest_entry",
            118: "csrr s4, cycle",
            119: "csrr s5, instret", 126: "sd t2, 0(a0)",
            153: "fence rw, rw", 154: "csrr t3, cycle",
            155: "csrr t4, instret", 160: "sub a0, t3, s4",
            161: "sub a1, t4, s5", 167: "ecall",
            225: "csrrw sp, sscratch, sp", 265: "wp_trap_dispatch",
            304: "sret",
        },
        "benchmarks/dirtygen/src/dirtygen_perf_epoch.c": {
            43: "read_cycle_ordered", 46: "fence rw,i",
            47: "csrr %0, cycle", 48: "fence i,rw",
            314: "t_quiesce = read_cycle_ordered",
            569: "dirtygen_perf_wp_trap_dispatch",
            625: "__atomic_fetch_or", 641: "targeted_hfence",
        },
        "benchmarks/dirtygen/src/dirtygen_wp_timing.c": {
            43: "DIRTYGEN_WP_TIMING_SINGLE",
            49: "quiesce_cycles", 78: "epoch_cycles",
        },
        "benchmarks/dirtygen/include/runtime.h": {
            89: "RVTEST_SRET_VS", 92: "HSTATUS_SPV", 95: "sret",
        },
    }
    recorded = {item["path"]: item["sha256"] for item in
                manifest["provenance"]["source"]["files"]}
    result: dict[str, Any] = {"naxsoftware_tested_head": nax_head,
                              "vexiiriscv_tested_head": vexii_head,
                              "files": []}
    for path, checks in nax_checks.items():
        blob = _git_blob(repo, nax_head, path)
        item = _source_reference(blob, path, checks)
        if recorded.get(path) != item["sha256"]:
            raise TimingWindowError(
                f"tested source blob differs from campaign fingerprint: {path}")
        current = repo / path
        if not current.is_file() or current.read_bytes() != blob:
            raise TimingWindowError(
                f"current timing source differs from tested blob: {path}")
        item["campaign_source_sha256"] = recorded[path]
        item["current_matches_tested_blob"] = True
        result["files"].append(item)

    model_path = "src/main/scala/vexiiriscv/misc/PerformanceCounterPlugin.scala"
    model_blob = _git_blob(workspace, vexii_head, model_path)
    model = _source_reference(model_blob, model_path, {
        64: "MCOUNTEREN", 66: "HCOUNTEREN", 67: "MCOUNTINHIBIT",
        69: "MINH", 72: "VSINH", 75: "CombInit(mcountinhibit)",
        83: "MINH", 94: "VSINH", 112: "cycle.value",
        113: "instret.value",
    })
    if (workspace / model_path).read_bytes() != model_blob:
        raise TimingWindowError("current counter model differs from tested blob")
    model["current_matches_tested_blob"] = True
    result["files"].append(model)
    return result, model_blob.decode()


def _artifact_records(pairs: list[dict[str, Any]]) \
        -> list[dict[str, Any]]:
    grouped: dict[tuple[int, str], list[dict[str, Any]]] = {}
    for pair in pairs:
        for source in pair["sources"]:
            grouped.setdefault((int(pair["value"]), source["backend"]), []) \
                .append(source)
    expected = {(value, backend) for value in VALUES for backend in BACKENDS}
    if set(grouped) != expected:
        raise TimingWindowError("allowlist does not resolve to eight artifacts")
    artifacts = []
    for key in sorted(grouped, key=lambda item: (item[0], BACKENDS.index(item[1]))):
        records = grouped[key]
        if len(records) != 2:
            raise TimingWindowError(f"E0/E1 artifact multiplicity differs: {key}")
        stable = ("elf", "elf_sha256", "workload_sha256",
                  "timed_window_sha256", "configuration_fingerprint")
        for field in stable:
            if len({item[field] for item in records}) != 1:
                raise TimingWindowError(f"E0/E1 {field} differs: {key}")
        artifacts.append({"value": key[0], "backend": key[1], **{
            field: records[0][field] for field in stable},
            "source": records[0], "blocks": ["E0", "E1"]})
    return artifacts


def audit_artifact(record: dict[str, Any], model_source: str) \
        -> dict[str, Any]:
    elf = Path(record["elf"])
    _require_hash(elf, record["elf_sha256"], "ELF")
    try:
        text = wp_audit.disassembly(elf)
        symbols = wp_audit.symbols(elf)
    except wp_audit.AuditError as error:
        raise TimingWindowError(str(error)) from error
    guest = audit_guest_window_text(text, symbols)
    hs_trap = audit_hs_trap_control_flow(text, symbols)
    fault = _elf_fault_blocks(elf, text, symbols)
    counter = audit_counter_configuration_text(
        text, symbols, model_source, record["source"]["command"])
    try:
        reader = timing_audit.audit_ordered_cycle_reader(
            wp_audit.symbol_block(text, "read_cycle_ordered"))
        phase = timing_audit.audit_phase_block(
            wp_audit.function_disassembly(elf, "dirtygen_perf_collect"),
            "single")
    except (wp_audit.AuditError, timing_audit.AuditError) as error:
        raise TimingWindowError(str(error)) from error

    workload = _hash_bytes(wp_audit.byte_range(
        elf, symbols["dirtygen_perf_guest_entry"],
        symbols["dirtygen_perf_trap_handler"]))
    timed = _hash_bytes(wp_audit.byte_range(
        elf, symbols["dirtygen_perf_unique_timed_start"],
        symbols["dirtygen_perf_timed_end"]))
    if workload != record["workload_sha256"]:
        raise TimingWindowError(f"workload hash differs: {elf}")
    if timed != record["timed_window_sha256"]:
        raise TimingWindowError(f"timed-window hash differs: {elf}")
    return {
        "status": "PASS", "value": record["value"],
        "backend": record["backend"], "elf": str(elf),
        "elf_sha256": record["elf_sha256"],
        "workload_sha256": workload, "timed_window_sha256": timed,
        "blocks": record["blocks"], "guest_window": guest,
        "hs_trap_control_flow": hs_trap, "fault_path": fault,
        "counter_configuration": counter,
        "ordered_phase_reader": reader, "epoch_phase_boundaries": phase,
    }


def _line_ref(sources: dict[str, Any], suffix: str, line: int) -> str:
    item = next(value for value in sources["files"]
                if value["path"].endswith(suffix))
    if not any(value["line"] == line for value in item["lines"]):
        raise TimingWindowError(f"missing source line reference {suffix}:{line}")
    return f"{item['path']}:{line}"


def make_markdown(result: dict[str, Any]) -> str:
    sources = result["source_evidence"]
    exemplar = next(item for item in result["artifacts"]
                    if item["value"] == 1 and item["backend"] == "wp-dirty")
    window, fault = exemplar["guest_window"], exemplar["fault_path"]
    lines = [
        "# Phase B: H1 UNIQUE real timing-window audit", "",
        f"Status: **{result['status']}**", "",
        "This is a static audit of the eight frozen Stage 11 ELF artifacts. "
        "No console was replayed, no ELF was rebuilt, and no simulation was "
        "started.", "", "## Executed workload timeline", "",
        "| Event | Privilege | In `workload_cycles` | UNIQUE/1 WP address | Evidence |",
        "|---|---|---:|---:|---|",
        f"| Fixture/PTE/backend setup and guest entry | HS | No | "
        f"{window['hs_to_vs_sret']} | "
        f"`{_line_ref(sources, 'dirtygen_perf.inc.S', 100)}` |",
        f"| Start `cycle` / `instret` reads | VS | Boundary | "
        f"{window['timed_start_cycle']} / {window['timed_start_instret']} | "
        f"`{_line_ref(sources, 'dirtygen_perf.inc.S', 118)}` |",
        f"| UNIQUE store loop | VS | Yes | {window['unique_store']} | "
        f"`{_line_ref(sources, 'dirtygen_perf.inc.S', 126)}` |",
        f"| WP trap frame and dispatcher | HS | Yes | "
        f"{exemplar['hs_trap_control_flow']['entry']} -> "
        f"{fault['pte_amo']} | "
        f"`{_line_ref(sources, 'dirtygen_perf.inc.S', 225)}` |",
        f"| PTE AMO, release, targeted HFENCE, acquire | HS | Yes | "
        f"{fault['pte_amo']} / {fault['release']} / "
        f"{fault['targeted_hfence']} / {fault['acquire']} | "
        f"`{_line_ref(sources, 'dirtygen_perf_epoch.c', 625)}` |",
        f"| `sret` and retry of original store | HS -> VS | Yes | "
        f"{fault['sret']} | "
        f"`{_line_ref(sources, 'dirtygen_perf.inc.S', 304)}` |",
        f"| Completion fence and end counter reads | VS | Boundary | "
        f"{window['completion_fence']} / {window['timed_end_cycle']} / "
        f"{window['timed_end_instret']} | "
        f"`{_line_ref(sources, 'dirtygen_perf.inc.S', 153)}` |",
        f"| Terminal ECALL and transfer to collect | VS -> HS | No; quiesce | "
        f"{window['terminal_ecall']} | "
        f"`{_line_ref(sources, 'dirtygen_perf.inc.S', 167)}` |",
        "| Discover, normalize, rearm, epoch HFENCE, reset, resume | HS | "
        "No; pause phases | see phase boundaries in JSON | "
        f"`{_line_ref(sources, 'dirtygen_perf_epoch.c', 314)}` |",
        "", "## Counter semantics", "",
        "- Hart 0 reads both workload timestamps in VS mode. The tested "
        "startup writes `0x5` to `mcounteren` and `hcounteren`, enabling "
        "CY and IR access "
        f"(`{_line_ref(sources, 'startup.S', 31)}`, "
        f"`{_line_ref(sources, 'startup.S', 88)}`).",
        "- The ELF does not write `mcountinhibit`, `mcyclecfg`, or "
        "`minstretcfg`. The tested VexiiRiscv counter implementation resets "
        "the global and per-privilege inhibit inputs clear "
        f"(`{_line_ref(sources, 'PerformanceCounterPlugin.scala', 67)}`, "
        f"`{_line_ref(sources, 'PerformanceCounterPlugin.scala', 69)}`).",
        "- The tested ISA string contains `zicntr` but not `smcntrpmf`; no "
        "privilege-mode filter excludes HS execution. Consequently the same "
        "hart's WP handler cycles and retired HS instructions remain inside "
        "the guest-opened interval.",
        "- `workload_instret` is therefore not a guest-payload-only count. "
        "WP and SHDLT instruction counts are not required to match "
        f"(`{_line_ref(sources, 'PerformanceCounterPlugin.scala', 113)}`).",
        "", "## Control-flow findings", "",
        "- The start timestamp follows all fixture, PTE preparation, backend "
        "activation, and HS-to-VS entry work.",
        "- WP fault entry, full register save/restore, PTE validation/AMO, "
        "bitmap update, targeted local HFENCE, `sret`, and successful store "
        "retry execute before the end timestamp.",
        "- The terminal ECALL is after both end-counter reads. Its dispatch, "
        "logger freeze, result publication, and transition to the first "
        "ordered phase boundary form the single-hart quiesce interval.",
        "- H1 has no multi-hart workload join. `epoch = workload + pause` "
        "continues to use Timing Contract v2 unchanged.",
        "- `hs_trap` contains a legacy `rdcycle` after the unconditional WP "
        "entry jump, but the control-flow audit proves it is unreachable: "
        f"{', '.join(exemplar['hs_trap_control_flow']['unreachable_legacy_counter_reads'])}.",
        "", "## Frozen artifacts", "",
        "| Pages | Backend | ELF SHA-256 | Workload SHA-256 | Timed-window SHA-256 |",
        "|---:|---|---|---|---|",
    ]
    for item in result["artifacts"]:
        lines.append(
            f"| {item['value']} | {item['backend']} | "
            f"`{item['elf_sha256']}` | `{item['workload_sha256']}` | "
            f"`{item['timed_window_sha256']}` |")
    lines.extend([
        "", "## Boundary", "",
        "This phase establishes what the existing counters include. It does "
        "not classify mechanism/interface/test costs, subtract estimated "
        "overheads, or draw Phase C performance conclusions.", "",
    ])
    return "\n".join(lines)


def analyze(repo: Path, workspace: Path, freeze: Path, phase_a_dir: Path,
            campaign_path: Path) -> tuple[dict[str, Any], str]:
    inputs, subset = phase_a.load_freeze(freeze)
    phase_a_results_path = phase_a_dir / "phase-a-results.json"
    phase_a_results = _load(phase_a_results_path)
    if phase_a_results.get("schema") != phase_a.RESULT_SCHEMA or \
            phase_a_results.get("status") != "PASS" or \
            phase_a_results.get("next_phase") != "PHASE_B_READY":
        raise TimingWindowError("Phase A is not ready for Phase B")
    for name, digest in phase_a_results.get("artifacts", {}).items():
        if _hash(phase_a_dir / name) != digest:
            raise TimingWindowError(f"Phase A artifact hash differs: {name}")

    recorded = inputs["inputs"]["formal_campaign_manifest"]
    if _hash(campaign_path) != recorded["sha256"] or \
            _hash(campaign_path) != subset["campaign_manifest_sha256"]:
        raise TimingWindowError("formal campaign manifest hash differs")
    manifest = _load(campaign_path)
    selected = phase_a._allowlisted_pairs(manifest, subset, repo)
    heads = manifest["provenance"]["heads"]
    source, model_source = source_evidence(
        repo, workspace, heads["naxsoftware"], heads["vexiiriscv"], manifest)
    records = _artifact_records(selected)
    artifacts = [audit_artifact(record, model_source) for record in records]

    workload_hashes = {item["workload_sha256"] for item in artifacts}
    timed_hashes = {item["timed_window_sha256"] for item in artifacts}
    if len(workload_hashes) != 1 or len(timed_hashes) != 1:
        raise TimingWindowError("backend/value code windows are not identical")
    result = {
        "schema": SCHEMA, "status": "PASS",
        "scope": "H1 UNIQUE/1,8,32,128; WP_DIRTY and SHDLT",
        "counts": {"pair_groups": 8, "campaign_sources": 16,
                   "unique_elf_artifacts": len(artifacts),
                   "audited_wp_elfs": 4, "audited_shdlt_elfs": 4},
        "inputs": {
            "phase0_freeze": str(freeze),
            "phase0_source_subset_sha256": _hash(freeze / "source-subset.json"),
            "phase_a_results": str(phase_a_results_path),
            "phase_a_results_sha256": _hash(phase_a_results_path),
            "campaign_manifest": str(campaign_path),
            "campaign_manifest_sha256": _hash(campaign_path),
            "heads": heads,
        },
        "source_evidence": source,
        "shared_code": {
            "workload_sha256": next(iter(workload_hashes)),
            "timed_window_sha256": next(iter(timed_hashes)),
            "backend_and_value_windows_identical": True,
        },
        "artifacts": artifacts,
        "conclusions": {
            "workload_timestamp_hart": 0,
            "workload_timestamp_privilege": "VS",
            "wp_fault_handler_inside_workload_cycles": True,
            "wp_fault_handler_inside_workload_instret": True,
            "terminal_ecall_inside_workload": False,
            "terminal_path_accounted_as": "quiesce",
            "h1_multi_hart_join": "NOT_APPLICABLE",
            "phase_c_cost_classification_performed": False,
        },
        "mutations": {
            "console_replayed": False, "elf_rebuilt": False,
            "testbench_started": False, "parser_modified": False,
            "comparison_modified": False, "original_results_modified": False,
        },
    }
    return result, make_markdown(result)


def write_outputs(output: Path, result: dict[str, Any], markdown: str) -> None:
    if output.exists():
        raise TimingWindowError(f"refusing to overwrite output {output}")
    output.mkdir(parents=True)
    gate.atomic_json(output / "timing-window-audit.json", result)
    target = output / "phase-b-timing-window.md"
    temporary = target.with_name(target.name + ".tmp")
    temporary.write_text(markdown)
    temporary.replace(target)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path,
                        default=Path(__file__).resolve().parents[3])
    parser.add_argument("--workspace", type=Path)
    parser.add_argument("--freeze", type=Path, required=True)
    parser.add_argument("--phase-a", type=Path, required=True)
    parser.add_argument("--campaign-manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        repo = args.repo.resolve()
        workspace = (args.workspace.resolve() if args.workspace else
                     repo.parent.parent.resolve())
        result, markdown = analyze(
            repo, workspace, args.freeze.resolve(), args.phase_a.resolve(),
            args.campaign_manifest.resolve())
        write_outputs(args.output.resolve(), result, markdown)
        return 0
    except (TimingWindowError, OSError, phase_a.AttributionError) as error:
        print(f"WP/SHDLT timing-window audit: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

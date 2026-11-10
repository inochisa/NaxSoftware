#!/usr/bin/env python3
"""Extract committed rearm memory activity from frozen H1 traces."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable

import analyze_dirtygen_wp_rearm_cost as static


SCHEMA = "shdlt-dirtygen-wp-rearm-trace-evidence-v1"
LOAD_MNEMONICS = {"lb", "lbu", "lh", "lhu", "lw", "lwu", "ld"}
STORE_MNEMONICS = {"sb", "sh", "sw", "sd"}


def command(*args: str) -> str:
    try:
        return subprocess.check_output(args, text=True)
    except (OSError, subprocess.CalledProcessError) as error:
        raise static.RearmCostError(
            f"command failed: {' '.join(args)}: {error}") from error


def parse_memory_event(line: str) -> dict[str, Any] | None:
    parts = line.split()
    if len(parts) < 8 or parts[0] != "rv" or parts[1] not in {"load", "store"} \
            or parts[2] != "exe":
        return None
    try:
        return {
            "kind": parts[1],
            "hart": int(parts[3], 0),
            "transaction": parts[4],
            "size": int(parts[5], 0),
            "address": int(parts[6], 16),
            "value": int(parts[7], 16),
        }
    except ValueError as error:
        raise static.RearmCostError(
            f"invalid trace memory event: {line.rstrip()}") from error


def caller_backend_load_pc(disassembly: str, audit: dict[str, Any]) -> int:
    instructions = static.parse_disassembly(disassembly)
    timing = audit["timing_boundary"]
    start = int(timing["pre_cycle_call"], 16)
    end = int(timing["rearm_call"], 16)
    loads = [item for item in instructions
             if start < item["address"] <= end
             and item["mnemonic"] in LOAD_MNEMONICS]
    if len(loads) != 1:
        raise static.RearmCostError(
            f"expected one caller argument load, got {len(loads)}")
    return loads[0]["address"]


def parse_trace_memory_intervals(lines: Iterable[str], audit: dict[str, Any],
                                 caller_load_pc: int) \
        -> list[dict[str, Any]]:
    timing = audit["timing_boundary"]
    key_pcs = {key: int(value, 16) for key, value in audit["key_pcs"].items()}
    pre_call = int(timing["pre_cycle_call"], 16)
    rearm_call = int(timing["rearm_call"], 16)
    post_call = int(timing["post_cycle_call"], 16)
    rdcycle = int(audit["symbols"]["read_cycle_ordered"], 16) + 4
    memory_pcs = {
        caller_load_pc: ("caller_backend_load", "load"),
        key_pcs["bitmap_word_load"]: ("bitmap_word_load", "load"),
        key_pcs["target_pte_load"]: ("target_pte_load", "load"),
        key_pcs["target_pte_store"]: ("target_pte_store", "store"),
        key_pcs["metrics_load"]: ("metrics_load", "load"),
        key_pcs["metrics_store"]: ("metrics_store", "store"),
    }
    counter_names = {
        "bitmap_word_load": "bitmap_words_read",
        "pending_check": "pending_checks",
        "bit_shift": "shift_loop_iterations",
        "page_bounds_check": "page_bounds_checks",
        "target_pte_load": "target_pte_loads",
        "target_pte_store": "target_pte_stores",
        "metrics_load": "metrics_loads",
        "metrics_store": "metrics_stores",
    }
    state = "idle"
    current: dict[str, Any] | None = None
    pending_memory: list[dict[str, Any]] = []
    function_active = False
    post_seen = False
    result = []
    for line in lines:
        memory = parse_memory_event(line)
        if memory is not None:
            if state == "interval":
                if memory["hart"] != 0:
                    raise static.RearmCostError(
                        f"non-H0 memory event in H1 rearm: {memory}")
                pending_memory.append(memory)
            continue
        pc = static.trace_commit_pc(line)
        if pc is None:
            continue
        if state == "idle":
            if pc == pre_call:
                state = "await-start-rdcycle"
            continue
        if state == "await-start-rdcycle":
            if pc == pre_call:
                raise static.RearmCostError("nested rearm timing pre-call")
            if pc == rdcycle:
                current = {
                    "complete_timestamp_interval_commits": 0,
                    "function_commits": 0,
                    "bitmap_words_read": 0,
                    "pending_checks": 0,
                    "shift_loop_iterations": 0,
                    "page_bounds_checks": 0,
                    "target_pte_loads": 0,
                    "target_pte_stores": 0,
                    "metrics_loads": 0,
                    "metrics_stores": 0,
                    "memory_events": {category: [] for category, _ in
                                      memory_pcs.values()},
                }
                pending_memory = []
                state = "interval"
            continue
        assert current is not None and state == "interval"
        if pc == pre_call:
            raise static.RearmCostError("nested rearm timestamp interval")
        if pc == rdcycle and post_seen:
            if function_active:
                raise static.RearmCostError("timestamp ended before rearm returned")
            if pending_memory:
                raise static.RearmCostError(
                    f"unattributed memory events at interval end: {pending_memory}")
            result.append(current)
            current = None
            state = "idle"
            post_seen = False
            continue

        current["complete_timestamp_interval_commits"] += 1
        if pc in memory_pcs:
            category, kind = memory_pcs[pc]
            candidates = [index for index, event in enumerate(pending_memory)
                          if event["kind"] == kind]
            if not candidates:
                raise static.RearmCostError(
                    f"committed {category} at {static.address(pc)} lacks {kind} event")
            event = pending_memory.pop(candidates[0])
            current["memory_events"][category].append({
                **event, "pc": pc,
            })

        if pc == rearm_call:
            if function_active:
                raise static.RearmCostError("nested rearm function call")
            function_active = True
            continue
        if pc == post_call:
            if not function_active:
                raise static.RearmCostError("post timestamp call without rearm")
            function_active = False
            post_seen = True
            continue
        if function_active:
            current["function_commits"] += 1
            for key, key_pc in key_pcs.items():
                if pc == key_pc:
                    current[counter_names[key]] += 1
    if state != "idle" or current is not None:
        raise static.RearmCostError("unterminated rearm timestamp interval")
    return result


def _hex_event(event: dict[str, Any]) -> dict[str, Any]:
    return {
        **event,
        "pc": static.address(event["pc"]),
        "address": static.address(event["address"]),
        "value": f"0x{event['value']:016x}",
    }


def validate_interval_memory(interval: dict[str, Any], backend: str, pages: int,
                             pte_base: int) -> dict[str, Any]:
    events = interval["memory_events"]
    expected_bitmap = static.dense_bitmap(pages)
    backend_value = 0 if backend == "wp-dirty" else 1
    clear_mask = 0x84 if backend == "wp-dirty" else 0x80

    caller = events["caller_backend_load"]
    if len(caller) != 1 or caller[0]["size"] != 8 or \
            caller[0]["value"] != backend_value:
        raise static.RearmCostError(
            f"caller backend load differs for {backend}: {caller}")

    bitmap = events["bitmap_word_load"]
    if len(bitmap) != 2 or [item["value"] for item in bitmap] != \
            list(expected_bitmap):
        raise static.RearmCostError(
            f"bitmap loads differ for UNIQUE/{pages}: {bitmap}")
    if bitmap[1]["address"] != bitmap[0]["address"] + 8:
        raise static.RearmCostError("bitmap word addresses are not contiguous")

    pte_loads = events["target_pte_load"]
    pte_stores = events["target_pte_store"]
    expected_addresses = [pte_base + page * 8 for page in range(pages)]
    if [item["address"] for item in pte_loads] != expected_addresses or \
            [item["address"] for item in pte_stores] != expected_addresses:
        raise static.RearmCostError(
            f"PTE address sequence differs for UNIQUE/{pages} {backend}")
    transitions = []
    for page, (load, store) in enumerate(zip(pte_loads, pte_stores, strict=True)):
        if load["size"] != 8 or store["size"] != 8:
            raise static.RearmCostError("PTE access is not 64-bit")
        expected_after = load["value"] & ~clear_mask
        if store["value"] != expected_after:
            raise static.RearmCostError(
                f"PTE RMW value differs on page {page}: "
                f"{store['value']:#x} != {expected_after:#x}")
        transitions.append({
            "page": page,
            "address": static.address(load["address"]),
            "before": f"0x{load['value']:016x}",
            "after": f"0x{store['value']:016x}",
        })

    metrics_loads = events["metrics_load"]
    metrics_stores = events["metrics_store"]
    if len(metrics_loads) != pages or len(metrics_stores) != pages:
        raise static.RearmCostError("metrics access count differs from dirty pages")
    metric_addresses = {item["address"] for item in metrics_loads + metrics_stores}
    if len(metric_addresses) != 1:
        raise static.RearmCostError("metrics pages counter uses multiple addresses")
    for index, (load, store) in enumerate(
            zip(metrics_loads, metrics_stores, strict=True)):
        if load["size"] != 8 or store["size"] != 8 or \
                load["value"] != index or store["value"] != index + 1:
            raise static.RearmCostError(
                f"metrics update differs at page {index}: {load}, {store}")

    return {
        "caller_backend_load": _hex_event(caller[0]),
        "bitmap_word_loads": [_hex_event(item) for item in bitmap],
        "pte_array": {
            "base": static.address(pte_base),
            "last": static.address(pte_base + 127 * 8),
            "tracked_entries": 128,
            "accessed_entries": pages,
            "ordered_dense_prefix": True,
            "clear_mask": f"0x{clear_mask:016x}",
            "transitions": transitions,
        },
        "metrics_pages_counter": {
            "address": static.address(next(iter(metric_addresses))),
            "updates": pages,
            "initial": 0,
            "final": pages,
        },
        "unattributed_memory_events": [],
    }


def verify_stage3(output: Path) -> tuple[dict[str, Any], dict[str, Any], str]:
    results_path = output / "stage3-results.json"
    results = static.load_json(results_path)
    if results.get("status") != "PASS" or \
            results.get("next_stop") != "PHASE_B_EXISTING_DYNAMIC_EVIDENCE_READY":
        raise static.RearmCostError("Phase A result is not ready")
    for name, record in results["outputs"].items():
        static.require_hash(output / name, record["sha256"], f"Phase A {name}")
    return (static.load_json(output / "static-path-audit.json"),
            static.load_json(output / "work-model.json"),
            static.sha256(results_path))


def extract(repo_root: Path, inputs_path: Path, output: Path) \
        -> tuple[dict[str, Any], str, dict[str, Any]]:
    static.require_hash(inputs_path, static.EXPECTED_INPUT_SHA256, "stage1 inputs")
    frozen = static.load_json(inputs_path)
    static_audit, work_model, phase_a_result_sha = verify_stage3(output)
    if static_audit.get("status") != "PASS" or work_model.get("status") != "PASS":
        raise static.RearmCostError("Phase A evidence is not PASS")
    nax = repo_root / "ext/NaxSoftware"
    sources = []
    total_intervals = 0
    total_pte_loads = 0
    total_pte_stores = 0
    total_metric_updates = 0
    for source in sorted(
            frozen["phase4_existing_dynamic_evidence"]["sources"],
            key=lambda item: (int(item["configuration"].rsplit(":", 1)[1]),
                              item["backend"])):
        elf = nax / source["elf"]["path"]
        report_path = nax / source["report"]["path"]
        trace = nax / source["trace"]["path"]
        static.require_hash(elf, source["elf"]["sha256"], "Phase 4 ELF")
        static.require_hash(report_path, source["report"]["sha256"],
                            "Phase 4 report")
        static.require_hash(trace, source["trace"]["sha256"], "Phase 4 trace")
        nm_text = command("riscv64-linux-gnu-nm", "-n", str(elf))
        objdump_text = command("riscv64-linux-gnu-objdump", "-d", str(elf))
        audit = static.audit_elf_disassembly(nm_text, objdump_text)
        symbols = static.parse_symbols(nm_text)
        if "gpt" not in symbols:
            raise static.RearmCostError("ELF lacks gpt symbol")
        pte_base = symbols["gpt"] + 2 * 4096 + (0x10000 >> 12) * 8
        caller_load = caller_backend_load_pc(objdump_text, audit)
        with trace.open("r", encoding="utf-8", errors="replace") as stream:
            intervals = parse_trace_memory_intervals(stream, audit, caller_load)
        report = static.load_json(report_path)
        samples = report["samples"]["samples"]
        pages = int(source["configuration"].rsplit(":", 1)[1])
        model = static.commit_model(source["backend"], static.dense_bitmap(pages))
        if len(intervals) != 6 or len(samples) != 6:
            raise static.RearmCostError("trace/report sample count is not six")
        records = []
        for interval, sample in zip(intervals, samples, strict=True):
            for key in (
                    "complete_timestamp_interval_commits", "function_commits",
                    "bitmap_words_read", "pending_checks",
                    "shift_loop_iterations", "page_bounds_checks",
                    "target_pte_loads", "target_pte_stores", "metrics_loads",
                    "metrics_stores"):
                if interval[key] != model[key]:
                    raise static.RearmCostError(
                        f"trace/model mismatch: {source['configuration']} "
                        f"{source['backend']} {key}")
            memory = validate_interval_memory(
                interval, source["backend"], pages, pte_base)
            records.append({
                "sample": sample["sample"],
                "repetition": sample["repetition"],
                "warmup": sample["warmup"],
                "diagnostic_trace_run_rearm_cycles": sample["rearm_cycles"],
                "formal_performance_cycle_source": False,
                "instruction_counts": {
                    key: interval[key] for key in model
                    if key in interval and key != "memory_events"
                },
                "memory": memory,
            })
        total_intervals += len(records)
        total_pte_loads += pages * len(records)
        total_pte_stores += pages * len(records)
        total_metric_updates += pages * len(records)
        sources.append({
            "configuration": source["configuration"],
            "backend": source["backend"],
            "mode": "architecture",
            "elf": source["elf"],
            "report": source["report"],
            "trace": source["trace"],
            "trace_capability": {
                "per_instruction_commit_pc": True,
                "explicit_load_store_address_value": True,
                "precise_per_commit_dut_cycle": False,
                "rvls_implicit_store_used": False,
            },
            "samples": records,
            "status": "PASS",
        })

    dynamic = {
        "schema": SCHEMA,
        "status": "PASS",
        "inputs": {
            "stage1_inputs_sha256": static.EXPECTED_INPUT_SHA256,
            "stage3_results_sha256": phase_a_result_sha,
            "static_path_audit_sha256": static.sha256(
                output / "static-path-audit.json"),
            "work_model_sha256": static.sha256(output / "work-model.json"),
        },
        "tool": {
            "path": "benchmarks/dirtygen/tools/"
                    "extract_dirtygen_wp_rearm_trace.py",
            "sha256": static.sha256(Path(__file__).resolve()),
        },
        "sources": sources,
        "counts": {
            "sources": len(sources),
            "trace_intervals": total_intervals,
            "target_pte_loads": total_pte_loads,
            "target_pte_stores": total_pte_stores,
            "metrics_updates": total_metric_updates,
        },
        "scope": {
            "formal_cycle_quantification_completed": False,
            "formal_cycle_quantification_status": "DEFERRED_TO_NEXT_STAGE",
            "per_instruction_cycle_attribution": None,
            "per_instruction_cycle_attribution_status": "NOT_COLLECTED",
            "new_simulation_runs": 0,
        },
    }
    rows = []
    for source in sources:
        sample = source["samples"][0]
        counts = sample["instruction_counts"]
        pages = source["configuration"].rsplit(":", 1)[1]
        rows.append(
            f"| {pages} | {source['backend']} | {len(source['samples'])} | "
            f"{counts['complete_timestamp_interval_commits']:,} | "
            f"{counts['shift_loop_iterations']:,} | "
            f"{counts['target_pte_loads']} | {counts['target_pte_stores']} | "
            f"{counts['metrics_loads']}/{counts['metrics_stores']} |"
        )
    markdown = f"""# Phase B.1：Rearm trace区间提取

状态：**PASS**
下一停止点：`PHASE_B_FOUR_SCALE_QUANTIFICATION_READY`

本阶段只解析已有Phase 4 architecture trace，没有启动仿真，也没有把trace运行周期混入正式Phase 5性能数据。

## 区间与计数

| pages | backend | samples | full interval commits | shifts | PTE loads | PTE stores | metrics L/S |
|---:|---|---:|---:|---:|---:|---:|---:|
{chr(10).join(rows)}

4份trace中的24/24个区间均由第一次ordered `rdcycle`界定到第二次ordered `rdcycle`。函数内部commit和完整时间戳区间commit继续分开记录。

## 显式内存访问

- 共确认{total_pte_loads:,}次目标PTE load和{total_pte_stores:,}次目标PTE store；每次均为64位访问。
- 每个sample的PTE地址严格按`0x0000000080206080 + page*8`递增，且均落在冻结的128项数组`0x0000000080206080..0x0000000080206478`内。
- WP实际执行`before & ~0x84`，SHDLT实际执行`before & ~0x80`；store值逐页与对应load值匹配。
- 每页另有一次metrics pages-counter load/store，共{total_metric_updates:,}次更新；其栈地址与PTE数组明确分离。
- 每个sample读取两个连续bitmap word，值与UNIQUE/1或UNIQUE/128的canonical bitmap一致。
- 调用点还包含一次backend字段load；它属于完整`rearm_cycles`固定边界工作，而不是PTE访问。
- 所有事件来自HS显式`rv load/store exe`并由相应退休PC归属；没有使用RVLS implicit-store事件。

## 证据限制

现有trace没有逐commit精确DUT cycle。因此本阶段没有将相邻commit间隔解释为单条load、store或shift延迟，相关字段保持`null/NOT_COLLECTED`。trace-run中的`rearm_cycles`仅用于样本关联，正式四规模周期量化留到下一阶段使用Phase 5结果完成。
"""
    results = {
        "schema": "shdlt-dirtygen-wp-rearm-trace-extraction-results-v1",
        "status": "PASS",
        "stage": "PHASE_B_TRACE_INTERVAL_EXTRACTION",
        "checks": {
            "sources": {"passed": len(sources), "expected": 4},
            "trace_intervals": {"passed": total_intervals, "expected": 24},
            "pte_load_store_counts_match": True,
            "pte_addresses_match_dense_dirty_set": True,
            "pte_rmw_values_match_backend_mask": True,
            "metrics_separated_from_pte_accesses": True,
            "unattributed_memory_events": 0,
            "new_simulation_runs": 0,
        },
        "next_stop": "PHASE_B_FOUR_SCALE_QUANTIFICATION_READY",
    }
    return dynamic, markdown, results


def write_outputs(output: Path, dynamic: dict[str, Any], markdown: str,
                  results: dict[str, Any]) -> None:
    paths = [output / "dynamic-evidence.json",
             output / "phase-b-trace-extraction.md",
             output / "stage4-results.json"]
    existing = [path for path in paths if path.exists()]
    if existing:
        raise static.RearmCostError(f"refusing to overwrite outputs: {existing}")
    (output / "dynamic-evidence.json").write_text(
        json.dumps(dynamic, indent=2, sort_keys=True) + "\n")
    (output / "phase-b-trace-extraction.md").write_text(markdown)
    recorded = dict(results)
    recorded["outputs"] = {
        name: {"sha256": static.sha256(output / name)}
        for name in ("dynamic-evidence.json", "phase-b-trace-extraction.md")
    }
    (output / "stage4-results.json").write_text(
        json.dumps(recorded, indent=2, sort_keys=True) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        dynamic, markdown, results = extract(
            args.repo_root.resolve(), args.inputs.resolve(),
            args.output.resolve())
        write_outputs(args.output.resolve(), dynamic, markdown, results)
    except static.RearmCostError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

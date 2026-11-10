"""Optimized-rearm instruction and memory-event checks, separate from statistics."""
from pathlib import Path
from typing import Any, Iterable
import re
from tools.audits import wp_epoch as functional
from tools.audits import wp_rearm_optimized as optimized_audit

class RearmOptimizationError(RuntimeError):
    pass

BACKENDS = ("wp-dirty", "shdlt")
LOADS = {"lb", "lbu", "lh", "lhu", "lw", "lwu", "ld"}
STORES = {"sb", "sh", "sw", "sd"}

def _instructions(block: str) -> list[dict[str, Any]]:
    result = []
    for line in block.splitlines():
        matched = functional.INSTRUCTION_RE.match(line)
        if matched:
            result.append({"pc": int(matched.group(1), 16),
                           "mnemonic": matched.group(2),
                           "operands": matched.group(3) or ""})
    return result


def _one(rows: list[dict[str, Any]], context: str) -> dict[str, Any]:
    if len(rows) != 1:
        raise RearmOptimizationError(
            f"expected one {context}, found {len(rows)}")
    return rows[0]


def optimized_trace_contract(elf: Path, backend: str) -> dict[str, Any]:
    if backend not in BACKENDS:
        raise RearmOptimizationError(f"unknown backend {backend}")
    block = functional.function_disassembly(
        elf, "dirtygen_wp_rearm_from_bitmap")
    try:
        static = optimized_audit.audit_monotonic_rearm_block(block)
    except optimized_audit.AuditError as error:
        raise RearmOptimizationError(str(error)) from error
    rows = _instructions(block)
    keys = {
        "bitmap": _one([row for row in rows if row["mnemonic"] == "ld" and
                         row["operands"].endswith(",0(a2)")],
                       "bitmap load")["pc"],
        "pte_load": _one([row for row in rows if row["mnemonic"] == "ld" and
                           row["operands"].endswith(",0(a4)")],
                         "PTE load")["pc"],
        "pte_store": _one([row for row in rows if row["mnemonic"] == "sd" and
                            row["operands"].endswith(",0(a4)")],
                          "PTE store")["pc"],
        "metrics_load": _one([row for row in rows if
                               row["mnemonic"] == "ld" and
                               row["operands"].endswith(",0(a5)")],
                             "metrics load")["pc"],
        "metrics_store": _one([row for row in rows if
                                row["mnemonic"] == "sd" and
                                row["operands"].endswith(",0(a5)")],
                              "metrics store")["pc"],
    }
    collect = _instructions(functional.function_disassembly(
        elf, "dirtygen_perf_collect"))
    rearm_calls = [row for row in collect
                   if "<dirtygen_wp_rearm_from_bitmap>" in row["operands"]]
    rearm_call = _one(rearm_calls, "rearm call")["pc"]
    cycle_calls = [row for row in collect
                   if "<read_cycle_ordered>" in row["operands"]]
    before = [row for row in cycle_calls if row["pc"] < rearm_call]
    after = [row for row in cycle_calls if row["pc"] > rearm_call]
    pre_call = max(before, key=lambda row: row["pc"])["pc"] if before else None
    post_call = min(after, key=lambda row: row["pc"])["pc"] if after else None
    if pre_call is None or post_call is None:
        raise RearmOptimizationError("rearm lacks ordered cycle boundaries")
    caller_load = _one(
        [row for row in collect if pre_call < row["pc"] < rearm_call and
         row["mnemonic"] in LOADS], "caller backend load")["pc"]
    symbols = functional.symbols(elf)
    if "read_cycle_ordered" not in symbols or "gpt" not in symbols:
        raise RearmOptimizationError("ELF lacks timing or G-stage symbols")
    pte_base = symbols["gpt"] + 2 * 4096 + (0x10000 >> 12) * 8
    return {
        "status": "PASS", "backend": backend, "static_audit": static,
        "function_start": symbols["dirtygen_wp_rearm_from_bitmap"],
        "pre_cycle_call": pre_call, "rearm_call": rearm_call,
        "post_cycle_call": post_call,
        "rdcycle": symbols["read_cycle_ordered"] + 4,
        "caller_load": caller_load, "key_pcs": keys,
        "pte_base": pte_base,
    }


def _commit_pc(line: str) -> int | None:
    if not line.startswith("rv commit 0 "):
        return None
    fields = line.split()
    if len(fields) < 5:
        return None
    try:
        return int(fields[3], 16)
    except ValueError as error:
        raise RearmOptimizationError("invalid trace commit PC") from error


def _memory(line: str) -> dict[str, Any] | None:
    fields = line.split()
    if len(fields) < 8 or fields[0] != "rv" or \
            fields[1] not in {"load", "store"} or fields[2] != "exe":
        return None
    try:
        return {"kind": fields[1], "hart": int(fields[3], 0),
                "transaction": fields[4], "size": int(fields[5], 0),
                "address": int(fields[6], 16),
                "value": int(fields[7], 16)}
    except ValueError as error:
        raise RearmOptimizationError("invalid trace memory event") from error


def parse_trace_intervals(lines: Iterable[str],
                          contract: dict[str, Any]) -> list[dict[str, Any]]:
    memory_pcs = {
        contract["caller_load"]: ("caller_backend", "load"),
        contract["key_pcs"]["bitmap"]: ("bitmap", "load"),
        contract["key_pcs"]["pte_load"]: ("pte_load", "load"),
        contract["key_pcs"]["pte_store"]: ("pte_store", "store"),
        contract["key_pcs"]["metrics_load"]: ("metrics_load", "load"),
        contract["key_pcs"]["metrics_store"]: ("metrics_store", "store"),
    }
    state = "idle"
    active = False
    post_seen = False
    current: dict[str, Any] | None = None
    pending: list[dict[str, Any]] = []
    result = []
    for line in lines:
        event = _memory(line)
        if event is not None:
            if state == "interval":
                if event["hart"] != 0:
                    raise RearmOptimizationError("non-H0 rearm memory event")
                pending.append(event)
            continue
        pc = _commit_pc(line)
        if pc is None:
            continue
        if state == "idle":
            if pc == contract["pre_cycle_call"]:
                state = "await_start"
            continue
        if state == "await_start":
            if pc == contract["pre_cycle_call"]:
                raise RearmOptimizationError("nested rearm pre-boundary")
            if pc == contract["rdcycle"]:
                current = {
                    "interval_commits": 0, "function_commits": 0,
                    "events": {name: [] for name, _ in memory_pcs.values()},
                }
                state = "interval"
            continue
        assert current is not None
        if pc == contract["pre_cycle_call"]:
            raise RearmOptimizationError("nested rearm interval")
        if pc == contract["rdcycle"] and post_seen:
            if active or pending:
                raise RearmOptimizationError(
                    "open function or unattributed memory at interval end")
            result.append(current)
            current = None
            state = "idle"
            post_seen = False
            continue
        current["interval_commits"] += 1
        if pc in memory_pcs:
            name, kind = memory_pcs[pc]
            candidates = [index for index, item in enumerate(pending)
                          if item["kind"] == kind]
            if not candidates:
                raise RearmOptimizationError(
                    f"committed {name} lacks a {kind} event")
            current["events"][name].append(pending.pop(candidates[0]))
        if pc == contract["rearm_call"]:
            if active:
                raise RearmOptimizationError("nested rearm call")
            active = True
            continue
        if pc == contract["post_cycle_call"]:
            if not active:
                raise RearmOptimizationError("post-boundary without rearm")
            active = False
            post_seen = True
            continue
        if active:
            current["function_commits"] += 1
    if state != "idle" or current is not None:
        raise RearmOptimizationError("unterminated rearm trace interval")
    return result


def _dense_bitmap(pages: int) -> tuple[int, int]:
    low = (1 << min(pages, 64)) - 1 if pages else 0
    high_pages = max(0, pages - 64)
    high = (1 << high_pages) - 1 if high_pages else 0
    return low, high


def _expected_commits(backend: str, pages: int) -> tuple[int, int]:
    # Derived from the audited MONOTONIC_WORD CFG.  B=N for dense UNIQUE.
    function = (18 if backend == "wp-dirty" else 21) + 19 * pages
    return function, function + 15


def validate_trace_interval(interval: dict[str, Any], contract: dict[str, Any],
                            backend: str, pages: int) -> dict[str, Any]:
    events = interval["events"]
    function, full = _expected_commits(backend, pages)
    if interval["function_commits"] != function or \
            interval["interval_commits"] != full:
        raise RearmOptimizationError("optimized dynamic commit count differs")
    backend_value = 0 if backend == "wp-dirty" else 1
    if len(events["caller_backend"]) != 1 or \
            events["caller_backend"][0]["value"] != backend_value:
        raise RearmOptimizationError("caller backend value differs")
    bitmap = events["bitmap"]
    if len(bitmap) != 2 or tuple(row["value"] for row in bitmap) != \
            _dense_bitmap(pages) or bitmap[1]["address"] != \
            bitmap[0]["address"] + 8:
        raise RearmOptimizationError("bitmap word trace differs")
    expected_addresses = [contract["pte_base"] + page * 8
                          for page in range(pages)]
    loads, stores = events["pte_load"], events["pte_store"]
    if [row["address"] for row in loads] != expected_addresses or \
            [row["address"] for row in stores] != expected_addresses:
        raise RearmOptimizationError("PTE address/order differs")
    mask = 0x84 if backend == "wp-dirty" else 0x80
    for before, after in zip(loads, stores, strict=True):
        if before["size"] != 8 or after["size"] != 8 or \
                after["value"] != (before["value"] & ~mask):
            raise RearmOptimizationError("PTE RMW value differs")
    metric_loads, metric_stores = (events["metrics_load"],
                                   events["metrics_store"])
    if len(metric_loads) != pages or len(metric_stores) != pages:
        raise RearmOptimizationError("metrics update count differs")
    addresses = {row["address"] for row in metric_loads + metric_stores}
    if len(addresses) != 1:
        raise RearmOptimizationError("metrics use multiple addresses")
    for index, (before, after) in enumerate(
            zip(metric_loads, metric_stores, strict=True)):
        if before["value"] != index or after["value"] != index + 1:
            raise RearmOptimizationError("metrics update sequence differs")
    return {
        "function_commits": function, "interval_commits": full,
        "bitmap_word_loads": 2, "pte_loads": pages,
        "pte_stores": pages, "metrics_updates": pages,
        "pte_order": "ASCENDING", "unattributed_memory_events": 0,
    }


def check_optimized_trace(trace: Path, samples: dict[str, Any], elf: Path,
                          backend: str) -> dict[str, Any]:
    contract = optimized_trace_contract(elf, backend)
    rows = samples.get("samples", [])
    if len(rows) != 6:
        raise RearmOptimizationError("optimized report must contain six samples")
    pages = {row.get("canonical_dirty_pages") for row in rows}
    if len(pages) != 1 or not isinstance(next(iter(pages)), int):
        raise RearmOptimizationError("optimized sample dirty-page count differs")
    page_count = next(iter(pages))
    with trace.open(errors="replace") as stream:
        intervals = parse_trace_intervals(stream, contract)
    if len(intervals) != 6:
        raise RearmOptimizationError("optimized trace must contain six intervals")
    records = [validate_trace_interval(interval, contract, backend, page_count)
               for interval in intervals]
    return {
        "status": "PASS", "rearm_impl": "MONOTONIC_WORD",
        "evidence": "DYNAMIC_TRACE", "samples": len(records),
        "pages": page_count, "records": records,
        "per_commit_cycles": None,
        "per_commit_cycles_status": "NOT_COLLECTED",
    }



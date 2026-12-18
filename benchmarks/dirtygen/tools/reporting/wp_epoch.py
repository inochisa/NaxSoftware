#!/usr/bin/env python3
"""Validate the independent WP_DIRTY/SHDLT epoch ABI and trace."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import json
import sys
from pathlib import Path
from typing import Any, TextIO

from tools.reporting import epoch as legacy
from tools.shared import mc_access
from tools.inputs import mc_random


RUNS = 6
SINGLE_PREFIX = "SHDLT_DIRTYGEN_WP_EPOCH"
MC_PREFIX = "SHDLT_DIRTYGEN_WP_MC_EPOCH"
BACKENDS = {"wp-dirty": ("WP_DIRTY", "B0"),
            "shdlt": ("SHDLT", "B3")}
WORKLOADS = {"unique": "UNIQUE", "repeat": "REPEAT",
             "private-strong": "PRIVATE_STRONG",
             "private-weak": "PRIVATE_WEAK", "same-pte": "SAME_PTE"}
FAULT_FIELDS = ("wp_faults", "unique_faults", "duplicate_faults",
                "pte_transitions", "fault_hfences", "retry_count",
                "fault_gpa_errors", "fault_sepc_errors", "fault_pte_errors",
                "register_errors", "logger_event_errors")
WP_SAMPLE_FAULT_FIELDS = (
    "wp_faults", "unique_faults", "duplicate_faults", "pte_transitions",
    "fault_hfences", "retry_count", "reprotect_pages", "fault_gpa_errors",
    "fault_sepc_errors", "fault_pte_errors", "register_errors",
    "logger_event_errors",
)
WP_ERROR_FIELDS = ("fault_gpa_errors", "fault_sepc_errors",
                   "fault_pte_errors", "register_errors",
                   "logger_event_errors")
SINGLE_BEGIN_FIELDS = legacy.SINGLE_BEGIN_FIELDS
SINGLE_SAMPLE_FIELDS = (legacy.SINGLE_SAMPLE_FIELDS[:-1] +
                        WP_SAMPLE_FAULT_FIELDS + ("status",))
MC_BEGIN_FIELDS = legacy.MC_BEGIN_FIELDS
MC_SAMPLE_FIELDS = (legacy.MC_SAMPLE_FIELDS[:-1] +
                    WP_SAMPLE_FAULT_FIELDS + ("status",))
MC_HART_FIELDS = legacy.MC_HART_FIELDS[:-1] + FAULT_FIELDS + ("status",)
END_FIELDS = legacy.END_FIELDS
ERROR_FIELDS = ("missing", "extra", "invalid_log_entries",
                "reserved_bit_errors", "index_errors", "initial_pte_errors",
                "pte_errors", "data_errors", "control_errors",
                "rearm_errors", "timing_errors", "status")


class ReportError(RuntimeError):
    pass


def _integer(record: dict[str, Any], field: str, context: str) -> int:
    value = record.get(field)
    if not isinstance(value, int) or value < 0:
        raise ReportError(f"{context} requires nonnegative integer {field}")
    return value


def _require_schema(record: dict[str, Any], expected: tuple[str, ...],
                    context: str, *, uncollected: tuple[str, ...] = ()) -> None:
    actual = tuple(record)
    if actual != expected:
        missing = sorted(set(expected) - set(actual))
        extra = sorted(set(actual) - set(expected))
        raise ReportError(
            f"{context} fields/order differ: missing={missing} extra={extra} "
            f"actual={actual}")
    for name, value in record.items():
        if name in ("pattern", "workload", "harvest_backend", "runtime_mode", "validation_profile"):
            continue
        if name == "rearm_mode" and value in ("SERIAL", "PARALLEL"):
            continue
        if name in ("rearm_begin", "rearm_end") and value == "NOT_APPLICABLE":
            continue
        if name in uncollected and value == "NOT_COLLECTED":
            continue
        if type(value) is not int or not 0 <= value < (1 << 64):
            raise ReportError(f"{context} {name} is not an unsigned 64-bit integer")


def parse_console(stream: TextIO, profile: str) -> dict[str, Any]:
    prefix = SINGLE_PREFIX if profile == "single" else MC_PREFIX
    result: dict[str, Any] = {"begin": None, "samples": [], "harts": [],
                              "end": None, "order": []}
    for raw in stream:
        offset = raw.find(prefix)
        if offset < 0:
            continue
        tokens = raw[offset:].strip().split()
        tag = tokens[0]
        try:
            fields = legacy.parse_fields(tokens[1:], tag)
        except legacy.ReportError as error:
            raise ReportError(str(error)) from error
        if tag == prefix + "_BEGIN":
            if result["begin"] is not None or result["order"]:
                raise ReportError("duplicate or late BEGIN")
            _require_schema(fields, SINGLE_BEGIN_FIELDS if profile == "single"
                            else MC_BEGIN_FIELDS, tag)
            result["begin"] = fields
        elif tag == prefix + "_SAMPLE":
            if result["begin"] is None or result["end"] is not None:
                raise ReportError("SAMPLE outside BEGIN/END")
            _require_schema(fields, SINGLE_SAMPLE_FIELDS if profile == "single"
                            else MC_SAMPLE_FIELDS, tag)
            result["samples"].append(fields)
            result["order"].append(("sample", fields.get("sample"), None))
        elif profile == "mc" and tag == prefix + "_HART":
            if result["begin"] is None or result["end"] is not None:
                raise ReportError("HART outside BEGIN/END")
            _require_schema(fields, MC_HART_FIELDS, tag)
            result["harts"].append(fields)
            result["order"].append(("hart", fields.get("sample"),
                                    fields.get("hart")))
        elif tag == prefix + "_END":
            if result["begin"] is None or result["end"] is not None:
                raise ReportError("duplicate or early END")
            _require_schema(fields, END_FIELDS, tag)
            result["end"] = fields
        elif tag == prefix + "_ERROR":
            raise ReportError(f"firmware error: {fields}")
        else:
            raise ReportError(f"unknown WP epoch record {tag}")
    return result








def wp_fault_metrics(faults: int, bitmap: tuple[int, ...]) -> dict[str, Any]:
    """Derive the authoritative WP accounting from the canonical bitmap."""
    unique = sum(word.bit_count() for word in bitmap)
    if faults < unique:
        raise ReportError(
            f"WP faults {faults} are fewer than canonical pages {unique}")
    duplicates = faults - unique
    return {
        "wp_faults": faults,
        "wp_unique_dirty_pages": unique,
        "wp_duplicate_faults": duplicates,
        "faults_per_unique_dirty_page": (
            faults / unique if unique != 0 else None),
        "duplicate_fault_ratio": (
            duplicates / faults if faults != 0 else None),
    }


def validate_records(document: dict[str, Any], profile: str, workload: str,
                     value: int | None, harts: int, backend: str,
                     abi: int, *, workload_name: str | None = None, tracked_pages: int = 128
                     ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Check wire completeness/selection and actual firmware failure signals once."""
    begin, end = document["begin"], document["end"]
    if begin is None or end is None:
        raise ReportError("missing BEGIN or END")
    for name, expected in (("abi", abi), ("hart_count", harts),
                           ("tracked_pages", tracked_pages), ("samples", RUNS)):
        if begin.get(name) != expected:
            raise ReportError(f"BEGIN {name} differs from selection")
    if (begin.get("harvest_backend"), begin.get("runtime_mode")) != BACKENDS[backend]:
        raise ReportError("BEGIN backend/runtime mismatch")
    if begin.get("pattern", begin.get("workload")) != (workload_name or WORKLOADS[workload]):
        raise ReportError("BEGIN workload mismatch")
    if profile == "single":
        pages = value if workload == "unique" else 1
        if begin.get("operations") != value or begin.get("dirty_pages") != pages:
            raise ReportError("single selection values differ")
    if end != {"samples": RUNS, "failures": 0, "status": 0}:
        raise ReportError(f"failing END record: {end}")
    if len(document["samples"]) != RUNS:
        raise ReportError("wrong sample count")
    expected_order = []
    for sample in range(RUNS):
        expected_order.append(("sample", sample, None))
        if profile == "mc":
            expected_order.extend(("hart", sample, hart) for hart in range(harts))
    if document["order"] != expected_order:
        raise ReportError("record ordering differs from ABI")
    if len(document["harts"]) != (RUNS * harts if profile == "mc" else 0):
        raise ReportError("wrong hart-record count")

    grouped = {i: [] for i in range(RUNS)}
    for row in document["harts"]:
        grouped[row["sample"]].append(row)
    metrics, samples = [], []
    for ordinal, raw in enumerate(document["samples"]):
        if (raw["sample"], raw["warmup"], raw["repetition"], raw["hart_count"]) != (
                ordinal, int(ordinal == 0), max(0, ordinal - 1), harts):
            raise ReportError(f"sample {ordinal} identity/order differs")
        rows = sorted(grouped[ordinal], key=lambda row: row["hart"])
        for record in [raw, *rows]:
            for name, value_ in record.items():
                if name == "status" or name.endswith("_errors") or name in ("missing", "extra", "invalid_log_entries"):
                    if value_ != "NOT_COLLECTED" and value_ != 0:
                        raise ReportError(f"sample {ordinal} {name}={value_}")
        if backend == "shdlt" and any(record[field] for record in [raw, *rows]
                for field in ("wp_faults", "unique_faults", "duplicate_faults",
                              "pte_transitions", "fault_hfences", "retry_count")):
            raise ReportError(f"sample {ordinal} SHDLT has WP activity")
        if backend == "wp-dirty":
            metrics.append(dict(sample=ordinal, **wp_fault_metrics(
                raw["wp_faults"], tuple(raw[f"canonical_bitmap{i}"] for i in range(tracked_pages // 64)))))
        samples.append(dict(raw, harts=rows))
    return samples, metrics


def validate_console(document: dict[str, Any], profile: str, workload: str,
                     value: int | None, harts: int,
                     backend: str) -> dict[str, Any]:
    samples, metrics = validate_records(document, profile, workload, value, harts, backend, 1)
    return {"schema": "shdlt-dirtygen-wp-epoch-samples-v1",
            "status": "PASS", "profile": profile, "workload": workload,
            "value": value, "hart_count": harts, "backend": backend,
            "begin": document["begin"], "samples": samples,
            "wp_fault_metrics": metrics, "end": document["end"]}


def validate_shdlt_slot_coverage(
        trace: dict[str, Any], samples: dict[str, Any],
        layout: dict[str, Any]) -> list[dict[str, Any]]:
    """Require committed logger stores to fill exactly [0, INDEX) per hart.

    Superseded physical attempts deliberately do not participate in this
    check.  A later successful attempt may reuse and overwrite their physical
    slot, so their final address is not required to remain beyond INDEX.
    """
    harts = samples["hart_count"]
    bases = layout["log_bases"]
    if len(bases) != harts:
        raise ReportError("SHDLT trace logger-base count differs from hart count")
    committed: dict[tuple[int, int], list[int]] = {}
    for lifecycle in trace.get("lifecycles", []):
        if lifecycle.get("terminal_state") != "committed":
            continue
        sample = lifecycle.get("sample")
        hart = lifecycle.get("hart")
        if not isinstance(sample, int) or not 0 <= sample < RUNS or \
                not isinstance(hart, int) or not 0 <= hart < harts:
            raise ReportError("committed logger lifecycle has invalid attribution")
        raw_address = lifecycle.get("address")
        try:
            address = (int(raw_address, 0) if isinstance(raw_address, str)
                       else int(raw_address))
        except (TypeError, ValueError) as error:
            raise ReportError("committed logger lifecycle has invalid address") from error
        offset = address - bases[hart]
        if offset < 0 or offset % 8 != 0:
            raise ReportError(
                f"sample {sample} hart {hart} committed logger slot is invalid")
        committed.setdefault((sample, hart), []).append(offset // 8)

    coverage = []
    for sample_id, firmware in enumerate(samples["samples"]):
        if samples["profile"] == "mc":
            rows = firmware.get("harts", [])
            limits = {row["hart"]: row["idx_after"] for row in rows}
            if set(limits) != set(range(harts)):
                raise ReportError(
                    f"sample {sample_id} lacks complete per-hart INDEX evidence")
        else:
            limits = {0: firmware["idx_after"]}
        hart_coverage = []
        for hart in range(harts):
            limit = limits[hart]
            slots = sorted(committed.get((sample_id, hart), []))
            expected = list(range(limit))
            if slots != expected:
                raise ReportError(
                    f"sample {sample_id} hart {hart} committed logger slots "
                    f"{slots} do not cover [0, {limit})")
            hart_coverage.append({"hart": hart, "idx_after": limit,
                                  "committed_slots": slots})
        coverage.append({"sample": sample_id, "harts": hart_coverage})
    return coverage


def _random_commits(lines, samples, layout, counts):
    """Observe retired sd independently of attempted stores and SHDLT writes."""
    harts = samples["hart_count"]
    active = [None] * harts
    exits = [0] * harts
    pending_exit = [False] * harts
    faults = [0] * harts
    pattern, kind = samples["workload"].rsplit("-", 1)
    pages = samples["value"]
    sequences = [mc_random.stream(pattern, pages, samples["workload_seed"], h).page_ids
                 for h in range(harts)]
    for line in lines:
        match = legacy.COMMIT_RE.match(line)
        if match:
            h, pc = int(match[1]), int(match[2], 16)
            if h >= harts:
                raise ReportError("unexpected hart in random guest")
            if pc == layout["timed_start"]:
                if active[h] is not None or exits[h] >= RUNS or pending_exit[h]:
                    raise ReportError("invalid random timed start or missing ECALL")
                active[h] = exits[h]
                faults[h] = 0
            elif pc == layout["store"]:
                if active[h] is None or line.split()[4].lower() != "01de3023":
                    raise ReportError("random store outside window or wrong instruction")
                counts[active[h]][h] += 1
            elif pc == layout["timed_end"]:
                if active[h] is None or counts[active[h]][h] != mc_random.OPERATIONS:
                    raise ReportError(f"hart {h} random store count differs")
                active[h] = None
                pending_exit[h] = True
        elif line.startswith("rv trap "):
            fields = line.split()
            if len(fields) != 5 or not fields[2].isdigit() or int(fields[2]) >= harts:
                raise ReportError("invalid random trap identity")
            h = int(fields[2])
            if fields[3:] == ["0", "10"] and pending_exit[h]:
                exits[h] += 1
                pending_exit[h] = False
            elif fields[3:] == ["0", "23"] and samples["backend"] == "wp-dirty" and active[h] is not None:
                ordinal = counts[active[h]][h]
                events = samples["samples"][active[h]]["harts"][h]["faults"]
                base = h * pages if kind == "private" else 0
                if (ordinal >= mc_random.OPERATIONS or faults[h] >= len(events) or
                        events[faults[h]]["page"] != base + sequences[h][ordinal]):
                    raise ReportError("WP fault page differs from the next unretired random store")
                faults[h] += 1
            else:
                raise ReportError("unexpected random trap")
        yield line
    if exits != [RUNS] * harts:
        raise ReportError("incomplete random terminal ECALL coverage")


def check_trace(stream: TextIO, samples: dict[str, Any], elf: Path) -> dict[str, Any]:
    random = samples.get("protocol") == mc_random.PREFIX
    if samples.get("protocol") not in (None, mc_access.PREFIX, mc_random.PREFIX):
        raise ReportError("unsupported trace protocol")
    backend = samples["backend"]
    extras = {"extra": ("dirtygen_perf_mc_random_store",)} if random else {}
    symbols = legacy.symbol_values(elf, samples["profile"], samples["workload"], **extras)
    layout = legacy.trace_layout(symbols, samples["profile"],
                                 samples["workload"], samples["hart_count"])
    evidence = {}
    if random:
        local = mc_random.verify_sample(samples["samples"][0])
        layout["tracked_pages"] = mc_access.CAPACITY
        layout["hart_ranges"] = [set(row["first_visit_order"]) for row in local]
        layout["store"] = symbols["dirtygen_perf_mc_random_store"] - symbols["dirtygen_perf_mc_guest_start"]
        counts = [[0] * samples["hart_count"] for _ in range(RUNS)]
        stream = _random_commits(stream, samples, layout, counts)
        evidence = dict(retired_target_stores=counts, store_pc=layout["store"])
    elif samples.get("protocol") == mc_access.PREFIX:
        dims = mc_access.dimensions(samples["workload"], samples["hart_count"], samples["value"])
        pages = dims["pages_per_hart"]
        layout["tracked_pages"] = dims["tracked_pages"]
        layout["hart_ranges"] = [range(h * pages, (h + 1) * pages)
                                 if dims["layout"] == "PRIVATE" else range(pages)
                                 for h in range(samples["hart_count"])]
    elif samples["workload"] in ("repeat-private", "repeat-shared"):
        layout["hart_pages"] = [hart if samples["workload"] == "repeat-private" else 0
                                for hart in range(samples["hart_count"])]
    if backend == "shdlt":
        try:
            result = legacy.check_trace(stream, samples, "shdlt-log", layout)
        except legacy.ReportError as error:
            raise ReportError(str(error)) from error
        result["schema"] = "shdlt-dirtygen-wp-epoch-trace-v1"
        result["backend"] = backend
        result["slot_coverage"] = validate_shdlt_slot_coverage(
            result, samples, layout)
        result.update(evidence)
        return result
    active = [None] * samples["hart_count"]
    timed = [None] * samples["hart_count"]
    next_sample = [0] * samples["hart_count"]
    timed_count = [0] * samples["hart_count"]
    check_faults = random or samples.get("protocol") == mc_access.PREFIX
    trap_counts = [[None] * len(active) for _ in range(RUNS)]
    for line in stream:
        lower = line.lower()
        if any(marker in lower for marker in legacy.BAD_MARKERS):
            raise ReportError(f"RVLS/timeout failure marker: {line.strip()}")
        if line.startswith(("rv mmu pte-cas", "rv mmu physical-store",
                            "rv mmu store")):
            raise ReportError(f"WP backend emitted implicit MMU/logger event: {line.strip()}")
        if check_faults and line.startswith("rv trap "):
            fields = line.split()
            if len(fields) != 5 or not fields[2].isdigit() or int(fields[2]) >= len(active):
                raise ReportError("invalid MC ACCESS trap identity")
            hart = int(fields[2])
            if fields[3:] == ["0", "23"]:
                if timed[hart] is None:
                    raise ReportError("WP fault outside workload")
                trap_counts[timed[hart]][hart] += 1
            elif fields[3:] != ["0", "10"]:
                raise ReportError("unexpected WP trap")
            continue
        match = legacy.COMMIT_RE.match(line.strip())
        if not match:
            continue
        hart, pc = int(match.group(1)), int(match.group(2), 16)
        if hart >= len(active):
            continue
        if pc == layout["epoch_start"]:
            if active[hart] is not None or next_sample[hart] >= RUNS:
                raise ReportError("invalid WP epoch start")
            active[hart] = next_sample[hart]
            next_sample[hart] += 1
        elif pc == layout["epoch_end"]:
            if active[hart] is None or timed[hart] is not None:
                raise ReportError("WP epoch end without start")
            active[hart] = None
        elif pc == layout["timed_start"]:
            if active[hart] is None or timed[hart] is not None:
                raise ReportError("invalid WP timed-window start")
            timed[hart] = active[hart]
            if check_faults:
                if trap_counts[timed[hart]][hart] is not None:
                    raise ReportError("duplicate WP workload within epoch")
                trap_counts[timed[hart]][hart] = 0
            timed_count[hart] += 1
        elif pc == layout["timed_end"]:
            if timed[hart] is None:
                raise ReportError("WP timed-window end without start")
            if check_faults:
                i = timed[hart]
                if trap_counts[i][hart] != samples["samples"][i]["harts"][hart]["wp_faults"]:
                    raise ReportError(f"sample {i} hart {hart} WP trace faults differ from hart fault timings")
            timed[hart] = None
    if (any(item is not None for item in active + timed) or
            next_sample != [RUNS] * len(active) or
            timed_count != [RUNS] * len(active)):
        raise ReportError("incomplete WP epoch trace segmentation")
    return {"schema": "shdlt-dirtygen-wp-epoch-trace-v1",
            "status": "PASS", "profile": samples["profile"],
            "backend": backend, "samples": RUNS, **evidence,
            **({"wp_faults_by_sample_hart": trap_counts} if check_faults else {}),
            "pte_cas_attempts": 0, "physical_attempts": 0,
            "architectural_mmu_stores": 0}


def trace_not_collected(samples: dict[str, Any]) -> dict[str, Any]:
    return {"schema": "shdlt-dirtygen-wp-epoch-trace-v1",
            "status": "NOT_COLLECTED", "requested": False,
            "generated": False,
            "profile": samples["profile"], "backend": samples["backend"],
            "reason": "architecture primary run with trace disabled"}


if __name__ == "__main__":
    raise SystemExit("Use python3 -m tools.reporting.parse --inputs PLAN --root ROOT; trace/ELF audits are separate")

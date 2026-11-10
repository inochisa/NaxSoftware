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

from tools.reporting import dirtygen_epoch_report as legacy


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
                    context: str) -> None:
    actual = tuple(record)
    if actual != expected:
        missing = sorted(set(expected) - set(actual))
        extra = sorted(set(actual) - set(expected))
        raise ReportError(
            f"{context} fields/order differ: missing={missing} extra={extra} "
            f"actual={actual}")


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


def _timing(sample: dict[str, Any], context: str) -> None:
    harvest = sum(_integer(sample, name, context) for name in
                  ("discover_cycles", "normalize_cycles", "clear_d_cycles",
                   "hfence_cycles", "backend_reset_cycles"))
    pause = (_integer(sample, "quiesce_cycles", context) + harvest +
             _integer(sample, "resume_cycles", context))
    epoch = _integer(sample, "workload_cycles", context) + pause
    if _integer(sample, "harvest_cycles", context) != harvest:
        raise ReportError(f"{context} harvest identity failed")
    if _integer(sample, "pause_cycles", context) != pause:
        raise ReportError(f"{context} pause identity failed")
    if _integer(sample, "epoch_cycles", context) != epoch:
        raise ReportError(f"{context} epoch identity failed")


def _bitmap(pages: int) -> tuple[int, int]:
    return ((1 << min(pages, 64)) - 1,
            (1 << max(pages - 64, 0)) - 1)


def _mc_dirty_pages(workload: str, harts: int) -> int:
    if workload == "private-strong":
        return 128
    if workload == "private-weak":
        return 32 * harts
    return 1


def wp_fault_metrics(faults: int, bitmap: tuple[int, int]) -> dict[str, Any]:
    """Derive the authoritative WP accounting from the canonical bitmap."""
    unique = bitmap[0].bit_count() + bitmap[1].bit_count()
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


def validate_console(document: dict[str, Any], profile: str, workload: str,
                     value: int | None, harts: int,
                     backend: str) -> dict[str, Any]:
    begin, end = document["begin"], document["end"]
    if begin is None or end is None:
        raise ReportError("missing BEGIN or END")
    if backend not in BACKENDS or workload not in WORKLOADS:
        raise ReportError("invalid selection")
    for name, expected in (("abi", 1), ("hart_count", harts),
                           ("tracked_pages", 128), ("samples", RUNS)):
        if begin.get(name) != expected:
            raise ReportError(f"BEGIN {name}={begin.get(name)!r}, expected {expected!r}")
    if begin.get("harvest_backend") != BACKENDS[backend][0] or \
            begin.get("runtime_mode") != BACKENDS[backend][1]:
        raise ReportError("BEGIN backend/runtime mismatch")
    if begin.get("pattern", begin.get("workload")) != WORKLOADS[workload]:
        raise ReportError("BEGIN workload mismatch")
    if any(end.get(name) != expected for name, expected in
           (("samples", RUNS), ("failures", 0), ("status", 0))):
        raise ReportError(f"failing END record: {end}")
    if len(document["samples"]) != RUNS:
        raise ReportError("wrong sample count")

    dirty_pages = value if workload == "unique" else (
        1 if workload == "repeat" else _mc_dirty_pages(workload, harts))
    expected_bitmap = _bitmap(dirty_pages)
    if profile == "mc":
        if len(document["harts"]) != RUNS * harts:
            raise ReportError("wrong MC hart-record count")
        expected_order = []
        for sample in range(RUNS):
            expected_order.append(("sample", sample, None))
            expected_order.extend(("hart", sample, hart)
                                  for hart in range(harts))
        if document["order"] != expected_order:
            raise ReportError("MC record ordering differs from ABI")
    else:
        if document["harts"]:
            raise ReportError("single profile emitted hart records")
        if value is None or begin.get("dirty_pages") != dirty_pages or \
                begin.get("operations") != value:
            raise ReportError("single selection values differ")

    grouped_harts: dict[int, list[dict[str, Any]]] = {i: [] for i in range(RUNS)}
    derived_fault_metrics: list[dict[str, Any]] = []
    for hart in document["harts"]:
        grouped_harts[_integer(hart, "sample", "hart")].append(hart)
    for ordinal, sample in enumerate(document["samples"]):
        context = f"sample {ordinal}"
        for name, expected in (("sample", ordinal),
                               ("warmup", int(ordinal == 0)),
                               ("repetition", 0 if ordinal == 0 else ordinal - 1),
                               ("hart_count", harts),
                               ("tracked_pages", 128),
                               ("canonical_dirty_pages", dirty_pages),
                               ("expected_bitmap0", expected_bitmap[0]),
                               ("expected_bitmap1", expected_bitmap[1]),
                               ("canonical_bitmap0", expected_bitmap[0]),
                               ("canonical_bitmap1", expected_bitmap[1]),
                               ("hfence_acks", harts),
                               ("reset_acks", harts),
                               ("rearm_pages", dirty_pages),
                               ("reprotect_pages", dirty_pages)):
            if sample.get(name) != expected:
                raise ReportError(f"{context} {name}={sample.get(name)!r}, expected {expected}")
        for name in ERROR_FIELDS:
            if _integer(sample, name, context) != 0:
                raise ReportError(f"{context} {name} is nonzero")
        if profile == "mc" and _integer(sample, "sync_errors", context) != 0:
            raise ReportError(f"{context} sync_errors is nonzero")
        if profile == "single" and sample.get("actual_cause") != 10:
            raise ReportError(f"{context} terminal cause is not VS ecall")
        _timing(sample, context)
        hrows = sorted(grouped_harts[ordinal], key=lambda row: row["hart"])
        sample["harts"] = hrows
        if backend == "wp-dirty":
            if any(_integer(sample, name, context) != 0 for name in
                   ("pte_entries_scanned", "raw_log_entries",
                    "committed_log_entries", "idx_before_total" if profile == "mc" else "idx_before",
                    "idx_after_total" if profile == "mc" else "idx_after",
                    "idx_reset_total" if profile == "mc" else "idx_reset",
                    "logger_event_errors")):
                raise ReportError(f"{context} WP backend has logger/scan activity")
            if any(_integer(sample, name, context) != 0
                   for name in WP_ERROR_FIELDS):
                raise ReportError(f"{context} WP fault validation error")
            if profile == "mc" and any(_integer(sample, name, context) != 0
                                        for name in ("d_transitions",
                                                     "committed_appends",
                                                     "pte_cas_attempts",
                                                     "cas_retries")):
                raise ReportError(f"{context} WP backend has SHDLT HPM activity")
            unique = _integer(sample, "unique_faults", context)
            duplicate = _integer(sample, "duplicate_faults", context)
            faults = _integer(sample, "wp_faults", context)
            derived = wp_fault_metrics(
                faults,
                (_integer(sample, "canonical_bitmap0", context),
                 _integer(sample, "canonical_bitmap1", context)))
            if (unique != derived["wp_unique_dirty_pages"] or
                    duplicate != derived["wp_duplicate_faults"] or
                    unique != dirty_pages or faults != unique + duplicate or
                    _integer(sample, "pte_transitions", context) != dirty_pages or
                    _integer(sample, "fault_hfences", context) != faults or
                    _integer(sample, "retry_count", context) != faults):
                raise ReportError(f"{context} WP fault accounting differs")
            if profile == "single" and (faults != dirty_pages or duplicate != 0):
                raise ReportError(f"{context} single WP fault is not unique")
            derived_fault_metrics.append(dict(sample=ordinal, **derived))
        else:
            if any(_integer(sample, name, context) != 0 for name in FAULT_FIELDS):
                raise ReportError(f"{context} SHDLT backend has WP activity")
            if (_integer(sample, "pte_entries_scanned", context) != 0 or
                    _integer(sample, "raw_log_entries", context) != dirty_pages or
                    _integer(sample, "committed_log_entries", context) != dirty_pages):
                raise ReportError(f"{context} SHDLT accounting differs")
        for row in hrows:
            hctx = f"sample {ordinal} hart {row.get('hart')}"
            if row.get("scause") != 10 or row.get("done") != 1 or \
                    row.get("hfence_done") != ordinal + 1 or \
                    row.get("reset_done") != ordinal + 1 or \
                    row.get("status") != 0:
                raise ReportError(f"{hctx} terminal/synchronization failure")
            if backend == "shdlt" and any(_integer(row, name, hctx) != 0
                                           for name in FAULT_FIELDS):
                raise ReportError(f"{hctx} SHDLT backend has WP activity")
            if backend == "wp-dirty":
                if any(_integer(row, name, hctx) != 0
                       for name in WP_ERROR_FIELDS):
                    raise ReportError(f"{hctx} WP fault validation error")
                if any(_integer(row, name, hctx) != 0
                       for name in ("d_transitions", "committed_appends",
                                    "pte_cas_attempts", "cas_retries")):
                    raise ReportError(f"{hctx} WP backend has SHDLT HPM activity")
                hart_faults = _integer(row, "wp_faults", hctx)
                if (hart_faults !=
                        _integer(row, "unique_faults", hctx) +
                        _integer(row, "duplicate_faults", hctx) or
                        _integer(row, "fault_hfences", hctx) != hart_faults or
                        _integer(row, "retry_count", hctx) != hart_faults or
                        _integer(row, "pte_transitions", hctx) > hart_faults):
                    raise ReportError(f"{hctx} WP fault accounting differs")
        if profile == "mc":
            for name in FAULT_FIELDS:
                total = sum(_integer(row, name,
                                     f"sample {ordinal} hart {row.get('hart')}")
                            for row in hrows)
                if _integer(sample, name, context) != total:
                    raise ReportError(
                        f"{context} {name} does not equal per-hart sum")
    return {"schema": "shdlt-dirtygen-wp-epoch-samples-v1",
            "status": "PASS", "profile": profile, "workload": workload,
            "value": value, "hart_count": harts, "backend": backend,
            "begin": begin, "samples": document["samples"],
            "wp_fault_metrics": derived_fault_metrics, "end": end}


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


def check_trace(stream: TextIO, samples: dict[str, Any], elf: Path) -> dict[str, Any]:
    backend = samples["backend"]
    symbols = legacy.symbol_values(elf, samples["profile"], samples["workload"])
    layout = legacy.trace_layout(symbols, samples["profile"],
                                 samples["workload"], samples["hart_count"])
    if backend == "shdlt":
        try:
            result = legacy.check_trace(stream, samples, "shdlt-log", layout)
        except legacy.ReportError as error:
            raise ReportError(str(error)) from error
        result["schema"] = "shdlt-dirtygen-wp-epoch-trace-v1"
        result["backend"] = backend
        result["slot_coverage"] = validate_shdlt_slot_coverage(
            result, samples, layout)
        return result
    active = [None] * samples["hart_count"]
    timed = [None] * samples["hart_count"]
    next_sample = [0] * samples["hart_count"]
    timed_count = [0] * samples["hart_count"]
    for line in stream:
        lower = line.lower()
        if any(marker in lower for marker in legacy.BAD_MARKERS):
            raise ReportError(f"RVLS/timeout failure marker: {line.strip()}")
        if line.startswith(("rv mmu pte-cas", "rv mmu physical-store",
                            "rv mmu store")):
            raise ReportError(f"WP backend emitted implicit MMU/logger event: {line.strip()}")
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
            timed_count[hart] += 1
        elif pc == layout["timed_end"]:
            if timed[hart] is None:
                raise ReportError("WP timed-window end without start")
            timed[hart] = None
    if (any(item is not None for item in active + timed) or
            next_sample != [RUNS] * len(active) or
            timed_count != [RUNS] * len(active)):
        raise ReportError("incomplete WP epoch trace segmentation")
    return {"schema": "shdlt-dirtygen-wp-epoch-trace-v1",
            "status": "PASS", "profile": samples["profile"],
            "backend": backend, "samples": RUNS,
            "pte_cas_attempts": 0, "physical_attempts": 0,
            "architectural_mmu_stores": 0}


def trace_not_collected(samples: dict[str, Any]) -> dict[str, Any]:
    return {"schema": "shdlt-dirtygen-wp-epoch-trace-v1",
            "status": "NOT_COLLECTED", "requested": False,
            "generated": False,
            "profile": samples["profile"], "backend": samples["backend"],
            "reason": "architecture primary run with trace disabled"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("console", type=Path)
    parser.add_argument("--profile", choices=("single", "mc"), required=True)
    parser.add_argument("--workload", choices=tuple(WORKLOADS), required=True)
    parser.add_argument("--value", type=int)
    parser.add_argument("--hart-count", type=int, required=True)
    parser.add_argument("--backend", choices=tuple(BACKENDS), required=True)
    trace_group = parser.add_mutually_exclusive_group(required=True)
    trace_group.add_argument("--tracer", type=Path)
    trace_group.add_argument("--without-trace", action="store_true")
    parser.add_argument("--elf", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        with args.console.open() as stream:
            parsed = parse_console(stream, args.profile)
        samples = validate_console(parsed, args.profile, args.workload,
                                   args.value, args.hart_count, args.backend)
        if args.without_trace:
            trace = trace_not_collected(samples)
        else:
            with args.tracer.open(errors="replace") as stream:
                trace = check_trace(stream, samples, args.elf)
        result = {"schema": "shdlt-dirtygen-wp-epoch-report-v1",
                  "status": "PASS", "samples": samples, "trace": trace}
        payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(payload)
        else:
            sys.stdout.write(payload)
        return 0
    except (OSError, ReportError) as error:
        print(f"dirtygen WP epoch report: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

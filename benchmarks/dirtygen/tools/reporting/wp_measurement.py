#!/usr/bin/env python3
"""Validate the independent WP/SHDLT measurement profile wire schema."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import json
import sys
from pathlib import Path
from typing import Any, TextIO

from tools.reporting import wp_epoch as v1
from tools.reporting import wp_epoch_timing as v2


RUNS = v2.RUNS
SINGLE_PREFIX = "SHDLT_DIRTYGEN_WP_EPOCH_MEASUREMENT_V1"
MC_PREFIX = "SHDLT_DIRTYGEN_WP_MC_EPOCH_MEASUREMENT_V1"
BACKENDS = v2.BACKENDS
REPEAT_WORKLOADS = {"repeat-private": "REPEAT_PRIVATE", "repeat-shared": "REPEAT_SHARED"}
WORKLOADS = {**v2.WORKLOADS, **REPEAT_WORKLOADS}
NOT_COLLECTED = "NOT_COLLECTED"
PROFILE = "MEASUREMENT"
WIRE_SCHEMA = 1
ReportError = v2.ReportError

NOT_COLLECTED_FIELDS = (
    "fault_sepc_errors", "full_pte_template_errors", "register_errors",
    "rearm_prestate_errors", "rearm_readback_errors",
)


def _begin_fields(fields: tuple[str, ...]) -> tuple[str, ...]:
    return (fields[0], "validation_profile", "measurement_schema",
            *fields[1:])


def _sample_fields(fields: tuple[str, ...], rearm: bool = True) \
        -> tuple[str, ...]:
    result: list[str] = []
    for name in fields:
        if name == "rearm_errors" and rearm:
            result.extend(("rearm_function_errors", "rearm_prestate_errors",
                           "rearm_readback_errors"))
        elif name == "fault_pte_errors":
            result.extend(("fault_pte_state_errors",
                           "full_pte_template_errors"))
        else:
            result.append(name)
    return tuple(result)


SINGLE_BEGIN_FIELDS = _begin_fields(v2.SINGLE_BEGIN_FIELDS)
MC_BEGIN_FIELDS = _begin_fields(v2.MC_BEGIN_FIELDS)
SINGLE_SAMPLE_FIELDS = _sample_fields(v2.SINGLE_SAMPLE_FIELDS)
MC_SAMPLE_FIELDS = _sample_fields(v2.MC_SAMPLE_FIELDS)
MC_HART_FIELDS = _sample_fields(v2.MC_HART_FIELDS, rearm=False)
END_FIELDS = v2.END_FIELDS


def repeat_fields(fields: tuple[str, ...], after: str) -> tuple[str, ...]:
    index = fields.index(after) + 1
    return fields[:index] + ("repeat_operations",) + fields[index:]


REPEAT_BEGIN_FIELDS = repeat_fields(MC_BEGIN_FIELDS, "workload")
REPEAT_SAMPLE_FIELDS = repeat_fields(MC_SAMPLE_FIELDS, "total_operations")


def _require_schema(record: dict[str, Any], expected: tuple[str, ...],
                    context: str) -> None:
    v1._require_schema(record, expected, context, uncollected=NOT_COLLECTED_FIELDS)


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
            fields = v1.legacy.parse_fields(tokens[1:], tag)
        except v1.legacy.ReportError as error:
            raise ReportError(str(error)) from error
        if tag == prefix + "_BEGIN":
            if result["begin"] is not None or result["order"]:
                raise ReportError("duplicate or late measurement BEGIN")
            schema = SINGLE_BEGIN_FIELDS if profile == "single" else MC_BEGIN_FIELDS
            if profile == "mc" and fields.get("workload") in REPEAT_WORKLOADS.values():
                schema = REPEAT_BEGIN_FIELDS
            _require_schema(fields, schema, tag)
            result["begin"] = fields
        elif tag == prefix + "_SAMPLE":
            if result["begin"] is None or result["end"] is not None:
                raise ReportError("measurement SAMPLE outside BEGIN/END")
            schema = SINGLE_SAMPLE_FIELDS if profile == "single" else MC_SAMPLE_FIELDS
            if profile == "mc" and result["begin"]["workload"] in REPEAT_WORKLOADS.values():
                schema = REPEAT_SAMPLE_FIELDS
            _require_schema(fields, schema, tag)
            result["samples"].append(fields)
            result["order"].append(("sample", fields.get("sample"), None))
        elif profile == "mc" and tag == prefix + "_HART":
            if result["begin"] is None or result["end"] is not None:
                raise ReportError("measurement HART outside BEGIN/END")
            _require_schema(fields, MC_HART_FIELDS, tag)
            result["harts"].append(fields)
            result["order"].append(("hart", fields.get("sample"),
                                    fields.get("hart")))
        elif tag == prefix + "_END":
            if result["begin"] is None or result["end"] is not None:
                raise ReportError("duplicate or early measurement END")
            _require_schema(fields, END_FIELDS, tag)
            result["end"] = fields
        elif tag == prefix + "_ERROR":
            raise ReportError(f"measurement firmware error: {fields}")
        else:
            raise ReportError(f"unknown measurement record {tag}")
    return result


def _require_not_collected(record: dict[str, Any], context: str) -> None:
    for field in NOT_COLLECTED_FIELDS:
        if field in record and record[field] != NOT_COLLECTED:
            raise ReportError(
                f"{context} {field} must be {NOT_COLLECTED}, not "
                f"{record[field]!r}")






def _normalize_record(record: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(record)
    status: dict[str, str] = {}
    for field in NOT_COLLECTED_FIELDS:
        if field in normalized:
            status[field] = "NOT_COLLECTED"
            normalized[field] = None
    normalized["collection_status"] = status
    return normalized


def _validate_repeat(begin, samples, workload, operations, harts, backend):
    if harts not in (1, 2, 4) or operations not in (1, 8, 128, 4096):
        raise ReportError("invalid MC REPEAT H/R selection")
    if begin["repeat_operations"] != operations:
        raise ReportError("BEGIN repeat_operations differs from selection")
    private = workload == "repeat-private"
    dirty = harts if private else 1
    hpm = ("d_transitions", "committed_appends", "pte_cas_attempts", "cas_retries")
    faults = ("wp_faults", "unique_faults", "duplicate_faults", "pte_transitions",
              "fault_hfences", "retry_count")
    for sample in samples:
        context = f"sample {sample['sample']}"
        expected = {"workload": REPEAT_WORKLOADS[workload],
                    "harvest_backend": BACKENDS[backend][0], "runtime_mode": BACKENDS[backend][1],
                    "tracked_pages": 128, "total_operations": harts * operations,
                    "repeat_operations": operations, "distinct_dirty_pages": dirty,
                    "canonical_dirty_pages": dirty, "rearm_pages": dirty,
                    "expected_bitmap0": (1 << dirty) - 1, "expected_bitmap1": 0,
                    "canonical_bitmap0": (1 << dirty) - 1, "canonical_bitmap1": 0,
                    "hfence_acks": harts, "reset_acks": harts,
                    "idx_before_total": 0, "idx_reset_total": 0,
                    "pte_entries_scanned": 0, "duplicates": 0}
        logs = dirty if backend == "shdlt" else 0
        expected.update(idx_after_total=logs, raw_log_entries=logs, committed_log_entries=logs,
                        reprotect_pages=dirty)
        for field, value in expected.items():
            if sample[field] != value:
                raise ReportError(f"{context} {field} differs: {sample[field]} != {value}")
        rows = sample["harts"]
        v2._validate_timing(sample, "mc", rows, context)
        for field in hpm + faults:
            if sample[field] != sum(row[field] for row in rows):
                raise ReportError(f"{context} per-hart sum differs: {field}")
        if sample["idx_after_total"] != sum(row["idx_after"] for row in rows):
            raise ReportError(f"{context} per-hart INDEX sum differs")
        for hart, row in enumerate(rows):
            identity = (sample["sample"], hart, sample["warmup"], sample["repetition"], operations)
            if tuple(row[k] for k in ("sample", "hart", "warmup", "repetition", "operations")) != identity:
                raise ReportError(f"{context} hart {hart} identity/operations differs")
            if (row["scause"], row["done"], row["hfence_done"], row["reset_done"],
                    row["idx_before"], row["idx_reset"]) != (10, 1, sample["sample"] + 1, sample["sample"] + 1, 0, 0):
                raise ReportError(f"{context} hart {hart} terminal/sync/INDEX differs")
            if backend == "wp-dirty":
                f, u, d, t, hf, retry = (row[k] for k in faults)
                if (f > 1 or f != u + d or t > f or hf != f or retry != f or
                        (private and (f, u, d, t) != (1, 1, 0, 1)) or
                        row["idx_after"] != 0 or any(row[k] for k in hpm)):
                    raise ReportError(f"{context} hart {hart} WP accounting/isolation differs")
            else:
                index = row["idx_after"]
                attempts = row["pte_cas_attempts"]
                if (index > 1 or (private and index != 1) or
                        row["d_transitions"] != index or row["committed_appends"] != index or
                        not index <= attempts <= 1 or row["cas_retries"] != attempts - index or
                        row["workload_instret"] != 5 * operations + 5):
                    raise ReportError(f"{context} hart {hart} SHDLT INDEX/HPM/instret differs")
        if backend == "wp-dirty":
            if (sample["unique_faults"] != dirty or sample["pte_transitions"] != dirty or
                    sample["wp_faults"] != dirty + sample["duplicate_faults"]):
                raise ReportError(f"{context} WP canonical accounting differs")


def validate_console(document: dict[str, Any], profile: str, workload: str,
                     value: int | None, harts: int,
                     backend: str) -> dict[str, Any]:
    begin = document.get("begin")
    if begin is None or begin.get("abi") != 2:
        raise ReportError("measurement BEGIN ABI is not timing v2")
    if begin.get("validation_profile") != PROFILE or \
            begin.get("measurement_schema") != WIRE_SCHEMA:
        raise ReportError("measurement BEGIN profile/schema differs")
    for ordinal, row in enumerate(document.get("samples", [])):
        _require_not_collected(row, f"measurement sample {ordinal}")
    for ordinal, row in enumerate(document.get("harts", [])):
        _require_not_collected(row, f"measurement hart {ordinal}")

    if workload in REPEAT_WORKLOADS:
        if profile != "mc":
            raise ReportError("MC REPEAT requires the MC measurement profile")
        rows, metrics = v1.validate_records(document, profile, workload, value, harts,
            backend, 2, workload_name=REPEAT_WORKLOADS[workload])
        _validate_repeat(begin, rows, workload, value, harts, backend)
        validated = {"samples": rows, "wp_fault_metrics": metrics}
    else:
        validated = v2.validate_console(
            document, profile, workload, value, harts, backend)
    samples = []
    for row in validated["samples"]:
        normalized = _normalize_record(row)
        normalized["harts"] = [_normalize_record(hart) for hart in row["harts"]]
        samples.append(normalized)
    normalized_begin = dict(begin)
    return {
        "schema": "shdlt-dirtygen-wp-measurement-samples-v1",
        "status": "PASS", "validation_profile": "measurement",
        "timing_contract_abi": 2, "wire_schema_version": 1,
        "profile": profile, "workload": workload, "value": value,
        "hart_count": harts, "backend": backend,
        "begin": normalized_begin, "samples": samples,
        "wp_fault_metrics": validated["wp_fault_metrics"],
        "end": dict(document["end"]),
    }


def check_trace(stream: TextIO, samples: dict[str, Any], elf: Path) \
        -> dict[str, Any]:
    result = v2.check_trace(stream, samples, elf)
    result["schema"] = "shdlt-dirtygen-wp-measurement-trace-v1"
    result["validation_profile"] = "measurement"
    return result


def trace_not_collected(samples: dict[str, Any]) -> dict[str, Any]:
    result = v2.trace_not_collected(samples)
    result["schema"] = "shdlt-dirtygen-wp-measurement-trace-v1"
    result["validation_profile"] = "measurement"
    return result


if __name__ == "__main__":
    raise SystemExit("Use python3 -m tools.reporting.parse --inputs PLAN --root ROOT; trace/ELF audits are separate")

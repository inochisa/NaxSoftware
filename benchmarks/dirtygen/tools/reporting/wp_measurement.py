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

from tools.shared import mc_access
from tools.inputs import mc_random
from tools.reporting import mc_access_timing as local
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


def insert_fields(fields: tuple[str, ...], after: str, *names: str) -> tuple[str, ...]:
    index = fields.index(after) + 1
    return fields[:index] + names + fields[index:]


REPEAT_BEGIN_FIELDS = insert_fields(MC_BEGIN_FIELDS, "workload", "repeat_operations")
REPEAT_SAMPLE_FIELDS = insert_fields(MC_SAMPLE_FIELDS, "total_operations", "repeat_operations")


ACCESS_BEGIN_FIELDS = insert_fields(MC_BEGIN_FIELDS, "workload", "selection_magic", "rearm_impl",
                                   "pages_per_hart", "stores_per_hart")
RANDOM_BEGIN_FIELDS = insert_fields(ACCESS_BEGIN_FIELDS, "stores_per_hart", "workload_seed",
                                   *mc_random.HASH_FIELDS)
ACCESS_SAMPLE_FIELDS = insert_fields(MC_SAMPLE_FIELDS, "total_operations", "pages_per_hart",
                                     "stores_per_hart", "rearm_mode", "rearm_acks")
for prefix in ("expected_bitmap", "canonical_bitmap"):
    ACCESS_SAMPLE_FIELDS = insert_fields(ACCESS_SAMPLE_FIELDS, prefix + "1",
                                         *(prefix + str(i) for i in range(2, mc_access.CAPACITY // 64)))


def _require_schema(record: dict[str, Any], expected: tuple[str, ...],
                    context: str) -> None:
    v1._require_schema(record, expected, context, uncollected=NOT_COLLECTED_FIELDS)


def parse_console(stream: TextIO, profile: str) -> dict[str, Any]:
    random = profile == "mc-random"
    access = random or profile == "mc-access"
    prefix = SINGLE_PREFIX if profile == "single" else MC_PREFIX
    result: dict[str, Any] = {"begin": None, "samples": [], "harts": [],
                              "end": None, "order": []}
    if access:
        prefix = result["protocol"] = mc_random.PREFIX if random else mc_access.PREFIX
    for raw in stream:
        offset = raw.find(prefix)
        if offset < 0:
            if (access and "SHDLT_DIRTYGEN_" in raw) or (
                    profile == "mc" and "SHDLT_DIRTYGEN_WP_MC_ACCESS_" in raw):
                raise ReportError("mixed MC measurement wire protocols")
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
            if access:
                schema = RANDOM_BEGIN_FIELDS if random else ACCESS_BEGIN_FIELDS
            elif profile == "mc" and fields.get("workload") in REPEAT_WORKLOADS.values():
                schema = REPEAT_BEGIN_FIELDS
            _require_schema(fields, schema, tag)
            result["begin"] = fields
        elif tag == prefix + "_SAMPLE":
            if result["begin"] is None or result["end"] is not None:
                raise ReportError("measurement SAMPLE outside BEGIN/END")
            schema = SINGLE_SAMPLE_FIELDS if profile == "single" else MC_SAMPLE_FIELDS
            if access:
                schema = ACCESS_SAMPLE_FIELDS
            elif profile == "mc" and result["begin"]["workload"] in REPEAT_WORKLOADS.values():
                schema = REPEAT_SAMPLE_FIELDS
            _require_schema(fields, schema, tag)
            result["samples"].append(fields)
            result["order"].append(("sample", fields.get("sample"), None))
        elif profile != "single" and tag == prefix + "_HART":
            if result["begin"] is None or result["end"] is not None:
                raise ReportError("measurement HART outside BEGIN/END")
            if access:
                logs = local.LOG_FIELDS if result["begin"]["harvest_backend"] == "SHDLT" else ()
                _require_schema(fields, insert_fields(MC_HART_FIELDS, "logger_event_errors",
                                                       *logs, *local.LOCAL_FIELDS), tag)
                fields["faults"] = []
            else:
                _require_schema(fields, MC_HART_FIELDS, tag)
            result["harts"].append(fields)
            result["order"].append(("hart", fields.get("sample"),
                                    fields.get("hart")))
        elif access and tag == prefix + "_FAULT":
            _require_schema(fields, local.FAULT_FIELDS, tag)
            if (result["end"] is not None or not result["order"] or
                    result["order"][-1] != ("hart", fields["sample"], fields["hart"])):
                raise ReportError("FAULT must follow its own HART record")
            result["harts"][-1]["faults"].append(fields)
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
    for field in ("rearm_begin", "rearm_end"):
        if normalized.get(field) == "NOT_APPLICABLE":
            status[field] = "NOT_APPLICABLE"
            normalized[field] = None
    normalized["collection_status"] = status
    return normalized


def _validate_mc_workload(begin, samples, workload, operations, harts, backend, access,
                          random_input=None):
    if random_input:
        _, dims, streams, bits = random_input
        pages, capacity = dims["pages_per_hart"], dims["tracked_pages"]
        operations = mc_random.OPERATIONS
        parameters = dict(pages_per_hart=pages, stores_per_hart=operations)
        identity = dict(**mc_random.wire_identity(dims), rearm_impl=mc_access.REARM_ID)
    elif access:
        try:
            dims = mc_access.dimensions(workload, harts, operations)
        except ValueError as error:
            raise ReportError(str(error)) from error
        pages, capacity = dims["pages_per_hart"], dims["tracked_pages"]
        parameters = {"pages_per_hart": pages, "stores_per_hart": operations}
        identity = dict(selection_magic=mc_access.MAGIC, rearm_impl=mc_access.REARM_ID, **parameters)
    else:
        if harts not in (1, 2, 4) or operations not in (1, 8, 128, 4096):
            raise ReportError("invalid MC REPEAT H/R selection")
        pages, capacity = 1, 128
        identity = parameters = {"repeat_operations": operations}
    for field, wanted in identity.items():
        if begin[field] != wanted:
            raise ReportError(f"BEGIN {field} differs from selection")
    private = workload.endswith("-private")
    if not random_input:
        bits = (1 << (pages * (harts if private else 1))) - 1
    dirty = bits.bit_count()
    bitmap = {f"{prefix}{i}": (bits >> (64 * i)) & mc_random.MASK64
              for prefix in ("expected_bitmap", "canonical_bitmap") for i in range(capacity // 64)}
    hpm = ("d_transitions", "committed_appends", "pte_cas_attempts", "cas_retries")
    faults = ("wp_faults", "unique_faults", "duplicate_faults", "pte_transitions",
              "fault_hfences", "retry_count")
    for sample in samples:
        context = f"sample {sample['sample']}"
        expected = {"workload": workload.upper().replace("-", "_"),
                    "harvest_backend": BACKENDS[backend][0], "runtime_mode": BACKENDS[backend][1],
                    "tracked_pages": capacity, "total_operations": harts * operations,
                    **parameters, "distinct_dirty_pages": dirty,
                    "canonical_dirty_pages": dirty, "rearm_pages": dirty,
                    **bitmap,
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
            visited = streams[hart]["visited_pages"] if random_input else pages
            identity = (sample["sample"], hart, sample["warmup"], sample["repetition"], operations)
            if tuple(row[k] for k in ("sample", "hart", "warmup", "repetition", "operations")) != identity:
                raise ReportError(f"{context} hart {hart} identity/operations differs")
            if (row["scause"], row["done"], row["hfence_done"], row["reset_done"],
                    row["idx_before"], row["idx_reset"]) != (10, 1, sample["sample"] + 1, sample["sample"] + 1, 0, 0):
                raise ReportError(f"{context} hart {hart} terminal/sync/INDEX differs")
            if backend == "wp-dirty":
                f, u, d, t, hf, retry = (row[k] for k in faults)
                if (f > visited or f != u + d or t > f or hf != f or retry != f or
                        (private and (f, u, d, t) != (visited, visited, 0, visited)) or
                        row["idx_after"] != 0 or any(row[k] for k in hpm)):
                    raise ReportError(f"{context} hart {hart} WP accounting/isolation differs")
            else:
                index = row["idx_after"]
                attempts = row["pte_cas_attempts"]
                if (index > visited or (private and index != visited) or
                        row["d_transitions"] != index or row["committed_appends"] != index or
                        attempts < index or (not access and attempts > 1) or
                        (access and private and attempts != index) or row["cas_retries"] != attempts - index or
                        row["workload_instret"] != (mc_random.INSTRET if random_input else 5 * operations + 5)):
                    raise ReportError(f"{context} hart {hart} SHDLT INDEX/HPM/instret differs")
        if backend == "wp-dirty":
            if (sample["unique_faults"] != dirty or sample["pte_transitions"] != dirty or
                    sample["wp_faults"] != dirty + sample["duplicate_faults"]):
                raise ReportError(f"{context} WP canonical accounting differs")


def validate_console(document: dict[str, Any], profile: str, workload: str,
                     value: int | None, harts: int,
                     backend: str, *, workload_seed=None) -> dict[str, Any]:
    begin = document.get("begin")
    if begin is None or begin.get("abi") != 2:
        raise ReportError("measurement BEGIN ABI is not timing v2")
    random = profile == "mc-random"
    access = random or profile == "mc-access"
    prefix = mc_random.PREFIX if random else mc_access.PREFIX
    if access and document.get("protocol") != prefix:
        raise ReportError("unsupported MC ACCESS protocol")
    version = mc_access.WIRE_SCHEMA if access else WIRE_SCHEMA
    if begin.get("validation_profile") != PROFILE or \
            begin.get("measurement_schema") != version:
        raise ReportError("measurement BEGIN profile/schema differs")
    for ordinal, row in enumerate(document.get("samples", [])):
        _require_not_collected(row, f"measurement sample {ordinal}")
    for ordinal, row in enumerate(document.get("harts", [])):
        _require_not_collected(row, f"measurement hart {ordinal}")

    random_input = mc_random.inputs(workload, harts, value, workload_seed) if random else None
    if access:
        profile = "mc"
        if not random and workload not in mc_access.WORKLOAD_IDS:
            raise ReportError("invalid MC ACCESS workload")
    if access or workload in REPEAT_WORKLOADS:
        if profile != "mc":
            raise ReportError("MC REPEAT requires the MC measurement profile")
        rows, metrics = v1.validate_records(document, profile, workload, value, harts,
            backend, 2, workload_name=workload.upper().replace("-", "_"),
            tracked_pages=mc_access.CAPACITY if access else 128)
        _validate_mc_workload(begin, rows, workload, value, harts, backend, access, random_input)
        if access:
            for row in rows:
                if random:
                    row.update({k: v for k, v in random_input[1].items() if k not in row})
                local.validate_sample(row)
                row.update(harvest_policy=local.POLICY, fault_timing_scope=local.FAULT_SCOPE,
                           rearm_impl=mc_access.REARM)
        validated = {"samples": rows, "wp_fault_metrics": metrics}
    else:
        validated = v2.validate_console(
            document, profile, workload, value, harts, backend)
    samples = []
    for row in validated["samples"]:
        normalized = _normalize_record(row)
        if access and not random:
            normalized.update(pattern=workload.split("-")[0].upper(), layout=workload.split("-")[1].upper())
        normalized["harts"] = [_normalize_record(hart) for hart in row["harts"]]
        samples.append(normalized)
    normalized_begin = dict(begin)
    return {
        "schema": f"shdlt-dirtygen-wp-measurement-samples-v{version}",
        **({"protocol": prefix} if access else {}),
        **({"workload_seed": workload_seed, "streams": random_input[2]} if random else {}),
        "status": "PASS", "validation_profile": "measurement",
        "timing_contract_abi": 2, "wire_schema_version": version,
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

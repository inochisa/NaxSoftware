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

from tools.reporting import dirtygen_wp_epoch_report as v1
from tools.reporting import dirtygen_wp_epoch_timing_report as v2


RUNS = v2.RUNS
SINGLE_PREFIX = "SHDLT_DIRTYGEN_WP_EPOCH_MEASUREMENT_V1"
MC_PREFIX = "SHDLT_DIRTYGEN_WP_MC_EPOCH_MEASUREMENT_V1"
BACKENDS = v2.BACKENDS
WORKLOADS = v2.WORKLOADS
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


def _require_schema(record: dict[str, Any], expected: tuple[str, ...],
                    context: str) -> None:
    v2._require_schema(record, expected, context)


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
            _require_schema(fields, SINGLE_BEGIN_FIELDS if profile == "single"
                            else MC_BEGIN_FIELDS, tag)
            result["begin"] = fields
        elif tag == prefix + "_SAMPLE":
            if result["begin"] is None or result["end"] is not None:
                raise ReportError("measurement SAMPLE outside BEGIN/END")
            _require_schema(fields, SINGLE_SAMPLE_FIELDS if profile == "single"
                            else MC_SAMPLE_FIELDS, tag)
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


def _v2_record(record: dict[str, Any], fields: tuple[str, ...]) \
        -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name in fields:
        if name == "rearm_errors":
            result[name] = record["rearm_function_errors"]
        elif name == "fault_pte_errors":
            result[name] = record["fault_pte_state_errors"]
        elif name in ("fault_sepc_errors", "register_errors"):
            result[name] = 0
        else:
            result[name] = record[name]
    return result


def _v2_document(document: dict[str, Any], profile: str) -> dict[str, Any]:
    begin = dict(document["begin"] or {})
    begin.pop("validation_profile", None)
    begin.pop("measurement_schema", None)
    sample_fields = (v2.SINGLE_SAMPLE_FIELDS if profile == "single"
                     else v2.MC_SAMPLE_FIELDS)
    return {
        "begin": begin or None,
        "samples": [_v2_record(row, sample_fields)
                    for row in document["samples"]],
        "harts": [_v2_record(row, v2.MC_HART_FIELDS)
                  for row in document["harts"]],
        "end": dict(document["end"]) if document["end"] else None,
        "order": list(document["order"]),
    }


def _normalize_record(record: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(record)
    status: dict[str, str] = {}
    for field in NOT_COLLECTED_FIELDS:
        if field in normalized:
            status[field] = "NOT_COLLECTED"
            normalized[field] = None
    normalized["collection_status"] = status
    return normalized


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

    validated = v2.validate_console(
        _v2_document(document, profile), profile, workload, value, harts,
        backend)
    grouped: dict[int, list[dict[str, Any]]] = {i: [] for i in range(RUNS)}
    for row in document["harts"]:
        grouped[row["sample"]].append(_normalize_record(row))
    samples = []
    for ordinal, row in enumerate(document["samples"]):
        normalized = _normalize_record(row)
        normalized["harts"] = sorted(grouped[ordinal],
                                     key=lambda item: item["hart"])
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


def _validated_samples_view(samples: dict[str, Any]) -> dict[str, Any]:
    profile = samples["profile"]
    sample_fields = (v2.SINGLE_SAMPLE_FIELDS if profile == "single"
                     else v2.MC_SAMPLE_FIELDS)
    begin = dict(samples["begin"])
    begin.pop("validation_profile", None)
    begin.pop("measurement_schema", None)
    rows = []
    harts = []
    order = []
    for row in samples["samples"]:
        raw = dict(row)
        raw.pop("harts", None)
        raw.pop("collection_status", None)
        raw.update({name: NOT_COLLECTED for name in NOT_COLLECTED_FIELDS
                    if name in SINGLE_SAMPLE_FIELDS or
                    name in MC_SAMPLE_FIELDS})
        rows.append(_v2_record(raw, sample_fields))
        order.append(("sample", row["sample"], None))
        for hart in row.get("harts", []):
            hraw = dict(hart)
            hraw.pop("collection_status", None)
            hraw.update({name: NOT_COLLECTED for name in NOT_COLLECTED_FIELDS
                         if name in MC_HART_FIELDS})
            harts.append(_v2_record(hraw, v2.MC_HART_FIELDS))
            order.append(("hart", hart["sample"], hart["hart"]))
    document = {"begin": begin, "samples": rows, "harts": harts,
                "order": order, "end": dict(samples["end"])}
    return v2.validate_console(
        document, profile, samples["workload"], samples["value"],
        samples["hart_count"], samples["backend"])


def check_trace(stream: TextIO, samples: dict[str, Any], elf: Path) \
        -> dict[str, Any]:
    result = v2.check_trace(stream, _validated_samples_view(samples), elf)
    result["schema"] = "shdlt-dirtygen-wp-measurement-trace-v1"
    result["validation_profile"] = "measurement"
    return result


def trace_not_collected(samples: dict[str, Any]) -> dict[str, Any]:
    result = v2.trace_not_collected(_validated_samples_view(samples))
    result["schema"] = "shdlt-dirtygen-wp-measurement-trace-v1"
    result["validation_profile"] = "measurement"
    return result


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
        result = {"schema": "shdlt-dirtygen-wp-measurement-report-v1",
                  "status": "PASS", "validation_profile": "measurement",
                  "samples": samples, "trace": trace}
        payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(payload)
        else:
            sys.stdout.write(payload)
        return 0
    except (OSError, ReportError) as error:
        print(f"dirtygen WP measurement report: FAIL: {error}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

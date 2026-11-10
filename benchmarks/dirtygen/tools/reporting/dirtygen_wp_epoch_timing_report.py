#!/usr/bin/env python3
"""Validate WP_DIRTY/SHDLT epoch timing ABI v2."""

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


RUNS = v1.RUNS
SINGLE_PREFIX = "SHDLT_DIRTYGEN_WP_EPOCH_V2"
MC_PREFIX = "SHDLT_DIRTYGEN_WP_MC_EPOCH_V2"
BACKENDS = v1.BACKENDS
WORKLOADS = v1.WORKLOADS
SINGLE_BEGIN_FIELDS = v1.SINGLE_BEGIN_FIELDS
MC_BEGIN_FIELDS = v1.MC_BEGIN_FIELDS
MC_HART_FIELDS = v1.MC_HART_FIELDS
END_FIELDS = v1.END_FIELDS
BOUNDARY_FIELDS = (
    "quiesce_boundary", "discover_boundary", "harvest_boundary",
    "rearm_boundary", "hfence_boundary", "backend_reset_boundary",
    "resume_boundary",
)
TIMING_FIELDS = (
    "quiesce_cycles", "discover_cycles", "normalize_cycles",
    "rearm_cycles", "hfence_cycles", "backend_reset_cycles",
    "resume_cycles", "harvest_cycles", "pause_cycles", "epoch_cycles",
)
SINGLE_SAMPLE_FIELDS = (
    v1.SINGLE_SAMPLE_FIELDS[:14] + BOUNDARY_FIELDS + TIMING_FIELDS +
    v1.SINGLE_SAMPLE_FIELDS[24:]
)
MC_SAMPLE_FIELDS = (
    v1.MC_SAMPLE_FIELDS[:13] + BOUNDARY_FIELDS[1:] + TIMING_FIELDS +
    v1.MC_SAMPLE_FIELDS[23:]
)
STRING_FIELDS = {"pattern", "workload", "harvest_backend", "runtime_mode"}
ReportError = v1.ReportError
UINT64_MAX = (1 << 64) - 1


def _integer(record: dict[str, Any], field: str, context: str) -> int:
    value = v1._integer(record, field, context)
    if value > UINT64_MAX:
        raise ReportError(f"{context} {field} exceeds unsigned 64-bit range")
    return value


def _require_schema(record: dict[str, Any], expected: tuple[str, ...],
                    context: str) -> None:
    v1._require_schema(record, expected, context)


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
            raise ReportError(f"unknown WP timing record {tag}")
    return result


def _legacy_sample(sample: dict[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    combined_harvest = sum(_integer(sample, name, "v2 sample") for name in (
        "discover_cycles", "normalize_cycles", "rearm_cycles",
        "hfence_cycles", "backend_reset_cycles"))
    result: dict[str, Any] = {}
    for field in fields:
        if field == "clear_d_cycles":
            result[field] = sample["rearm_cycles"]
        elif field == "harvest_cycles":
            result[field] = combined_harvest
        else:
            result[field] = sample[field]
    return result


def _legacy_document(document: dict[str, Any], profile: str) -> dict[str, Any]:
    begin = dict(document["begin"] or {})
    if begin:
        begin["abi"] = 1
        begin = {name: begin[name] for name in
                 (v1.SINGLE_BEGIN_FIELDS if profile == "single"
                  else v1.MC_BEGIN_FIELDS)}
    sample_fields = (v1.SINGLE_SAMPLE_FIELDS if profile == "single"
                     else v1.MC_SAMPLE_FIELDS)
    return {
        "begin": begin or None,
        "samples": [_legacy_sample(sample, sample_fields)
                    for sample in document["samples"]],
        "harts": [dict(row) for row in document["harts"]],
        "end": dict(document["end"]) if document["end"] else None,
        "order": list(document["order"]),
    }


def _validate_timing(sample: dict[str, Any], profile: str,
                     harts: list[dict[str, Any]], context: str) -> None:
    for field in BOUNDARY_FIELDS + TIMING_FIELDS:
        _integer(sample, field, context)
    ordered = [_integer(sample, field, context) for field in BOUNDARY_FIELDS]
    if any(right < left for left, right in zip(ordered, ordered[1:])):
        raise ReportError(f"{context} timing boundaries are reversed")
    quiesce, discover, harvest, rearm, hfence, reset, resume = ordered
    workload = _integer(sample, "workload_cycles", context)
    if profile == "single":
        start = _integer(sample, "workload_cycle_start", context)
        end = _integer(sample, "workload_cycle_end", context)
        if end < start or end - start != workload or quiesce < end:
            raise ReportError(f"{context} single workload/quiesce boundary differs")
        expected_quiesce = quiesce - end
    else:
        start = _integer(sample, "hart0_cycle_start", context)
        if not harts:
            raise ReportError(f"{context} has no hart timing records")
        local = []
        for row in harts:
            hctx = f"{context} hart {row.get('hart')}"
            cycle_start = _integer(row, "cycle_start", hctx)
            cycle_end = _integer(row, "cycle_end", hctx)
            local_cycles = _integer(row, "workload_cycles", hctx)
            instret_start = _integer(row, "instret_start", hctx)
            instret_end = _integer(row, "instret_end", hctx)
            instret = _integer(row, "workload_instret", hctx)
            if (cycle_end < cycle_start or
                    cycle_end - cycle_start != local_cycles or
                    instret_end < instret_start or
                    instret_end - instret_start != instret):
                raise ReportError(f"{hctx} local counter delta differs")
            local.append(local_cycles)
        if start != _integer(harts[0], "cycle_start", context + " hart0"):
            raise ReportError(f"{context} hart0 start boundary differs")
        if workload != max(local) or quiesce < start or \
                quiesce - start < workload:
            raise ReportError(f"{context} MC workload/quiesce boundary differs")
        expected_quiesce = quiesce - start - workload

    expected = {
        "quiesce_cycles": expected_quiesce,
        "discover_cycles": discover - quiesce,
        "normalize_cycles": harvest - discover,
        "harvest_cycles": harvest - quiesce,
        "rearm_cycles": rearm - harvest,
        "hfence_cycles": hfence - rearm,
        "backend_reset_cycles": reset - hfence,
        "resume_cycles": resume - reset,
    }
    for field, value in expected.items():
        if _integer(sample, field, context) != value:
            raise ReportError(f"{context} {field} boundary identity failed")
    pause = sum(expected[name] for name in (
        "quiesce_cycles", "harvest_cycles", "rearm_cycles",
        "hfence_cycles", "backend_reset_cycles", "resume_cycles"))
    epoch = workload + pause
    if _integer(sample, "pause_cycles", context) != pause:
        raise ReportError(f"{context} pause identity failed")
    if (_integer(sample, "epoch_cycles", context) != epoch or
            resume < start or epoch != resume - start):
        raise ReportError(f"{context} epoch boundary identity failed")


def validate_console(document: dict[str, Any], profile: str, workload: str,
                     value: int | None, harts: int,
                     backend: str) -> dict[str, Any]:
    begin = document.get("begin")
    if begin is None or begin.get("abi") != 2:
        raise ReportError("WP timing BEGIN ABI is not v2")
    grouped: dict[int, list[dict[str, Any]]] = {sample: [] for sample in range(RUNS)}
    for row in document["harts"]:
        sample = _integer(row, "sample", "HART")
        if sample not in grouped:
            raise ReportError(f"HART sample ordinal {sample} is out of range")
        grouped[sample].append(row)
    for ordinal, raw in enumerate(document["samples"]):
        rows = sorted(grouped[ordinal], key=lambda row: row["hart"])
        _validate_timing(raw, profile, rows, f"sample {ordinal}")
    legacy = v1.validate_console(
        _legacy_document(document, profile), profile, workload, value, harts,
        backend)
    samples = []
    for ordinal, raw in enumerate(document["samples"]):
        sample = dict(raw)
        rows = sorted(grouped[ordinal], key=lambda row: row["hart"])
        if profile == "mc" and backend == "shdlt":
            for row in rows:
                expected_instret = 5 * row["operations"] + 5
                if row["workload_instret"] != expected_instret:
                    raise ReportError(
                        f"sample {ordinal} hart {row['hart']} SHDLT instret differs")
        sample["harts"] = rows
        samples.append(sample)
    return {
        "schema": "shdlt-dirtygen-wp-epoch-timing-samples-v2",
        "status": "PASS", "profile": profile, "workload": workload,
        "value": value, "hart_count": harts, "backend": backend,
        "begin": dict(document["begin"]), "samples": samples,
        "wp_fault_metrics": legacy["wp_fault_metrics"],
        "end": dict(document["end"]),
    }


def check_trace(stream: TextIO, samples: dict[str, Any], elf: Path) -> dict[str, Any]:
    result = v1.check_trace(stream, samples, elf)
    result["schema"] = "shdlt-dirtygen-wp-epoch-timing-trace-v2"
    return result


def trace_not_collected(samples: dict[str, Any]) -> dict[str, Any]:
    result = v1.trace_not_collected(samples)
    result["schema"] = "shdlt-dirtygen-wp-epoch-timing-trace-v2"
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
        result = {"schema": "shdlt-dirtygen-wp-epoch-timing-report-v2",
                  "status": "PASS", "samples": samples, "trace": trace}
        payload = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(payload)
        else:
            sys.stdout.write(payload)
        return 0
    except (OSError, ReportError) as error:
        print(f"dirtygen WP timing report: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

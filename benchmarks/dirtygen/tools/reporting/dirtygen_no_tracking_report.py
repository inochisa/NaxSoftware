#!/usr/bin/env python3
"""Validate legacy-B0 firmware and export workload-only NO_TRACKING data."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import csv
import json
import statistics
import sys
from pathlib import Path
from typing import Any, TextIO

from tools.reporting import dirtygen_perf_mc_report as mc_report
from tools.reporting import dirtygen_perf_report as single_report


SCHEMA = "shdlt-dirtygen-no-tracking-reference-v1"
RUNS = 6
MEASURED = 5
NOT_APPLICABLE = (
    "quiesce_cycles", "discover_cycles", "normalize_cycles",
    "harvest_cycles", "rearm_cycles", "hfence_cycles",
    "backend_reset_cycles", "resume_cycles", "pause_cycles",
    "epoch_cycles",
)
SINGLE_CONFIGS = {
    ("unique", 1): 0,
    ("unique", 8): 4,
    ("unique", 32): 8,
    ("unique", 128): 12,
    ("repeat", 1): 16,
    ("repeat", 8): 20,
    ("repeat", 128): 24,
    ("repeat", 4096): 28,
}
MC_WORKLOADS = {
    "private-strong": "PRIVATE_STRONG",
    "private-weak": "PRIVATE_WEAK",
    "same-pte": "SAME_PTE",
}


class ReferenceError(RuntimeError):
    pass


def summarize(values: list[int]) -> dict[str, int | float]:
    if not values:
        raise ReferenceError("cannot summarize an empty value set")
    median = statistics.median(values)
    quartiles = statistics.quantiles(values, n=4, method="inclusive")
    return {
        "count": len(values),
        "min": min(values),
        "median": median,
        "max": max(values),
        "mad": statistics.median(abs(value - median) for value in values),
        "iqr_inclusive": quartiles[2] - quartiles[0],
        "q1_inclusive": quartiles[0],
        "q3_inclusive": quartiles[2],
    }


def _base_document(profile: str, workload: str, value: int | None,
                   hart_count: int, source_abi: int) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "status": "PASS",
        "backend": "NO_TRACKING",
        "profile": profile,
        "workload": workload,
        "value": value,
        "hart_count": hart_count,
        "source_uart_abi": source_abi,
        "timing_scope": "GUEST_WORKLOAD_ONLY",
        "epoch_protocol": False,
        "dirty_epoch_metrics": {
            "status": "NOT_APPLICABLE",
            "metrics": list(NOT_APPLICABLE),
            "reason": "NO_DIRTY_EPOCH_PROTOCOL",
        },
    }


def _single(stream: TextIO, workload: str, value: int,
            hart_count: int) -> dict[str, Any]:
    if hart_count != 1 or (workload, value) not in SINGLE_CONFIGS:
        raise ReferenceError("invalid single NO_TRACKING selection")
    config = SINGLE_CONFIGS[(workload, value)]
    parsed = single_report.parse_lines(stream)
    parsed.validate("isolated", "isolated", config)
    samples = []
    for row in parsed.samples:
        if row["baseline"] != "B0" or row["initial_d"] != 1 or \
                row["logger_enabled"] != 0:
            raise ReferenceError("single source is not the B0 no-tracking mode")
        for name in ("idx_before", "idx_after", "valid_log_entries",
                     "expected_log_entries", "actual_d_transitions"):
            if row[name] != 0:
                raise ReferenceError(f"single NO_TRACKING {name} must be zero")
        samples.append({
            "sample": len(samples),
            "warmup": row["warmup"],
            "repetition": row["repetition"],
            "workload_cycles": row["workload_cycles"],
            "workload_instret": row["workload_instret"],
            "operations": row["operations"],
            "pages": row["pages"],
            "hart_cycles": [row["workload_cycles"]],
            "hart_instret": [row["workload_instret"]],
        })
    document = _base_document("single", workload, value, 1, 1)
    document.update({"samples": samples, "raw_samples": RUNS,
                     "measured_samples": MEASURED})
    return document


def _mc(stream: TextIO, workload: str, value: int | None,
        hart_count: int) -> dict[str, Any]:
    if value is not None or workload not in MC_WORKLOADS or \
            hart_count not in (1, 2, 4):
        raise ReferenceError("invalid MC NO_TRACKING selection")
    parsed = mc_report.parse_lines(stream)
    parsed.validate(hart_count, MC_WORKLOADS[workload], "B0")
    by_sample: dict[int, list[dict[str, int | str]]] = {}
    for row in parsed.harts:
        by_sample.setdefault(int(row["sample"]), []).append(row)
        for name in ("idx_before", "idx_after", "idx_delta",
                     "expected_idx_delta", "valid_log_entries",
                     "d_transitions", "committed_appends",
                     "pte_cas_attempts", "cas_retries"):
            if row[name] != 0:
                raise ReferenceError(f"MC NO_TRACKING {name} must be zero")
    samples = []
    for row in parsed.samples:
        sample = int(row["sample"])
        if row["baseline"] != "B0":
            raise ReferenceError("MC source is not the B0 no-tracking mode")
        for name in ("expected_log_entries", "actual_log_entries",
                     "d_transitions", "committed_appends",
                     "pte_cas_attempts", "cas_retries"):
            if row[name] != 0:
                raise ReferenceError(f"MC NO_TRACKING {name} must be zero")
        harts = sorted(by_sample[sample], key=lambda item: int(item["hart"]))
        samples.append({
            "sample": sample,
            "warmup": row["warmup"],
            "repetition": row["repetition"],
            "workload_cycles": row["max_local_cycles"],
            "workload_instret": None,
            "operations": row["total_operations"],
            "pages": row["distinct_dirty_pages"],
            "hart_cycles": [item["workload_cycles"] for item in harts],
            "hart_instret": [item["workload_instret"] for item in harts],
        })
    document = _base_document("mc", workload, None, hart_count, 2)
    document.update({"samples": samples, "raw_samples": RUNS,
                     "measured_samples": MEASURED})
    return document


def parse_and_validate(stream: TextIO, profile: str, workload: str,
                       value: int | None, hart_count: int) -> dict[str, Any]:
    try:
        if profile == "single":
            if value is None:
                raise ReferenceError("single selection requires a value")
            document = _single(stream, workload, value, hart_count)
        elif profile == "mc":
            document = _mc(stream, workload, value, hart_count)
        else:
            raise ReferenceError(f"unknown profile {profile!r}")
    except (single_report.ReportError, mc_report.ReportError) as error:
        raise ReferenceError(str(error)) from error
    validate_reference(document)
    return document


def validate_reference(document: dict[str, Any]) -> None:
    if document.get("schema") != SCHEMA or document.get("status") != "PASS":
        raise ReferenceError("invalid NO_TRACKING reference schema/status")
    if document.get("backend") != "NO_TRACKING" or \
            document.get("timing_scope") != "GUEST_WORKLOAD_ONLY" or \
            document.get("epoch_protocol") is not False:
        raise ReferenceError("invalid NO_TRACKING timing contract")
    dirty = document.get("dirty_epoch_metrics")
    if not isinstance(dirty, dict) or dirty.get("status") != "NOT_APPLICABLE" or \
            dirty.get("metrics") != list(NOT_APPLICABLE):
        raise ReferenceError("dirty epoch metrics are not explicitly inapplicable")
    for name in NOT_APPLICABLE:
        if name in document and isinstance(document[name], (int, float)):
            raise ReferenceError(f"NO_TRACKING must not publish numeric {name}")
    samples = document.get("samples")
    if not isinstance(samples, list) or len(samples) != RUNS:
        raise ReferenceError("NO_TRACKING requires six ordered samples")
    for ordinal, row in enumerate(samples):
        expected = (1, 0) if ordinal == 0 else (0, ordinal - 1)
        if row.get("sample") != ordinal or \
                (row.get("warmup"), row.get("repetition")) != expected:
            raise ReferenceError("NO_TRACKING sample order differs")
        for name in NOT_APPLICABLE:
            if name in row:
                raise ReferenceError(f"sample must not contain {name}")
        for name in ("workload_cycles", "operations", "pages"):
            if not isinstance(row.get(name), int) or row[name] < 0:
                raise ReferenceError(f"sample has invalid {name}")


def summary_document(document: dict[str, Any]) -> dict[str, Any]:
    validate_reference(document)
    measured = [row for row in document["samples"] if row["warmup"] == 0]
    return {
        "schema": "shdlt-dirtygen-no-tracking-summary-v1",
        "status": "PASS",
        "backend": "NO_TRACKING",
        "profile": document["profile"],
        "workload": document["workload"],
        "value": document["value"],
        "hart_count": document["hart_count"],
        "timing_scope": "GUEST_WORKLOAD_ONLY",
        "epoch_protocol": False,
        "measured_samples": len(measured),
        "workload_cycles": summarize(
            [int(row["workload_cycles"]) for row in measured]),
        "dirty_epoch_metrics": document["dirty_epoch_metrics"],
    }


def write_outputs(document: dict[str, Any], output: Path) -> None:
    validate_reference(document)
    output.mkdir(parents=True, exist_ok=True)
    summary = summary_document(document)
    (output / "samples.json").write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n")
    (output / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n")
    fields = ("sample", "warmup", "repetition", "workload_cycles",
              "workload_instret", "operations", "pages")
    with (output / "samples.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows({name: row[name] for name in fields}
                         for row in document["samples"])
    stats = summary["workload_cycles"]
    summary_fields = (
        "profile", "workload", "value", "hart_count", "measured_samples",
        "count", "min", "median", "max", "mad", "q1_inclusive",
        "q3_inclusive", "iqr_inclusive", "timing_scope", "epoch_protocol",
    )
    summary_row = {
        "profile": summary["profile"], "workload": summary["workload"],
        "value": summary["value"], "hart_count": summary["hart_count"],
        "measured_samples": summary["measured_samples"], **stats,
        "timing_scope": summary["timing_scope"],
        "epoch_protocol": summary["epoch_protocol"],
    }
    with (output / "summary.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=summary_fields)
        writer.writeheader()
        writer.writerow(summary_row)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("console", type=Path)
    parser.add_argument("--profile", choices=("single", "mc"), required=True)
    parser.add_argument("--workload", required=True)
    parser.add_argument("--value", type=int)
    parser.add_argument("--hart-count", type=int, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        with args.console.open(errors="replace") as stream:
            document = parse_and_validate(
                stream, args.profile, args.workload, args.value,
                args.hart_count)
        if args.output:
            write_outputs(document, args.output)
        else:
            json.dump(document, sys.stdout, indent=2, sort_keys=True)
            print()
        return 0
    except (OSError, ReferenceError) as error:
        print(f"dirtygen NO_TRACKING report: FAIL: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

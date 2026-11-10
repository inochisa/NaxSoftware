#!/usr/bin/env python3
"""Strict H1 random epoch/reference UART validator; never accepts old ABIs."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any, TextIO

from tools.reporting import dirtygen_perf_report as perf
from tools.reporting import dirtygen_wp_measurement_report as measurement
from tools.reporting import dirtygen_wp_epoch_timing_report as timing

EPOCH_PREFIX = "SHDLT_DIRTYGEN_H1_RANDOM_EPOCH_V1"
REFERENCE_PREFIX = "SHDLT_DIRTYGEN_H1_RANDOM_REFERENCE_V1"
INPUT_FIELDS = ("workload_seed", "simulation_seed", "generator_version",
                "burst_x_min", "burst_x_max", "sequence_sha256_0",
                "sequence_sha256_1", "sequence_sha256_2",
                "sequence_sha256_3")
REFERENCE_INPUT_FIELDS = ("workload_seed", "simulation_seed",
                          "generator_version", "sequence_sha256_0",
                          "sequence_sha256_1", "sequence_sha256_2",
                          "sequence_sha256_3")
NOT_COLLECTED = ("full_pte_template_errors", "register_errors",
                 "rearm_prestate_errors", "rearm_readback_errors")
PATTERNS = {"UNIFORM_RANDOM", "ROUND_ROBIN_BURST", "RANDOM_BURST"}


class RandomReportError(ValueError):
    pass


def insert_after(fields: tuple[str, ...], anchor: str,
                 added: tuple[str, ...]) -> tuple[str, ...]:
    index = fields.index(anchor) + 1
    return fields[:index] + added + fields[index:]


EPOCH_BEGIN_FIELDS = insert_after(
    ("abi", "validation_profile", "random_schema", *measurement.SINGLE_BEGIN_FIELDS[3:]),
    "operations", INPUT_FIELDS)
EPOCH_SAMPLE_FIELDS = insert_after(measurement.SINGLE_SAMPLE_FIELDS,
                                   "operations", INPUT_FIELDS)
REFERENCE_BEGIN_FIELDS = ("abi", "timing_scope", "comparison_role",
                          *REFERENCE_INPUT_FIELDS, "configs", "samples")
REFERENCE_SAMPLE_FIELDS = insert_after(perf.SAMPLE_FIELDS, "operations",
                                       REFERENCE_INPUT_FIELDS)
EPOCH_END_FIELDS = ("samples", "failures", "status")
REFERENCE_END_FIELDS = ("configs", "samples", "failures", "status")


def load_input(input_dir: Path) -> dict[str, Any]:
    meta = json.loads((input_dir / "input.json").read_text())
    oracle = json.loads((input_dir / "oracle.json").read_text())
    data = (input_dir / "page_ids.bin").read_bytes()
    if len(data) != 1024 or hashlib.sha256(data).hexdigest() != meta["sequence_sha256"]:
        raise RandomReportError("frozen sequence length/hash differs")
    pages = struct.unpack("<512H", data)
    if any(page >= 128 for page in pages):
        raise RandomReportError("frozen sequence has an out-of-range page")
    bitmap = [0, 0]
    last = [0] * 128
    for index, page in enumerate(pages):
        bitmap[page >> 6] |= 1 << (page & 63)
        last[page] = index + 1
    if sum(word.bit_count() for word in bitmap) != oracle["distinct_dirty_pages"]:
        raise RandomReportError("oracle dirty-page count differs from sequence")
    return {"meta": meta, "oracle": oracle, "bitmap": bitmap,
            "last_values": last, "sequence_sha256": meta["sequence_sha256"]}


def parse_console(stream: TextIO, *, reference: bool) -> dict[str, Any]:
    prefix = REFERENCE_PREFIX if reference else EPOCH_PREFIX
    schema = {
        "BEGIN": REFERENCE_BEGIN_FIELDS if reference else EPOCH_BEGIN_FIELDS,
        "SAMPLE": REFERENCE_SAMPLE_FIELDS if reference else EPOCH_SAMPLE_FIELDS,
        "END": REFERENCE_END_FIELDS if reference else EPOCH_END_FIELDS,
    }
    result: dict[str, Any] = {"begin": None, "samples": [], "end": None}
    for raw in stream:
        offset = raw.find(prefix)
        if offset < 0:
            continue
        tokens = raw[offset:].strip().split()
        suffix = tokens[0][len(prefix) + 1:]
        if tokens[0] != f"{prefix}_{suffix}" or suffix not in schema:
            raise RandomReportError("unknown random UART record")
        try:
            fields = measurement.v1.legacy.parse_fields(tokens[1:], tokens[0])
        except measurement.v1.legacy.ReportError as error:
            raise RandomReportError(str(error)) from error
        if tuple(fields) != schema[suffix]:
            raise RandomReportError(f"{suffix} field set/order differs")
        if suffix == "BEGIN":
            if result["begin"] is not None or result["samples"]:
                raise RandomReportError("duplicate/late BEGIN")
            result["begin"] = fields
        elif suffix == "SAMPLE":
            if result["begin"] is None or result["end"] is not None:
                raise RandomReportError("SAMPLE outside BEGIN/END")
            result["samples"].append(fields)
        elif suffix == "END":
            if result["begin"] is None or result["end"] is not None:
                raise RandomReportError("duplicate/early END")
            result["end"] = fields
    if result["begin"] is None or result["end"] is None:
        raise RandomReportError("random BEGIN/END missing")
    return result


def _validate_identity(row: dict[str, Any], frozen: dict[str, Any],
                       *, reference: bool) -> None:
    meta = frozen["meta"]
    for field, value in (("workload_seed", meta["workload_seed"]),
                         ("simulation_seed", 2),
                         ("generator_version", 1)):
        if row[field] != value:
            raise RandomReportError(f"{field} differs from frozen input")
    if not reference and (row["burst_x_min"], row["burst_x_max"]) != (1, 8):
        raise RandomReportError("burst range differs")
    reported = b"".join(row[f"sequence_sha256_{index}"].to_bytes(8, "little")
                        for index in range(4))
    if reported.hex() != frozen["sequence_sha256"]:
        raise RandomReportError("UART sequence hash differs")


def validate_console(document: dict[str, Any], frozen: dict[str, Any],
                     *, backend: str | None = None,
                     reference: bool = False) -> dict[str, Any]:
    begin, rows, end = document["begin"], document["samples"], document["end"]
    meta = frozen["meta"]
    expected_end = ({"configs": 1, "samples": 6, "failures": 0, "status": 0}
                    if reference else
                    {"samples": 6, "failures": 0, "status": 0})
    if len(rows) != 6 or end != expected_end:
        raise RandomReportError("sample count/end status differs")
    _validate_identity(begin, frozen, reference=reference)
    if reference:
        if (begin["abi"], begin["timing_scope"], begin["comparison_role"],
                begin["configs"], begin["samples"]) != (
                1, "GUEST_WORKLOAD_ONLY", "REFERENCE_ONLY", 1, 6):
            raise RandomReportError("reference BEGIN contract differs")
    elif (begin["abi"], begin["validation_profile"],
          begin["random_schema"], begin["hart_count"],
          begin["tracked_pages"], begin["dirty_pages"],
          begin["operations"], begin["pattern"]) != (
          2, "MEASUREMENT", 1, 1, 128, 128, 512, meta["pattern"]):
        raise RandomReportError("epoch BEGIN contract differs")
    if not reference and begin["harvest_backend"] != backend:
        raise RandomReportError("backend differs")

    normalized = []
    bitmap = frozen["bitmap"]
    dirty = sum(word.bit_count() for word in bitmap)
    for ordinal, row in enumerate(rows):
        _validate_identity(row, frozen, reference=reference)
        if (row["warmup"], row["repetition"]) != (
                1 if ordinal == 0 else 0, max(0, ordinal - 1)):
            raise RandomReportError("sample order/warmup differs")
        if row["pattern"] != meta["pattern"] or row["operations"] != 512:
            raise RandomReportError("sample pattern/operations differ")
        if reference:
            for key, expected in (("config", 0), ("baseline", "B0"),
                                  ("logger_enabled", 0), ("initial_d", 1),
                                  ("pages", 128), ("actual_dirty_pages", 128),
                                  ("expected_dirty_pages", 128),
                                  ("buffer_capacity", 512),
                                  ("expected_cause", 10),
                                  ("actual_cause", 10),
                                  ("idx_before", 0), ("idx_after", 0),
                                  ("valid_log_entries", 0),
                                  ("actual_d_transitions", 0),
                                  ("data_errors", 0), ("pte_errors", 0),
                                  ("status", 0)):
                if row[key] != expected:
                    raise RandomReportError(f"reference {key} differs")
            for key in ("expected_log_entries", "expected_d_transitions",
                        "unique", "missing", "extra", "duplicates",
                        "pte_missing", "pte_extra", "buffer_errors",
                        "control_errors", "initial_pte_errors",
                        "unexpected_traps", "expected_log_bitmap0",
                        "expected_log_bitmap1", "actual_log_bitmap0",
                        "actual_log_bitmap1"):
                if row[key] != 0:
                    raise RandomReportError(f"reference {key} is nonzero")
            for key in ("expected_pte_bitmap0", "expected_pte_bitmap1",
                        "actual_pte_bitmap0", "actual_pte_bitmap1"):
                if row[key] != (1 << 64) - 1:
                    raise RandomReportError(f"reference {key} differs")
            if row["workload_cycles"] <= 0 or row["workload_instret"] <= 0:
                raise RandomReportError("reference workload counter is empty")
            for key in ("prepare_cycles", "collect_cycles", "epoch_cycles"):
                if row[key] != "NOT_APPLICABLE":
                    raise RandomReportError(f"reference {key} is not N/A")
            normalized.append({"sample": ordinal, "warmup": row["warmup"],
                               "repetition": row["repetition"],
                               "workload_cycles": row["workload_cycles"],
                               "workload_instret": row["workload_instret"],
                               "epoch_cycles": None})
            continue
        try:
            timing._validate_timing(row, "single", [], f"random sample {ordinal}")
        except timing.ReportError as error:
            raise RandomReportError(str(error)) from error
        for key, expected in (("sample", ordinal), ("hart_count", 1),
                              ("tracked_pages", 128), ("dirty_pages", dirty),
                              ("canonical_dirty_pages", dirty),
                              ("expected_bitmap0", bitmap[0]),
                              ("expected_bitmap1", bitmap[1]),
                              ("canonical_bitmap0", bitmap[0]),
                              ("canonical_bitmap1", bitmap[1]),
                              ("rearm_pages", dirty), ("hfence_acks", 1),
                              ("reset_acks", 1), ("actual_cause", 10),
                              ("status", 0)):
            if row[key] != expected:
                raise RandomReportError(f"epoch {key} differs")
        for key in ("missing", "extra", "duplicates", "idx_before",
                    "idx_reset", "pte_entries_scanned", "invalid_log_entries",
                    "reserved_bit_errors", "index_errors", "initial_pte_errors",
                    "pte_errors", "data_errors", "control_errors",
                    "rearm_function_errors", "timing_errors", "fault_gpa_errors",
                    "fault_sepc_errors", "fault_pte_state_errors",
                    "logger_event_errors"):
            if row[key] != 0:
                raise RandomReportError(f"epoch {key} is nonzero")
        for key in NOT_COLLECTED:
            if row[key] != "NOT_COLLECTED":
                raise RandomReportError(f"{key} falsely collected")
        if backend == "WP_DIRTY":
            for key in ("wp_faults", "unique_faults", "pte_transitions",
                        "fault_hfences", "retry_count", "reprotect_pages"):
                if row[key] != dirty:
                    raise RandomReportError(f"WP {key} differs")
            for key in ("duplicate_faults", "idx_after", "raw_log_entries",
                        "committed_log_entries"):
                if row[key] != 0:
                    raise RandomReportError(f"WP {key} nonzero")
        elif backend == "SHDLT":
            for key in ("idx_after", "raw_log_entries", "committed_log_entries"):
                if row[key] != dirty:
                    raise RandomReportError(f"SHDLT {key} differs")
            for key in ("wp_faults", "unique_faults", "duplicate_faults",
                        "pte_transitions", "fault_hfences", "retry_count"):
                if row[key] != 0:
                    raise RandomReportError(f"SHDLT {key} nonzero")
        else:
            raise RandomReportError("invalid backend")
        normalized_row = dict(row)
        for key in NOT_COLLECTED:
            normalized_row[key] = None
        normalized_row["collection_status"] = {
            key: "NOT_COLLECTED" for key in NOT_COLLECTED}
        normalized.append(normalized_row)
    return {"schema": "shdlt-dirtygen-h1-random-reference-v1" if reference
            else "shdlt-dirtygen-h1-random-epoch-v1", "status": "PASS",
            "pattern": meta["pattern"], "workload_seed": meta["workload_seed"],
            "simulation_seed": 2, "sequence_sha256": frozen["sequence_sha256"],
            "distinct_dirty_pages": dirty, "backend": "NO_TRACKING" if reference
            else backend, "timing_scope": "GUEST_WORKLOAD_ONLY" if reference
            else "EPOCH_V2", "samples": normalized}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--console", type=Path, required=True)
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--backend", choices=("WP_DIRTY", "SHDLT", "NO_TRACKING"),
                        required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    reference = args.backend == "NO_TRACKING"
    with args.console.open() as stream:
        document = parse_console(stream, reference=reference)
    result = validate_console(document, load_input(args.input_dir),
                              backend=args.backend, reference=reference)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()

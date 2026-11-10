#!/usr/bin/env python3
"""Independently derive the H1 random-page oracle from saved page IDs."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import itertools
import json
import struct
from pathlib import Path


SCHEMA = "shdlt-dirtygen-h1-page-sequence-oracle-v1"
PATTERNS = {"UNIFORM_RANDOM": 2, "ROUND_ROBIN_BURST": 3,
            "RANDOM_BURST": 4}
from tools.shared.input_files import read


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _actual_runs(pages: tuple[int, ...]) -> list[int]:
    return [sum(1 for _ in group) for _, group in itertools.groupby(pages)]


def audit_case(directory: Path, pattern: str, seed: int) -> dict:
    input_path = directory / "input.json"
    burst_path = directory / "burst.json"
    raw_path = directory / "page_ids.bin"
    metadata = json.loads(input_path.read_text(encoding="utf-8"))
    burst = json.loads(burst_path.read_text(encoding="utf-8"))
    raw = raw_path.read_bytes()
    if (metadata["pattern"], metadata["pattern_id"], metadata["workload_seed"]) != (
            pattern, PATTERNS[pattern], seed):
        raise ValueError("input identity differs from selected case")
    pages, operations = metadata["tracked_pages"], metadata["operations"]
    lo, hi = metadata["burst_x_uniform_integer"]
    _require(2 <= pages <= 128 and operations > 0 and 1 <= lo <= hi,
             "invalid input dimensions for the two-word oracle ABI")
    _require(len(raw) == operations * 2, "bad sequence byte count")
    page_ids = struct.unpack(f"<{operations}H", raw)
    _require(all(page < pages for page in page_ids), "out-of-range page ID")

    runs = _actual_runs(page_ids)
    switches = len(runs) - 1
    _require(burst.get("schema") ==
             "shdlt-dirtygen-h1-page-sequence-bursts-v1",
             f"{directory.name}: bad burst schema")
    if pattern == "UNIFORM_RANDOM":
        for field in ("requested_lengths", "executed_lengths",
                      "segment_pages", "last_segment_truncated"):
            _require(burst.get(field) == "NOT_APPLICABLE",
                     f"{directory.name}: {field} is not applicable")
        _require(burst.get("requested_burst_mean") is None and
                 burst.get("executed_burst_mean") is None,
                 f"{directory.name}: fabricated uniform burst mean")
    else:
        requested = burst.get("requested_lengths")
        executed = burst.get("executed_lengths")
        segment_pages = burst.get("segment_pages")
        _require(isinstance(requested, list) and requested and
                 isinstance(executed, list) and
                 isinstance(segment_pages, list) and
                 len(requested) == len(executed) == len(segment_pages),
                 f"{directory.name}: malformed burst segments")
        _require(all(type(length) is int and lo <= length <= hi
                     for length in requested) and
                 all(type(length) is int and length >= 1
                     for length in executed) and
                 all(type(page) is int and 0 <= page < pages
                     for page in segment_pages),
                 f"{directory.name}: invalid burst value")
        _require(sum(executed) == operations and
                 all(executed[i] == requested[i]
                     for i in range(len(requested) - 1)) and
                 1 <= executed[-1] <= requested[-1],
                 f"{directory.name}: invalid final-burst truncation")
        reconstructed = tuple(page for page, length in
                              zip(segment_pages, executed)
                              for _ in range(length))
        _require(reconstructed == page_ids,
                 f"{directory.name}: burst expansion differs from array")
        if pattern == "ROUND_ROBIN_BURST":
            _require(all(page == index % pages
                         for index, page in enumerate(segment_pages)),
                     f"{directory.name}: round-robin order differs")
        else:
            _require(all(a != b for a, b in
                         zip(segment_pages, segment_pages[1:])),
                     f"{directory.name}: random burst did not switch page")
    last_i: list[int | None] = [None] * pages
    for index, page in enumerate(page_ids):
        last_i[page] = index
    bitmap0 = sum(1 << page for page in range(min(64, pages))
                  if last_i[page] is not None)
    bitmap1 = sum(1 << (page - 64) for page in range(64, pages)
                  if last_i[page] is not None)
    dirty = sum(index is not None for index in last_i)
    return {
        "schema": SCHEMA, "pattern": pattern, "workload_seed": seed,
        "sequence_sha256": metadata["sequence_sha256"],
        "operations": len(page_ids), "tracked_pages": pages,
        "expected_bitmap0": bitmap0, "expected_bitmap1": bitmap1,
        "distinct_dirty_pages": dirty,
        "last_i": last_i,
        "expected_values": [index + 1 if index is not None else None
                            for index in last_i],
        "unvisited_pages": [page for page, index in enumerate(last_i)
                            if index is None],
        "actual_run_lengths": runs,
        "burst_x_actual_mean": sum(runs) / len(runs),
        "actual_page_switches": switches,
    }


def audit_all(input_root: Path, selections: list[dict]) -> list[dict]:
    cases = [(case["pattern"], case["workload_seed"], input_root / case["directory"])
             for case in selections]
    _require(all(not (directory / "oracle.json").exists()
                 for _, _, directory in cases),
             "refusing to overwrite an existing oracle")
    # Validate all selected inputs before writing any oracle.
    oracles = [audit_case(directory, pattern, seed)
               for pattern, seed, directory in cases]
    for (_, _, directory), oracle in zip(cases, oracles):
        (directory / "oracle.json").write_text(
            json.dumps(oracle, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
    return oracles


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-root", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    args = parser.parse_args()
    results = audit_all(args.input_root, read(args.inputs)["sequences"])
    print(json.dumps([{"pattern": row["pattern"],
                       "workload_seed": row["workload_seed"],
                       "distinct_dirty_pages": row["distinct_dirty_pages"],
                       "sequence_sha256": row["sequence_sha256"]}
                      for row in results], indent=2))


if __name__ == "__main__":
    main()

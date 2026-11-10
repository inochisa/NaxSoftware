#!/usr/bin/env python3
"""Independently derive the H1 random-page oracle from saved page IDs."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import hashlib
import itertools
import json
import struct
from pathlib import Path


SCHEMA = "shdlt-dirtygen-h1-page-sequence-oracle-v1"
PATTERNS = {"UNIFORM_RANDOM": 2, "ROUND_ROBIN_BURST": 3,
            "RANDOM_BURST": 4}
SEEDS = (2, 17, 101)
PAGES = 128
OPERATIONS = 512


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _actual_runs(pages: tuple[int, ...]) -> list[int]:
    return [sum(1 for _ in group) for _, group in itertools.groupby(pages)]


def audit_case(directory: Path, pattern: str, seed: int) -> dict:
    if pattern not in PATTERNS or seed not in SEEDS:
        raise ValueError("case is outside the frozen H1 matrix")
    input_path = directory / "input.json"
    burst_path = directory / "burst.json"
    raw_path = directory / "page_ids.bin"
    metadata = json.loads(input_path.read_text(encoding="utf-8"))
    burst = json.loads(burst_path.read_text(encoding="utf-8"))
    raw = raw_path.read_bytes()
    expected = {
        "schema": "shdlt-dirtygen-h1-page-sequence-input-v1",
        "generator_version": "h1-page-sequence-v1",
        "prng": "SplitMix64",
        "bounded_sampling": "reject r >= floor(2^64 / bound) * bound",
        "pattern": pattern, "pattern_id": PATTERNS[pattern],
        "workload_seed": seed, "simulation_seed": 2,
        "hart_count": 1, "tracked_pages": PAGES,
        "page_size_bytes": 4096, "operations": OPERATIONS,
        "fixed_offset_bytes": 0, "store_width_bits": 64,
        "store_value": "i+1 for zero-based operation index i",
        "burst_x_uniform_integer": [1, 8],
        "sequence_encoding": "512 little-endian uint16 page IDs",
        "sequence_bytes": 1024,
        "sample_sequence_reuse":
        "same 512 entries for warmup and five measured repetitions",
    }
    for key, value in expected.items():
        _require(metadata.get(key) == value, f"{directory.name}: bad {key}")
    generator_path = Path(__file__).resolve().parents[1] / "inputs" / \
        "generate_dirtygen_h1_random_sequences.py"
    _require(metadata.get("generator_sha256") == _sha(generator_path),
             f"{directory.name}: generator source drift")
    _require(len(raw) == 1024, f"{directory.name}: bad sequence byte count")
    sequence_sha = hashlib.sha256(raw).hexdigest()
    _require(metadata.get("sequence_sha256") == sequence_sha,
             f"{directory.name}: sequence hash drift")
    page_ids = struct.unpack("<512H", raw)
    _require(all(page < PAGES for page in page_ids),
             f"{directory.name}: out-of-range page ID")

    runs = _actual_runs(page_ids)
    switches = len(runs) - 1
    _require(burst.get("schema") ==
             "shdlt-dirtygen-h1-page-sequence-bursts-v1",
             f"{directory.name}: bad burst schema")
    _require(burst.get("actual_run_lengths") == runs and
             burst.get("actual_page_switches") == switches and
             burst.get("burst_x_actual_mean") == sum(runs) / len(runs),
             f"{directory.name}: expanded run statistics differ")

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
        _require(all(type(length) is int and 1 <= length <= 8
                     for length in requested) and
                 all(type(length) is int and length >= 1
                     for length in executed) and
                 all(type(page) is int and 0 <= page < PAGES
                     for page in segment_pages),
                 f"{directory.name}: invalid burst value")
        _require(sum(executed) == OPERATIONS and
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
            _require(all(page == index % PAGES
                         for index, page in enumerate(segment_pages)),
                     f"{directory.name}: round-robin order differs")
        else:
            _require(all(a != b for a, b in
                         zip(segment_pages, segment_pages[1:])),
                     f"{directory.name}: random burst did not switch page")
        _require(burst.get("requested_burst_mean") ==
                 sum(requested) / len(requested) and
                 burst.get("executed_burst_mean") ==
                 sum(executed) / len(executed) and
                 burst.get("last_segment_truncated") is
                 (requested[-1] > executed[-1]),
                 f"{directory.name}: burst summary differs")

    last_i: list[int | None] = [None] * PAGES
    for index, page in enumerate(page_ids):
        last_i[page] = index
    bitmap0 = sum(1 << page for page in range(64)
                  if last_i[page] is not None)
    bitmap1 = sum(1 << (page - 64) for page in range(64, PAGES)
                  if last_i[page] is not None)
    dirty = sum(index is not None for index in last_i)
    return {
        "schema": SCHEMA, "pattern": pattern, "workload_seed": seed,
        "sequence_sha256": sequence_sha,
        "input_sha256": _sha(input_path), "burst_sha256": _sha(burst_path),
        "oracle_source_sha256": _sha(Path(__file__)),
        "operations": len(page_ids), "tracked_pages": PAGES,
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


def audit_all(input_root: Path) -> list[dict]:
    cases = [(pattern, seed, input_root / f"{pattern.lower()}-ws{seed}")
             for pattern in PATTERNS for seed in SEEDS]
    _require(input_root.is_dir(), "input root does not exist")
    _require({path.name for path in input_root.iterdir()} ==
             {directory.name for _, _, directory in cases},
             "input root contains missing or unexpected cases")
    _require(all(not (directory / "oracle.json").exists()
                 for _, _, directory in cases),
             "refusing to overwrite an existing oracle")
    # Finish validation of all nine inputs before writing any oracle.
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
    args = parser.parse_args()
    results = audit_all(args.input_root)
    print(json.dumps([{"pattern": row["pattern"],
                       "workload_seed": row["workload_seed"],
                       "distinct_dirty_pages": row["distinct_dirty_pages"],
                       "sequence_sha256": row["sequence_sha256"]}
                      for row in results], indent=2))


if __name__ == "__main__":
    main()

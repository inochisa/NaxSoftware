#!/usr/bin/env python3
"""Generate user-selected H1 page arrays; never generate expected results."""

from __future__ import annotations
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.shared.input_files import read

import argparse
import hashlib
import json
import struct
from dataclasses import dataclass
from pathlib import Path


GENERATOR_VERSION = "h1-page-sequence-v1"
INPUT_SCHEMA = "shdlt-dirtygen-h1-page-sequence-input-v1"
BURST_SCHEMA = "shdlt-dirtygen-h1-page-sequence-bursts-v1"
MASK64 = (1 << 64) - 1
TRACKED_PAGES = 128
OPERATIONS = 512
PAGE_SIZE = 4096
FIXED_OFFSET = 0
PATTERNS = {
    "UNIFORM_RANDOM": 2,
    "ROUND_ROBIN_BURST": 3,
    "RANDOM_BURST": 4,
}


class SplitMix64:
    def __init__(self, seed: int) -> None:
        if not 0 <= seed <= MASK64:
            raise ValueError("workload seed must be an unsigned 64-bit integer")
        self.state = seed

    def next_u64(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        value = self.state
        value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & MASK64
        return value ^ (value >> 31)


def bounded(rng: SplitMix64, bound: int) -> int:
    """Unbiased integer in [0, bound), including for non-power-of-two bounds."""
    limit = ((1 << 64) // bound) * bound
    while True:
        value = rng.next_u64()
        if value < limit:
            return value % bound


def map_excluding(previous: int, choice: int) -> int:
    return choice if choice < previous else choice + 1


@dataclass(frozen=True)
class Sequence:
    page_ids: tuple[int, ...]
    requested_lengths: tuple[int, ...]
    executed_lengths: tuple[int, ...]
    segment_pages: tuple[int, ...]


def expand(pattern: str, rng: SplitMix64, *, pages: int = TRACKED_PAGES,
           operations: int = OPERATIONS, burst_min: int = 1,
           burst_max: int = 8) -> Sequence:
    if pattern not in PATTERNS or not 2 <= pages <= 65536 or operations <= 0:
        raise ValueError("invalid page-sequence parameters")
    if not 1 <= burst_min <= burst_max <= MASK64:
        raise ValueError("invalid burst interval")
    if pattern == "UNIFORM_RANDOM":
        return Sequence(tuple(bounded(rng, pages) for _ in range(operations)),
                        (), (), ())

    result: list[int] = []
    requested: list[int] = []
    executed: list[int] = []
    segment_pages: list[int] = []
    previous = -1
    while len(result) < operations:
        segment = len(requested)
        if pattern == "ROUND_ROBIN_BURST":
            page = segment % pages
        elif segment == 0:
            page = bounded(rng, pages)
        else:
            page = map_excluding(previous, bounded(rng, pages - 1))
        length = burst_min + bounded(rng, burst_max - burst_min + 1)
        actual = min(length, operations - len(result))
        result.extend((page,) * actual)
        requested.append(length)
        executed.append(actual)
        segment_pages.append(page)
        previous = page
    return Sequence(tuple(result), tuple(requested), tuple(executed),
                    tuple(segment_pages))


def actual_runs(page_ids: tuple[int, ...]) -> tuple[int, ...]:
    if not page_ids:
        return ()
    lengths = [1]
    for before, after in zip(page_ids, page_ids[1:]):
        if after == before:
            lengths[-1] += 1
        else:
            lengths.append(1)
    return tuple(lengths)


def _mean(values: tuple[int, ...]) -> float:
    return sum(values) / len(values)


def _json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")


def generate_all(output_root: Path, cases: list[dict]) -> list[dict]:
    if output_root.exists():
        raise FileExistsError(f"refusing to overwrite {output_root}")
    if not output_root.parent.is_dir():
        raise FileNotFoundError(output_root.parent)
    output_root.mkdir()
    summary = []
    for case in cases:
        pattern, seed = case["pattern"], case["workload_seed"]
        pages, operations = case["tracked_pages"], case["operations"]
        burst_min, burst_max = case["burst_x_uniform_integer"]
        directory = output_root / case["directory"]
        directory.mkdir()
        sequence = expand(pattern, SplitMix64(seed), pages=pages,
                          operations=operations, burst_min=burst_min,
                          burst_max=burst_max)
        raw = struct.pack(f"<{operations}H", *sequence.page_ids)
        (directory / "page_ids.bin").write_bytes(raw)
        sequence_sha = hashlib.sha256(raw).hexdigest()
        runs = actual_runs(sequence.page_ids)
        requested = sequence.requested_lengths
        executed = sequence.executed_lengths
        burst = {
            "schema": BURST_SCHEMA,
            "requested_lengths": list(requested) if requested else "NOT_APPLICABLE",
            "executed_lengths": list(executed) if executed else "NOT_APPLICABLE",
            "segment_pages": list(sequence.segment_pages)
            if sequence.segment_pages else "NOT_APPLICABLE",
            "requested_burst_mean": _mean(requested) if requested else None,
            "executed_burst_mean": _mean(executed) if executed else None,
            "last_segment_truncated": requested[-1] > executed[-1]
            if requested else "NOT_APPLICABLE",
            "actual_run_lengths": list(runs),
            "burst_x_actual_mean": _mean(runs),
            "actual_page_switches": len(runs) - 1,
        }
        _json(directory / "burst.json", burst)
        metadata = {
            "schema": INPUT_SCHEMA,
            "generator_version": GENERATOR_VERSION,
            "prng": "SplitMix64",
            "bounded_sampling": "reject r >= floor(2^64 / bound) * bound",
            "pattern": pattern,
            "pattern_id": PATTERNS[pattern],
            "hart_count": 1,
            "tracked_pages": pages,
            "page_size_bytes": PAGE_SIZE,
            "operations": operations,
            "fixed_offset_bytes": FIXED_OFFSET,
            "store_width_bits": 64,
            "store_value": "i+1 for zero-based operation index i",
            "burst_x_uniform_integer": [burst_min, burst_max],
            "workload_seed": seed,
            "simulation_seed": case["simulation_seed"],
            "sequence_encoding": f"{operations} little-endian uint16 page IDs",
            "sequence_bytes": len(raw),
            "sequence_sha256": sequence_sha,
            "sample_sequence_reuse": "same array for every repetition",
        }
        _json(directory / "input.json", metadata)
        summary.append({"directory": directory.name, "pattern": pattern,
                        "workload_seed": seed, "sequence_sha256": sequence_sha})
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(generate_all(args.output_root, read(args.inputs)["sequences"]), indent=2))


if __name__ == "__main__":
    main()

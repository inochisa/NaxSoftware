#!/usr/bin/env python3
"""Verify a frozen page sequence and emit its compile-time descriptor."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import hashlib
import json
import struct
from pathlib import Path

PATTERNS = {
    "uniform_random": ("UNIFORM_RANDOM", 2),
    "round_robin_burst": ("ROUND_ROBIN_BURST", 3),
    "random_burst": ("RANDOM_BURST", 4),
}


def prepare(input_dir: Path, pattern: str, seed: int, output: Path) -> None:
    metadata = json.loads((input_dir / "input.json").read_text())
    binary = (input_dir / "page_ids.bin").read_bytes()
    expected_name, expected_id = PATTERNS[pattern]
    assert metadata["pattern"] == expected_name
    assert metadata["pattern_id"] == expected_id
    assert metadata["workload_seed"] == seed
    assert metadata["simulation_seed"] == 2
    assert metadata["tracked_pages"] == 128
    assert metadata["operations"] == 512
    assert metadata["burst_x_uniform_integer"] == [1, 8]
    assert len(binary) == 1024
    assert hashlib.sha256(binary).hexdigest() == metadata["sequence_sha256"]
    pages = struct.unpack("<512H", binary)
    assert all(page < 128 for page in pages)
    digest = bytes.fromhex(metadata["sequence_sha256"])
    values = ", ".join(f"0x{value:02x}" for value in digest)
    contents = (
        "/* Generated from the frozen Phase 1 sequence; do not edit. */\n"
        f"#define DIRTYGEN_RANDOM_INPUT_PATTERN {expected_id}\n"
        f"#define DIRTYGEN_RANDOM_INPUT_SEED {seed}\n"
        f"#define DIRTYGEN_RANDOM_INPUT_SHA_BYTES {{{values}}}\n"
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(contents)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--pattern", choices=PATTERNS, required=True)
    parser.add_argument("--seed", type=int, choices=(2, 17, 101), required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.input_dir, args.pattern, args.seed, args.output)


if __name__ == "__main__":
    main()

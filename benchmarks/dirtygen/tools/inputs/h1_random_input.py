#!/usr/bin/env python3
"""Emit the selected page-sequence descriptor; integrity is a separate task."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import argparse
import json
from pathlib import Path

PATTERNS = {
    "uniform_random": ("UNIFORM_RANDOM", 2),
    "round_robin_burst": ("ROUND_ROBIN_BURST", 3),
    "random_burst": ("RANDOM_BURST", 4),
}


def prepare(input_dir: Path, pattern: str, seed: int, output: Path) -> None:
    metadata = json.loads((input_dir / "input.json").read_text())
    expected_name, expected_id = PATTERNS[pattern]
    if (metadata["pattern"], metadata["pattern_id"], metadata["workload_seed"]) != (
            expected_name, expected_id, seed):
        raise ValueError("selected pattern/seed differs from input descriptor")
    digest = bytes.fromhex(metadata["sequence_sha256"])
    if len(digest) != 32:
        raise ValueError("sequence identity must be a SHA-256 digest")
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
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.input_dir, args.pattern, args.seed, args.output)


if __name__ == "__main__":
    main()

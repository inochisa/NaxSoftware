from __future__ import annotations

import hashlib
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from tools.shared.input_files import read
from tools.inputs import h1_random_input as descriptor

DATA = Path(__file__).parent / "data/inputs"
CASES = read(DATA / "sequences.yaml")["sequences"]


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from tools.audits import h1_random_sequences as oracle
from tools.inputs import h1_random_sequences as generator


class FakeRng:
    def __init__(self, values: list[int]) -> None:
        self.values = iter(values)
        self.calls = 0

    def next_u64(self) -> int:
        self.calls += 1
        return next(self.values)


class SplitMix64Test(unittest.TestCase):
    def test_known_answer_u64(self) -> None:
        self.assertEqual(
            [generator.SplitMix64(0).next_u64()],
            [0xE220A8397B1DCDAF],
        )
        rng = generator.SplitMix64(2)
        self.assertEqual([rng.next_u64() for _ in range(4)], [
            0x975835DE1C9756CE, 0xBFC846100BFC1E42,
            0x987BBCBFDD7E532F, 0xC3F2827AFFE7F664,
        ])

    def test_rejection_is_observable(self) -> None:
        rng = FakeRng([generator.MASK64, 5])
        self.assertEqual(generator.bounded(rng, 127), 5)
        self.assertEqual(rng.calls, 2)

    def test_invalid_external_seed(self) -> None:
        for seed in (-1, 1 << 64):
            with self.subTest(seed=seed), self.assertRaises(ValueError):
                generator.SplitMix64(seed)


class SequenceSemanticsTest(unittest.TestCase):
    def test_fixed_known_answer_prefixes(self) -> None:
        expected = {
            "UNIFORM_RANDOM": [78, 66, 47, 100, 41, 51, 6, 3,
                               127, 108, 53, 119, 97, 46, 115, 25],
            "ROUND_ROBIN_BURST": [0] * 7 + [1] * 3 + [2] * 6,
            "RANDOM_BURST": [78] * 3 + [23] * 5 + [103] * 4 + [95] * 4,
        }
        for pattern, prefix in expected.items():
            with self.subTest(pattern=pattern):
                result = generator.expand(pattern, generator.SplitMix64(2))
                self.assertEqual(list(result.page_ids[:16]), prefix)
                self.assertEqual(len(result.page_ids), 512)
                self.assertTrue(all(0 <= page < 128 for page in result.page_ids))

    def test_same_seed_is_reproducible(self) -> None:
        for pattern in generator.PATTERNS:
            with self.subTest(pattern=pattern):
                left = generator.expand(pattern, generator.SplitMix64(17))
                right = generator.expand(pattern, generator.SplitMix64(17))
                self.assertEqual(left, right)

    def test_uniform_allows_repeated_page_without_coverage_repair(self) -> None:
        sequence = generator.expand("UNIFORM_RANDOM", FakeRng([4] * 7),
                                    pages=8, operations=7)
        self.assertEqual(sequence.page_ids, (4,) * 7)
        self.assertEqual(sequence.requested_lengths, ())
        self.assertEqual(generator.actual_runs(sequence.page_ids), (7,))

    def test_round_robin_reaches_wrap_and_redraws_lengths(self) -> None:
        sequence = generator.expand("ROUND_ROBIN_BURST",
                                    FakeRng([7] * 5), pages=3,
                                    operations=33)
        self.assertEqual(sequence.segment_pages, (0, 1, 2, 0, 1))
        self.assertEqual(sequence.requested_lengths, (8,) * 5)
        self.assertEqual(sequence.executed_lengths, (8, 8, 8, 8, 1))
        self.assertEqual(len(sequence.page_ids), 33)

    def test_random_burst_excludes_only_previous_page(self) -> None:
        for previous in range(4):
            self.assertEqual(
                {generator.map_excluding(previous, choice)
                 for choice in range(3)},
                set(range(4)) - {previous},
            )
        sequence = generator.expand("RANDOM_BURST",
                                    FakeRng([1, 0, 0, 0, 0, 0]),
                                    pages=4, operations=3)
        self.assertEqual(sequence.segment_pages, (1, 0, 1))
        self.assertEqual(sequence.page_ids, (1, 0, 1))

    def test_last_burst_is_truncated_and_prng_stops(self) -> None:
        rng = FakeRng([7])
        sequence = generator.expand("ROUND_ROBIN_BURST", rng,
                                    pages=3, operations=5)
        self.assertEqual(sequence.page_ids, (0,) * 5)
        self.assertEqual(sequence.requested_lengths, (8,))
        self.assertEqual(sequence.executed_lengths, (5,))
        self.assertEqual(rng.calls, 1)

    def test_invalid_parameters(self) -> None:
        for kwargs in ({"pages": 1}, {"pages": 65537}, {"operations": 0}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                generator.expand("UNIFORM_RANDOM", FakeRng([]), **kwargs)
        with self.assertRaises(ValueError):
            generator.expand("UNKNOWN", FakeRng([]))


class SavedInputTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "phase1-sequences"
        generator.generate_all(self.root, CASES)

    def _case(self, pattern: str = "UNIFORM_RANDOM", seed: int = 2) -> Path:
        return self.root / f"{pattern.lower()}-ws{seed}"

    def test_nine_inputs_and_independent_oracles_close(self) -> None:
        results = oracle.audit_all(self.root, CASES)
        self.assertEqual(len(results), 9)
        for row in results:
            self.assertEqual(row["operations"], 512)
            self.assertEqual(row["distinct_dirty_pages"],
                             row["expected_bitmap0"].bit_count() +
                             row["expected_bitmap1"].bit_count())
            self.assertEqual(len(row["last_i"]), 128)
            self.assertEqual(len(row["expected_values"]), 128)
            for index, value in zip(row["last_i"], row["expected_values"]):
                self.assertEqual(value, index + 1 if index is not None
                                 else None)

    def test_direct_array_recomputation_matches_all_nine_oracles(self) -> None:
        for pattern in generator.PATTERNS:
            for seed in sorted({case["workload_seed"] for case in CASES}):
                case = self._case(pattern, seed)
                pages = struct.unpack("<512H", (case / "page_ids.bin").read_bytes())
                expected = oracle.audit_case(case, pattern, seed)
                seen: dict[int, int] = {}
                for operation, page in enumerate(pages):
                    seen[page] = operation + 1
                self.assertEqual(expected["distinct_dirty_pages"], len(seen))
                self.assertEqual(expected["expected_values"],
                                 [seen.get(page) for page in range(128)])
                self.assertEqual(expected["expected_bitmap0"],
                                 sum(1 << page for page in seen if page < 64))
                self.assertEqual(expected["expected_bitmap1"],
                                 sum(1 << (page - 64) for page in seen
                                     if page >= 64))
                self.assertEqual(expected["actual_page_switches"],
                                 sum(a != b for a, b in zip(pages, pages[1:])))

    def test_actual_runs_not_confused_with_requested_bursts(self) -> None:
        case = self._case()
        burst = json.loads((case / "burst.json").read_text())
        self.assertEqual(burst["requested_lengths"], "NOT_APPLICABLE")
        raw = (case / "page_ids.bin").read_bytes()
        page_ids = struct.unpack("<512H", raw)
        switches = sum(before != after for before, after in
                       zip(page_ids, page_ids[1:]))
        self.assertEqual(burst["actual_page_switches"], switches)
        self.assertEqual(sum(burst["actual_run_lengths"]), 512)

    def test_array_hash_covers_only_1024_bytes(self) -> None:
        case = self._case("RANDOM_BURST", 101)
        metadata = json.loads((case / "input.json").read_text())
        raw = (case / "page_ids.bin").read_bytes()
        self.assertEqual(len(raw), 1024)
        self.assertEqual(metadata["sequence_sha256"],
                         hashlib.sha256(raw).hexdigest())

    def test_refuse_overwrite(self) -> None:
        with self.assertRaises(FileExistsError):
            generator.generate_all(self.root, CASES)
        with self.assertRaises(FileNotFoundError):
            generator.generate_all(self.root / "missing" / "case", CASES)
        oracle.audit_all(self.root, CASES)
        with self.assertRaises(ValueError):
            oracle.audit_all(self.root, CASES)

    def test_truncated_array_fails_without_writing_any_oracle(self) -> None:
        case = self._case()
        path = case / "page_ids.bin"
        path.write_bytes(path.read_bytes()[:-1])
        with self.assertRaisesRegex(ValueError, "byte count"):
            oracle.audit_all(self.root, CASES)
        self.assertEqual(list(self.root.glob("*/oracle.json")), [])

    def test_out_of_range_page_is_rejected_even_with_matching_hash(self) -> None:
        case = self._case()
        raw = bytearray((case / "page_ids.bin").read_bytes())
        raw[:2] = (128).to_bytes(2, "little")
        (case / "page_ids.bin").write_bytes(raw)
        metadata = json.loads((case / "input.json").read_text())
        metadata["sequence_sha256"] = hashlib.sha256(raw).hexdigest()
        (case / "input.json").write_text(json.dumps(metadata))
        with self.assertRaisesRegex(ValueError, "out-of-range"):
            oracle.audit_case(case, "UNIFORM_RANDOM", 2)

    def test_identity_mismatch_rejected_but_tool_hash_is_not_an_oracle(self):
        case = self._case()
        path = case / "input.json"
        metadata = json.loads(path.read_text())
        metadata["generator_sha256"] = "old-tool-hash"
        path.write_text(json.dumps(metadata))
        oracle.audit_case(case, "UNIFORM_RANDOM", 2)
        metadata["pattern_id"] = 0
        path.write_text(json.dumps(metadata))
        with self.assertRaisesRegex(ValueError, "identity"):
            oracle.audit_case(case, "UNIFORM_RANDOM", 2)

    def test_bad_burst_and_missing_case_are_rejected(self) -> None:
        case = self._case("ROUND_ROBIN_BURST", 17)
        path = case / "burst.json"
        original = path.read_text()
        burst = json.loads(path.read_text())
        burst["segment_pages"][1] = 127
        path.write_text(json.dumps(burst))
        with self.assertRaisesRegex(ValueError, "expansion differs"):
            oracle.audit_case(case, "ROUND_ROBIN_BURST", 17)
        path.write_text(original)
        self._case("RANDOM_BURST", 101).rename(self.root / "extra")
        with self.assertRaises(FileNotFoundError):
            oracle.audit_all(self.root, CASES)

    def test_different_user_plans_use_the_same_algorithm(self):
        cases = read(DATA / "small-sequences.yaml")["sequences"]
        other = Path(self.temporary.name) / "small"
        generator.generate_all(other, cases)
        # Extra directories do not belong to the selected audit scope.
        (other / "unrelated").mkdir()
        rows = oracle.audit_all(other, cases)
        self.assertEqual([r["operations"] for r in rows], [11, 3])
        for case, row in zip(cases, rows):
            raw = (other / case["directory"] / "page_ids.bin").read_bytes()
            ids = struct.unpack(f"<{case['operations']}H", raw)
            self.assertEqual(row["distinct_dirty_pages"], len(set(ids)))
            self.assertEqual(row["expected_values"],
                [max((i+1 for i,p in enumerate(ids) if p == page), default=None)
                 for page in range(case["tracked_pages"])])

    def test_simulation_seed_does_not_change_sequence(self):
        other = Path(self.temporary.name) / "other"
        cases = [dict(case, simulation_seed=71) for case in CASES]
        generator.generate_all(other, cases)
        for case in cases:
            name = case["directory"]
            self.assertEqual((self.root / name / "page_ids.bin").read_bytes(),
                             (other / name / "page_ids.bin").read_bytes())

    def test_header_only_reads_selected_metadata(self):
        case = self._case()
        (case / "page_ids.bin").unlink()
        output = Path(self.temporary.name) / "input.h"
        descriptor.prepare(case, "uniform_random", 2, output)
        self.assertIn("DIRTYGEN_RANDOM_INPUT_PATTERN 2", output.read_text())
        with self.assertRaises(ValueError):
            descriptor.prepare(case, "uniform_random", 17, output)


if __name__ == "__main__":
    unittest.main()

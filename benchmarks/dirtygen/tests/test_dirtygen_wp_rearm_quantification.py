from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path


TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import analyze_dirtygen_wp_rearm_cost as static
import quantify_dirtygen_wp_rearm_cost as quantify


class StatisticsTest(unittest.TestCase):
    def test_inclusive_statistics_are_sample_first(self) -> None:
        result = quantify.summary([1, 2, 3, 4, 100])
        self.assertEqual(result["median"], 3)
        self.assertEqual(result["mad"], 1)
        self.assertEqual(result["q1_inclusive"], 2)
        self.assertEqual(result["q3_inclusive"], 4)
        self.assertEqual(result["iqr_inclusive"], 2)

    def test_ratio_zero_denominator_is_null(self) -> None:
        self.assertIsNone(quantify.ratio(1, 0))
        self.assertEqual(quantify.ratio(9, 3), 3)

    def test_empty_statistics_are_rejected(self) -> None:
        with self.assertRaisesRegex(static.RearmCostError, "empty"):
            quantify.summary([])


class FormalSampleTest(unittest.TestCase):
    @staticmethod
    def report(pages: int) -> dict:
        samples = [{
            "sample": 0, "repetition": 0, "warmup": 1,
            "rearm_cycles": 999, "rearm_pages": pages,
            "canonical_dirty_pages": pages,
        }]
        samples.extend({
            "sample": repetition + 1, "repetition": repetition,
            "warmup": 0, "rearm_cycles": 100 + repetition,
            "rearm_pages": pages, "canonical_dirty_pages": pages,
        } for repetition in range(5))
        return {"samples": {"samples": samples}}

    def test_warmup_is_excluded_and_repetitions_close(self) -> None:
        samples = quantify.measured_samples(self.report(8), 8)
        self.assertEqual(len(samples), 5)
        self.assertEqual([item["rearm_cycles"] for item in samples],
                         [100, 101, 102, 103, 104])
        self.assertNotIn(999, [item["rearm_cycles"] for item in samples])

    def test_duplicate_or_missing_repetition_is_rejected(self) -> None:
        report = self.report(8)
        report["samples"]["samples"][-1]["repetition"] = 3
        with self.assertRaisesRegex(static.RearmCostError, "duplicate"):
            quantify.measured_samples(report, 8)
        report = self.report(8)
        report["samples"]["samples"].pop()
        with self.assertRaisesRegex(static.RearmCostError, "sample contract"):
            quantify.measured_samples(report, 8)

    def test_wrong_page_count_or_nonpositive_cycles_is_rejected(self) -> None:
        report = self.report(8)
        report["samples"]["samples"][1]["rearm_pages"] = 7
        with self.assertRaisesRegex(static.RearmCostError, "page count"):
            quantify.measured_samples(report, 8)
        report = self.report(8)
        report["samples"]["samples"][1]["rearm_cycles"] = 0
        with self.assertRaisesRegex(static.RearmCostError, "positive"):
            quantify.measured_samples(report, 8)


class InstructionMetricTest(unittest.TestCase):
    def test_shift_and_memory_fractions_use_complete_interval(self) -> None:
        model = {"pages": 128, **static.commit_model(
            "wp-dirty", static.dense_bitmap(128))}
        result = quantify.instruction_metrics(model)
        self.assertEqual(result["complete_timestamp_interval_commits"], 18720)
        self.assertEqual(result["repeated_shift_loop_commits"], 16128)
        self.assertAlmostEqual(
            result["repeated_shift_loop_commit_fraction"], 16128 / 18720)
        self.assertEqual(result["pte_and_metrics_load_store_commits"], 512)


def row(backend: str, pages: int, cpi: float, cycles_per_page: float,
        commits_per_page: float) -> dict:
    return {
        "backend": backend, "pages": pages,
        "instructions": {
            "complete_timestamp_interval_commits": int(
                pages * commits_per_page),
            "commits_per_dirty_page": commits_per_page,
        },
        "formal_cycles": {
            "per_dirty_page": {"median": cycles_per_page},
            "effective_cycles_per_commit": {"median": cpi},
        },
    }


def trace_fixture() -> dict:
    sample = {"memory": {"unattributed_memory_events": []}}
    return {"status": "PASS", "counts": {"trace_intervals": 24},
            "sources": [{"samples": [sample]}]}


class DecisionTest(unittest.TestCase):
    def test_existing_evidence_can_skip_diagnostics(self) -> None:
        rows = []
        for backend in static.BACKENDS:
            rows.extend((row(backend, 8, 4.2, 160, 38),
                         row(backend, 128, 4.44, 650, 146)))
        audit = {"trace_interval_count": 24, "elf_count": 8,
                 "phase5_dense_bitmap_evidence": {"source_count": 16}}
        decision = quantify.decide_phase_c(rows, trace_fixture(), audit)
        self.assertTrue(decision["existing_evidence_sufficient"])
        self.assertEqual(decision["phase_c"], "SKIPPED_NOT_REQUIRED")

    def test_large_effective_cost_growth_requires_diagnostics(self) -> None:
        rows = []
        for backend in static.BACKENDS:
            rows.extend((row(backend, 8, 4.0, 160, 40),
                         row(backend, 128, 8.0, 640, 160)))
        audit = {"trace_interval_count": 24, "elf_count": 8,
                 "phase5_dense_bitmap_evidence": {"source_count": 16}}
        decision = quantify.decide_phase_c(rows, trace_fixture(), audit)
        self.assertFalse(decision["existing_evidence_sufficient"])
        self.assertEqual(decision["phase_c"], "REQUIRED")

    def test_existing_output_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            (output / "rearm-cost-summary.json").write_text("frozen\n")
            with self.assertRaisesRegex(static.RearmCostError,
                                        "refusing to overwrite"):
                quantify.write_outputs(output, {}, "", {})


if __name__ == "__main__":
    unittest.main()

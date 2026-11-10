"""Selected-result boundaries and pair-first statistics; no campaign or console."""

import copy
import json
from pathlib import Path
import tempfile
import unittest

from tools.analysis import h1_random, h1_random_ptw_tlb, perf_mc_results, wp_rearm_optimization
from tools.shared.analysis_inputs import load_sources, paired_repetitions
from tools.shared.input_files import read

DATA = Path(__file__).parent / "data/analysis"


class AnalysisInputTests(unittest.TestCase):
    def setUp(self):
        self.plan = read(DATA / "tlb.yaml")

    def test_tlb_selected_sources_and_pair_first_statistics(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "result"
            result = h1_random_ptw_tlb.analyze(self.plan, DATA, output)
            self.assertEqual(result["cross_profile_backend_samples"], 6)
            self.assertEqual(result["backend_pairings"], 6)
            summary = json.loads((output / "summary.json").read_text())
            wp = next(g for g in summary["backend_by_pattern_seed"] if g["backend"] == "wp-dirty")
            metrics = wp["metrics"]["workload_cycles"]
            self.assertEqual(metrics["speedup_without_over_with"]["median"], 1)
            self.assertEqual(metrics["without_implicit_ptw_tlb"]["median"], 11)
            self.assertEqual(metrics["with_implicit_ptw_tlb"]["median"], 1)
            self.assertIsNone(result["ptw_tlb_cycles"])
            with self.assertRaises(FileExistsError):
                h1_random_ptw_tlb.analyze(self.plan, DATA, output)

    def test_random_selected_sources(self):
        pair = self.plan["pairs"][0]
        self.plan["pairs"] = [{"block": pair["block"], "input": pair["input"],
                               "wp": "new_wp", "shdlt": "new_shdlt", "reference": "reference"}]
        with tempfile.TemporaryDirectory() as directory:
            result = h1_random.analyze(self.plan, DATA, Path(directory) / "result")
            self.assertEqual(result["formal_pairings"], 3)

    def test_duplicate_source_and_wrong_role(self):
        sources = self.plan["sources"]
        with self.assertRaisesRegex(ValueError, "duplicate source"):
            load_sources(sources + [sources[0]], DATA)
        sources[0]["expected"]["backend"] = "SHDLT"
        with self.assertRaisesRegex(ValueError, "backend differs"):
            load_sources(sources, DATA)

    def test_missing_and_duplicate_repetition(self):
        spec = self.plan["sources"][0]
        spec["repetitions"].append(3)
        with self.assertRaisesRegex(ValueError, "repetitions"):
            load_sources([spec], DATA)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rows = json.loads((DATA / spec["report"]).read_text())
            rows["samples"].append(copy.deepcopy(rows["samples"][-1]))
            (root / spec["report"]).write_text(json.dumps(rows))
            with self.assertRaisesRegex(ValueError, "duplicate repetition"):
                load_sources([spec], root)
        with self.assertRaisesRegex(ValueError, "different repetitions"):
            paired_repetitions({0: {}}, {1: {}})

    def test_duplicate_pair_and_missing_backend(self):
        with tempfile.TemporaryDirectory() as directory:
            self.plan["pairs"] *= 2
            with self.assertRaisesRegex(ValueError, "duplicate pair"):
                h1_random_ptw_tlb.analyze(self.plan, DATA, Path(directory) / "result")
            self.plan["pairs"] = self.plan["pairs"][:1]
            del self.plan["pairs"][0]["with"]["shdlt"]
            with self.assertRaisesRegex(ValueError, "expected WP/SHDLT"):
                h1_random_ptw_tlb.analyze(self.plan, DATA, Path(directory) / "result")

    def test_mc_summary_keeps_each_block_instead_of_selecting_one(self):
        document = {"summaries": [
            {"hart_count": 1, "workload": "private-weak", "isolation_block_id": "short", "cycles": 10},
            {"hart_count": 1, "workload": "private-weak", "isolation_block_id": "long", "cycles": 20}],
            "pairings": [{"hart_count": 1, "workload": "private-weak", "physical_logger": {
                "B3": {"committed": 2, "physical_attempts": 3, "superseded": 1}}}]}
        result = perf_mc_results.performance_summary(document)
        self.assertEqual(len(result["statistics"][0]["blocks"]), 2)
        self.assertEqual(result["physical_distributions"][0]["totals"]["physical_attempts"], 3)
        document["summaries"].append(document["summaries"][0])
        with self.assertRaisesRegex(ValueError, "duplicate summary"):
            perf_mc_results.performance_summary(document)

    def test_rearm_selection_and_functional_drift(self):
        pair = self.plan["pairs"][0]
        self.plan["pairs"] = [{"block": pair["block"], "value": 3,
            "legacy": {k: v for k, v in pair["without"].items() if k != "reference"},
            "optimized": {k: v for k, v in pair["with"].items() if k != "reference"}}]
        with tempfile.TemporaryDirectory() as directory:
            result = wp_rearm_optimization.analyze(self.plan, DATA, Path(directory) / "result")
            self.assertEqual(result["logical_pairs"], 3)
            self.assertEqual(result["instruction_evidence"], "NOT_COLLECTED")
        samples = load_sources(self.plan["sources"], DATA)
        old = {("any-block", 3, 0, backend): samples[name][0]
               for backend, name in self.plan["pairs"][0]["legacy"].items()}
        changed = copy.deepcopy(old)
        changed[("any-block", 3, 0, "wp-dirty")]["data_errors"] = 1
        with self.assertRaisesRegex(wp_rearm_optimization.RearmOptimizationError, "functional"):
            wp_rearm_optimization.compare_rows(old, changed)


if __name__ == "__main__":
    unittest.main()

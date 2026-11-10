import copy
import json
import statistics
import tempfile
import unittest
from pathlib import Path
from tools.analysis import perf_compare as compare
from tools.shared.input_files import read
from tools.shared.analysis_inputs import load_sources

DATA = Path(__file__).parent / "data" / "analysis"


class PerfCompareTest(unittest.TestCase):
    def setUp(self):
        self.plan = read(DATA / "perf.yaml")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = Path(self.temp.name) / "comparison"

    def test_pair_first_and_yaml_selection(self):
        result = compare.analyze(self.plan, DATA, self.output)
        self.assertEqual(len(result["pairings"]), 3)
        summary = result["summaries"][0]["metrics"]["log_cycles"]
        self.assertEqual(summary["median"], 5)
        self.assertEqual(summary["q3_inclusive"], 10)
        self.assertEqual(result["pairings"][0]["log_cycles"], 15)
        values = [a-b for a,b in zip([100, 1, 100], [2, 50, 101])]
        self.assertNotEqual(compare.summarize(values)["median"], statistics.median([100,1,100])-statistics.median([2,50,101]))
        self.assertEqual(result["summaries"][0]["selection"]["seed"], 17)
        self.assertTrue((self.output / "comparison.csv").is_file())
        with self.assertRaisesRegex(ValueError, "overwrite"):
            compare.analyze(self.plan, DATA, self.output)

    def test_missing_duplicate_and_identity(self):
        for mutate in (
            lambda p: p["pairs"][0]["baselines"].pop("B0"),
            lambda p: p["pairs"][0]["baselines"].update(B0="B1"),
            lambda p: p["pairs"].append(copy.deepcopy(p["pairs"][0])),
            lambda p: p["sources"][0].update(repetitions=[0,1]),
        ):
            plan = copy.deepcopy(self.plan); mutate(plan)
            with self.assertRaises(ValueError):
                compare.analyze(plan, DATA, self.output)
            self.assertFalse(self.output.exists())

    def test_instret_and_zero_denominator(self):
        sources = load_sources(self.plan["sources"], DATA)
        rows = {name: values[0] for name, values in sources.items()}
        rows["B0"]["workload_instret"] += 1
        with self.assertRaisesRegex(ValueError, "instret"):
            compare.pair_sample(rows)
        rows["B0"]["workload_instret"] -= 1
        for row in rows.values():
            row["operations"] = 0
        rows["B3"]["expected_d_transitions"] = rows["B3"]["expected_log_entries"] = 0
        result = compare.pair_sample(rows)
        self.assertTrue(all(result[field] is None for field in compare.NORMALIZED_METRICS))

    def test_no_implicit_execution_or_hashing(self):
        import ast
        for name in ("perf_compare", "perf_mc_compare", "wp_epoch_compare"):
            source = (DATA.parents[2] / "tools" / "analysis" / f"{name}.py").read_text()
            imports = [node.module for node in ast.walk(ast.parse(source)) if isinstance(node, ast.ImportFrom)]
            self.assertFalse(any(module and ("campaigns" in module or "reporting" in module or "audits" in module) for module in imports))
            self.assertNotIn("hashlib", source)
            self.assertNotIn("subprocess", source)


if __name__ == "__main__":
    unittest.main()

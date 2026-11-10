import copy
import json
import tempfile
import unittest
from pathlib import Path
from tools.analysis import wp_epoch_compare as compare
from tools.shared.input_files import read

DATA = Path(__file__).parent / "data" / "analysis"


def pair_item(backend):
    name = "old_wp" if backend == "wp-dirty" else "old_shdlt"
    return {row["repetition"]: row for row in json.loads((DATA / f"{name}.json").read_text())["samples"] if not row["warmup"]}


class ComparisonTest(unittest.TestCase):
    def setUp(self):
        self.plan = read(DATA / "wp_epoch.yaml")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = Path(self.temp.name) / "comparison"

    def test_selected_pair_math_and_reference(self):
        result = compare.analyze(self.plan, DATA, self.output)
        self.assertEqual(result["formal_pair_count"], 3)
        group = result["groups"][0]
        self.assertEqual(group["formal_pairings"][0]["runtime_gain"], 0)
        self.assertEqual(group["summary"]["runtime_gain"]["median"], 0)
        self.assertEqual(group["no_tracking_reference"][0]["scope"], "REFERENCE_ONLY")
        self.assertTrue((self.output / "comparison.csv").is_file())
        with self.assertRaisesRegex(ValueError, "overwrite"):
            compare.analyze(self.plan, DATA, self.output)

    def test_source_and_pair_errors(self):
        for mutate in (
            lambda p: p["sources"][0].update(repetitions=[0, 1]),
            lambda p: p["pairs"].append(copy.deepcopy(p["pairs"][0])),
            lambda p: p["pairs"][0].update(shdlt="wp"),
        ):
            plan = copy.deepcopy(self.plan)
            mutate(plan)
            with self.assertRaises(ValueError):
                compare.analyze(plan, DATA, self.output)
            self.assertFalse(self.output.exists())

    def test_functional_drift_and_missing_repetition(self):
        for field in self.plan["pairs"][0]["equal_fields"]:
            pair = {name: pair_item(name) for name in ("wp-dirty", "shdlt")}
            pair["shdlt"][0][field] += 1
            with self.assertRaises(ValueError):
                compare.compare_pair(pair["wp-dirty"], pair["shdlt"], self.plan["pairs"][0]["equal_fields"])
        pair = {name: pair_item(name) for name in ("wp-dirty", "shdlt")}
        pair["wp-dirty"].pop(0)
        with self.assertRaisesRegex(ValueError, "missing or different repetitions"):
            compare.compare_pair(pair["wp-dirty"], pair["shdlt"], [])

    def test_zero_denominators(self):
        pair = {name: pair_item(name) for name in ("wp-dirty", "shdlt")}
        for item in pair.values():
            for row in item.values():
                row["canonical_dirty_pages"] = row["wp_faults"] = 0
        row = compare.compare_pair(pair["wp-dirty"], pair["shdlt"], self.plan["pairs"][0]["equal_fields"])[0]
        self.assertIsNone(row["wp_faults_per_dirty_page"])
        self.assertIsNone(row["wp_duplicate_ratio"])
        self.assertIsNone(compare._ratio(1, 0))
        self.assertIsNone(compare.summarize([None])["median"])

    def test_pair_first_statistics(self):
        summary = compare.summarize([100, -1, -1, -1, 100])
        self.assertEqual(summary["median"], -1)
        self.assertEqual(summary["q1_inclusive"], -1)
        self.assertEqual(summary["q3_inclusive"], 100)


if __name__ == "__main__":
    unittest.main()

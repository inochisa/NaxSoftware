import copy
import json
import tempfile
import unittest
from pathlib import Path
from tools.analysis import perf_mc_compare as compare
from tools.analysis import perf_mc_results
from tools.shared.input_files import read
from tools.shared.analysis_inputs import load_sources

DATA = Path(__file__).parent / "data" / "analysis"


class McCompareTest(unittest.TestCase):
    def setUp(self):
        self.plan = read(DATA / "perf_mc.yaml")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.output = Path(self.temp.name) / "comparison"

    def test_ordinary_unknown_trace_and_scaling(self):
        target = copy.deepcopy(self.plan["pairs"][0]); target["id"] = "target"
        self.plan["pairs"].append(target)
        self.plan["scaling"] = [{"reference":"selected", "target":"target", "hart_count":2}]
        result = compare.analyze(self.plan, DATA, self.output)
        self.assertEqual(len(result["pairings"]), 6)
        row = result["pairings"][0]
        self.assertEqual(row["log_cycles"], 15)
        self.assertIsNone(row["physical_logger"]["B3"]["physical_attempts"])
        self.assertEqual(row["trace_status"]["B3"], "NOT_COLLECTED")
        self.assertEqual(result["scaling"][0]["baselines"]["B3"]["efficiency"], .5)
        with self.assertRaisesRegex(ValueError, "overwrite"):
            compare.analyze(self.plan, DATA, self.output)

    def test_trace_and_prefilled_are_explicit(self):
        self.plan["sources"] = [source for source in self.plan["sources"] if source["id"] in ("B2", "B3")]
        for spec in self.plan["sources"]:
            spec["trace"] = "perf_trace.json"
        self.plan["pairs"] = [{"id":"prefilled", "kind":"prefilled", "baselines":{"B2":"B2","B3":"B3"},
                               "equal_fields":["total_operations"], "observation_match_fields":["cas_attempts","attempting_harts","winner_hart"]}]
        result = compare.analyze(self.plan, DATA, self.output)
        self.assertFalse(result["pairings"])
        self.assertEqual(len(result["observations"]), 3)
        self.assertEqual(result["observations"][0]["completion_cycles_B3_minus_B2"], 15)
        self.assertEqual(result["observations"][0]["physical_logger"]["B3"]["superseded"], 1)

    def test_unmatched_prefilled_is_not_a_numeric_pair(self):
        sources = load_sources(self.plan["sources"], DATA)
        rows = {name: sources[name][0] for name in ("B2","B3")}
        trace = json.loads((DATA / "perf_trace.json").read_text())["samples"][0]
        events = {"B2":trace,"B3":{**trace,"winner_hart":1}}
        result = compare.prefilled_sample(rows, events, ["winner_hart"])
        self.assertFalse(result["signature_matched"])
        self.assertIsNone(result["completion_cycles_B3_minus_B2"])
        with self.assertRaises(ValueError):
            compare.prefilled_sample(rows, {"B2":None,"B3":None}, ["winner_hart"])

    def test_missing_pair_and_actual_hart_mismatch(self):
        plan = copy.deepcopy(self.plan)
        plan["pairs"][0]["baselines"].pop("B3")
        with self.assertRaises(ValueError):
            compare.analyze(plan, DATA, self.output)
        sources = load_sources(self.plan["sources"], DATA)
        rows = {name: values[0] for name,values in sources.items()}
        rows["B3"]["harts"][0]["operations"] += 1
        with self.assertRaisesRegex(ValueError, "operations"):
            compare.ordinary_sample(rows)
        self.assertIsNone(compare.sample_metrics({"completion_cycles":0,"total_operations":0,"distinct_dirty_pages":0})["aggregate_ops_per_cycle"])

    def test_summary_keeps_uncollected_events_unknown(self):
        self.plan["pairs"][0]["selection"] = {"hart_count": 2, "workload": "same-pte", "isolation_block_id": "chosen"}
        result = compare.analyze(self.plan, DATA, self.output)
        summary = perf_mc_results.performance_summary(result)
        for row in summary["physical_distributions"]:
            self.assertIsNone(row["totals"]["physical_attempts"])
            self.assertIsNone(row["totals"]["superseded"])

    def test_supplied_trace_cannot_silently_miss_a_sample(self):
        for source in self.plan["sources"]:
            source["trace"] = "perf_trace.json"
        trace = compare.load_trace(self.plan["sources"][0], DATA)
        self.assertEqual(len(trace), 3)
        from unittest.mock import patch
        with patch.object(compare, "load_trace", return_value={1: trace[1]}):
            with self.assertRaises(KeyError):
                compare.analyze(self.plan, DATA, self.output)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()

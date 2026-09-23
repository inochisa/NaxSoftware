from __future__ import annotations

import copy
import sys
import tempfile
import unittest
from pathlib import Path


TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import analyze_dirtygen_wp_cost_components as components


def sample_row(value: int, offset: int = 0) -> dict:
    def backend(base: int) -> dict:
        phases = {
            "workload": base + offset,
            "quiesce": 10, "discover": 20, "normalize": 30,
            "harvest": 50, "rearm": 40, "hfence": 5,
            "backend_reset": 6, "resume": 7,
        }
        phases["pause"] = sum(phases[x] for x in
                              ("quiesce", "harvest", "rearm", "hfence",
                               "backend_reset", "resume"))
        phases["epoch"] = phases["workload"] + phases["pause"]
        return {"cycles": phases}
    return {"value": value, "wp-dirty": backend(100),
            "shdlt": backend(80)}


class PhaseEvidenceTest(unittest.TestCase):
    def fixture(self) -> dict:
        return {"rows": [sample_row(value, repetition)
                         for value in components.VALUES
                         for repetition in range(10)]}

    def test_four_values_and_paired_phase_deltas(self) -> None:
        evidence = components._phase_evidence(self.fixture())
        self.assertEqual([item["value"] for item in evidence], [1, 8, 32, 128])
        self.assertEqual(evidence[0]["backends"]["wp-dirty"]["workload"]["count"], 10)
        self.assertEqual(evidence[0]["paired_deltas"][
            "shdlt_minus_wp_pause"]["median"], 0)

    def test_phase_delta_identity_failure_is_rejected(self) -> None:
        fixture = self.fixture()
        fixture["rows"][0]["shdlt"]["cycles"]["pause"] += 1
        with self.assertRaisesRegex(components.CostComponentError,
                                    "pause delta"):
            components._phase_evidence(fixture)

    def test_missing_value_pairings_are_rejected(self) -> None:
        fixture = self.fixture()
        fixture["rows"].pop()
        with self.assertRaisesRegex(components.CostComponentError,
                                    "expected 10"):
            components._phase_evidence(fixture)


class SourceAndClassificationTest(unittest.TestCase):
    def refs(self) -> dict:
        ref = {"path": "x", "line_start": 1, "line_end": 2}
        return {name: copy.deepcopy(ref) for name in (
            "guest_window", "wp_handler_checks", "bitmap",
            "shdlt_hardware", "terminal_freeze", "phase_boundaries",
            "log_copy", "wp_normalize", "log_normalize", "common_rearm",
            "outside_oracles", "fixture")}

    def test_all_cost_classes_and_backends_are_covered(self) -> None:
        result = components.classify_costs(self.refs())
        self.assertEqual({item["category"] for item in result},
                         set(components.CATEGORIES))
        self.assertTrue(any(item["backend"] == "wp-dirty" for item in result))
        self.assertTrue(any(item["backend"] == "shdlt" for item in result))
        rearm = [item for item in result if item["timing_window"] == "rearm"]
        self.assertEqual({item["category"] for item in rearm},
                         {"MECHANISM_REQUIRED", "TEST_VALIDATION"})
        self.assertTrue(all(not item["cycle_evidence"][
            "separately_quantifiable"] for item in rearm))

    def test_runtime_subcosts_are_not_claimed_as_separable(self) -> None:
        result = components.classify_costs(self.refs())
        workload = [item for item in result
                    if item["timing_window"] == "workload"]
        self.assertTrue(workload)
        self.assertTrue(all(item["cycle_evidence"]["kind"] ==
                            "COMBINED_WORKLOAD_ONLY" for item in workload))
        self.assertTrue(all(not item["cycle_evidence"][
                            "separately_quantifiable"] for item in workload))

    def test_source_anchor_missing_or_duplicated_is_rejected(self) -> None:
        with self.assertRaises(components.CostComponentError):
            components._reference("x", "one\ntwo\n", "missing")
        with self.assertRaises(components.CostComponentError):
            components._reference("x", "same\nsame\n", "same")

    def test_reversed_source_range_is_rejected(self) -> None:
        with self.assertRaisesRegex(components.CostComponentError, "reversed"):
            components._reference("x", "end\nstart\n", "start", "end")


class OutputProtectionTest(unittest.TestCase):
    def test_existing_output_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(components.CostComponentError,
                                        "refusing to overwrite"):
                components.write_outputs(Path(directory), {}, "")


if __name__ == "__main__":
    unittest.main()

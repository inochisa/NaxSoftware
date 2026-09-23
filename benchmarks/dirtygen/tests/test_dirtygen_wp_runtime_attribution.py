from __future__ import annotations

import copy
import sys
import tempfile
import unittest
from pathlib import Path


TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import analyze_dirtygen_wp_runtime_attribution as runtime


def row(value: int, block: str, repetition: int) -> dict:
    no = 10 * value + repetition
    shdlt = no + 2 * value
    wp = no + 20 * value
    return {
        "block": block, "value": value, "repetition": repetition,
        "cycles": {"wp-dirty": wp, "shdlt": shdlt,
                   "no-tracking": no},
        "instret": {"wp-dirty": 240 * value,
                    "shdlt": 9 * value, "no-tracking": 9 * value,
                    "wp_minus_shdlt": 231 * value},
        "events": {},
        "runtime": {
            "wp_over_no_tracking": wp - no,
            "shdlt_over_no_tracking": shdlt - no,
            "wp_over_no_tracking_ratio": wp / no,
            "shdlt_over_no_tracking_ratio": shdlt / no,
            "wp_overhead_per_fault": (wp - no) / value,
            "shdlt_overhead_per_log": (shdlt - no) / value,
            "wp_vs_shdlt_gain": wp - shdlt,
            "wp_vs_shdlt_speedup": wp / shdlt,
        },
        "epoch_dilution": {
            "pause_penalty": value, "epoch_gain": 17 * value,
            "epoch_speedup": 1.2, "runtime_gain_offset_fraction": 1 / 18,
            "runtime_gain_retained_fraction": 17 / 18,
        },
    }


def rows() -> list[dict]:
    return [row(value, block, repetition)
            for block in ("E0", "E1")
            for value in runtime.VALUES for repetition in range(5)]


class RuntimeSummaryTest(unittest.TestCase):
    def test_summary_uses_paired_reference_differences(self) -> None:
        summary = runtime.summarize(rows())
        first = summary[0]["metrics"]
        self.assertEqual(first["wp_over_no_tracking"]["median"], 20)
        self.assertEqual(first["shdlt_over_no_tracking"]["median"], 2)
        self.assertEqual(first["wp_minus_shdlt_instret"]["median"], 231)

    def test_adjacent_values_are_matched_before_division(self) -> None:
        result = runtime.adjacent_increments(rows())
        self.assertEqual(len(result), 3)
        self.assertEqual(result[0]["metrics"][
            "no_tracking_cycles_per_added_page"]["median"], 10)
        self.assertEqual(result[0]["metrics"][
            "wp_tracking_cycles_per_added_page"]["median"], 20)
        self.assertEqual(result[0]["interpretation"],
                         "EFFECTIVE_INCREMENT_NOT_OPERATION_LATENCY")

    def test_missing_adjacent_selection_is_rejected(self) -> None:
        broken = rows()
        broken.pop()
        with self.assertRaises(runtime.RuntimeAttributionError):
            runtime.adjacent_increments(broken)


class ContractTest(unittest.TestCase):
    def command(self) -> list[str]:
        command = ["TestBench"]
        for flag in runtime.VALUE_FLAGS:
            command.extend((flag, "1"))
        command.extend(runtime.BOOLEAN_FLAGS)
        return command

    def test_command_contract_ignores_name_and_elf(self) -> None:
        left = self.command() + ["--name", "a", "--load-elf", "a.elf"]
        right = self.command() + ["--name", "b", "--load-elf", "b.elf"]
        self.assertEqual(runtime._command_contract(left),
                         runtime._command_contract(right))

    def test_command_contract_rejects_missing_or_duplicate_field(self) -> None:
        missing = self.command()
        index = missing.index("--seed")
        del missing[index:index + 2]
        with self.assertRaises(runtime.RuntimeAttributionError):
            runtime._command_contract(missing)
        duplicate = self.command() + ["--seed", "2"]
        with self.assertRaises(runtime.RuntimeAttributionError):
            runtime._command_contract(duplicate)

    def test_existing_output_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(runtime.RuntimeAttributionError,
                                        "refusing to overwrite"):
                runtime.write_outputs(Path(directory), {}, "")


class BuildRowsNegativeTest(unittest.TestCase):
    def test_reference_semantics_are_not_a_pass_criterion(self) -> None:
        comparison = {"groups": []}
        for block in ("E0", "E1"):
            for value in runtime.VALUES:
                comparison["groups"].append({
                    "mode": "architecture", "profile": "single",
                    "hart_count": 1, "workload": "unique", "value": value,
                    "block": block, "formal_pairings": [
                        {"repetition": repetition} for repetition in range(5)],
                    "no_tracking_reference": [
                        {"repetition": repetition, "scope": "REFERENCE_ONLY",
                         "pass_criterion": repetition == 0}
                        for repetition in range(5)],
                })
        with self.assertRaisesRegex(runtime.RuntimeAttributionError,
                                    "semantics"):
            runtime.build_rows({"rows": []}, comparison, {})


if __name__ == "__main__":
    unittest.main()

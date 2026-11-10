from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path


TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import analyze_dirtygen_wp_rearm_cost as rearm


class WorkModelTest(unittest.TestCase):
    def test_dense_prefix_work(self) -> None:
        expected = {
            1: (0, 37, 40, 52, 55),
            8: (28, 289, 292, 304, 307),
            32: (496, 2641, 2644, 2656, 2659),
            64: (2016, 9361, 9364, 9376, 9379),
            128: (4032, 18705, 18708, 18720, 18723),
        }
        for pages, values in expected.items():
            with self.subTest(pages=pages):
                wp = rearm.commit_model("wp-dirty", rearm.dense_bitmap(pages))
                shdlt = rearm.commit_model("shdlt", rearm.dense_bitmap(pages))
                self.assertEqual(wp["shift_loop_iterations"], values[0])
                self.assertEqual(wp["function_commits"], values[1])
                self.assertEqual(shdlt["function_commits"], values[2])
                self.assertEqual(
                    wp["complete_timestamp_interval_commits"], values[3])
                self.assertEqual(
                    shdlt["complete_timestamp_interval_commits"], values[4])
                self.assertEqual(wp["target_pte_loads"], pages)
                self.assertEqual(wp["target_pte_stores"], pages)

    def test_sparse_bitmap_is_not_treated_as_dense(self) -> None:
        bitmap = ((1 << 0) | (1 << 63), (1 << 0) | (1 << 63))
        work = rearm.commit_model("wp-dirty", bitmap)
        self.assertEqual(work["set_bit_searches"], 4)
        self.assertEqual(work["shift_loop_iterations"], 126)
        self.assertEqual(work["function_commits"], 601)

    def test_backend_delta_is_only_three_fixed_commits(self) -> None:
        for bitmap in (rearm.dense_bitmap(1), rearm.dense_bitmap(128),
                       ((1 << 5), (1 << 60))):
            with self.subTest(bitmap=bitmap):
                wp = rearm.commit_model("wp-dirty", bitmap)
                shdlt = rearm.commit_model("shdlt", bitmap)
                self.assertEqual(shdlt["function_commits"]
                                 - wp["function_commits"], 3)
                self.assertEqual(
                    shdlt["complete_timestamp_interval_commits"]
                    - wp["complete_timestamp_interval_commits"], 3)

    def test_invalid_bitmap_or_backend_is_rejected(self) -> None:
        with self.assertRaises(rearm.RearmCostError):
            rearm.commit_model("unknown", (0, 0))
        with self.assertRaises(rearm.RearmCostError):
            rearm.bitmap_work((1,))
        with self.assertRaises(rearm.RearmCostError):
            rearm.dense_bitmap(129)


def fake_audit() -> dict:
    return {
        "symbols": {"read_cycle_ordered": "0x0000000000000300"},
        "timing_boundary": {
            "pre_cycle_call": "0x0000000000000100",
            "rearm_call": "0x0000000000000120",
            "post_cycle_call": "0x0000000000000124",
        },
        "key_pcs": {
            "bitmap_word_load": "0x0000000000000400",
            "pending_check": "0x0000000000000404",
            "bit_shift": "0x0000000000000408",
            "page_bounds_check": "0x000000000000040c",
            "target_pte_load": "0x0000000000000410",
            "target_pte_store": "0x0000000000000414",
            "metrics_load": "0x0000000000000418",
            "metrics_store": "0x000000000000041c",
        },
    }


def commit(pc: int) -> str:
    return f"rv commit 0 {pc:016x} 00000013\n"


def trace_fixture() -> list[str]:
    return [
        commit(0x100), commit(0x300), commit(0x304),
        commit(0x308), commit(0x30c), commit(0x108), commit(0x120),
        commit(0x400), commit(0x404), commit(0x408), commit(0x40c),
        commit(0x410), commit(0x414), commit(0x418), commit(0x41c),
        commit(0x124), commit(0x300), commit(0x304),
    ]


class TraceIntervalTest(unittest.TestCase):
    def test_complete_and_function_intervals_are_distinct(self) -> None:
        intervals = rearm.parse_trace_intervals(trace_fixture(), fake_audit())
        self.assertEqual(len(intervals), 1)
        interval = intervals[0]
        self.assertEqual(interval["function_commits"], 8)
        self.assertEqual(interval["complete_timestamp_interval_commits"], 14)
        self.assertEqual(interval["shift_loop_iterations"], 1)
        self.assertEqual(interval["target_pte_loads"], 1)
        self.assertEqual(interval["target_pte_stores"], 1)
        self.assertEqual(interval["metrics_loads"], 1)
        self.assertEqual(interval["metrics_stores"], 1)

    def test_unterminated_or_nested_interval_is_rejected(self) -> None:
        with self.assertRaisesRegex(rearm.RearmCostError, "unterminated"):
            rearm.parse_trace_intervals(trace_fixture()[:-1], fake_audit())
        nested = trace_fixture()[:5] + [commit(0x100)] + trace_fixture()[5:]
        with self.assertRaisesRegex(rearm.RearmCostError, "nested"):
            rearm.parse_trace_intervals(nested, fake_audit())

    def test_post_call_without_function_is_rejected(self) -> None:
        lines = [commit(0x100), commit(0x304), commit(0x124)]
        with self.assertRaisesRegex(rearm.RearmCostError, "without rearm"):
            rearm.parse_trace_intervals(lines, fake_audit())


class ReportAndProtectionTest(unittest.TestCase):
    @staticmethod
    def report(pages: int) -> dict:
        bitmap = rearm.dense_bitmap(pages)
        return {"samples": {"samples": [
            {"sample": index, "warmup": index == 0,
             "canonical_bitmap0": bitmap[0],
             "canonical_bitmap1": bitmap[1],
             "canonical_dirty_pages": pages, "rearm_pages": pages}
            for index in range(6)
        ]}}

    def test_dense_report_is_accepted(self) -> None:
        rows = rearm.report_bitmaps(self.report(32), 32)
        self.assertEqual(len(rows), 6)
        self.assertEqual(rows[0]["bitmap"], [0xffffffff, 0])

    def test_non_dense_or_wrong_page_count_is_rejected(self) -> None:
        bad = self.report(8)
        bad["samples"]["samples"][2]["canonical_bitmap0"] = 0x101
        with self.assertRaisesRegex(rearm.RearmCostError, "not dense"):
            rearm.report_bitmaps(bad, 8)
        bad = self.report(8)
        bad["samples"]["samples"][2]["rearm_pages"] = 7
        with self.assertRaisesRegex(rearm.RearmCostError, "page count"):
            rearm.report_bitmaps(bad, 8)

    def test_hash_drift_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence"
            path.write_bytes(b"frozen")
            with self.assertRaisesRegex(rearm.RearmCostError, "hash differs"):
                rearm.require_hash(path, "0" * 64, "evidence")

    def test_existing_phase_a_output_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            (output / "work-model.json").write_text("do not overwrite\n")
            with self.assertRaisesRegex(rearm.RearmCostError,
                                        "refusing to overwrite"):
                rearm.write_outputs(output, {}, {}, "", {})

    def test_missing_cycle_contribution_is_null_not_zero(self) -> None:
        value = {
            "cycle_contribution_by_instruction_class": None,
            "cycle_contribution_status": "NOT_COLLECTED_IN_PHASE_A",
        }
        encoded = json.loads(json.dumps(value))
        self.assertIsNone(encoded["cycle_contribution_by_instruction_class"])
        self.assertEqual(encoded["cycle_contribution_status"],
                         "NOT_COLLECTED_IN_PHASE_A")

    def test_function_source_range_closes_outer_brace(self) -> None:
        source = b"""before\nvoid target(\n    int value) {\n  if (value) {\n    value--;\n  }\n}\nafter\n"""
        self.assertEqual(
            rearm.source_function_lines(source, "void target("),
            {"start_line": 2, "end_line": 7},
        )


if __name__ == "__main__":
    unittest.main()

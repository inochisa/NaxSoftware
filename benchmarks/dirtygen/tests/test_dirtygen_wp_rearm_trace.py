from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path


TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import analyze_dirtygen_wp_rearm_cost as static
import extract_dirtygen_wp_rearm_trace as trace


def commit(pc: int) -> str:
    return f"rv commit 0 {pc:016x} 00000013\n"


def memory(kind: str, address: int, value: int, transaction: int = 1) -> str:
    return (f"rv {kind} exe 0 {transaction} 8 {address:016x} "
            f"{value:016x}\n")


def audit_fixture() -> dict:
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


class TraceMemoryParserTest(unittest.TestCase):
    def test_memory_events_are_attributed_to_retired_pc(self) -> None:
        lines = [
            commit(0x100), commit(0x300), commit(0x304),
            memory("load", 0x8000, 0), commit(0x110), commit(0x120),
            memory("load", 0x9000, 1), commit(0x400), commit(0x404),
            commit(0x408), commit(0x40c),
            memory("load", 0x1000, 0x1d7), commit(0x410),
            memory("store", 0x1000, 0x153, 2), commit(0x414),
            memory("load", 0x7000, 0, 3), commit(0x418),
            memory("store", 0x7000, 1, 4), commit(0x41c),
            commit(0x124), commit(0x300), commit(0x304),
        ]
        intervals = trace.parse_trace_memory_intervals(
            lines, audit_fixture(), 0x110)
        self.assertEqual(len(intervals), 1)
        events = intervals[0]["memory_events"]
        self.assertEqual(events["caller_backend_load"][0]["address"], 0x8000)
        self.assertEqual(events["target_pte_load"][0]["value"], 0x1d7)
        self.assertEqual(events["target_pte_store"][0]["value"], 0x153)
        self.assertEqual(events["metrics_store"][0]["address"], 0x7000)

    def test_missing_or_unattributed_event_is_rejected(self) -> None:
        lines = [commit(0x100), commit(0x304), commit(0x110)]
        with self.assertRaisesRegex(static.RearmCostError, "lacks load"):
            trace.parse_trace_memory_intervals(lines, audit_fixture(), 0x110)
        lines = [commit(0x100), commit(0x304),
                 memory("load", 0xdead, 0), commit(0x120),
                 commit(0x124), commit(0x300), commit(0x304)]
        with self.assertRaisesRegex(static.RearmCostError, "unattributed"):
            trace.parse_trace_memory_intervals(lines, audit_fixture(), 0x110)

    def test_non_h0_memory_event_is_rejected(self) -> None:
        lines = [commit(0x100), commit(0x304),
                 "rv load exe 1 1 8 0000000000008000 0\n"]
        with self.assertRaisesRegex(static.RearmCostError, "non-H0"):
            trace.parse_trace_memory_intervals(lines, audit_fixture(), 0x110)


def event(kind: str, address: int, value: int, pc: int) -> dict:
    return {"kind": kind, "hart": 0, "transaction": "1", "size": 8,
            "address": address, "value": value, "pc": pc}


def validated_interval(backend: str = "wp-dirty") -> dict:
    backend_value = 0 if backend == "wp-dirty" else 1
    after = 0x153 if backend == "wp-dirty" else 0x157
    return {"memory_events": {
        "caller_backend_load": [event("load", 0x8000, backend_value, 0x110)],
        "bitmap_word_load": [event("load", 0x9000, 1, 0x400),
                             event("load", 0x9008, 0, 0x400)],
        "target_pte_load": [event("load", 0x1000, 0x1d7, 0x410)],
        "target_pte_store": [event("store", 0x1000, after, 0x414)],
        "metrics_load": [event("load", 0x7000, 0, 0x418)],
        "metrics_store": [event("store", 0x7000, 1, 0x41c)],
    }}


class MemoryValidationTest(unittest.TestCase):
    def test_wp_and_shdlt_real_rmw_are_accepted(self) -> None:
        for backend, mask in (("wp-dirty", "0x0000000000000084"),
                              ("shdlt", "0x0000000000000080")):
            with self.subTest(backend=backend):
                result = trace.validate_interval_memory(
                    validated_interval(backend), backend, 1, 0x1000)
                self.assertEqual(result["pte_array"]["clear_mask"], mask)
                self.assertEqual(result["pte_array"]["accessed_entries"], 1)
                self.assertEqual(result["metrics_pages_counter"]["final"], 1)

    def test_wrong_pte_address_or_value_is_rejected(self) -> None:
        bad = validated_interval()
        bad["memory_events"]["target_pte_store"][0]["address"] = 0x1008
        with self.assertRaisesRegex(static.RearmCostError, "address sequence"):
            trace.validate_interval_memory(bad, "wp-dirty", 1, 0x1000)
        bad = validated_interval()
        bad["memory_events"]["target_pte_store"][0]["value"] = 0x1d7
        with self.assertRaisesRegex(static.RearmCostError, "RMW value"):
            trace.validate_interval_memory(bad, "wp-dirty", 1, 0x1000)

    def test_metrics_are_not_accepted_as_pte_accesses(self) -> None:
        bad = validated_interval()
        bad["memory_events"]["metrics_store"][0]["address"] = 0x1000
        with self.assertRaisesRegex(static.RearmCostError,
                                    "multiple addresses"):
            trace.validate_interval_memory(bad, "wp-dirty", 1, 0x1000)

    def test_existing_output_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            (output / "dynamic-evidence.json").write_text("frozen\n")
            with self.assertRaisesRegex(static.RearmCostError,
                                        "refusing to overwrite"):
                trace.write_outputs(output, {}, "", {})


if __name__ == "__main__":
    unittest.main()

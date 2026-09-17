from __future__ import annotations

import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import dirtygen_wp_epoch_report as report
import run_dirtygen_wp_epoch_phase5 as phase5


def valid_same_pte_document(bitmap_winner: int = 0,
                            transition_winner: int = 0) -> dict:
    begin = {
        "abi": 1,
        "hart_count": 2,
        "workload": "SAME_PTE",
        "harvest_backend": "WP_DIRTY",
        "runtime_mode": "B0",
        "tracked_pages": 128,
        "samples": 6,
    }
    samples = []
    harts = []
    order = []
    for ordinal in range(6):
        sample = {name: 0 for name in report.MC_SAMPLE_FIELDS}
        sample.update({
            "sample": ordinal,
            "warmup": int(ordinal == 0),
            "repetition": 0 if ordinal == 0 else ordinal - 1,
            "hart_count": 2,
            "workload": "SAME_PTE",
            "harvest_backend": "WP_DIRTY",
            "runtime_mode": "B0",
            "tracked_pages": 128,
            "total_operations": 2,
            "distinct_dirty_pages": 1,
            "workload_cycles": 10,
            "hart0_cycle_start": 100,
            "quiesce_boundary": 110,
            "epoch_cycles": 10,
            "canonical_dirty_pages": 1,
            "expected_bitmap0": 1,
            "canonical_bitmap0": 1,
            "hfence_acks": 2,
            "reset_acks": 2,
            "rearm_pages": 1,
            "wp_faults": 2,
            "unique_faults": 1,
            "duplicate_faults": 1,
            "pte_transitions": 1,
            "fault_hfences": 2,
            "retry_count": 2,
            "reprotect_pages": 1,
        })
        samples.append(sample)
        order.append(("sample", ordinal, None))
        for hart in range(2):
            row = {name: 0 for name in report.MC_HART_FIELDS}
            row.update({
                "sample": ordinal,
                "hart": hart,
                "warmup": int(ordinal == 0),
                "repetition": 0 if ordinal == 0 else ordinal - 1,
                "operations": 1,
                "cycle_start": 100,
                "cycle_end": 110,
                "workload_cycles": 10,
                "scause": 10,
                "hfence_done": ordinal + 1,
                "reset_done": ordinal + 1,
                "done": 1,
                "wp_faults": 1,
                "unique_faults": int(hart == bitmap_winner),
                "duplicate_faults": int(hart != bitmap_winner),
                "pte_transitions": int(hart == transition_winner),
                "fault_hfences": 1,
                "retry_count": 1,
            })
            harts.append(row)
            order.append(("hart", ordinal, hart))
    return {
        "begin": begin,
        "samples": samples,
        "harts": harts,
        "end": {"samples": 6, "failures": 0, "status": 0},
        "order": order,
    }


class CanonicalAccountingTest(unittest.TestCase):
    def test_bitmap_and_transition_winners_need_not_match(self) -> None:
        document = valid_same_pte_document(bitmap_winner=1,
                                           transition_winner=0)
        parsed = report.validate_console(document, "mc", "same-pte", None,
                                         2, "wp-dirty")
        self.assertEqual(len(parsed["wp_fault_metrics"]), 6)
        self.assertEqual(parsed["wp_fault_metrics"][0], {
            "sample": 0,
            "wp_faults": 2,
            "wp_unique_dirty_pages": 1,
            "wp_duplicate_faults": 1,
            "faults_per_unique_dirty_page": 2.0,
            "duplicate_fault_ratio": 0.5,
        })

    def test_bad_per_hart_arithmetic_is_rejected(self) -> None:
        document = valid_same_pte_document()
        document["harts"][0]["duplicate_faults"] = 1
        with self.assertRaisesRegex(report.ReportError,
                                    "hart 0 WP fault accounting"):
            report.validate_console(document, "mc", "same-pte", None, 2,
                                    "wp-dirty")

    def test_summary_must_equal_per_hart_sum(self) -> None:
        document = valid_same_pte_document()
        document["harts"][0]["pte_transitions"] = 0
        with self.assertRaisesRegex(report.ReportError,
                                    "pte_transitions does not equal per-hart"):
            report.validate_console(document, "mc", "same-pte", None, 2,
                                    "wp-dirty")

    def test_canonical_popcount_is_authoritative(self) -> None:
        document = valid_same_pte_document()
        document["samples"][0]["unique_faults"] = 2
        document["samples"][0]["duplicate_faults"] = 0
        with self.assertRaisesRegex(report.ReportError,
                                    "WP fault accounting differs"):
            report.validate_console(document, "mc", "same-pte", None, 2,
                                    "wp-dirty")

    def test_zero_fault_ratio_is_null(self) -> None:
        self.assertEqual(report.wp_fault_metrics(0, (0, 0)), {
            "wp_faults": 0,
            "wp_unique_dirty_pages": 0,
            "wp_duplicate_faults": 0,
            "faults_per_unique_dirty_page": None,
            "duplicate_fault_ratio": None,
        })

    def test_fault_underflow_is_rejected(self) -> None:
        with self.assertRaisesRegex(report.ReportError, "fewer"):
            report.wp_fault_metrics(0, (1, 0))


class Phase5RunnerTest(unittest.TestCase):
    def test_schedule_is_focused_and_pair_ordered(self) -> None:
        entries = phase5.schedule()
        self.assertEqual(len(entries), 12)
        self.assertEqual(phase5.dry_run_document()["raw_sample_count"], 72)
        self.assertEqual(
            [(mode, selection.backend)
             for _, selection, mode in entries[:4]],
            [("architecture", "wp-dirty"),
             ("architecture", "shdlt"),
             ("rvls", "wp-dirty"),
             ("rvls", "shdlt")])
        self.assertEqual(
            [(configuration.key, selection.harts)
             for configuration, selection, _ in entries[::4]],
            [("single:h1:repeat:8", 1),
             ("mc:h2:same-pte", 2),
             ("mc:h4:same-pte", 4)])


if __name__ == "__main__":
    unittest.main()

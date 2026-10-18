"""Offline regression tests for the shadow-PTW-TLB comparison tools."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import analyze_dirtygen_h1_random_ptw_tlb as compare
import run_dirtygen_h1_random_gate as gate
import run_dirtygen_h1_random_phase4 as phase4


def sample(backend: str = "WP_DIRTY", repetition: int = 0) -> dict:
    row = {field: 0 for field in compare.CYCLE_FIELDS}
    row.update({
        "sample": repetition + 1, "warmup": 0, "repetition": repetition,
        "pattern": "UNIFORM_RANDOM", "workload_seed": 2,
        "simulation_seed": 2, "operations": 512, "tracked_pages": 128,
        "dirty_pages": 3, "canonical_dirty_pages": 3,
        "expected_bitmap0": 7, "expected_bitmap1": 0,
        "canonical_bitmap0": 7, "canonical_bitmap1": 0,
        "missing": 0, "extra": 0, "duplicates": 0,
        "idx_before": 0, "idx_after": 0 if backend == "WP_DIRTY" else 3,
        "idx_reset": 0, "raw_log_entries": 0 if backend == "WP_DIRTY" else 3,
        "committed_log_entries": 0 if backend == "WP_DIRTY" else 3,
        "wp_faults": 3 if backend == "WP_DIRTY" else 0,
        "unique_faults": 3 if backend == "WP_DIRTY" else 0,
        "duplicate_faults": 0, "pte_transitions": 3 if backend == "WP_DIRTY" else 0,
        "fault_hfences": 3 if backend == "WP_DIRTY" else 0,
        "retry_count": 3 if backend == "WP_DIRTY" else 0,
        "reprotect_pages": 3, "rearm_pages": 3,
        "hfence_acks": 1, "reset_acks": 1,
        "pte_errors": 0, "data_errors": 0, "control_errors": 0,
        "fault_gpa_errors": 0, "fault_pte_state_errors": 0,
        "index_errors": 0, "reserved_bit_errors": 0,
        "invalid_log_entries": 0, "logger_event_errors": 0,
        "initial_pte_errors": 0, "status": 0, "actual_cause": 10,
        "workload_instret": 100 if backend == "WP_DIRTY" else 80,
    })
    row["workload_cycles"] = 1000
    row["quiesce_cycles"] = 10
    row["discover_cycles"] = 5
    row["normalize_cycles"] = 6
    row["harvest_cycles"] = 11
    row["rearm_cycles"] = 20
    row["hfence_cycles"] = 3
    row["backend_reset_cycles"] = 4
    row["resume_cycles"] = 2
    row["pause_cycles"] = 50
    row["epoch_cycles"] = 1050
    return row


class RandomPtwTlbTests(unittest.TestCase):
    def test_timing_contract_and_statistics(self):
        row = sample()
        compare.validate_timing(row)
        self.assertEqual(compare.summarize([1, 9, 5])["median"], 5)
        self.assertEqual(compare.summarize([1, 9, 5])["iqr_inclusive"], 4)
        self.assertIsNone(compare.ratio(3, 0))
        row["epoch_cycles"] += 1
        with self.assertRaisesRegex(compare.TlbAnalysisError, "epoch"):
            compare.validate_timing(row)

    def test_warmup_and_duplicate_or_missing_source_rejected(self):
        series = {("E0", "uniform_random", 2, "wp-dirty"): {}}
        with self.assertRaisesRegex(compare.TlbAnalysisError, "source matrix"):
            compare.validate_source_rows(series, {
                ("E0", "uniform_random", 2, "wp-dirty"),
                ("E0", "uniform_random", 2, "shdlt")})
        rows = [sample() for _ in range(6)]
        rows[0]["warmup"] = 0
        with self.assertRaisesRegex(compare.TlbAnalysisError, "order"):
            compare.samples_from({"samples": rows})

    def test_functional_signature_ignores_cycles_not_function(self):
        left = sample()
        right = copy.deepcopy(left)
        right["workload_cycles"] += 400
        right["epoch_cycles"] += 400
        compare.validate_timing(right)
        self.assertEqual(compare.functional_signature(left),
                         compare.functional_signature(right))
        right["canonical_bitmap0"] ^= 1
        self.assertNotEqual(compare.functional_signature(left),
                            compare.functional_signature(right))

    def test_paired_backend_delta_is_per_sample_and_directional(self):
        old = sample()
        new = copy.deepcopy(old)
        new["workload_cycles"] = 800
        new["epoch_cycles"] = 850
        input_row = {"sequence_sha256": "sequence", "distinct_dirty_pages": 3,
                     "tracked_pages": 128, "operations": 512}
        result = compare.compare_backend_sample(
            "E0", "uniform_random", 2, 0, "wp-dirty", new, old, input_row)
        self.assertEqual(result["metrics"]["workload_cycles"][
            "delta_with_minus_without"], -200)
        self.assertEqual(result["metrics"]["workload_cycles"][
            "speedup_without_over_with"], 1.25)
        self.assertIsNone(result["ptw_tlb_cycles"])
        self.assertEqual(result["collection_status"]["ptw_tlb_cycles"],
                         "NOT_COLLECTED")
        new["canonical_bitmap0"] ^= 1
        with self.assertRaisesRegex(compare.TlbAnalysisError, "function changed"):
            compare.compare_backend_sample(
                "E0", "uniform_random", 2, 0, "wp-dirty", new, old, input_row)

    def test_wp_shdlt_pair_does_not_require_equal_instret(self):
        wp = sample("WP_DIRTY")
        shdlt = sample("SHDLT")
        input_row = {"sequence_sha256": "sequence", "distinct_dirty_pages": 3,
                     "tracked_pages": 128, "operations": 512}
        result = compare.compare_wp_shdlt(
            "E0", "uniform_random", 2, 0, wp, shdlt, input_row)
        self.assertEqual(result["wp_workload_instret"], 100)
        self.assertEqual(result["shdlt_workload_instret"], 80)

    def test_dry_run_suites_preserve_default_and_enable_tlb_only_explicitly(self):
        self.assertEqual(gate.dry_run()["suite"], gate.SUITE)
        self.assertNotIn("with_implicit_ptw_tlb", gate.dry_run())
        self.assertEqual(gate.dry_run(True)["suite"], gate.PTW_TLB_SUITE)
        self.assertEqual(phase4.dry_run()["suite"], phase4.SUITE)
        tlb = phase4.dry_run(True)
        self.assertEqual(tlb["suite"], phase4.PTW_TLB_SUITE)
        self.assertEqual((tlb["architecture_sources"], tlb["new_processes"]),
                         (36, 39))
        self.assertFalse(tlb["simulation_executed"])


if __name__ == "__main__":
    unittest.main()

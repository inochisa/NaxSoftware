"""Offline negative regressions for H1 random-page paired statistics."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from tools.analysis import analyze_dirtygen_h1_random_phase5 as phase5


def sample(backend: str, repetition: int = 0, workload: int = 1000) -> dict:
    row = {name: 0 for name in phase5.METRICS}
    row.update({name: 0 for name in phase5.FUNCTIONAL_METRICS})
    row.update({"workload_cycles": workload, "workload_instret": 100,
                "quiesce_cycles": 10, "discover_cycles": 4,
                "normalize_cycles": 6, "harvest_cycles": 10,
                "rearm_cycles": 20, "hfence_cycles": 5,
                "backend_reset_cycles": 5, "resume_cycles": 0,
                "pause_cycles": 50, "epoch_cycles": workload + 50,
                "canonical_dirty_pages": 3, "rearm_pages": 3,
                "wp_faults": 3 if backend == "wp" else 0,
                "unique_faults": 3 if backend == "wp" else 0,
                "duplicate_faults": 0,
                "committed_log_entries": 3 if backend == "shdlt" else 0,
                "canonical_bitmap0": 7, "canonical_bitmap1": 0,
                "pattern": "RANDOM_BURST", "workload_seed": 2,
                "simulation_seed": 2, "operations": 512,
                "tracked_pages": 128, "repetition": repetition,
                "warmup": 0,
                "collection_status": {name: "NOT_COLLECTED" for name in (
                    "full_pte_template_errors", "register_errors",
                    "rearm_prestate_errors", "rearm_readback_errors")},
                "full_pte_template_errors": None, "register_errors": None,
                "rearm_prestate_errors": None, "rearm_readback_errors": None})
    return row


def input_row() -> dict:
    return {"pattern": "random_burst", "workload_seed": 2,
            "simulation_seed": 2, "sequence_sha256": "sequence",
            "generator_version": 1, "tracked_pages": 128, "operations": 512,
            "page_size_bytes": 4096, "fixed_offset_bytes": 0,
            "distinct_dirty_pages": 3, "actual_page_switches": 10,
            "burst_x_min": 1, "burst_x_max": 8,
            "burst_x_actual_mean": 4.5}


def ref(repetition: int = 0, workload: int = 200) -> dict:
    return {"repetition": repetition, "warmup": 0,
            "workload_cycles": workload, "workload_instret": 50,
            "epoch_cycles": None}


class Phase5Tests(unittest.TestCase):
    def test_uniform_burst_counts_are_not_applicable(self):
        counts = phase5._burst_counts("uniform_random", {
            "requested_lengths": "NOT_APPLICABLE",
            "executed_lengths": "NOT_APPLICABLE"})
        self.assertIsNone(counts["requested_burst_count"])
        self.assertIsNone(counts["executed_burst_count"])
        self.assertEqual(counts["burst_collection_status"], "NOT_APPLICABLE")
        counts = phase5._burst_counts("random_burst", {
            "requested_lengths": [8, 4], "executed_lengths": [8, 2]})
        self.assertEqual(counts["requested_burst_count"], 2)
        with self.assertRaises(phase5.Phase5Error):
            phase5._burst_counts("random_burst", {
                "requested_lengths": "NOT_APPLICABLE",
                "executed_lengths": "NOT_APPLICABLE"})

    def test_gate_requires_all_mode_and_rvls_diagnostics_closed(self):
        valid = {"status": "PASS", "processes": 12, "raw_samples": 72,
                 "measured_samples": 60, "mode_pairs": 6, "backend_pairs": 6,
                 "rvls_mismatches": 0, "attribution_errors": 0,
                 "open_lifecycles": 0, "final_drain_residue": 0}
        phase5.validate_gate_results(valid)
        for field, bad in (("status", "FAIL"), ("mode_pairs", 5),
                           ("rvls_mismatches", 1), ("attribution_errors", 1),
                           ("open_lifecycles", 1), ("final_drain_residue", 1)):
            with self.subTest(field=field), self.assertRaises(phase5.Phase5Error):
                phase5.validate_gate_results({**valid, field: bad})

    def test_paired_formulas_and_reference_scope(self):
        row = phase5.pair_sample("E0", "random_burst", 2, 0,
                                 sample("wp", workload=1000),
                                 sample("shdlt", workload=500), ref(), input_row())
        self.assertEqual((row["runtime_gain"], row["pause_penalty"], row["epoch_gain"]),
                         (500, 0, 500))
        self.assertEqual((row["runtime_speedup"], row["epoch_speedup"]),
                         (2, 1050 / 550))
        self.assertEqual(row["wp_reference_workload_delta"], 800)
        self.assertEqual(row["reference_comparison_role"], "REFERENCE_ONLY")
        self.assertIsNone(row["reference_epoch_cycles"])
        self.assertIsNone(row["physical_attempts"])
        self.assertEqual(row["collection_status"]["physical_attempts"], "NOT_COLLECTED")
        self.assertIsNone(row["wp_full_pte_template_errors"])
        self.assertEqual(row["collection_status"]["wp_full_pte_template_errors"],
                         "NOT_COLLECTED")

    def test_timing_and_gain_inconsistency_rejected(self):
        for field in ("harvest_cycles", "pause_cycles", "epoch_cycles"):
            wp = sample("wp")
            wp[field] += 1
            with self.subTest(field=field), self.assertRaises(phase5.Phase5Error):
                phase5.pair_sample("E0", "random_burst", 2, 0,
                                   wp, sample("shdlt"), ref(), input_row())

    def test_profile_collection_status_cannot_be_spoofed_as_zero(self):
        for field in ("full_pte_template_errors", "register_errors",
                      "rearm_prestate_errors", "rearm_readback_errors"):
            wp = sample("wp")
            wp[field] = 0
            with self.subTest(field=field), self.assertRaises(phase5.Phase5Error):
                phase5.pair_sample("E0", "random_burst", 2, 0,
                                   wp, sample("shdlt"), ref(), input_row())
            wp = sample("wp")
            del wp["collection_status"][field]
            with self.subTest(field=field, mode="missing"), self.assertRaises(phase5.Phase5Error):
                phase5.pair_sample("E0", "random_burst", 2, 0,
                                   wp, sample("shdlt"), ref(), input_row())

    def test_backend_and_sequence_identity_rejected(self):
        for change in ("canonical_bitmap0", "canonical_dirty_pages",
                       "workload_seed", "simulation_seed", "operations"):
            shdlt = sample("shdlt")
            shdlt[change] += 1
            with self.subTest(change=change), self.assertRaises(phase5.Phase5Error):
                phase5.pair_sample("E0", "random_burst", 2, 0,
                                   sample("wp"), shdlt, ref(), input_row())

    def test_warmup_or_wrong_reference_scope_rejected(self):
        wp = sample("wp")
        wp["warmup"] = 1
        with self.assertRaises(phase5.Phase5Error):
            phase5.pair_sample("E0", "random_burst", 2, 0,
                               wp, sample("shdlt"), ref(), input_row())
        reference = ref()
        reference["epoch_cycles"] = 1
        with self.assertRaises(phase5.Phase5Error):
            phase5.pair_sample("E0", "random_burst", 2, 0,
                               sample("wp"), sample("shdlt"), reference, input_row())

    def test_ratio_zero_denominator_is_null(self):
        row = phase5.pair_sample("E0", "random_burst", 2, 0,
                                 sample("wp"), sample("shdlt", workload=0),
                                 ref(), input_row())
        self.assertIsNone(row["runtime_speedup"])

    def test_source_matrix_rejects_missing_or_extra(self):
        with self.assertRaisesRegex(phase5.Phase5Error, "source matrix"):
            phase5._pair_rows({}, {}, [])

    def test_pair_first_statistics_not_independent_medians(self):
        rows = []
        for block in ("E0", "E1"):
            for pattern in phase5.phase4.PATTERNS:
                for seed in phase5.phase4.SEEDS:
                    for repetition in range(5):
                        wp_cycle = [1, 1, 1, 11, 11][repetition]
                        shdlt_cycle = [1, 11, 11, 11, 11][repetition]
                        wp = sample("wp", repetition, wp_cycle)
                        shdlt = sample("shdlt", repetition, shdlt_cycle)
                        wp["pattern"] = shdlt["pattern"] = pattern.upper()
                        wp["workload_seed"] = shdlt["workload_seed"] = seed
                        inp = {**input_row(), "pattern": pattern, "workload_seed": seed}
                        rows.append(phase5.pair_sample(block, pattern, seed, repetition,
                                                         wp, shdlt, ref(repetition), inp))
        summary = phase5.summarize_rows(rows)
        metrics = summary["seed_level"]["random_burst:ws2"]["E0"]["metrics"]
        self.assertEqual(metrics["runtime_gain"]["median"], 0)
        self.assertEqual(metrics["wp_workload_cycles"]["median"] -
                         metrics["shdlt_workload_cycles"]["median"], -10)
        self.assertEqual(summary["cross_seed_independent_inputs_per_pattern"], 3)
        rows[-1] = dict(rows[-2])
        with self.assertRaisesRegex(phase5.Phase5Error, "unique paired"):
            phase5.summarize_rows(rows)

    def test_hash_drift_and_existing_output_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            path = base / "evidence"
            path.write_text("actual")
            with self.assertRaisesRegex(phase5.Phase5Error, "SHA-256"):
                phase5._check_hash(path, "0" * 64, "evidence")
            existing = base / "output"
            existing.mkdir()
            with self.assertRaisesRegex(phase5.Phase5Error, "already exists"):
                phase5.analyze(base, base / "missing", existing)


if __name__ == "__main__":
    unittest.main()

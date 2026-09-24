from __future__ import annotations

import copy
import sys
import tempfile
import unittest
from pathlib import Path


TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import analyze_dirtygen_wp_validation_overhead as analysis


def backend(workload: int = 100, pause: int = 50,
            instret: int = 200, pages: int = 1) -> dict:
    cycles = {
        "workload": workload, "quiesce": 3, "discover": 4,
        "normalize": 5, "harvest": 9, "rearm": 10, "hfence": 8,
        "backend_reset": 7, "resume": 13, "pause": pause,
        "epoch": workload + pause,
    }
    return {"cycles": cycles, "workload_instret": instret,
            "canonical_dirty_pages": pages}


def profile_row(block: str = "E0", value: int = 1,
                repetition: int = 0) -> dict:
    wp = backend(100, 50, 200, value)
    shdlt = backend(20, 60, 10, value)
    return {
        "block": block, "value": value, "repetition": repetition,
        "seed": 2, "backends": {"wp-dirty": wp, "shdlt": shdlt},
        "metrics": analysis._profile_metrics(wp, shdlt),
        "no_tracking": {"scope": "REFERENCE_ONLY",
                        "workload_cycles": 10, "workload_instret": 10},
    }


def sample(profile: str, repetition: int = 0) -> dict:
    row = {field: 0 for field in analysis.FUNCTION_FIELDS}
    row.update({
        "sample": repetition + 1, "warmup": 0,
        "repetition": repetition, "pattern": "UNIQUE",
        "tracked_pages": 128, "dirty_pages": 1, "operations": 1,
        "hart_count": 1, "canonical_bitmap0": 1,
        "expected_bitmap0": 1, "canonical_dirty_pages": 1,
        "actual_cause": 10, "hfence_acks": 1, "reset_acks": 1,
        "rearm_pages": 1, "reprotect_pages": 1,
    })
    if profile == "validated":
        row["fault_pte_errors"] = row.pop("fault_pte_state_errors")
        row["rearm_errors"] = row.pop("rearm_function_errors")
    else:
        row.update({field: None for field in analysis.NOT_COLLECTED})
        row["collection_status"] = {
            field: "NOT_COLLECTED" for field in analysis.NOT_COLLECTED}
    return row


def source(profile: str, backend_name: str = "wp-dirty") -> dict:
    rows = [sample(profile, 0)]
    warmup = copy.deepcopy(rows[0])
    warmup.update({"sample": 0, "warmup": 1})
    rows.insert(0, warmup)
    for repetition in range(1, 5):
        rows.append(sample(profile, repetition))
    heads = {"naxsoftware": "old" if profile == "validated" else "new",
             "vexiiriscv": "v", "spike": "s", "rvls": "r"}
    command = [
        "mill", "--xlen", "64", "--cpu-count", "1",
        "--physical-width", "32", "--reset-vector", "0x80000000",
        "--with-isa", "h,m,a,c,svadu,shdlt,zicntr",
        "--pass-symbol", "pass", "--fail-symbol", "fail",
        "--pass-policy", "all", "--fail-policy", "any",
        "--fail-after", "2000000000", "--dbus-ready-factor", "1.01",
        "--memory-latency", "0", "--seed", "2", "--with-fetch-l1",
        "--with-lsu-l1", "--no-rvls-check", "--no-stdin",
    ]
    return {
        "metadata": {
            "backend": backend_name, "heads": heads,
            "gitlinks": {"n": "x"}, "workload_sha256": "workload",
            "timed_window_sha256": "window",
            "address_layout": {"data": 1},
            "cpu_configuration": {"cpu_count": 1}, "seed": 2,
            "command": command,
        },
        "report": {"samples": {"samples": rows}},
    }


class MetricTest(unittest.TestCase):
    def test_profile_metrics_preserve_epoch_identity(self) -> None:
        wp, shdlt = backend(100, 50, 200), backend(20, 60, 10)
        metrics = analysis._profile_metrics(wp, shdlt)
        self.assertEqual(metrics["runtime_gain"], 80)
        self.assertEqual(metrics["pause_penalty"], 10)
        self.assertEqual(metrics["epoch_gain"], 70)
        self.assertEqual(metrics["wp_minus_shdlt_instret_per_dirty_page"],
                         190)

    def test_cross_profile_direction_and_zero_denominator(self) -> None:
        old, new = backend(100, 50, 200), backend(80, 50, 150)
        result = analysis._cross_metrics(old, new)
        self.assertEqual(result["workload_cycles"]["removed"], 20)
        self.assertEqual(result["workload_instret"]["removed"], 50)
        new["cycles"]["workload"] = 0
        new["cycles"]["epoch"] = new["cycles"]["pause"]
        result = analysis._cross_metrics(old, new)
        self.assertIsNone(result["workload_cycles"]["profile_speedup"])

    def test_timing_contract_failure_is_rejected(self) -> None:
        cycles = backend()["cycles"]
        cycles["harvest"] += 1
        with self.assertRaisesRegex(analysis.ValidationOverheadError,
                                    "harvest"):
            analysis._checked_timing(cycles, "fixture")

    def test_paired_ratio_is_not_ratio_of_independent_medians(self) -> None:
        values = [
            analysis._ratio(100, 10), analysis._ratio(10, 9),
            analysis._ratio(9, 8), analysis._ratio(8, 7),
            analysis._ratio(7, 1),
        ]
        paired = analysis._summary(values)["median"]
        independent = (analysis._summary([100, 10, 9, 8, 7])["median"] /
                       analysis._summary([10, 9, 8, 7, 1])["median"])
        self.assertNotEqual(paired, independent)


class FunctionSignatureTest(unittest.TestCase):
    def test_intentionally_uncollected_fields_are_excluded(self) -> None:
        old = sample("validated")
        new = sample("measurement")
        old["register_errors"] = 99
        old["fault_sepc_errors"] = 99
        self.assertEqual(analysis.functional_signature(old, "validated"),
                         analysis.functional_signature(new, "measurement"))

    def test_not_collected_cannot_be_numeric_zero(self) -> None:
        row = sample("measurement")
        row["register_errors"] = 0
        with self.assertRaisesRegex(analysis.ValidationOverheadError,
                                    "NOT_COLLECTED"):
            analysis.functional_signature(row, "measurement")

    def test_wrong_profile_and_functional_drift_are_rejected(self) -> None:
        with self.assertRaisesRegex(analysis.ValidationOverheadError,
                                    "unknown"):
            analysis.functional_signature(sample("measurement"), "mixed")
        old = {("E0", 1, "wp-dirty"): source("validated")}
        new = {("E0", 1, "wp-dirty"): source("measurement")}
        new[("E0", 1, "wp-dirty")]["report"]["samples"]["samples"][1][
            "data_errors"] = 1
        with self.assertRaisesRegex(analysis.ValidationOverheadError,
                                    "functional"):
            analysis.validate_cross_profile_sources(old, new)

    def test_hardware_heads_and_execution_contract_are_strict(self) -> None:
        old = {("E0", 1, "wp-dirty"): source("validated")}
        new = {("E0", 1, "wp-dirty"): source("measurement")}
        new[("E0", 1, "wp-dirty")]["metadata"]["heads"]["rvls"] = "drift"
        with self.assertRaisesRegex(analysis.ValidationOverheadError,
                                    "rvls"):
            analysis.validate_cross_profile_sources(old, new)
        new = {("E0", 1, "wp-dirty"): source("measurement")}
        new[("E0", 1, "wp-dirty")]["metadata"]["seed"] = 3
        with self.assertRaisesRegex(analysis.ValidationOverheadError,
                                    "seed"):
            analysis.validate_cross_profile_sources(old, new)

    def test_missing_warmup_or_repetition_is_rejected(self) -> None:
        item = source("validated")
        item["report"]["samples"]["samples"].pop()
        with self.assertRaisesRegex(analysis.ValidationOverheadError,
                                    "sample sequence"):
            analysis._measured_samples(item, "validated")


class PairingAndSummaryTest(unittest.TestCase):
    def complete_rows(self) -> tuple[dict, dict]:
        old, new = {}, {}
        for block in analysis.BLOCKS:
            for value in analysis.VALUES:
                for repetition in range(5):
                    key = (block, value, repetition)
                    old[key] = profile_row(block, value, repetition)
                    new[key] = profile_row(block, value, repetition)
        return old, new

    def test_complete_matrix_has_cross_and_reference_metrics(self) -> None:
        old, new = self.complete_rows()
        rows = analysis.build_rows(old, new)
        summary = analysis.summarize_rows(rows)
        self.assertEqual(len(rows), 40)
        self.assertEqual(len(summary["groups"]), 12)
        self.assertEqual(rows[0]["no_tracking_reference"]["validated"]
                         ["wp-dirty"]["scope"], "REFERENCE_ONLY")
        combined = analysis._combined(summary, 128)
        self.assertEqual(combined["pairing_count"], 10)

    def test_missing_key_and_non_reference_no_tracking_are_rejected(self) -> None:
        old, new = self.complete_rows()
        new.pop(next(iter(new)))
        with self.assertRaisesRegex(analysis.ValidationOverheadError,
                                    "logical keys"):
            analysis.build_rows(old, new)
        old, new = self.complete_rows()
        old[next(iter(old))]["no_tracking"]["scope"] = "PASS_BACKEND"
        with self.assertRaisesRegex(analysis.ValidationOverheadError,
                                    "REFERENCE_ONLY"):
            analysis.build_rows(old, new)

    def test_cross_backend_profile_mix_is_not_an_api(self) -> None:
        old, new = self.complete_rows()
        rows = analysis.build_rows(old, new)
        self.assertEqual(set(rows[0]["cross_profile"]),
                         {"wp-dirty", "shdlt"})
        self.assertNotIn("validated-wp-vs-measurement-shdlt",
                         rows[0]["cross_profile"])


class OutputTest(unittest.TestCase):
    def test_existing_output_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            with self.assertRaisesRegex(analysis.ValidationOverheadError,
                                        "overwrite"):
                analysis.write_outputs(output, {}, {"rows": []}, "", {
                    "summary": {}, "results": {}})


class FrozenEvidenceIntegrationTest(unittest.TestCase):
    def test_frozen_data_closes_and_reports_expected_separation(self) -> None:
        repo = Path(__file__).resolve().parents[3]
        build = repo / "benchmarks/dirtygen/build/wp-dirty"
        required = build / "validation-overhead-h1-unique-v1-20260923"
        if not required.is_dir():
            self.skipTest("ignored frozen campaign is unavailable")
        _, document, _, extra = analysis.analyze(
            repo,
            build / "cost-attribution-phase0-freeze-v1-20260922",
            build / "validation-overhead-phase1-config-v1-20260923",
            build / "validation-overhead-phase2-separation-v1-20260923",
            build / "validation-overhead-phase3-implementation-v1-20260923",
            build / "validation-overhead-phase4-gate-v1-20260923-rerun1",
            required,
            build / "cost-attribution-phase-a-v1-20260922",
            build / "cost-attribution-phase-c-v1-20260922",
            build / "cost-attribution-phase-d-v1-20260922")
        self.assertEqual(document["counts"]["within_profile_pairings"], 80)
        self.assertEqual(document["counts"][
            "same_backend_cross_profile_pairings"], 80)
        self.assertEqual(document["counts"]["protected_files"], 61)
        self.assertEqual(document["counts"]["old_performance_elfs"], 54)
        group = analysis._combined(extra["summary"], 128)
        self.assertEqual(group["within_profile"]["validated"]
                         ["wp_minus_shdlt_instret_per_dirty_page"]["median"],
                         231)
        self.assertEqual(group["within_profile"]["measurement"]
                         ["wp_minus_shdlt_instret_per_dirty_page"]["median"],
                         179)


if __name__ == "__main__":
    unittest.main()

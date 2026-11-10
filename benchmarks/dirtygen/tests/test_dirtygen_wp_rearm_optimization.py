from __future__ import annotations

import copy
import statistics
import tempfile
import unittest
from pathlib import Path
from unittest import mock
import sys


TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

from tools.analysis import analyze_dirtygen_wp_rearm_optimization as analysis
from tools.campaigns import run_dirtygen_wp_validation_overhead as campaign


def timing(seed: int = 100) -> dict:
    return {
        "workload_cycles": seed, "workload_instret": seed + 1,
        "quiesce_cycles": 2, "discover_cycles": 3,
        "normalize_cycles": 4, "harvest_cycles": 7,
        "rearm_cycles": 8, "hfence_cycles": 9,
        "backend_reset_cycles": 10, "resume_cycles": 11,
        "pause_cycles": 47, "epoch_cycles": seed + 47,
    }


def matrix(delta: int = 0) -> dict:
    return {
        (block, value, repetition, backend): timing(
            100 + value + repetition + delta +
            (0 if backend == "wp-dirty" else -20))
        for block in analysis.BLOCKS for value in analysis.VALUES
        for repetition in range(5) for backend in analysis.BACKENDS
    }


def event(kind: str, address: int, value: int) -> dict:
    return {"kind": kind, "hart": 0, "transaction": "1", "size": 8,
            "address": address, "value": value}


def interval(backend: str = "wp-dirty", pages: int = 1) -> dict:
    before = 0x1D7
    mask = 0x84 if backend == "wp-dirty" else 0x80
    function, full = analysis._expected_commits(backend, pages)
    return {
        "function_commits": function, "interval_commits": full,
        "events": {
            "caller_backend": [event("load", 0x8000,
                                     0 if backend == "wp-dirty" else 1)],
            "bitmap": [event("load", 0x9000, analysis._dense_bitmap(pages)[0]),
                       event("load", 0x9008, analysis._dense_bitmap(pages)[1])],
            "pte_load": [event("load", 0x1000 + page * 8, before)
                         for page in range(pages)],
            "pte_store": [event("store", 0x1000 + page * 8,
                                before & ~mask) for page in range(pages)],
            "metrics_load": [event("load", 0x7000, page)
                             for page in range(pages)],
            "metrics_store": [event("store", 0x7000, page + 1)
                              for page in range(pages)],
        },
    }


def contract() -> dict:
    return {"pte_base": 0x1000}


def optimized_artifacts() -> dict:
    return {
        configuration.key: {
            "rearm_impl": campaign.REARM_OPTIMIZED, "rearm_impl_id": 1,
            "wp-dirty": {"sha256": "wp"}, "shdlt": {"sha256": "sh"},
        }
        for configuration in campaign.optimized_gate_configurations()
    }


def sample_document(configuration: campaign.Configuration,
                    backend: str) -> dict:
    row = {
        "sample": 0, "warmup": 1, "repetition": 0,
        "hart_count": 1, "canonical_dirty_pages": configuration.value,
        "expected_bitmap0": 1, "expected_bitmap1": 0,
        "canonical_bitmap0": 1, "canonical_bitmap1": 0,
        "missing": 0, "extra": 0, "pte_errors": 0, "data_errors": 0,
        "control_errors": 0, "rearm_pages": configuration.value,
        "collection_status": {
            field: "NOT_COLLECTED"
            for field in campaign.measurement_report.NOT_COLLECTED_FIELDS
        },
    }
    row.update({field: None
                for field in campaign.measurement_report.NOT_COLLECTED_FIELDS})
    return {
        "schema": "shdlt-dirtygen-wp-measurement-samples-v1",
        "validation_profile": "measurement", "timing_contract_abi": 2,
        "wire_schema_version": 1, "profile": "single",
        "workload": "unique", "value": configuration.value,
        "hart_count": 1, "samples": [row], "end": {"status": 0},
    }


def optimized_item(configuration: campaign.Configuration, backend: str,
                   mode: str) -> dict:
    samples = sample_document(configuration, backend)
    metadata = {
        "schema": campaign.OPT_GATE_SOURCE_SCHEMA, "status": "passed",
        "configuration": configuration.key, "mode": mode,
        "validation_profile": "measurement", "profile": "single",
        "workload": "unique", "value": configuration.value,
        "hart_count": 1, "backend": backend, "seed": 2,
        "rearm_impl": campaign.REARM_OPTIMIZED, "rearm_impl_id": 1,
        "heads": {}, "gitlinks": {}, "source_fingerprint": "source",
        "elf_sha256": "wp" if backend == "wp-dirty" else "sh",
        "workload_sha256": "workload", "timed_window_sha256": "window",
        "address_layout": {}, "cpu_configuration": {},
        "host_timeout_seconds": 7200, "trace_mode": "required",
        "trace_requested": True, "trace_generated": True,
    }
    return {"metadata": metadata, "report": {
        "schema": campaign.OPT_GATE_REPORT_SCHEMA, "status": "PASS",
        "samples": samples,
        "trace": {"status": "PASS", "validation_profile": "measurement",
                  "optimized_rearm": {"status": "PASS",
                                      "rearm_impl": "MONOTONIC_WORD"}},
    }}


class RunnerMatrixTest(unittest.TestCase):
    def test_legacy_dry_runs_remain_unchanged(self) -> None:
        self.assertNotIn("rearm_impl", campaign.dry_run_document())
        self.assertNotIn("rearm_impl", campaign.h1_dry_run_document())
        self.assertEqual(campaign.dry_run_document()["process_count"], 16)
        self.assertEqual(campaign.h1_dry_run_document()["process_count"], 16)

    def test_optimized_gate_matrix_is_exact(self) -> None:
        document = campaign.optimized_gate_dry_run_document()
        self.assertEqual(document["process_count"], 8)
        self.assertEqual(document["raw_sample_count"], 48)
        self.assertEqual(document["measured_sample_count"], 40)
        self.assertEqual(document["trace_mode"], "required")
        self.assertEqual([row["value"] for row in document["order"]],
                         [1] * 4 + [128] * 4)
        for offset in (0, 4):
            self.assertEqual([(row["mode"], row["backend"])
                              for row in document["order"][offset:offset + 4]],
                             [("architecture", "wp-dirty"),
                              ("architecture", "shdlt"),
                              ("rvls", "wp-dirty"),
                              ("rvls", "shdlt")])

    def test_optimized_h1_matrix_is_exact(self) -> None:
        document = campaign.h1_dry_run_document(
            2, campaign.REARM_OPTIMIZED)
        self.assertEqual(document["process_count"], 16)
        self.assertEqual(document["formal_pairing_count"], 40)
        self.assertEqual(document["rearm_impl_id"], 1)
        self.assertEqual([row["block"] for row in document["pairs"]],
                         ["E0"] * 4 + ["E1"] * 4)

    def test_optimized_build_command_and_selection_are_explicit(self) -> None:
        configuration = campaign.optimized_gate_configurations()[0]
        selection = campaign.selections(
            configuration, campaign.REARM_OPTIMIZED)[0]
        command = campaign.selection_build_command(
            Path("."), Path("evidence"), selection)
        self.assertIn("SUITE=perf-wp-epoch-v2-measurement-rearm-opt", command)
        self.assertIn("rearm-opt", selection.elf_dir)

    def test_optimized_identity_rejects_legacy_or_missing_trace(self) -> None:
        configuration = campaign.optimized_gate_configurations()[0]
        artifact = optimized_artifacts()[configuration.key]
        item = optimized_item(configuration, "wp-dirty", "architecture")
        campaign.validate_source_identity(
            item, artifact, "architecture", "wp-dirty",
            campaign.REARM_OPTIMIZED)
        bad = copy.deepcopy(item)
        bad["metadata"]["rearm_impl_id"] = 0
        with self.assertRaisesRegex(campaign.CampaignError, "identity"):
            campaign.validate_source_identity(
                bad, artifact, "architecture", "wp-dirty",
                campaign.REARM_OPTIMIZED)
        bad = copy.deepcopy(item)
        del bad["report"]["trace"]["optimized_rearm"]
        with self.assertRaisesRegex(campaign.CampaignError, "trace"):
            campaign.validate_source_identity(
                bad, artifact, "architecture", "wp-dirty",
                campaign.REARM_OPTIMIZED)

    def test_optimized_gate_closes_and_rejects_missing_source(self) -> None:
        rows = [optimized_item(configuration, backend, mode)
                for configuration in campaign.optimized_gate_configurations()
                for mode in ("architecture", "rvls")
                for backend in ("wp-dirty", "shdlt")]
        verdict = campaign.validate_results(
            rows, optimized_artifacts(),
            campaign.optimized_gate_configurations(),
            campaign.REARM_OPTIMIZED)
        self.assertEqual(verdict["processes"], 8)
        self.assertEqual(verdict["mode_pairs"], 4)
        with self.assertRaises(campaign.CampaignError):
            campaign.validate_results(
                rows[:-1], optimized_artifacts(),
                campaign.optimized_gate_configurations(),
                campaign.REARM_OPTIMIZED)

    def test_optimized_gate_fail_fast_and_output_protection(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root, output = Path(temporary), Path(temporary) / "gate"
            provenance = {"heads": {}, "gitlinks": {},
                          "source": {"digest": "source"},
                          "rearm_phase2": {"folder": str(root),
                                           "artifacts": {}}}
            calls = []

            def fail(*args, **kwargs):
                calls.append(args)
                raise campaign.CampaignError("forced")

            with mock.patch.object(campaign, "optimized_provenance",
                                   return_value=provenance), \
                 mock.patch.object(campaign, "build_artifacts",
                                   return_value=optimized_artifacts()), \
                 mock.patch.object(campaign, "audit_artifacts",
                                   return_value={"status": "PASS"}), \
                 mock.patch.object(campaign, "run_one", side_effect=fail):
                self.assertEqual(campaign.main([
                    "--suite", campaign.OPT_GATE_SUITE,
                    "--repo", str(root), "--output", str(output)]), 1)
            self.assertEqual(len(calls), 1)
            self.assertEqual(campaign.main([
                "--suite", campaign.OPT_GATE_SUITE,
                "--repo", str(root), "--output", str(output)]), 1)


class TraceContractTest(unittest.TestCase):
    def test_trace_interval_parser_attributes_all_memory(self) -> None:
        fixture = {"pre_cycle_call": 0x100, "rdcycle": 0x304,
                   "rearm_call": 0x120, "post_cycle_call": 0x124,
                   "caller_load": 0x110,
                   "key_pcs": {"bitmap": 0x400, "pte_load": 0x410,
                               "pte_store": 0x414, "metrics_load": 0x418,
                               "metrics_store": 0x41C}}

        def commit(pc: int) -> str:
            return f"rv commit 0 {pc:016x} 00000013\n"

        def memory(kind: str, address: int, value: int) -> str:
            return (f"rv {kind} exe 0 1 8 {address:016x} "
                    f"{value:016x}\n")

        lines = [commit(0x100), commit(0x304),
                 memory("load", 0x8000, 0), commit(0x110), commit(0x120),
                 memory("load", 0x9000, 1), commit(0x400),
                 memory("load", 0x1000, 0x1D7), commit(0x410),
                 memory("store", 0x1000, 0x153), commit(0x414),
                 memory("load", 0x7000, 0), commit(0x418),
                 memory("store", 0x7000, 1), commit(0x41C),
                 commit(0x124), commit(0x300), commit(0x304)]
        intervals = analysis.parse_trace_intervals(lines, fixture)
        self.assertEqual(len(intervals), 1)
        self.assertEqual(intervals[0]["events"]["pte_load"][0]["address"],
                         0x1000)

    def test_dense_wp_and_shdlt_intervals(self) -> None:
        for backend in analysis.BACKENDS:
            for pages in (1, 8, 128):
                result = analysis.validate_trace_interval(
                    interval(backend, pages), contract(), backend, pages)
                self.assertEqual(result["pte_loads"], pages)
                self.assertEqual(result["unattributed_memory_events"], 0)

    def test_wrong_commit_address_mask_and_metrics_are_rejected(self) -> None:
        bad = interval()
        bad["function_commits"] += 1
        with self.assertRaisesRegex(analysis.RearmOptimizationError, "commit"):
            analysis.validate_trace_interval(bad, contract(), "wp-dirty", 1)
        bad = interval()
        bad["events"]["pte_store"][0]["address"] += 8
        with self.assertRaisesRegex(analysis.RearmOptimizationError, "address"):
            analysis.validate_trace_interval(bad, contract(), "wp-dirty", 1)
        bad = interval()
        bad["events"]["metrics_store"][0]["value"] = 7
        with self.assertRaisesRegex(analysis.RearmOptimizationError, "metrics"):
            analysis.validate_trace_interval(bad, contract(), "wp-dirty", 1)

    def test_unterminated_and_unattributed_trace_are_rejected(self) -> None:
        fixture = {"pre_cycle_call": 0x100, "rdcycle": 0x304,
                   "rearm_call": 0x120, "post_cycle_call": 0x124,
                   "caller_load": 0x110,
                   "key_pcs": {"bitmap": 0x400, "pte_load": 0x410,
                               "pte_store": 0x414, "metrics_load": 0x418,
                               "metrics_store": 0x41C}}
        lines = ["rv commit 0 0000000000000100 00000013\n",
                 "rv commit 0 0000000000000304 00000013\n",
                 "rv load exe 0 1 8 000000000000dead 0\n"]
        with self.assertRaisesRegex(analysis.RearmOptimizationError,
                                    "unterminated"):
            analysis.parse_trace_intervals(lines, fixture)


class ComparisonTest(unittest.TestCase):
    def test_complete_comparison_is_paired_before_summary(self) -> None:
        rows = analysis.compare_rows(matrix(), matrix(-10))
        self.assertEqual(len(rows), 40)
        self.assertEqual(rows[0]["same_backend"]["wp-dirty"]
                         ["workload_cycles"]["removed"], 10)
        summary = analysis.summarize_rows(rows)
        self.assertEqual(len(summary["groups"]), 4)
        metric = summary["groups"][0]["same_backend"]["wp-dirty"]
        self.assertEqual(metric["workload_cycles"]["legacy"]["count"], 10)
        self.assertEqual(
            metric["rearm_cycles_per_dirty_page"]["removed"]["median"],
            0)

    def test_missing_duplicate_identity_and_timing_fail(self) -> None:
        old, new = matrix(), matrix(-10)
        new.pop(next(iter(new)))
        with self.assertRaisesRegex(analysis.RearmOptimizationError,
                                    "logical keys"):
            analysis.compare_rows(old, new)
        old, new = matrix(), matrix(-10)
        new[next(iter(new))]["harvest_cycles"] += 1
        with self.assertRaisesRegex(analysis.RearmOptimizationError,
                                    "harvest"):
            analysis.compare_rows(old, new)

    def test_ratio_is_paired_and_zero_denominator_is_null(self) -> None:
        self.assertIsNone(analysis.ratio(1, 0))
        paired = analysis.summarize([10, 10 / 9, 9 / 8, 8 / 7, 7])[
            "median"]
        independent = (statistics.median([100, 10, 9, 8, 7]) /
                       statistics.median([10, 9, 8, 7, 1]))
        self.assertNotEqual(paired, independent)
        nullable = analysis.summarize_nullable([None, None])
        self.assertEqual(nullable["count"], 0)
        self.assertEqual(nullable["null_count"], 2)
        self.assertIsNone(nullable["median"])

    def test_warmup_and_repetition_sequence_are_strict(self) -> None:
        rows = [{"warmup": 1, "repetition": 0, **timing()}]
        rows += [{"warmup": 0, "repetition": repetition, **timing()}
                 for repetition in range(4)]
        with self.assertRaisesRegex(analysis.RearmOptimizationError,
                                    "sample sequence"):
            analysis.measured({"samples": {"samples": rows}}, "fixture")

    def test_output_overwrite_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(analysis.RearmOptimizationError,
                                        "overwrite"):
                analysis.write_outputs(Path(temporary), {}, [], {}, {})

    def test_cross_implementation_contract_and_function_are_strict(self) -> None:
        rows = []
        for sample in range(6):
            row = {"sample": sample, "warmup": int(sample == 0),
                   "repetition": 0 if sample == 0 else sample - 1,
                   "canonical_dirty_pages": 1, "data_errors": 0,
                   **timing(100 + sample)}
            rows.append(row)
        old_source = {
            "metadata": {"validation_profile": "measurement",
                         "profile": "single", "workload": "unique",
                         "value": 1, "hart_count": 1,
                         "backend": "wp-dirty", "seed": 2,
                         "gitlinks": {"n": "x"},
                         "heads": {"vexiiriscv": "v", "spike": "s",
                                   "rvls": "r", "naxsoftware": "old"},
                         "workload_sha256": "w", "timed_window_sha256": "t",
                         "address_layout": {"data": 1},
                         "cpu_configuration": {"cpu_count": 1},
                         "configuration_fingerprint": "c",
                         "host_timeout_seconds": 7200},
            "report": {"samples": {"samples": rows}}}
        new_source = copy.deepcopy(old_source)
        new_source["metadata"]["heads"]["naxsoftware"] = "new"
        for index, row in enumerate(old_source["report"]["samples"]["samples"]):
            for offset, field in enumerate(analysis.TIMING_BOUNDARY_FIELDS):
                row[field] = 1000 + index * 100 + offset
        for index, row in enumerate(new_source["report"]["samples"]["samples"]):
            for offset, field in enumerate(analysis.TIMING_BOUNDARY_FIELDS):
                row[field] = 2000 + index * 100 + offset
        old = {("E0", 1, "wp-dirty"): old_source}
        new = {("E0", 1, "wp-dirty"): new_source}
        analysis.validate_campaign_compatibility(
            {"sources": old}, {"sources": new})
        bad = copy.deepcopy(new)
        bad[("E0", 1, "wp-dirty")]["metadata"]["seed"] = 3
        with self.assertRaisesRegex(analysis.RearmOptimizationError, "seed"):
            analysis.validate_campaign_compatibility(
                {"sources": old}, {"sources": bad})
        bad = copy.deepcopy(new)
        bad[("E0", 1, "wp-dirty")]["report"]["samples"]["samples"][1][
            "data_errors"] = 1
        with self.assertRaisesRegex(analysis.RearmOptimizationError,
                                    "functional"):
            analysis.validate_campaign_compatibility(
                {"sources": old}, {"sources": bad})

    def test_instruction_work_uses_trace_endpoints_and_exact_middle_cfg(
            self) -> None:
        legacy_rows = {}
        static_rows = {}
        dynamic = {}
        for pages in analysis.VALUES:
            shifts = (pages * (pages - 1) // 2 if pages <= 64 else
                      2 * (64 * 63 // 2))
            for backend in analysis.BACKENDS:
                fixed = 17 if backend == "wp-dirty" else 20
                function = fixed + 20 * pages + 4 * shifts
                legacy_rows[(pages, backend)] = {
                    "instructions": {
                        "function_commits": function,
                        "complete_timestamp_interval_commits": function + 15,
                        "repeated_shift_loop_commits": 4 * shifts,
                        "target_pte_loads": pages,
                        "target_pte_stores": pages,
                        "metrics_stores": pages,
                    }}
                static_rows[(pages, backend)] = {"elf_sha256": "elf"}
                if pages in (1, 128):
                    new_function, new_interval = analysis._expected_commits(
                        backend, pages)
                    dynamic[(pages, backend)] = {
                        "samples": 6,
                        "records": [{"function_commits": new_function,
                                     "interval_commits": new_interval}] * 6,
                    }
        result = analysis.build_instruction_work(
            {"rows": legacy_rows}, {"rows": static_rows},
            {"dynamic": dynamic})
        rows = {(row["pages"], row["backend"]): row
                for row in result["rows"]}
        self.assertEqual(rows[(1, "wp-dirty")]["removed"]
                         ["interval_commits"], 0)
        self.assertEqual(rows[(128, "wp-dirty")]["removed"]
                         ["interval_commits"], 16255)
        self.assertEqual(rows[(32, "shdlt")]["evidence"],
                         "STATIC_EXACT_DENSE_CFG")
        self.assertIsNone(result["per_instruction_cycles"])

    def test_evidence_status_and_manifest_hash_are_strict(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "results.json").write_text('{"status":"PASS"}\n')
            (root / "dynamic-evidence.json").write_text(
                '{"status":"PASS"}\n')
            (root / "rearm-cost-summary.json").write_text(
                '{"status":"PASS","formal_sample_counts":'
                '{"sources":16,"raw":96,"measured":80,"groups":8},'
                '"inputs":{"phase5_manifest_sha256":"wrong"}}\n')
            with self.assertRaisesRegex(analysis.RearmOptimizationError,
                                        "manifest provenance"):
                analysis.load_legacy_instruction_evidence(root, "expected")

            static = root / "static.json"
            static.write_text('{"status":"FAIL"}\n')
            with self.assertRaisesRegex(analysis.RearmOptimizationError,
                                        "static audit"):
                analysis.load_optimized_static_evidence(static)

            gate = root / "gate"
            gate.mkdir()
            (gate / "manifest.json").write_text('{"status":"PASS"}\n')
            (gate / "gate-results.json").write_text(
                '{"status":"FAIL"}\n')
            with self.assertRaisesRegex(analysis.RearmOptimizationError,
                                        "gate status"):
                analysis.load_optimized_gate(gate, {"sources": {}})


if __name__ == "__main__":
    unittest.main()

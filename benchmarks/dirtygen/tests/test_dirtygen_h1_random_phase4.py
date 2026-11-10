"""Offline scheduling and pairing regressions for random Phase 4."""

from __future__ import annotations

import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from tools.campaigns import run_dirtygen_h1_random_phase4 as phase4


def normalized_samples(pattern: str = "UNIFORM_RANDOM") -> list[dict]:
    rows = []
    for index in range(6):
        rows.append({
            "sample": index, "warmup": 1 if index == 0 else 0,
            "repetition": max(index - 1, 0), "pattern": pattern,
            "operations": 512, "dirty_pages": 80,
            "canonical_dirty_pages": 80,
            "expected_bitmap0": 0, "expected_bitmap1": 0,
            "canonical_bitmap0": 0, "canonical_bitmap1": 0,
            "missing": 0, "extra": 0, "duplicates": 0,
            "rearm_pages": 80, "hfence_acks": 1, "reset_acks": 1,
            "pte_errors": 0, "data_errors": 0, "control_errors": 0,
            "status": 0,
        })
    return rows


def result_for(group: dict, backend: str, start: int, finish: int) -> dict:
    metadata = {"backend": backend, "pattern": group["pattern"],
                "workload_seed": group["workload_seed"],
                "sequence_sha256": "sequence", "guest_sha256": "guest",
                "timed_window_sha256": "window", "layout_sha256": "layout",
                "execution_layout_sha256": "execution-layout",
                "cpu_config_sha256": "cpu", "heads": {"naxsoftware": "head"},
                "gitlinks": {"ext/NaxSoftware": "gitlink"},
                "source_sha256": "source", "simulation_seed": 2,
                "mode": "architecture", "trace_status": "NOT_COLLECTED",
                "started_monotonic_ns": start,
                "finished_monotonic_ns": finish,
                "report_sha256": f"{backend}-report"}
    return {"metadata": metadata,
            "report": {"samples": normalized_samples(group["pattern"].upper())}}


class RandomPhase4Tests(unittest.TestCase):
    def test_offline_analysis_head_does_not_replace_tested_head(self):
        tested = {"naxsoftware": "tested", "vexiiriscv": "rtl",
                  "spike": "spike", "rvls": "rvls"}
        phase4._validate_revalidation_heads(
            dict(tested, naxsoftware="analysis"), tested)
        for component in ("vexiiriscv", "spike", "rvls"):
            with self.assertRaisesRegex(phase4.Phase4Error, "model HEADs"):
                phase4._validate_revalidation_heads(
                    {**tested, component: "drift"}, tested)
        with self.assertRaises(phase4.Phase4Error):
            phase4._validate_revalidation_heads(
                dict(tested, naxsoftware=""), tested)

    def test_execution_layout_excludes_profile_descriptor_address(self):
        addresses = {name: index * 0x1000
                     for index, name in enumerate(
                         phase4.EXECUTION_LAYOUT_SYMBOLS, start=1)}
        addresses["dirtygen_random_input"] = 0x80003640
        reference_addresses = dict(addresses,
                                   dirtygen_random_input=0x80002b80)
        self.assertEqual(phase4.execution_layout_sha256(addresses),
                         phase4.execution_layout_sha256(reference_addresses))
        reference_addresses["dirtygen_random_page_ids"] += 0x1000
        self.assertNotEqual(phase4.execution_layout_sha256(addresses),
                            phase4.execution_layout_sha256(reference_addresses))
        with self.assertRaisesRegex(phase4.Phase4Error, "lacks symbols"):
            phase4.execution_layout_sha256({"_start": 0})

    def test_schedule_closes_counts_and_reuse(self) -> None:
        schedule = phase4.dry_run()
        self.assertEqual(schedule["architecture_sources"], 36)
        self.assertEqual(schedule["architecture_raw_samples"], 216)
        self.assertEqual(schedule["architecture_measured_samples"], 180)
        self.assertEqual(schedule["backend_pairings"], 90)
        self.assertEqual(schedule["reused_gate_sources"], 6)
        self.assertEqual(schedule["new_architecture_processes"], 30)
        self.assertEqual(schedule["reference_sources"], 9)
        self.assertEqual(schedule["new_processes"], 39)

    def test_tlb_schedule_isolated_and_reuses_only_its_own_gate(self):
        schedule = phase4.dry_run(with_implicit_ptw_tlb=True)
        self.assertEqual(schedule["suite"], phase4.PTW_TLB_SUITE)
        self.assertTrue(schedule["with_implicit_ptw_tlb"])
        self.assertEqual(schedule["cpu_option"], "--with-implicit-ptw-tlb")
        self.assertEqual(schedule["fail_after_simulation_steps"], 20_000_000_000)
        self.assertEqual(schedule["clock_period_simulation_steps"], 10)
        self.assertEqual(schedule["effective_dut_cycle_limit"], 2_000_000_000)
        self.assertEqual((schedule["reused_gate_sources"],
                          schedule["new_architecture_processes"],
                          schedule["reference_sources"],
                          schedule["new_processes"]), (6, 30, 9, 39))
        self.assertEqual(schedule["architecture_raw_samples"], 216)
        self.assertEqual(schedule["backend_pairings"], 90)
        self.assertNotIn("with_implicit_ptw_tlb", phase4.dry_run())

    def test_execution_scheduler_only_skips_complete_declared_reuse_group(self):
        groups = [
            {"block": "E0", "pattern": "uniform_random",
             "workload_seed": 2, "backend_order": ["wp-dirty", "shdlt"]},
            {"block": "E0", "pattern": "random_burst",
             "workload_seed": 2, "backend_order": ["wp-dirty", "shdlt"]},
        ]
        launched = []

        def fake_pair(_repo, _bench, _output, group, *_args):
            launched.append(group["pattern"])
            return {"pair": {"group": group}, "results": []}

        with patch.object(phase4, "_run_pair", side_effect=fake_pair):
            completed, failure = phase4._execute_pair_groups(
                Path("."), Path("."), Path("."), groups, {}, {}, {}, 1, 1,
                reusable_groups={("uniform_random", 2)})
        self.assertIsNone(failure)
        self.assertEqual(launched, ["random_burst"])
        self.assertEqual(len(completed), 1)

    def test_e0_e1_backend_order_and_block_barriers(self) -> None:
        e0 = phase4.phase4_groups("E0")
        e1 = phase4.phase4_groups("E1")
        self.assertEqual(len(e0), 9)
        self.assertEqual(len(e1), 9)
        self.assertTrue(all(row["backend_order"] == ["wp-dirty", "shdlt"]
                            for row in e0))
        self.assertTrue(all(row["backend_order"] == ["shdlt", "wp-dirty"]
                            for row in e1))
        self.assertEqual([row["workload_seed"] for row in e0[:3]], [2, 17, 101])
        with self.assertRaises(phase4.Phase4Error):
            phase4.phase4_groups("E2")

    def test_reference_is_guest_only_and_not_a_backend(self) -> None:
        rows = phase4.reference_schedule()
        self.assertEqual(len(rows), 9)
        self.assertTrue(all(row["backend"] == "no-tracking" and
                            row["timing_scope"] == "GUEST_WORKLOAD_ONLY" and
                            row["comparison_role"] == "REFERENCE_ONLY" and
                            row["trace_mode"] == "disabled" for row in rows))

    def test_campaign_source_fingerprint_uses_stable_input_key(self) -> None:
        source = {"sha256": "source-digest", "files": 123}
        self.assertEqual(phase4._source_fingerprint({"source": source}), source)
        with self.assertRaisesRegex(phase4.Phase4Error, "lack the NaxSoftware"):
            phase4._source_fingerprint({"naxsoftware_source": source})

    def test_phase3_reuse_allows_only_phase4_files_and_reference_parser_fix(self):
        changes = [f"A\t{path}" for path in phase4.PHASE3_ADDED_PATHS]
        changes += [f"M\t{path}" for path in phase4.PHASE3_VALIDATOR_FIX_PATHS]
        phase4._validate_phase3_change_set(changes)
        with self.assertRaisesRegex(phase4.Phase4Error, "outside the Phase-4"):
            phase4._validate_phase3_change_set(
                changes + ["M\tbenchmarks/dirtygen/src/dirtygen_perf.c"])
        with self.assertRaisesRegex(phase4.Phase4Error, "outside the Phase-4"):
            phase4._validate_phase3_change_set(
                [row for row in changes
                 if "dirtygen_h1_random_report.py" not in row])
        with self.assertRaisesRegex(phase4.Phase4Error, "outside the Phase-4"):
            phase4._validate_phase3_change_set(
                [row.replace("M\t", "A\t")
                 if "dirtygen_h1_random_report.py" in row else row
                for row in changes])

    def test_phase3_evidence_list_matches_gate_output_contract(self):
        self.assertEqual(set(phase4.PHASE3_NAMES), {
            "inputs.json", "artifact-manifest.json", "manifest.json",
            "gate-results.json"})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in phase4.PHASE3_NAMES:
                (root / name).write_text("{}\n")
            self.assertEqual(set(phase4._sha_files(root, phase4.PHASE3_NAMES)),
                             set(phase4.PHASE3_NAMES))

    def test_tlb_gate_reuse_allows_only_phase4_runner_fix(self):
        changes = [f"M\t{path}"
                   for path in phase4.PTW_TLB_PHASE4_FIX_PATHS]
        phase4._validate_tlb_phase4_fix_change_set(changes)
        with self.assertRaisesRegex(phase4.Phase4Error, "only permits"):
            phase4._validate_tlb_phase4_fix_change_set(
                changes + ["M\tbenchmarks/dirtygen/src/dirtygen_perf.c"])
        with self.assertRaisesRegex(phase4.Phase4Error, "only permits"):
            phase4._validate_tlb_phase4_fix_change_set(
                [row.replace("M\t", "A\t")
                 if "run_dirtygen_h1_random_phase4.py" in row else row
                 for row in changes])

    def test_tlb_gate_suite_is_distinct_from_architecture_campaign_suite(self):
        gate_suite = phase4.gate_runner.PTW_TLB_SUITE
        self.assertNotEqual(gate_suite, phase4.PTW_TLB_SUITE)
        inputs = {"suite": gate_suite, "with_implicit_ptw_tlb": True}
        results = dict(inputs)
        manifest = dict(inputs)
        self.assertEqual(
            phase4._validate_phase3_gate_identity(
                inputs, results, manifest, True), gate_suite)
        wrong = dict(inputs, suite=phase4.PTW_TLB_SUITE)
        with self.assertRaisesRegex(phase4.Phase4Error, "matching PTW-TLB"):
            phase4._validate_phase3_gate_identity(
                wrong, results, manifest, True)
        with self.assertRaisesRegex(phase4.Phase4Error, "matching PTW-TLB"):
            phase4._validate_phase3_gate_identity(
                inputs, results, dict(manifest, with_implicit_ptw_tlb=False), True)
        self.assertIsNone(phase4._validate_phase3_gate_identity(
            {"with_implicit_ptw_tlb": False}, {}, {}, False))
        with self.assertRaisesRegex(phase4.Phase4Error, "non-TLB campaign"):
            phase4._validate_phase3_gate_identity(inputs, results, manifest, False)

    def test_no_tracking_metadata_does_not_invent_epoch_selection(self) -> None:
        self.assertEqual(
            phase4._profile_metadata("no-tracking", {"selection": None}),
            ("NO_TRACKING", None))
        with self.assertRaisesRegex(phase4.Phase4Error, "unexpectedly has"):
            phase4._profile_metadata(
                "no-tracking", {"selection": {"validation_profile": "measurement"}})
        with self.assertRaisesRegex(phase4.Phase4Error, "lacks its epoch selection"):
            phase4._profile_metadata("wp-dirty", {"selection": None})
        self.assertEqual(
            phase4._profile_metadata(
                "wp-dirty", {"selection": {"validation_profile": 1,
                                            "rearm_impl": 1}}),
            (1, 1))

    def test_backend_pair_accepts_both_declared_orders(self) -> None:
        for block in ("E0", "E1"):
            group = {"block": block, "pattern": "uniform_random",
                     "workload_seed": 2,
                     "backend_order": ("wp-dirty", "shdlt") if block == "E0"
                                      else ("shdlt", "wp-dirty")}
            first, second = group["backend_order"]
            left = result_for(group, first, 10, 20)
            right = result_for(group, second, 21, 30)
            pair = phase4.verify_backend_pair(group, left, right)
            self.assertEqual(pair["status"], "PASS")
            self.assertEqual(pair["measured_pair_count"], 5)

    def test_backend_pair_rejects_overlap_and_order_mismatch(self) -> None:
        group = {"block": "E1", "pattern": "random_burst",
                 "workload_seed": 17,
                 "backend_order": ["shdlt", "wp-dirty"]}
        first = result_for(group, "shdlt", 10, 25)
        second = result_for(group, "wp-dirty", 20, 30)
        with self.assertRaisesRegex(phase4.Phase4Error, "overlapped"):
            phase4.verify_backend_pair(group, first, second)
        second["metadata"]["started_monotonic_ns"] = 26
        first["metadata"]["backend"] = "wp-dirty"
        with self.assertRaisesRegex(phase4.Phase4Error, "order"):
            phase4.verify_backend_pair(group, first, second)

    def test_backend_pair_rejects_identity_and_function_drift(self) -> None:
        group = {"block": "E0", "pattern": "round_robin_burst",
                 "workload_seed": 101,
                 "backend_order": ["wp-dirty", "shdlt"]}
        left = result_for(group, "wp-dirty", 10, 20)
        right = result_for(group, "shdlt", 21, 30)
        right["metadata"]["sequence_sha256"] = "other-sequence"
        with self.assertRaisesRegex(phase4.Phase4Error, "sequence_sha256"):
            phase4.verify_backend_pair(group, left, right)
        right["metadata"]["sequence_sha256"] = "sequence"
        right["report"]["samples"][2]["data_errors"] = 1
        with self.assertRaisesRegex(phase4.Phase4Error, "functional signature"):
            phase4.verify_backend_pair(group, left, right)

    def test_primary_architecture_rejects_collected_trace(self) -> None:
        group = {"block": "E0", "pattern": "uniform_random",
                 "workload_seed": 2,
                 "backend_order": ["wp-dirty", "shdlt"]}
        left = result_for(group, "wp-dirty", 10, 20)
        right = result_for(group, "shdlt", 21, 30)
        right["metadata"]["trace_status"] = "COLLECTED_DIAGNOSTIC"
        with self.assertRaisesRegex(phase4.Phase4Error, "trace policy"):
            phase4.verify_backend_pair(group, left, right)

    def test_phase3_nested_report_schema_normalizes_for_pairing(self) -> None:
        samples = normalized_samples()
        self.assertEqual(
            phase4._pair_signature({"samples": samples}),
            phase4._pair_signature({"samples": {
                "schema": "shdlt-dirtygen-h1-random-epoch-v1",
                "status": "PASS", "samples": samples}}))

    def test_reused_gate_source_adds_explicit_simulation_seed(self) -> None:
        group = {"block": "E0", "pattern": "uniform_random",
                 "workload_seed": 2,
                 "backend_order": ["wp-dirty", "shdlt"]}
        metadata = {"backend": "wp-dirty", "pattern": "uniform_random",
                    "workload_seed": 2, "mode": "architecture",
                    "started_monotonic_ns": 10, "finished_monotonic_ns": 20}
        reused = {("uniform_random", 2, "wp-dirty"): {
            "metadata": metadata, "layout_sha256": "layout",
            "execution_layout_sha256": "execution-layout",
            "report_document": {"samples": {"samples": normalized_samples()}}}}
        result = phase4._reused_result(reused, group, "wp-dirty")
        self.assertEqual(result["metadata"]["simulation_seed"], 2)
        self.assertEqual(result["metadata"]["trace_status"], "NOT_COLLECTED")

    def test_reference_closure_includes_reused_e0_gate_sources(self) -> None:
        samples = [{"sample": i, "warmup": int(i == 0),
                    "repetition": max(i - 1, 0)} for i in range(6)]
        shared = {"pattern": "uniform_random", "workload_seed": 2,
                  "sequence_sha256": "sequence", "guest_sha256": "guest",
                  "timed_window_sha256": "window",
                  "execution_layout_sha256": "execution-layout",
                  "cpu_config_sha256": "cpu",
                  "heads": {"naxsoftware": "head", "vexiiriscv": "rtl",
                            "spike": "spike", "rvls": "rvls"},
                  "gitlinks": {"ext/NaxSoftware": "gitlink"}}
        reference = {"metadata": dict(shared), "report": {"samples": samples}}
        epoch_sources = [
            {"metadata": {**shared, "block": "E1", "backend": backend},
             "report": {"samples": samples}}
            for backend in ("wp-dirty", "shdlt")]
        reused = {}
        for backend in ("wp-dirty", "shdlt"):
            metadata = {**shared, "block": "E0", "backend": backend,
                        "started_monotonic_ns": 10,
                        "finished_monotonic_ns": 20}
            reused[("uniform_random", 2, backend)] = {
                "metadata": metadata, "layout_sha256": "layout",
                "execution_layout_sha256": "execution-layout",
                "report_document": {"samples": samples}}

        closed_sources = phase4._include_reused_epoch_sources(epoch_sources,
                                                              reused)
        self.assertEqual(len(closed_sources), 4)
        self.assertEqual(
            {(row["metadata"]["block"], row["metadata"]["backend"])
             for row in closed_sources},
            {(block, backend) for block in ("E0", "E1")
             for backend in ("wp-dirty", "shdlt")})
        phase4._validate_reference(reference, closed_sources)

        with self.assertRaisesRegex(phase4.Phase4Error,
                                    "duplicate reused architecture source"):
            phase4._include_reused_epoch_sources(
                [*epoch_sources, closed_sources[-1]], reused)

    def test_normalized_reference_pairs_by_sequence_and_repetition(self) -> None:
        reference = {"metadata": {"pattern": "uniform_random",
                                   "workload_seed": 2,
                                   "sequence_sha256": "sequence",
                                   "guest_sha256": "guest",
                                   "timed_window_sha256": "window",
                                   "layout_sha256": "layout",
                                   "execution_layout_sha256": "execution-layout",
                                   "cpu_config_sha256": "cpu",
                                   "heads": {"naxsoftware": "head"},
                                   "gitlinks": {"ext/NaxSoftware": "gitlink"}},
                     "report": {"samples": [
                         {"sample": i, "warmup": 1 if i == 0 else 0,
                          "repetition": max(i - 1, 0)} for i in range(6)]}}
        epochs = []
        for index, (block, backend) in enumerate((
                ("E0", "wp-dirty"), ("E0", "shdlt"),
                ("E1", "wp-dirty"), ("E1", "shdlt"))):
            epoch = {"metadata": {"pattern": "uniform_random",
                                  "workload_seed": 2,
                                  "block": block, "backend": backend,
                                  "sequence_sha256": "sequence",
                                  "guest_sha256": "guest",
                                  "timed_window_sha256": "window",
                                  "layout_sha256": f"profile-specific-{index}",
                                  "execution_layout_sha256": "execution-layout",
                                  "cpu_config_sha256": "cpu",
                                  "heads": {"naxsoftware": "head",
                                            "vexiiriscv": "rtl",
                                            "spike": "spike",
                                            "rvls": "rvls"},
                                  "gitlinks": {"ext/NaxSoftware": "gitlink"},
                                  "reused": index == 0},
                     "report": {"samples": reference["report"]["samples"]}}
            epochs.append(epoch)
        reference["metadata"]["heads"].update(
            vexiiriscv="rtl", spike="spike", rvls="rvls")
        phase4._validate_reference(reference, epochs)
        epochs[0]["metadata"]["sequence_sha256"] = "drift"
        with self.assertRaisesRegex(phase4.Phase4Error, "execution differs"):
            phase4._validate_reference(reference, epochs)
        epochs[0]["metadata"]["sequence_sha256"] = "sequence"
        epochs[0]["metadata"]["execution_layout_sha256"] = "drift"
        with self.assertRaisesRegex(phase4.Phase4Error, "execution differs"):
            phase4._validate_reference(reference, epochs)

    def test_reference_requires_all_e0_e1_backend_sources(self):
        reference = {"metadata": {"pattern": "uniform_random",
                                   "workload_seed": 2,
                                   "sequence_sha256": "sequence",
                                   "guest_sha256": "guest",
                                   "timed_window_sha256": "window",
                                   "execution_layout_sha256": "execution-layout",
                                   "cpu_config_sha256": "cpu",
                                   "heads": {"vexiiriscv": "rtl",
                                             "spike": "spike", "rvls": "rvls",
                                             "naxsoftware": "head"},
                                   "gitlinks": {"ext/NaxSoftware": "gitlink"}},
                     "report": {"samples": [
                         {"sample": i, "warmup": int(i == 0),
                          "repetition": max(i - 1, 0)} for i in range(6)]}}
        with self.assertRaisesRegex(phase4.Phase4Error, "expected E0/E1"):
            phase4._validate_reference(reference, [])

    def test_reference_rejects_duplicate_epoch_slot(self):
        reference = {"metadata": {"pattern": "uniform_random",
                                   "workload_seed": 2},
                     "report": {"samples": []}}
        epochs = [{"metadata": {"pattern": "uniform_random",
                                 "workload_seed": 2,
                                 "block": block, "backend": backend}}
                  for block, backend in (("E0", "wp-dirty"),
                                         ("E0", "wp-dirty"),
                                         ("E1", "wp-dirty"),
                                         ("E1", "shdlt"))]
        with self.assertRaisesRegex(phase4.Phase4Error, "expected E0/E1"):
            phase4._validate_reference(reference, epochs)

    def test_fail_fast_stops_new_groups_and_drains_inflight_group(self) -> None:
        groups = [
            {"block": "E0", "pattern": f"p{index}",
             "workload_seed": index, "backend_order": ["wp-dirty", "shdlt"]}
            for index in (17, 101, 201)]
        started: list[int] = []
        drained: list[int] = []

        def fake_run(_repo, _bench, _output, group, *_args):
            seed = group["workload_seed"]
            started.append(seed)
            if seed == 17:
                item = phase4._new_item(group, "wp-dirty")
                raise phase4.PairFailure(group, item, RuntimeError("injected"))
            time.sleep(0.02)
            drained.append(seed)
            return {"pair": {"group": group}, "results": []}

        with patch.object(phase4, "_run_pair", side_effect=fake_run):
            completed, failure = phase4._execute_pair_groups(
                Path("."), Path("."), Path("."), groups, {}, {}, {}, 10, 2)
        self.assertIsNotNone(failure)
        self.assertEqual(set(started), {17, 101})
        self.assertEqual(drained, [101])
        self.assertEqual(len(completed), 1)

    def test_existing_output_is_never_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "phase4"
            output.mkdir()
            with self.assertRaisesRegex(phase4.Phase4Error, "refusing to overwrite"):
                phase4.run(Path(directory) / "not-a-repo", output)


if __name__ == "__main__":
    unittest.main()

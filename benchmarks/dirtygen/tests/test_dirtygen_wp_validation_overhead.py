from __future__ import annotations

import copy
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock


TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

from tools.campaigns import run_dirtygen_wp_validation_overhead as campaign


def fake_artifacts() -> dict:
    result = {}
    for configuration in campaign.configurations():
        result[configuration.key] = {
            "status": "PASS", "workload_sha256": "workload",
            "timed_window_sha256": "window", "layout": {"start": 1},
            "wp-dirty": {"sha256": "wp-elf", "elf": "/tmp/wp.elf"},
            "shdlt": {"sha256": "sh-elf", "elf": "/tmp/sh.elf"},
        }
    return result


def fake_h1_artifacts() -> dict:
    result = {}
    for configuration in campaign.h1_configurations():
        result[configuration.key] = {
            "status": "PASS", "workload_sha256": "workload",
            "timed_window_sha256": "window", "layout": {"start": 1},
            "wp-dirty": {"sha256": "wp-elf", "elf": "/tmp/wp.elf"},
            "shdlt": {"sha256": "sh-elf", "elf": "/tmp/sh.elf"},
        }
    return result


def fake_samples(configuration: campaign.Configuration,
                 backend: str) -> dict:
    row = {
        "sample": 0, "warmup": 1, "repetition": 0,
        "hart_count": configuration.harts, "tracked_pages": 128,
        "canonical_dirty_pages": 1, "expected_bitmap0": 1,
        "expected_bitmap1": 0, "canonical_bitmap0": 1,
        "canonical_bitmap1": 0, "missing": 0, "extra": 0,
        "invalid_log_entries": 0, "reserved_bit_errors": 0,
        "index_errors": 0, "initial_pte_errors": 0, "pte_errors": 0,
        "data_errors": 0, "control_errors": 0,
        "rearm_function_errors": 0, "timing_errors": 0,
        "hfence_acks": configuration.harts,
        "reset_acks": configuration.harts, "rearm_pages": 1,
        "reprotect_pages": 1, "status": 0,
        "fault_sepc_errors": None, "register_errors": None,
        "full_pte_template_errors": None, "rearm_prestate_errors": None,
        "rearm_readback_errors": None,
        "collection_status": {
            field: "NOT_COLLECTED"
            for field in campaign.measurement_report.NOT_COLLECTED_FIELDS
        },
    }
    if backend == "wp-dirty":
        row.update({"wp_faults": 1, "unique_faults": 1,
                    "duplicate_faults": 0, "pte_transitions": 1,
                    "fault_hfences": 1, "retry_count": 1,
                    "fault_gpa_errors": 0, "fault_pte_state_errors": 0,
                    "logger_event_errors": 0})
    else:
        row.update({"raw_log_entries": 1, "committed_log_entries": 1,
                    "duplicates": 0, "idx_before": 1, "idx_after": 1,
                    "idx_reset": 0, "idx_before_total": 1,
                    "idx_after_total": 1, "idx_reset_total": 0,
                    "d_transitions": 1, "committed_appends": 1,
                    "pte_cas_attempts": 1, "cas_retries": 0})
    row["harts"] = [
        {"sample": 0, "hart": hart, "scause": 10, "done": 1,
         "hfence_done": 1, "reset_done": 1, "status": 0,
         **({"wp_faults": int(hart == 0), "unique_faults": int(hart == 0),
             "duplicate_faults": 0, "pte_transitions": int(hart == 0),
             "fault_hfences": int(hart == 0), "retry_count": int(hart == 0),
             "fault_gpa_errors": 0, "fault_pte_state_errors": 0,
             "logger_event_errors": 0, "fault_sepc_errors": None,
             "register_errors": None, "full_pte_template_errors": None,
             "collection_status": row["collection_status"]}
            if backend == "wp-dirty" else
            {"raw_log_entries": int(hart == 0),
             "committed_log_entries": int(hart == 0), "duplicates": 0,
             "d_transitions": int(hart == 0),
             "committed_appends": int(hart == 0),
             "pte_cas_attempts": int(hart == 0), "cas_retries": 0,
             "collection_status": row["collection_status"]})}
        for hart in range(configuration.harts)
    ]
    return {
        "schema": "shdlt-dirtygen-wp-measurement-samples-v1",
        "status": "PASS", "validation_profile": "measurement",
        "timing_contract_abi": 2, "wire_schema_version": 1,
        "profile": configuration.profile, "workload": configuration.workload,
        "value": configuration.value, "hart_count": configuration.harts,
        "backend": backend, "begin": {}, "samples": [row],
        "wp_fault_metrics": [],
        "end": {"samples": 1, "failures": 0, "status": 0},
    }


def fake_item(configuration: campaign.Configuration, backend: str,
              mode: str) -> dict:
    samples = fake_samples(configuration, backend)
    metadata = {
        "schema": campaign.SOURCE_SCHEMA, "status": "passed",
        "configuration": configuration.key, "mode": mode,
        "validation_profile": "measurement", "profile": configuration.profile,
        "workload": configuration.workload, "value": configuration.value,
        "hart_count": configuration.harts, "backend": backend, "seed": 2,
        "heads": {}, "gitlinks": {}, "source_fingerprint": "source",
        "elf_sha256": "wp-elf" if backend == "wp-dirty" else "sh-elf",
        "workload_sha256": "workload", "timed_window_sha256": "window",
        "address_layout": {"start": 1}, "cpu_configuration": {"harts": 1},
        "host_timeout_seconds": 7200, "trace_mode": "required",
        "trace_requested": True, "trace_generated": True,
    }
    report = {
        "schema": campaign.REPORT_SCHEMA, "status": "PASS",
        "validation_profile": "measurement", "samples": samples,
        "trace": {"status": "PASS", "validation_profile": "measurement"},
    }
    return {"metadata": metadata, "report": report}


def full_results() -> list[dict]:
    return [fake_item(configuration, backend, mode)
            for configuration in campaign.configurations()
            for mode in ("architecture", "rvls")
            for backend in ("wp-dirty", "shdlt")]


def fake_h1_item(pair: campaign.PairGroup, backend: str,
                 started: int = 1, finished: int = 2,
                 trace_mode: str = "disabled") -> dict:
    samples = fake_samples(pair.configuration, backend)
    template = samples["samples"][0]
    rows = []
    for sample in range(6):
        row = copy.deepcopy(template)
        row.update({
            "sample": sample, "warmup": int(sample == 0),
            "repetition": 0 if sample == 0 else sample - 1,
            "workload_cycles": 100 + sample,
            "workload_instret": 200 + sample,
            "quiesce_cycles": 10, "discover_cycles": 11,
            "normalize_cycles": 12, "harvest_cycles": 23,
            "rearm_cycles": 13, "hfence_cycles": 14,
            "backend_reset_cycles": 15, "resume_cycles": 16,
            "pause_cycles": 91, "epoch_cycles": 191 + sample,
        })
        rows.append(row)
    samples["samples"] = rows
    samples["end"]["samples"] = 6
    required = trace_mode == "required"
    metadata = {
        "schema": campaign.H1_SOURCE_SCHEMA, "status": "passed",
        "role": "diagnostic" if required else "primary",
        "ordinal": pair.ordinal * 2, "suite": campaign.H1_SUITE,
        "pair": pair.key, "configuration": pair.configuration.key,
        "block": pair.block, "mode": "architecture",
        "validation_profile": "measurement", "profile": "single",
        "workload": "unique", "value": pair.configuration.value,
        "hart_count": 1, "backend": backend, "seed": 2,
        "heads": {}, "gitlinks": {}, "source_fingerprint": "source",
        "elf_sha256": "wp-elf" if backend == "wp-dirty" else "sh-elf",
        "workload_sha256": "workload", "timed_window_sha256": "window",
        "address_layout": {"start": 1},
        "cpu_configuration": {"harts": 1},
        "configuration_fingerprint": "configuration",
        "host_timeout_seconds": 7200, "trace_mode": trace_mode,
        "trace_requested": required, "trace_generated": required,
        "started_monotonic_ns": started, "finished_monotonic_ns": finished,
    }
    report = {
        "schema": campaign.H1_REPORT_SCHEMA, "status": "PASS",
        "validation_profile": "measurement", "samples": samples,
        "trace": {"status": "PASS" if required else "NOT_COLLECTED",
                  "validation_profile": "measurement"},
    }
    return {"metadata": metadata, "report": report}


class ScheduleTest(unittest.TestCase):
    def test_functional_gate_schedule_is_exact_and_serial(self) -> None:
        entries = campaign.schedule()
        self.assertEqual(len(entries), 16)
        for configuration in campaign.configurations():
            selected = [entry for entry in entries
                        if entry[0] == configuration]
            self.assertEqual([(row[2], row[1].backend) for row in selected], [
                ("architecture", "wp-dirty"),
                ("architecture", "shdlt"),
                ("rvls", "wp-dirty"),
                ("rvls", "shdlt"),
            ])

    def test_dry_run_counts_and_requires_trace(self) -> None:
        document = campaign.dry_run_document()
        self.assertEqual(document["process_count"], 16)
        self.assertEqual(document["raw_sample_count"], 96)
        self.assertEqual(document["measured_sample_count"], 80)
        self.assertEqual(document["mode_pair_count"], 8)
        self.assertEqual(document["backend_pair_count"], 8)
        self.assertEqual(document["trace_mode"], "required")

    def test_build_commands_use_independent_measurement_directories(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for configuration in campaign.configurations():
                for selection in campaign.selections(configuration):
                    command = campaign.selection_build_command(
                        root, root / "evidence", selection)
                    self.assertIn("all", command)
                    self.assertTrue(any("measurement" in item
                                        for item in command))
                    self.assertTrue(any(str(root / "evidence" / "artifacts")
                                        in item for item in command))

    def test_h1_schedule_has_block_barrier_order_and_counts(self) -> None:
        pairs = campaign.h1_pair_schedule()
        self.assertEqual(len(pairs), 8)
        self.assertEqual([pair.block for pair in pairs], ["E0"] * 4 + ["E1"] * 4)
        self.assertEqual([pair.configuration.value for pair in pairs],
                         [1, 8, 32, 128, 1, 8, 32, 128])
        for pair in pairs[:4]:
            self.assertEqual([row.backend for row in pair.ordered_selections],
                             ["wp-dirty", "shdlt"])
        for pair in pairs[4:]:
            self.assertEqual([row.backend for row in pair.ordered_selections],
                             ["shdlt", "wp-dirty"])
        document = campaign.h1_dry_run_document()
        self.assertEqual(document["process_count"], 16)
        self.assertEqual(document["raw_sample_count"], 96)
        self.assertEqual(document["measured_sample_count"], 80)
        self.assertEqual(document["formal_pairing_count"], 40)
        self.assertEqual(document["trace_mode"], "disabled")


class PairingTest(unittest.TestCase):
    def test_complete_gate_passes(self) -> None:
        verdict = campaign.validate_results(full_results(), fake_artifacts())
        self.assertEqual(verdict, {
            "status": "PASS", "processes": 16, "raw_samples": 96,
            "measured_samples": 80, "mode_pairs": 8,
            "backend_pairs": 8,
        })

    def test_missing_and_duplicate_sources_are_rejected(self) -> None:
        with self.assertRaises(campaign.CampaignError):
            campaign.validate_results(full_results()[:-1], fake_artifacts())
        duplicate = full_results()
        duplicate.append(copy.deepcopy(duplicate[0]))
        with self.assertRaisesRegex(campaign.CampaignError, "duplicate"):
            campaign.validate_results(duplicate, fake_artifacts())

    def test_measurement_profile_and_elf_identity_are_strict(self) -> None:
        configuration = campaign.configurations()[0]
        artifact = fake_artifacts()[configuration.key]
        item = fake_item(configuration, "wp-dirty", "architecture")
        item["report"]["samples"]["validation_profile"] = "validated"
        with self.assertRaisesRegex(campaign.CampaignError, "measurement"):
            campaign.validate_source_identity(
                item, artifact, "architecture", "wp-dirty")
        item = fake_item(configuration, "wp-dirty", "architecture")
        item["metadata"]["elf_sha256"] = "drift"
        with self.assertRaisesRegex(campaign.CampaignError, "ELF"):
            campaign.validate_source_identity(
                item, artifact, "architecture", "wp-dirty")

    def test_not_collected_cannot_be_forged_as_zero(self) -> None:
        configuration = campaign.configurations()[0]
        artifact = fake_artifacts()[configuration.key]
        item = fake_item(configuration, "wp-dirty", "architecture")
        item["report"]["samples"]["samples"][0]["register_errors"] = 0
        with self.assertRaisesRegex(campaign.CampaignError, "uncollected"):
            campaign.validate_source_identity(
                item, artifact, "architecture", "wp-dirty")

    def test_backend_and_mode_signature_drift_is_rejected(self) -> None:
        artifacts = fake_artifacts()
        backend_drift = full_results()
        target = next(item for item in backend_drift
                      if item["metadata"]["configuration"] ==
                      campaign.configurations()[0].key and
                      item["metadata"]["mode"] == "architecture" and
                      item["metadata"]["backend"] == "shdlt")
        target["report"]["samples"]["samples"][0]["rearm_pages"] = 2
        with self.assertRaisesRegex(campaign.CampaignError, "functional"):
            campaign.validate_results(backend_drift, artifacts)

        mode_drift = full_results()
        target = next(item for item in mode_drift
                      if item["metadata"]["configuration"] ==
                      campaign.configurations()[0].key and
                      item["metadata"]["mode"] == "rvls" and
                      item["metadata"]["backend"] == "wp-dirty")
        target["report"]["samples"]["samples"][0]["wp_faults"] = 2
        with self.assertRaisesRegex(campaign.CampaignError, "functional"):
            campaign.validate_results(mode_drift, artifacts)

    def test_rvls_trace_failure_is_rejected(self) -> None:
        results = full_results()
        target = next(item for item in results
                      if item["metadata"]["mode"] == "rvls")
        target["report"]["trace"]["status"] = "FAIL"
        with self.assertRaisesRegex(campaign.CampaignError, "trace"):
            campaign.validate_results(results, fake_artifacts())


class H1PairingTest(unittest.TestCase):
    def test_pair_closes_five_measured_repetitions(self) -> None:
        pair = campaign.h1_pair_schedule()[0]
        left = fake_h1_item(pair, "wp-dirty", 1, 2)
        right = fake_h1_item(pair, "shdlt", 3, 4)
        artifact = fake_h1_artifacts()[pair.configuration.key]
        campaign.h1_validate_pair(left, right, pair, artifact)
        rows = campaign.h1_pairing_rows(pair, [left, right])
        self.assertEqual(len(rows), 5)
        self.assertEqual([row["repetition"] for row in rows], list(range(5)))
        self.assertEqual(rows[0]["wp-dirty"]["workload_cycles"], 101)
        self.assertEqual(rows[0]["shdlt"]["epoch_cycles"], 192)

    def test_overlap_profile_and_trace_policy_are_rejected(self) -> None:
        pair = campaign.h1_pair_schedule()[0]
        artifact = fake_h1_artifacts()[pair.configuration.key]
        left = fake_h1_item(pair, "wp-dirty", 1, 5)
        right = fake_h1_item(pair, "shdlt", 4, 6)
        with self.assertRaisesRegex(campaign.CampaignError, "overlap"):
            campaign.h1_validate_pair(left, right, pair, artifact)
        item = fake_h1_item(pair, "wp-dirty")
        item["metadata"]["trace_mode"] = "required"
        item["metadata"]["trace_requested"] = True
        item["metadata"]["trace_generated"] = True
        item["report"]["trace"]["status"] = "PASS"
        with self.assertRaisesRegex(campaign.CampaignError, "trace"):
            campaign.h1_validate_source_identity(
                item, artifact, pair.ordered_selections[0], pair.block)
        item = fake_h1_item(pair, "wp-dirty")
        item["report"]["samples"]["validation_profile"] = "validated"
        with self.assertRaisesRegex(campaign.CampaignError, "measurement"):
            campaign.h1_validate_source_identity(
                item, artifact, pair.ordered_selections[0], pair.block)

    def test_missing_repetition_and_not_collected_zero_are_rejected(self) -> None:
        pair = campaign.h1_pair_schedule()[0]
        left = fake_h1_item(pair, "wp-dirty", 1, 2)
        right = fake_h1_item(pair, "shdlt", 3, 4)
        left["report"]["samples"]["samples"].pop()
        with self.assertRaisesRegex(campaign.CampaignError, "sample sequence"):
            campaign.h1_pairing_rows(pair, [left, right])
        item = fake_h1_item(pair, "wp-dirty")
        item["report"]["samples"]["samples"][0]["register_errors"] = 0
        with self.assertRaisesRegex(campaign.CampaignError, "uncollected"):
            campaign.h1_validate_source_identity(
                item, fake_h1_artifacts()[pair.configuration.key],
                pair.ordered_selections[0], pair.block)


class FailFastTest(unittest.TestCase):
    def test_first_failure_stops_without_diagnostic_replay(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "gate"
            provenance = {
                "heads": {}, "gitlinks": {}, "source": {"digest": "source"},
                "phase3": {"folder": str(root), "artifacts": {}},
            }
            calls = []

            def fail(*args, **kwargs):
                calls.append(args)
                raise campaign.CampaignError("forced failure")

            with mock.patch.object(campaign, "provenance",
                                   return_value=provenance), \
                 mock.patch.object(campaign, "build_artifacts",
                                   return_value=fake_artifacts()), \
                 mock.patch.object(campaign, "audit_artifacts",
                                   return_value={"status": "PASS"}), \
                 mock.patch.object(campaign, "run_one", side_effect=fail):
                self.assertEqual(campaign.main([
                    "--repo", str(root), "--output", str(output)]), 1)
            self.assertEqual(len(calls), 1)
            manifest = json.loads((output / "manifest.json").read_text())
            self.assertEqual(manifest["status"], "failed")
            self.assertEqual(manifest["failed_selection"]["mode"],
                             "architecture")
            self.assertFalse((output / "diagnostics").exists())

    def test_existing_output_is_never_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "gate"
            output.mkdir()
            self.assertEqual(campaign.main([
                "--repo", temporary, "--output", str(output)]), 1)


class H1CampaignTest(unittest.TestCase):
    @staticmethod
    def provenance(root: Path) -> dict:
        return {
            "heads": {}, "gitlinks": {}, "source": {"digest": "source"},
            "phase3": {"folder": str(root), "artifacts": {}},
            "phase4": {"folder": str(root), "files": []},
        }

    def test_success_preserves_pair_and_block_order(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "h1"
            calls = []
            counter = iter(range(1, 1000))
            counter_lock = threading.Lock()

            def run(*args, **kwargs):
                pair, selection = args[2], args[3]
                with counter_lock:
                    started, finished = next(counter), next(counter)
                    calls.append((pair.block, pair.key, selection.backend,
                                  kwargs.get("diagnostic", False)))
                return fake_h1_item(pair, selection.backend,
                                    started, finished,
                                    "required" if kwargs.get("diagnostic")
                                    else "disabled")

            with mock.patch.object(campaign, "h1_provenance",
                                   return_value=self.provenance(root)), \
                 mock.patch.object(campaign, "build_artifacts",
                                   return_value=fake_h1_artifacts()), \
                 mock.patch.object(campaign, "audit_artifacts",
                                   return_value={"status": "PASS"}), \
                 mock.patch.object(campaign, "h1_environment",
                                   return_value={
                                       "MILL_OUTPUT_DIR": "/tmp/mill",
                                       "SPINALSIM_WORKSPACE": "/tmp/sim"}), \
                 mock.patch.object(campaign, "run_h1_one", side_effect=run):
                self.assertEqual(campaign.main([
                    "--suite", "h1-unique", "--repo", str(root),
                    "--output", str(output), "--jobs", "2"]), 0)
            manifest = json.loads((output / "manifest.json").read_text())
            self.assertEqual(manifest["status"], "PASS")
            self.assertEqual(manifest["completed_blocks"], ["E0", "E1"])
            self.assertEqual(len(calls), 16)
            first_e1 = next(index for index, call in enumerate(calls)
                            if call[0] == "E1")
            self.assertTrue(all(call[0] == "E0" for call in calls[:first_e1]))
            for pair in campaign.h1_pair_schedule():
                observed = [call[2] for call in calls if call[1] == pair.key]
                self.assertEqual(observed,
                                 [row.backend for row in pair.ordered_selections])
            results = json.loads((output / "campaign-results.json").read_text())
            self.assertEqual(results["formal_pairings"], 40)

    def test_first_failure_stops_new_groups_and_replays_once(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "h1"
            calls = []

            def run(*args, **kwargs):
                pair, selection = args[2], args[3]
                diagnostic = kwargs.get("diagnostic", False)
                calls.append((pair.key, selection.backend, diagnostic))
                if not diagnostic:
                    raise campaign.CampaignError("forced failure")
                return fake_h1_item(pair, selection.backend, 1, 2,
                                    "required")

            with mock.patch.object(campaign, "h1_provenance",
                                   return_value=self.provenance(root)), \
                 mock.patch.object(campaign, "build_artifacts",
                                   return_value=fake_h1_artifacts()), \
                 mock.patch.object(campaign, "audit_artifacts",
                                   return_value={"status": "PASS"}), \
                 mock.patch.object(campaign, "h1_environment",
                                   return_value={
                                       "MILL_OUTPUT_DIR": "/tmp/mill",
                                       "SPINALSIM_WORKSPACE": "/tmp/sim"}), \
                 mock.patch.object(campaign, "run_h1_one", side_effect=run):
                self.assertEqual(campaign.main([
                    "--suite", "h1-unique", "--repo", str(root),
                    "--output", str(output), "--jobs", "1"]), 1)
            self.assertEqual(calls, [
                ("E0:single:h1:unique:1", "wp-dirty", False),
                ("E0:single:h1:unique:1", "wp-dirty", True),
            ])
            manifest = json.loads((output / "manifest.json").read_text())
            self.assertEqual(manifest["status"], "failed")
            self.assertEqual(manifest["diagnostic"]["status"], "passed")

    def test_h1_existing_output_and_invalid_jobs_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "h1"
            output.mkdir()
            self.assertEqual(campaign.main([
                "--suite", "h1-unique", "--repo", temporary,
                "--output", str(output)]), 1)
        with tempfile.TemporaryDirectory() as temporary:
            self.assertEqual(campaign.main([
                "--suite", "h1-unique", "--repo", temporary,
                "--output", str(Path(temporary) / "h1"),
                "--jobs", "3"]), 1)


if __name__ == "__main__":
    unittest.main()

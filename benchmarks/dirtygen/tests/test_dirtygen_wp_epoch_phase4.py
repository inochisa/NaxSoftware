from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))

import dirtygen_wp_epoch_report as report
import run_dirtygen_wp_epoch_phase4 as phase4


def valid_document(backend: str = "wp-dirty") -> dict:
    backend_name, runtime = report.BACKENDS[backend]
    begin = {
        "abi": 1, "harvest_backend": backend_name, "runtime_mode": runtime,
        "pattern": "REPEAT", "hart_count": 1, "tracked_pages": 128,
        "dirty_pages": 1, "operations": 8, "samples": 6,
    }
    samples = []
    for ordinal in range(6):
        row = {name: 0 for name in report.SINGLE_SAMPLE_FIELDS}
        row.update({
            "sample": ordinal, "warmup": int(ordinal == 0),
            "repetition": 0 if ordinal == 0 else ordinal - 1,
            "pattern": "REPEAT", "harvest_backend": backend_name,
            "runtime_mode": runtime, "hart_count": 1,
            "tracked_pages": 128, "dirty_pages": 1, "operations": 8,
            "workload_cycle_start": 100, "workload_cycle_end": 110,
            "workload_cycles": 10, "epoch_cycles": 10,
            "actual_cause": 10,
            "canonical_dirty_pages": 1, "expected_bitmap0": 1,
            "canonical_bitmap0": 1, "hfence_acks": 1, "reset_acks": 1,
            "rearm_pages": 1, "reprotect_pages": 1,
        })
        if backend == "wp-dirty":
            row.update({"wp_faults": 1, "unique_faults": 1,
                        "pte_transitions": 1, "fault_hfences": 1,
                        "retry_count": 1})
        else:
            row.update({"raw_log_entries": 1, "committed_log_entries": 1})
        samples.append(row)
    return {"begin": begin, "samples": samples, "harts": [],
            "end": {"samples": 6, "failures": 0, "status": 0},
            "order": [("sample", index, None) for index in range(6)]}


class OracleTest(unittest.TestCase):
    def test_mixed_pte_error_is_rejected(self) -> None:
        document = valid_document()
        document["samples"][0]["fault_pte_errors"] = 1
        with self.assertRaises(report.ReportError):
            report.validate_console(document, "single", "repeat", 8, 1,
                                    "wp-dirty")

    def test_single_duplicate_fault_is_rejected(self) -> None:
        document = valid_document()
        document["samples"][2].update(
            {"wp_faults": 2, "duplicate_faults": 1, "fault_hfences": 2,
             "retry_count": 2})
        with self.assertRaises(report.ReportError):
            report.validate_console(document, "single", "repeat", 8, 1,
                                    "wp-dirty")

    def test_missing_next_epoch_fault_is_rejected(self) -> None:
        document = valid_document()
        document["samples"][4].update(
            {"wp_faults": 0, "unique_faults": 0, "pte_transitions": 0,
             "fault_hfences": 0, "retry_count": 0})
        with self.assertRaises(report.ReportError):
            report.validate_console(document, "single", "repeat", 8, 1,
                                    "wp-dirty")

    def test_wp_logger_or_scan_activity_is_rejected(self) -> None:
        for field in ("raw_log_entries", "pte_entries_scanned"):
            document = valid_document()
            document["samples"][1][field] = 1
            with self.assertRaises(report.ReportError):
                report.validate_console(document, "single", "repeat", 8, 1,
                                        "wp-dirty")


class RunnerTest(unittest.TestCase):
    def test_schedule_is_e0_wp_then_shdlt(self) -> None:
        pairs = phase4.sweep_pairs()
        self.assertEqual(len(pairs), 8)
        self.assertEqual(sum(len(pair.selections) for pair in pairs), 16)
        self.assertTrue(all(tuple(item.backend for item in pair.selections) ==
                            ("wp-dirty", "shdlt") for pair in pairs))
        dry = phase4.dry_run_document()
        self.assertEqual((dry["raw_sample_count"],
                          dry["measured_sample_count"]), (96, 80))
        self.assertEqual(dry["trace_mode"], "disabled")

    def test_pair_rejects_mixed_trace_status(self) -> None:
        samples = report.validate_console(valid_document(), "single",
                                          "repeat", 8, 1, "wp-dirty")
        shdlt_samples = report.validate_console(valid_document("shdlt"),
                                                "single", "repeat", 8, 1,
                                                "shdlt")
        common = {"source_fingerprint": "a", "configuration_fingerprint": "b",
                  "workload_sha256": "c", "timed_window_sha256": "d"}
        left = {"metadata": dict(common, backend="wp-dirty"),
                "report": {"samples": samples,
                           "trace": report.trace_not_collected(samples)}}
        right = {"metadata": dict(common, backend="shdlt"),
                 "report": {"samples": shdlt_samples,
                            "trace": {"status": "PASS"}}}
        artifact = {"workload_sha256": "c", "timed_window_sha256": "d"}
        with self.assertRaises(phase4.Phase4Error):
            phase4.validate_pair(left, right, artifact)

    def test_first_failure_runs_one_diagnostic_and_stops(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "campaign"
            calls = []

            def fake_run(*args, **kwargs):
                calls.append(kwargs.get("trace_mode", "disabled"))
                if len(calls) == 1:
                    raise phase4.Phase4Error("primary failure")
                return {"metadata": {"status": "passed",
                                     "trace_requested": True}, "report": {}}

            provenance = {"heads": {"naxsoftware": "a"},
                          "source": {"digest": "b"}}
            artifacts = {pair.key: {} for pair in phase4.sweep_pairs()}
            with mock.patch.object(phase4, "worktree_provenance",
                                   return_value=provenance), \
                 mock.patch.object(phase4, "freeze_artifacts",
                                   return_value=artifacts), \
                 mock.patch.object(phase4, "run_one", side_effect=fake_run):
                self.assertEqual(phase4.main(
                    ["--repo", temporary, "--output", str(output)]), 1)
            self.assertEqual(calls, ["disabled", "required"])
            manifest = json.loads((output / "manifest.json").read_text())
            self.assertEqual(manifest["status"], "failed")
            self.assertTrue(manifest["diagnostic"]["trace_requested"])


if __name__ == "__main__":
    unittest.main()

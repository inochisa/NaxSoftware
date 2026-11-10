from __future__ import annotations

import copy
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path


TESTS = Path(__file__).resolve().parent
TOOLS = TESTS.parent / "tools"
sys.path.insert(0, str(TESTS))
sys.path.insert(0, str(TOOLS))

from tools.audits import audit_dirtygen_no_tracking as audit
from tools.audits import mc_boot
from tools.reporting import dirtygen_no_tracking_report as reference
from tools.campaigns import run_dirtygen_no_tracking_phase9 as phase9
from test_dirtygen_perf_mc_report import render_report, valid_report
from test_dirtygen_perf_report import valid_log


class NoTrackingReportTest(unittest.TestCase):
    def test_single_b0_exports_only_workload_timing(self) -> None:
        document = reference.parse_and_validate(
            io.StringIO(valid_log("isolated", "isolated", 12)),
            "single", "unique", 128, 1)
        self.assertEqual(len(document["samples"]), 6)
        self.assertEqual(document["timing_scope"], "GUEST_WORKLOAD_ONLY")
        self.assertFalse(document["epoch_protocol"])
        self.assertNotIn("epoch_cycles", document["samples"][0])
        summary = reference.summary_document(document)
        self.assertEqual(summary["workload_cycles"]["count"], 5)
        self.assertIn("iqr_inclusive", summary["workload_cycles"])

    def test_mc_b0_exports_per_hart_runtime(self) -> None:
        source = valid_report(4, "PRIVATE_WEAK", "B0")
        document = reference.parse_and_validate(
            io.StringIO(render_report(source)), "mc", "private-weak", None, 4)
        self.assertEqual(document["samples"][0]["hart_cycles"], [50] * 4)
        self.assertEqual(document["samples"][1]["hart_instret"], [165] * 4)

    def test_non_b0_and_logger_activity_are_rejected(self) -> None:
        source = valid_report(2, "SAME_PTE", "B1")
        with self.assertRaises(reference.ReferenceError):
            reference.parse_and_validate(
                io.StringIO(render_report(source)), "mc", "same-pte", None, 2)

        source = valid_report(2, "SAME_PTE", "B0")
        source.harts[0]["idx_after"] = 1
        source.harts[0]["idx_delta"] = 1
        source.harts[0]["expected_idx_delta"] = 1
        source.harts[0]["valid_log_entries"] = 1
        with self.assertRaises(reference.ReferenceError):
            reference.parse_and_validate(
                io.StringIO(render_report(source)), "mc", "same-pte", None, 2)

    def test_sample_order_and_numeric_epoch_are_rejected(self) -> None:
        document = reference.parse_and_validate(
            io.StringIO(valid_log("isolated", "isolated", 0)),
            "single", "unique", 1, 1)
        reordered = copy.deepcopy(document)
        reordered["samples"][1], reordered["samples"][2] = (
            reordered["samples"][2], reordered["samples"][1])
        with self.assertRaisesRegex(reference.ReferenceError, "order"):
            reference.validate_reference(reordered)
        numeric = copy.deepcopy(document)
        numeric["epoch_cycles"] = 0
        with self.assertRaisesRegex(reference.ReferenceError, "numeric"):
            reference.validate_reference(numeric)

    def test_output_never_serializes_legacy_epoch_fields(self) -> None:
        document = reference.parse_and_validate(
            io.StringIO(valid_log("isolated", "isolated", 20)),
            "single", "repeat", 8, 1)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            reference.write_outputs(document, output)
            encoded = (output / "samples.json").read_text()
            self.assertNotIn('"epoch_cycles": 0', encoded)
            self.assertIn('"status": "NOT_APPLICABLE"', encoded)
            summary = (output / "summary.csv").read_text()
            self.assertIn("iqr_inclusive", summary)
            self.assertNotIn("epoch_cycles", summary)


class NoTrackingStaticAuditTest(unittest.TestCase):
    def test_mc_boot_requires_immediate_fence_i(self) -> None:
        start = (
            "80000000 <_start>:\n"
            " 80000000: 0062f663 bgeu t0,t1,80000100 <dirtygen_perf_mc_park>\n"
            " 80000004: 100080e7 jalr ra # <dirtygen_perf_mc_boot>\n"
            " 80000008: 0000100f .word 0x0000100f\n"
            " 8000000c: 30200073 mret\n\n"
        )
        self.assertEqual(mc_boot.validate_mc_start_disassembly(start)[
            "fence_i_instruction"], 2)
        with self.assertRaises(mc_boot.AuditError):
            mc_boot.validate_mc_start_disassembly(
                start.replace("0000100f", "00000013"))
        with self.assertRaises(mc_boot.AuditError):
            mc_boot.validate_mc_start_disassembly(start.replace(
                " 80000008: 0000100f .word 0x0000100f\n",
                " 80000008: 00000013 nop\n"
                " 8000000a: 0000100f .word 0x0000100f\n"))

    def test_mc_selection_requires_b0_and_exact_shape(self) -> None:
        values = (0x5348444C544D4331, 2, 4, 2, 0, 6, 0, 0)
        data = b"".join(value.to_bytes(8, "little") for value in values)
        result = audit.audit_mc_selection_bytes(data, 4, "same-pte")
        self.assertEqual(result["baseline"], "B0")
        for index, value in ((4, 1), (2, 2), (3, 1)):
            changed = list(values)
            changed[index] = value
            broken = b"".join(item.to_bytes(8, "little") for item in changed)
            with self.assertRaises(audit.AuditError):
                audit.audit_mc_selection_bytes(broken, 4, "same-pte")
        with self.assertRaises(audit.AuditError):
            audit.audit_mc_selection_bytes(data[:-1], 4, "same-pte")

    def test_matrix_has_exactly_seventeen_artifacts(self) -> None:
        rows = audit.matrix_paths(Path("build"))
        self.assertEqual(len(rows), 17)
        self.assertEqual(sum(row.profile == "single" for row in rows), 8)
        self.assertEqual(sum(row.profile == "mc" for row in rows), 9)


class NoTrackingRunnerTest(unittest.TestCase):
    def test_complete_schedule_and_canary(self) -> None:
        document = phase9.dry_run_document()
        self.assertEqual((document["artifact_count"],
                          document["process_count"],
                          document["raw_sample_count"],
                          document["measured_sample_count"]),
                         (17, 17, 102, 85))
        self.assertEqual(document["canary"], "single:h1:unique:1")

    def test_build_targets_are_independent(self) -> None:
        for selection in phase9.selections():
            arguments = phase9.make_arguments(selection)
            self.assertIn("no-tracking", arguments[0])
            self.assertNotIn("PERF_WP_BACKEND", " ".join(arguments))

    def test_configuration_fingerprint_covers_trace_and_timeout(self) -> None:
        selection = phase9.selections()[0]
        base = phase9.configuration_fingerprint(selection, "disabled", 7200)
        self.assertNotEqual(
            base, phase9.configuration_fingerprint(selection, "required", 7200))
        self.assertNotEqual(
            base, phase9.configuration_fingerprint(selection, "disabled", 7201))

    def test_diagnostic_trace_rejects_implicit_activity(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "trace.log"
            path.write_text("rv commit 0 80000000 00000013\n")
            self.assertEqual(phase9.trace_diagnostic(path)["commit_records"], 1)
            path.write_text("rv mmu store 0 81005080 8 1 0\n")
            with self.assertRaises(phase9.CampaignError):
                phase9.trace_diagnostic(path)

    def test_resume_rejects_report_hash_drift(self) -> None:
        document = reference.parse_and_validate(
            io.StringIO(valid_log("isolated", "isolated", 0)),
            "single", "unique", 1, 1)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "report.json"
            path.write_text(json.dumps({"reference": document}))
            metadata = {
                "status": "passed", "report": str(path),
                "report_sha256": phase9.gate.sha256(path),
            }
            phase9.validate_passed_source(metadata)
            path.write_text(path.read_text() + "\n")
            with self.assertRaisesRegex(phase9.CampaignError, "drift"):
                phase9.validate_passed_source(metadata)


if __name__ == "__main__":
    unittest.main()
